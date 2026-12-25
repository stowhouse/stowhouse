package hex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// maxViews bounds the resources a handler keeps as it serves them.
const maxViews = 4096

// Handler serves a hex proxy repository.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	upstream config.Upstream
	patterns format.UpstreamFilter
	keys     *apksign.Keyring
	signer   *signer
	judge    *judge

	mu    sync.Mutex
	views map[string]*view
}

// view is a resource as it was last served: of what upstream bytes, under
// which rules and when.
type view struct {
	digest blob.Digest
	rules  string
	period int64
	would  int
	res    *resource
}

// New returns the handler of a hex proxy repository.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatHex {
		return nil, wrongFormat(repo)
	}
	keys, err := upstreamKeys(repo)
	if err != nil {
		return nil, err
	}
	s, err := newSigner(repo, deps)
	if err != nil {
		return nil, err
	}
	j := newJudge(repo.Name, deps)
	return &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: j.log, upstream: repo.Upstream,
		patterns: format.NewUpstreamFilter(repo), keys: keys, signer: s, judge: j, views: map[string]*view{},
	}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	f := parsePath(p)
	if f.kind == kindAPI {
		writeAPIError(&apiWriter{ResponseWriter: w, erlang: wantsErlang(r)}, http.StatusNotFound, "a proxy repository has no API: publish to a hosted repository")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "a proxy repository is read-only")
		return
	}
	switch f.kind {
	case kindNames:
		h.serveIndex(w, r, namesPath)
	case kindVersions:
		h.serveIndex(w, r, versionsPath)
	case kindPackage:
		h.servePackage(w, r, f.name)
	case kindTarball:
		h.serveTarball(w, r, f)
	case kindPublicKey:
		h.signer.servePublicKey(w, r)
	default:
		notServed(w, p)
	}
}

// errSignature is wrapped, with upstream.ErrIntegrity, by the error of a
// resource none of the upstream's keys signed.
var errSignature = fmt.Errorf("%w: the registry resource is not signed by a key of the upstream", upstream.ErrIntegrity)

// verified fetches a registry resource and returns its payload, which one
// of the upstream's keys signed, with the digest of what was fetched. use
// reads the payload; a resource that is not signed, or that use refuses,
// is dropped from the cache, so that the next request asks the upstream
// again and not until the copy expires.
func (h *Handler) verified(ctx context.Context, path string, limit int64, use func(payload []byte) error) (blob.Digest, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: path, URL: path, MaxBytes: limit})
	if err != nil {
		return blob.Digest{}, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(io.LimitReader(doc.Body, limit+1))
	if err != nil {
		return blob.Digest{}, fmt.Errorf("hex: reading %s: %w", path, err)
	}
	err = func() error {
		if int64(len(b)) > limit {
			return malformed("%s is larger than %d bytes", path, limit)
		}
		plain, err := gunzip(b, limit)
		if err != nil {
			return err
		}
		s, err := decodeSigned(plain)
		if err != nil {
			return err
		}
		// The signature is of the payload's bytes as they are: nothing
		// of the payload is read before it holds.
		if err := h.keys.VerifySHA512(s.payload, s.signature); err != nil {
			return fmt.Errorf("%w: %s: %w", errSignature, path, err)
		}
		return use(s.payload)
	}()
	if err != nil {
		if _, ferr := h.deps.Upstream.ForgetCopy(ctx, path, doc); ferr != nil {
			h.log.ErrorContext(ctx, "hex: forgetting an unusable resource", "repo", h.repo, "path", path, "err", ferr)
		}
		return blob.Digest{}, err
	}
	return doc.Digest, nil
}

func (h *Handler) cached(key string, digest blob.Digest, rules string, period int64) *view {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v := h.views[key]; v != nil && v.digest == digest && v.rules == rules && v.period == period {
		return v
	}
	return nil
}

func (h *Handler) keep(key string, v *view) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.views) >= maxViews {
		clear(h.views)
	}
	h.views[key] = v
}

// serveIndex serves /names or /versions: the upstream's, without the
// packages the upstream patterns keep out, signed anew. The versions are
// not judged by policy here, which is done where a client resolves and
// downloads: /packages/<name> and the tarballs.
func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request, path string) {
	ctx := r.Context()
	var x *index
	digest, err := h.verified(ctx, path, maxIndexBytes, func(payload []byte) (err error) {
		x, err = decodeIndex(payload)
		return err
	})
	if err != nil {
		h.failed(ctx, w, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), coord.Coordinates{}, path, err)
		return
	}
	v := h.cached(path, digest, "", 0)
	if v == nil {
		kept := x.entries[:0:0]
		for _, e := range x.entries {
			if _, out := h.patterns.Refusal(e.name); !out {
				kept = append(kept, e)
			}
		}
		res, err := h.signer.sign(encodeIndex(h.signer.repository, kept))
		if err != nil {
			h.failed(ctx, w, audit.Request{}, coord.Coordinates{}, path, err)
			return
		}
		v = &view{digest: digest, res: res}
		h.keep(path, v)
	}
	if format.GroupRead(r, h.repo) {
		setGroupHeaders(w.Header(), &h.upstream)
	}
	v.res.serve(w, r)
}

// loadPackage returns the upstream's verified /packages/<name>.
func (h *Handler) loadPackage(ctx context.Context, name string) (*packageDoc, blob.Digest, error) {
	var p *packageDoc
	digest, err := h.verified(ctx, packagesDir+name, maxPackageBytes, func(payload []byte) (err error) {
		if p, err = decodePackage(payload); err != nil {
			return err
		}
		// A resource signed for another package is not this one's,
		// whoever sent it in its place.
		if p.name != name {
			return fmt.Errorf("%w: %s%s is signed as the package %.80q", errSignature, packagesDir, name, p.name)
		}
		return nil
	})
	return p, digest, err
}

// usable reports whether a release can be served: a version this server
// has paths for and checksums of the right size.
func usable(r *release) bool {
	return validVersion(r.version) && len(r.inner) == 32 && (len(r.outer) == 0 || len(r.outer) == 32)
}

func (r *release) info(name string) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(name, r.version), Published: r.published, CountFromFirstSeen: r.published.IsZero(), ArtifactName: tarballName(name, r.version)}
}

func (h *Handler) servePackage(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coord.Coordinates{Ecosystem: ecosystem, Name: name}); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	p, digest, err := h.loadPackage(ctx, name)
	if err != nil {
		h.failed(ctx, w, req, coord.Coordinates{Ecosystem: ecosystem, Name: name}, packagesDir+name, err)
		return
	}
	key, rules, period := packagesDir+name, h.judge.rules(), h.judge.period()
	v := h.cached(key, digest, rules, period)
	if v == nil {
		var (
			infos []policy.VersionInfo
			raws  [][]byte
		)
		for i := range p.releases {
			if rel := &p.releases[i]; usable(rel) {
				infos, raws = append(infos, rel.info(name)), append(raws, rel.raw)
			}
		}
		allowed, would, err := h.judge.evaluate(ctx, req, infos)
		if err != nil {
			h.failed(ctx, w, req, coord.Coordinates{}, key, err)
			return
		}
		kept := raws[:0:0]
		for i, ok := range allowed {
			if ok {
				kept = append(kept, raws[i])
			}
		}
		// A package whose releases are all refused is served without
		// any, not as missing: a group then does not look for it in a
		// later member.
		res, err := h.signer.sign(encodePackage(name, h.signer.repository, kept, p.advisories))
		if err != nil {
			h.failed(ctx, w, req, coord.Coordinates{}, key, err)
			return
		}
		res.dryRun(would)
		v = &view{digest: digest, rules: rules, period: period, would: would, res: res}
		h.keep(key, v)
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), v.would)
	}
	v.res.serve(w, r)
}

func (h *Handler) serveTarball(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), coords(f.name, f.version)
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, co); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	what := tarballName(f.name, f.version)
	p, _, err := h.loadPackage(ctx, f.name)
	if err != nil {
		h.failed(ctx, w, req, co, packagesDir+f.name, err)
		return
	}
	var rel *release
	for i := range p.releases {
		if p.releases[i].version == f.version && usable(&p.releases[i]) {
			rel = &p.releases[i]
		}
	}
	if rel == nil {
		format.WriteTextError(w, http.StatusNotFound, "not found: the upstream's registry has no release "+f.version+" of "+f.name)
		return
	}
	// A licence rule asks for the licences, which only the tarball's
	// metadata.config states: the tarball is then fetched, and verified,
	// before the verdict. No other rule fetches it.
	var fetchErr error
	firstFetch := upstream.CacheResult("")
	info := rel.info(f.name)
	provider := policy.WithLicences(policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) { return info, nil }),
		func(ctx context.Context, _ coord.Coordinates) ([]string, error) {
			art, err := h.fetch(ctx, f, rel)
			if err != nil {
				fetchErr = err
				return nil, err
			}
			defer art.Body.Close()
			firstFetch = art.Result
			return storedLicences(ctx, h.deps.Blobs, art.Digest)
		})
	res, err := h.deps.Policy.Evaluate(ctx, co, provider)
	if err != nil {
		h.failed(ctx, w, req, co, what, err)
		return
	}
	if fetchErr != nil {
		h.failed(ctx, w, req, co, what, fetchErr)
		return
	}
	if res.Refused() {
		h.judge.decision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(f.name, f.version, res))
		return
	}
	art, err := h.fetch(ctx, f, rel)
	if err != nil {
		h.failed(ctx, w, req, co, what, err)
		return
	}
	defer art.Body.Close()
	if firstFetch != "" {
		art.Result = firstFetch
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", immutableCaching)
	hdr.Set("Content-Type", TarContentType)
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "hex: tarball stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, "")
	if err := h.deps.Audit.Serve(ctx, req, audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)}); err != nil {
		h.log.ErrorContext(ctx, "hex: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
}

// fetch returns the tarball of rel from the cache or the upstream, with
// the checksums the registry states: the outer one of all its bytes, and
// the inner one of the files in it.
func (h *Handler) fetch(ctx context.Context, f ref, rel *release) (*upstream.Artifact, error) {
	path := tarballsDir + tarballName(f.name, f.version)
	req := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: coords(f.name, f.version), Filename: path},
		URL: path,
		Verify: func(_ context.Context, r io.ReaderAt, size int64) error {
			t, err := readTarball(func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(r, 0, size)), nil }, false)
			if err == nil {
				err = t.checkRelease(f.name, f.version)
			}
			switch {
			case errors.Is(err, errTarball):
				return fmt.Errorf("%w: %w", upstream.ErrIntegrity, err)
			case err != nil:
				return err
			case !bytes.Equal(t.inner[:], rel.inner):
				return fmt.Errorf("%w: the files of %s do not have the inner checksum the registry states", upstream.ErrIntegrity, tarballName(f.name, f.version))
			}
			return nil
		},
		Licences: func(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error) {
			return storedLicences(ctx, blobs, a.Digest)
		},
	}
	if len(rel.outer) == 32 {
		req.Expect = blob.Digest(rel.outer)
	}
	return h.deps.Upstream.Artifact(ctx, req)
}

// storedLicences reads the licences of a stored tarball. None is the empty
// list, which a licence rule takes for "declares none", not for unknown.
func storedLicences(ctx context.Context, blobs blob.Store, d blob.Digest) ([]string, error) {
	t, err := readStored(ctx, blobs, d, false)
	if err != nil {
		return nil, err
	}
	if t.metadata.Licences == nil {
		return []string{}, nil
	}
	return t.metadata.Licences, nil
}

// failed answers a request that failed for a reason other than policy. A
// resource or tarball that is not what the upstream signed is audited as a
// denial and never cached.
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, req audit.Request, co coord.Coordinates, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	switch {
	case errors.Is(err, upstream.ErrIntegrity):
		h.log.ErrorContext(ctx, "hex: the upstream sent what its registry does not vouch for", "repo", h.repo, "what", what, "err", err)
		if h.deps.Metrics != nil {
			h.deps.Metrics.IntegrityFailure(h.repo)
		}
		if co.Name != "" {
			h.judge.decision(ctx, req, policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: config.RuleHexIntegrity, Reason: fmt.Sprintf("%s: %v", what, err)})
		}
		format.WriteTextError(w, http.StatusBadGateway, what+" is not what the upstream's registry vouches for; refusing to serve it")
		return
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "hex: unusable upstream resource", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream "+what+" cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "hex: request failed", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "hex: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}
