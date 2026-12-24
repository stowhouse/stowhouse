package apk

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// maxDirs is how many directories of an upstream a proxy keeps the index
// of. The largest of Alpine's takes about 20 MB of memory.
const maxDirs = 16

// maxKeyFile bounds a file of apk.key_files.
const maxKeyFile = 256 << 10

// Handler serves one proxy of an apk repository, or of a tree of them. It
// is safe for concurrent use.
//
// The upstream's signed index says which packages exist and which checksum
// each has. A package is served only while it is listed.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	keys     *apksign.Keyring
	signers  *apksign.Signers // nil without filter_index
	filter   bool
	upstream config.Upstream
	patterns format.UpstreamFilter
	judge    *judge
	dirs     live.Recent[dir] // by path, with the architecture
}

// dir is one directory with an index.
type dir struct {
	index live.Value[upstreamIndex]
	view  live.Value[view]
}

// upstreamIndex is one stored APKINDEX.tar.gz, whose signature was found
// good.
type upstreamIndex struct {
	digest blob.Digest
	idx    *index
	// doc is the document itself, when it is served as it is.
	doc []byte
}

// view is an index as policy lets it be served.
type view struct {
	from   *upstreamIndex
	rules  string
	period int64
	served *served
}

// New returns the handler for repo, an apk proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name). It reads
// the keys the repository trusts and those it signs with, so a missing or
// unusable one fails here, at startup.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatAPK || repo.APK == nil {
		return nil, wrongFormat(repo)
	}
	keys, err := readKeys(repo.APK)
	if err != nil {
		return nil, fmt.Errorf("apk: repository %s: %w", repo.Name, err)
	}
	h := &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, keys: keys, filter: repo.APK.FilterIndex,
		upstream: repo.Upstream, patterns: format.NewUpstreamFilter(repo), judge: newJudge(repo.Name, deps), dirs: live.Recent[dir]{Max: maxDirs},
	}
	h.log = h.judge.log
	if h.filter {
		if h.signers, err = deps.RSASigners(repo); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// readKeys returns the keys an upstream's index must be signed by.
func readKeys(s *config.APKSettings) (*apksign.Keyring, error) {
	var rings []*apksign.Keyring
	add := func(what string, b []byte) error {
		k, err := apksign.ParsePublicKeys(b)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		rings = append(rings, k)
		return nil
	}
	for i, k := range s.Keys {
		if err := add(fmt.Sprintf("apk.keys[%d]", i), []byte(k)); err != nil {
			return nil, err
		}
	}
	for _, name := range s.KeyFiles {
		f, err := os.Open(name) //nolint:gosec // The operator's configuration names the file.
		if err != nil {
			return nil, fmt.Errorf("apk.key_files: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
		_ = f.Close()
		if err == nil && len(b) > maxKeyFile {
			err = fmt.Errorf("larger than %d bytes", maxKeyFile)
		}
		if err != nil {
			return nil, fmt.Errorf("apk.key_files: %s: %w", name, err)
		}
		if err := add("apk.key_files: "+name, b); err != nil {
			return nil, err
		}
	}
	ring, err := apksign.Merge(rings...)
	if err == nil && ring.Len() == 0 {
		err = errors.New("no key to verify the upstream's index with")
	}
	return ring, err
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		deny(w)
		return
	}
	if serveKeys(w, r, p, h.signers) {
		return
	}
	if dir, arch, ok := parseIndexPath(p); ok {
		h.serveIndex(w, r, dir, arch)
		return
	}
	pkg, ok := parsePackagePath(p)
	if !ok {
		notServed(w, p)
		return
	}
	h.servePackage(w, r, pkg)
}

// index returns the upstream's index of arch below dir, read once for each
// content. With stale, it returns the one before that if reading it takes
// long.
func (h *Handler) index(ctx context.Context, dir, arch string, stale bool) (*upstreamIndex, error) {
	key := dir + arch
	d := h.dirs.Get(key)
	load := func(ctx context.Context, last *upstreamIndex) (*upstreamIndex, error) {
		p := key + "/" + indexFile
		doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: p, URL: p, MaxBytes: maxIndexBytes})
		if err != nil {
			return nil, err
		}
		defer doc.Body.Close()
		if last != nil && last.digest == doc.Digest {
			return last, nil
		}
		next := &upstreamIndex{digest: doc.Digest}
		if err := building(ctx, func() error {
			b, err := io.ReadAll(io.LimitReader(doc.Body, maxIndexBytes+1))
			if err != nil {
				return fmt.Errorf("apk: reading the index: %w", err)
			}
			if len(b) > maxIndexBytes {
				return fmt.Errorf("%w: larger than %d bytes", errMalformed, maxIndexBytes)
			}
			if !h.filter {
				next.doc = b
			}
			next.idx, err = openIndex(b, h.keys, arch)
			return err
		}); err != nil {
			return nil, err
		}
		if x := next.idx; x.dropped > 0 {
			h.log.WarnContext(ctx, "apk: packages of the upstream's index left out", "repo", h.repo, "path", p, "count", x.dropped, "of", x.dropped+len(x.records), "examples", x.examples)
		}
		return next, nil
	}
	var x *upstreamIndex
	var err error
	if inquiry.Active(ctx) {
		x, err = d.index.Inquire(ctx, load)
	} else {
		x, err = d.index.Get(ctx, downloadPatience, func(*upstreamIndex) bool { return stale }, load)
	}
	if err != nil {
		h.dirs.Drop(key)
		return nil, err
	}
	h.dirs.Keep(key, d)
	return x, nil
}

// view returns the index of arch below dir as policy lets it be served now.
// While a newer one is made, the last one made under the same rules and
// approvals is served (live.Value.Get).
func (h *Handler) view(ctx context.Context, req audit.Request, dir, arch string) (*served, error) {
	if inquiry.Active(ctx) {
		return nil, errInquiry
	}
	d := h.dirs.Get(dir + arch)
	usable := func(v *view) bool { return v.rules == h.judge.rules() }
	for {
		v, err := d.view.Get(ctx, patience, usable, func(ctx context.Context, last *view) (*view, error) {
			x, err := h.index(ctx, dir, arch, false)
			if err != nil {
				return nil, err
			}
			next := &view{from: x, rules: h.judge.rules(), period: h.judge.period()}
			if last != nil && last.from == x && last.rules == next.rules && last.period == next.period {
				return last, nil
			}
			err = building(ctx, func() error { return h.build(ctx, req, arch, last, next) })
			return next, err
		})
		if err != nil {
			h.dirs.Drop(dir + arch)
			return nil, err
		}
		// A load that began before a rule or an approval changed answers
		// for the old ones.
		if usable(v) {
			return v.served, nil
		}
	}
}

// build judges the packages of next.from and writes the index of those that
// are served, unless that is what last serves.
func (h *Handler) build(ctx context.Context, req audit.Request, arch string, last, next *view) error {
	refused, err := h.refusedStandIns(ctx, next.from.idx.records)
	if err != nil {
		return err
	}
	left, example := 0, ""
	standsIn := func(r *record) bool {
		i := slices.IndexFunc(r.standIns, func(n string) bool { return refused[n] })
		if i >= 0 && left == 0 {
			example = r.name + "-" + r.version + " provides " + r.standIns[i]
		}
		if i >= 0 {
			left++
		}
		return i >= 0
	}
	v, err := h.judge.evaluate(ctx, req, next.from.idx, func(r *record) bool {
		if _, out := h.patterns.Refusal(r.name); out {
			return true
		}
		return standsIn(r)
	}, func(r *record) policy.VersionInfo { return versionInfo(r, arch) })
	if err != nil {
		return err
	}
	if left > 0 {
		h.log.WarnContext(ctx, "apk: left out packages that provide a name which a dependency-confusion rule refuses", "repo", h.repo, "arch", arch, "count", left, "example", example)
	}
	if last != nil && last.from == next.from && slices.Equal(last.served.records, v.keep) {
		s := *last.served
		next.served = &s
	} else if next.served, err = newServed(next.from.idx.description, v.keep, h.signers); err != nil {
		return err
	}
	next.served.withheld, next.served.would = v.withheld, v.would
	return nil
}

// refusedStandIns returns the names that records say they provide and that a
// dependency-confusion rule refuses here: apk installs a package that says
// it provides another for the one it was asked for.
func (h *Handler) refusedStandIns(ctx context.Context, records []record) (map[string]bool, error) {
	seen := map[string]bool{}
	var names []string
	for i := range records {
		for _, n := range records[i].standIns {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	refused, err := h.deps.Policy.RefusedNames(ctx, ecosystem, names)
	if err != nil {
		return nil, fmt.Errorf("apk: judging what packages provide: %w", err)
	}
	return refused, nil
}

// versionInfo is what policy judges the package r by, as listed for arch.
//
// The build time is what the builder says, and a malicious one says what it
// likes. min-age therefore counts from the first time this repository saw
// the version, or from the build time if that is later (ADR 0011 as
// amended).
func versionInfo(r *record, arch string) policy.VersionInfo {
	return policy.VersionInfo{
		Coordinates: coords(r.name, r.version, arch), Published: r.built, CountFromFirstSeen: true,
		Licences: licences(r.licence), ArtifactName: r.name + "-" + r.version + ext,
	}
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request, dir, arch string) {
	ctx := r.Context()
	what := dir + arch + "/" + indexFile
	if name, ok := lookup(ctx); ok {
		h.lookup(w, r, name, dir, arch)
		return
	}
	grouped := format.GroupRead(r, h.repo)
	if !h.filter && !grouped {
		x, err := h.index(ctx, dir, arch, false)
		if err != nil {
			h.failed(ctx, w, what, err)
			return
		}
		(&served{doc: x.doc, sum: [sha256.Size]byte(x.digest)}).serve(w, r, "")
		return
	}
	s, err := h.view(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), dir, arch)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	extra := strconv.Itoa(s.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), s.would)
	}
	if grouped {
		extra += setGroupHeaders(w.Header(), s.withheld, &h.upstream)
	}
	s.serve(w, r, extra)
}

// servePackage answers a package. The upstream's index must list it and
// supplies its checksum; nothing in the request but the file's name is
// believed. Policy judges it, then the file comes from the cache or the
// upstream.
func (h *Handler) servePackage(w http.ResponseWriter, r *http.Request, p packageRef) {
	ctx := r.Context()
	co := p.coordinates()
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, co); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	var rec *record
	// A package the last index does not list may be in the one that is
	// being read.
	for _, stale := range []bool{true, false} {
		x, err := h.index(ctx, p.dir, p.arch, stale)
		if err != nil {
			h.failed(ctx, w, p.dir+p.arch+"/"+indexFile, err)
			return
		}
		if rec = x.idx.find(p.name, p.version); rec != nil {
			break
		}
	}
	if rec == nil {
		format.WriteTextError(w, http.StatusNotFound, "not found: the upstream's index lists no usable package "+p.path())
		return
	}
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return versionInfo(rec, p.arch), nil
	}))
	if err != nil {
		h.failed(ctx, w, p.path(), err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if res.Refused() {
		h.auditDecision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(p, res))
		return
	}
	stands, err := h.refusedStandIns(ctx, []record{*rec})
	if err != nil {
		h.failed(ctx, w, p.path(), err)
		return
	}
	for name := range stands {
		res.Verdict, res.Rule, res.Reason = policy.Deny, StandInRule, "it says it provides "+name+", a name that a dependency-confusion rule refuses here"
		h.auditDecision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(p, res))
		return
	}
	from := p
	if rec.noarch {
		from.arch = noarch
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: cachedName(p, rec.sum)}, URL: from.path(), Licences: upstream.Declares(licences(rec.licence)),
		Verify: func(_ context.Context, ra io.ReaderAt, size int64) error {
			return verifyPackage(io.NewSectionReader(ra, 0, size), size, rec, p)
		},
	})
	if err != nil {
		h.packageFailed(ctx, w, req, p, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", immutableCaching)
	hdr.Set("Content-Type", ContentType)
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
		h.log.ErrorContext(ctx, "apk: package stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, p.path())
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "apk: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
}

// verifyPackage checks that the file in r is the package rec lists: its
// control segment has the checksum the signed index states, and its data
// segment the one the control segment states.
func verifyPackage(r io.Reader, size int64, rec *record, p packageRef) error {
	info, err := readPackage(r)
	switch {
	case errors.Is(err, errPackage):
		return fmt.Errorf("%w: %w", upstream.ErrIntegrity, err)
	case err != nil:
		return err
	case info.Checksum != rec.sum.String():
		return fmt.Errorf("%w: its control segment has the checksum %s, and the index says %s", upstream.ErrIntegrity, info.Checksum, rec.sum)
	case size != rec.size:
		return fmt.Errorf("%w: it has %d bytes, and the index says %d", upstream.ErrIntegrity, size, rec.size)
	}
	if err := info.fits(p); err != nil {
		return fmt.Errorf("%w: %w", upstream.ErrIntegrity, err)
	}
	return nil
}

// failed answers err by its kind: an index stowhouse cannot use (502), an
// upstream failure (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "apk: unusable upstream index", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream "+what+" cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "apk: request failed", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "apk: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// packageFailed answers a failed fetch of a package. A file that is not the
// one the index lists is audited as a refusal by IntegrityRule, counted and
// logged as an error: upstream is serving something it should not.
func (h *Handler) packageFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, p packageRef, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, p.path(), err)
		return
	}
	co := p.coordinates()
	h.log.ErrorContext(ctx, "apk: package is not the one its index lists", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, req, policy.Result{
		Coordinates: co,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s is not the package the upstream's index lists: %v", p.file(), err),
	})
	format.WriteTextError(w, http.StatusBadGateway, p.file()+" is not the package the upstream's index lists; refusing to serve it")
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "apk: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
