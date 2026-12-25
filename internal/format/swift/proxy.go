package swift

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// maxListingBytes bounds an upstream's list of a package's releases,
	// maxReleaseBytes its document of one, and maxIdentifiersBytes its
	// answer to a lookup by URL.
	maxListingBytes     = 16 << 20
	maxReleaseBytes     = 4 << 20
	maxIdentifiersBytes = 1 << 20
	// maxReleases bounds the releases of a package that are read.
	maxReleases = 5000
	// releaseFetches is how many documents of releases are fetched at once
	// for a list.
	releaseFetches = 8
	// manifestsKept is how many releases' manifests are kept in memory.
	manifestsKept = 128
)

// errMalformed is wrapped by the errors of an upstream answer that cannot be
// used.
var errMalformed = errors.New("the upstream registry's answer cannot be used")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errMalformed}, args...)...)
}

// Handler serves a proxy of one Swift package registry. It is safe for
// concurrent use.
//
// The upstream's list of a package's releases says which there are, and its
// document of each when it was published and which SHA-256 its source
// archive has. The releases policy refuses are left out of the list. An
// archive must have the SHA-256 the upstream states before it is kept or
// served (config.RuleSwiftChecksum); a release is kept once, since a
// published release never changes. Manifests are not asked of the upstream:
// they are read out of the archive that passed that check. A signature the
// upstream states is passed on, and not verified here.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter

	// kept are the manifests of the archives read last, by digest, and
	// order the digests from the oldest.
	mu    sync.Mutex
	kept  map[blob.Digest]manifests
	order []blob.Digest
}

// New returns the handler for repo, a proxy of a Swift registry that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatSwift {
		return nil, formatError(repo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger,
		patterns: format.NewUpstreamFilter(repo), kept: map[blob.Digest]manifests{}}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// url is the URL of the repository, as the client of r knows it.
func (h *Handler) url(r *http.Request) string {
	return strings.TrimSuffix(format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), "/")
}

// ServeHTTP routes requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	f := parsePath(p)
	if !ok || f.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if f.kind == kindLogin && r.Method == http.MethodPost {
		serveLogin(w, r, h.deps.Auth != nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead || f.kind == kindLogin {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository; publish to a hosted one")
		return
	}
	if status, msg := negotiate(r, f.kind.ext()); status != 0 {
		writeError(w, status, msg)
		return
	}
	if f.kind == kindIdentifiers {
		if err := h.serveIdentifiers(w, r); err != nil {
			h.failed(w, r, coord.Coordinates{Ecosystem: ecosystem, Name: "identifiers"}, err)
		}
		return
	}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, f.coords()); refused {
		writeError(w, http.StatusForbidden, msg)
		return
	}
	var err error
	switch f.kind {
	case kindListing:
		err = h.serveListing(w, r, f)
	case kindVersion:
		err = h.serveVersion(w, r, f)
	case kindManifest:
		err = h.serveManifest(w, r, f)
	default:
		err = h.serveArchive(w, r, f)
	}
	if err != nil {
		h.failed(w, r, f.coords(), err)
	}
}

func accept(mediaType string) http.Header { return http.Header{"Accept": {mediaType}} }

// release is a release as the upstream describes it.
type release struct {
	version string
	// sum is the SHA-256 the upstream states of the source archive.
	sum      blob.Digest
	signing  *signingDoc
	metadata json.RawMessage
	// published is zero when the upstream does not say.
	published time.Time
}

// info is what policy judges the release by. Without a publish time,
// min-age counts from the first time this repository saw the release.
func (rel *release) info(id string) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(id, rel.version), Published: rel.published, CountFromFirstSeen: rel.published.IsZero()}
}

// parseRelease reads an upstream's document of the release f.
func parseRelease(r io.Reader, f ref) (*release, error) {
	var d versionDoc
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return nil, malformed("the document of %s %s: %w", f.id(), f.version, err)
	}
	if d.ID != "" && !strings.EqualFold(d.ID, f.id()) || d.Version != "" && d.Version != f.version {
		return nil, malformed("the document of %s %s is that of %.100q %.100q", f.id(), f.version, d.ID, d.Version)
	}
	rel := &release{version: f.version, metadata: json.RawMessage(`{}`)}
	var obj map[string]json.RawMessage
	if json.Unmarshal(d.Metadata, &obj) == nil && obj != nil {
		rel.metadata = d.Metadata
	}
	i := slices.IndexFunc(d.Resources, func(res resourceDoc) bool { return res.Name == resourceName && res.Type == ZipContentType })
	if i < 0 {
		return nil, malformed("%s %s has no source archive", f.id(), f.version)
	}
	res := d.Resources[i]
	var err error
	if rel.sum, err = blob.ParseHex(strings.ToLower(res.Checksum)); err != nil {
		return nil, malformed("the checksum of %s %s is not a SHA-256", f.id(), f.version)
	}
	if s := res.Signing; s != nil && s.Format == SignatureFormat && len(s.Signature) <= 2*maxSignatureBytes {
		if _, err := base64.StdEncoding.DecodeString(s.Signature); err == nil && s.Signature != "" {
			rel.signing = s
		}
	}
	if t, err := time.Parse(time.RFC3339, d.PublishedAt); err == nil {
		rel.published = t
	}
	return rel, nil
}

// release returns the upstream's document of the release f. It never
// changes, so it is fetched once.
func (h *Handler) release(ctx context.Context, f ref) (*release, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: "release/" + f.versionPath(), URL: f.versionPath(), MaxBytes: maxReleaseBytes, Header: accept(AcceptJSON), Immutable: true,
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	return parseRelease(doc.Body, f)
}

// releases returns the releases the upstream lists of a package, with what
// it says of each. Those it cannot describe are left out.
func (h *Handler) releases(ctx context.Context, f ref) ([]*release, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: "releases/" + f.listingPath(), URL: f.listingPath(), MaxBytes: maxListingBytes, Header: accept(AcceptJSON),
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	var d releasesDoc
	if err := json.NewDecoder(doc.Body).Decode(&d); err != nil {
		return nil, malformed("the releases of %s: %w", f.id(), err)
	}
	var versions []string
	dropped, example := 0, ""
	for v, rel := range d.Releases {
		switch {
		case len(rel.Problem) > 0 && string(rel.Problem) != "null": // Not available, the upstream says.
		case !validVersion(v):
			if dropped++; example == "" {
				example = clip(v) + ": not a version this repository can keep"
			}
		default:
			versions = append(versions, v)
		}
	}
	if len(versions) > maxReleases {
		return nil, malformed("%s has more than %d releases", f.id(), maxReleases)
	}
	slices.SortFunc(versions, compareVersions)
	out := make([]*release, len(versions))
	errs := make([]error, len(versions))
	var wg sync.WaitGroup
	sem := make(chan struct{}, releaseFetches)
	for i, v := range versions {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			g := f
			g.kind, g.version = kindVersion, v
			out[i], errs[i] = h.release(ctx, g)
		}()
	}
	wg.Wait()
	kept := out[:0]
	for i, rel := range out {
		switch err := errs[i]; {
		case err == nil:
			kept = append(kept, rel)
		case errors.Is(err, errMalformed), errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable):
			if dropped++; example == "" {
				example = versions[i] + ": " + err.Error()
			}
		default:
			return nil, err
		}
	}
	if dropped > 0 {
		h.log.WarnContext(ctx, "swift: releases left out", "repo", h.repo, "package", f.id(), "count", dropped, "example", example)
	}
	if len(kept) == 0 && dropped > 0 {
		return nil, malformed("no release of %s can be served: %s", f.id(), example)
	}
	return kept, nil
}

// judge evaluates releases as a list of them is judged, and returns why
// those that may not be served are refused, by version. listed is false
// when the client asked for the one release.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, id string, listed bool, releases ...*release) (map[string]policy.Result, error) {
	cs := make([]coord.Coordinates, len(releases))
	infos := make(map[coord.Coordinates]policy.VersionInfo, len(releases))
	for i, rel := range releases {
		cs[i] = coords(id, rel.version)
		infos[cs[i]] = rel.info(id)
	}
	results, err := h.deps.Policy.EvaluateMany(r.Context(), cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return infos[c], nil
	}))
	if err != nil {
		return nil, err
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	refused, would := map[string]policy.Result{}, 0
	for _, res := range results {
		res.Listed = listed
		if (res.Refused() || format.DryRunWouldRefuse(res)) && !format.GroupProbe(r, h.repo) {
			h.auditDecision(r.Context(), req, res)
		}
		if res.WouldRefuse() {
			would++
		}
		if res.Refused() {
			refused[res.Coordinates.Version] = res
		}
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	return refused, nil
}

// serveListing answers the releases of a package that policy allows. A
// package of which none is left is a 403 that says why.
func (h *Handler) serveListing(w http.ResponseWriter, r *http.Request, f ref) error {
	all, err := h.releases(r.Context(), f)
	if err != nil {
		return err
	}
	refused, err := h.judge(w, r, f.id(), true, all...)
	if err != nil {
		return err
	}
	base := h.url(r)
	d := releasesDoc{Releases: map[string]releaseDoc{}}
	var versions []string
	var first *policy.Result
	for _, rel := range all {
		if res, no := refused[rel.version]; no {
			if first == nil {
				first = &res
			}
			continue
		}
		versions = append(versions, rel.version)
		d.Releases[rel.version] = releaseDoc{URL: base + "/" + versionPath(f.scope, f.name, rel.version)}
	}
	switch {
	case len(versions) > 0:
	case first != nil:
		writeError(w, http.StatusForbidden, "no release of "+f.id()+" is allowed here; "+refusedMessage(first.Coordinates, *first))
		return nil
	default:
		return fmt.Errorf("%w: %s has no releases", upstream.ErrNotFound, f.id())
	}
	setLinks(w.Header(), base, f, versions, nil)
	writeDocument(w, r, d)
	return nil
}

// allowed returns the release f names if policy allows the document of it.
// rel is nil when the request was answered.
func (h *Handler) allowed(w http.ResponseWriter, r *http.Request, f ref) (*release, error) {
	rel, err := h.release(r.Context(), f)
	if err != nil {
		return nil, err
	}
	refused, err := h.judge(w, r, f.id(), false, rel)
	if err != nil {
		return nil, err
	}
	if res, no := refused[rel.version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(f.coords(), res))
		return nil, nil
	}
	return rel, nil
}

// serveVersion answers one release.
func (h *Handler) serveVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	rel, err := h.allowed(w, r, f)
	if err != nil || rel == nil {
		return err
	}
	d := versionDoc{
		ID: f.id(), Version: rel.version, Metadata: rel.metadata,
		Resources: []resourceDoc{{Name: resourceName, Type: ZipContentType, Checksum: rel.sum.Hex(), Signing: rel.signing}},
	}
	if !rel.published.IsZero() {
		d.PublishedAt = rel.published.UTC().Format(time.RFC3339)
	}
	writeDocument(w, r, d)
	return nil
}

// archive returns the source archive of a release, fetched if it is not
// kept: the bytes that have the SHA-256 the upstream states and that are a
// source archive this repository can serve.
func (h *Handler) archive(ctx context.Context, f ref, rel *release) (*upstream.Artifact, error) {
	return h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: f.coords(), Filename: f.archiveName()}, URL: f.archivePath(),
		Header: accept(AcceptZip), Expect: rel.sum,
		Verify: func(_ context.Context, r io.ReaderAt, size int64) error {
			if _, err := readZip(r, size); errors.Is(err, errArchive) {
				return fmt.Errorf("%w: %w", upstream.ErrIntegrity, err)
			} else if err != nil {
				return err
			}
			return nil
		},
	})
}

// manifests returns the manifests in the source archive of a release.
func (h *Handler) manifests(ctx context.Context, f ref, rel *release) (manifests, error) {
	h.mu.Lock()
	m, ok := h.kept[rel.sum]
	h.mu.Unlock()
	if ok {
		return m, nil
	}
	art, err := h.archive(ctx, f, rel)
	if err != nil {
		return nil, err
	}
	defer art.Body.Close()
	if m, err = readSpooled(art.Body); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.kept[rel.sum]; !ok {
		if len(h.order) == manifestsKept {
			delete(h.kept, h.order[0])
			h.order = h.order[1:]
		}
		h.kept[rel.sum], h.order = m, append(h.order, rel.sum)
	}
	return m, nil
}

// serveManifest answers a manifest of a release, out of its source archive.
func (h *Handler) serveManifest(w http.ResponseWriter, r *http.Request, f ref) error {
	rel, err := h.allowed(w, r, f)
	if err != nil || rel == nil {
		return err
	}
	all, err := h.manifests(r.Context(), f, rel)
	if err != nil {
		return err
	}
	writeManifest(w, r, h.url(r), f, all)
	return nil
}

// serveArchive answers a release's source archive. Policy judges it before
// it is fetched.
func (h *Handler) serveArchive(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx, co := r.Context(), f.coords()
	rel, err := h.release(ctx, f)
	if err != nil {
		return err
	}
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		info := rel.info(f.id())
		info.ArtifactName, info.ArtifactDigest = f.archiveName(), rel.sum.String()
		return info, nil
	}))
	if err != nil {
		return err
	}
	if res.Refused() {
		h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
		writeError(w, http.StatusForbidden, refusedMessage(co, res))
		return nil
	}
	art, err := h.archive(ctx, f, rel)
	if err != nil {
		return err
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	archiveHeaders(hdr, f, art.Digest, rel.signing)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Content-Type", ZipContentType)
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "swift: archive stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, f.archiveName())
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "swift: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
	return nil
}

// serveIdentifiers passes a lookup by the URL of a source repository to the
// upstream, and answers with the packages it names that this repository
// serves.
func (h *Handler) serveIdentifiers(w http.ResponseWriter, r *http.Request) error {
	u := r.URL.Query().Get("url")
	if u == "" || len(u) > maxURLLen {
		writeError(w, http.StatusBadRequest, "name the source repository: identifiers?url=<its URL>")
		return nil
	}
	sum := sha256.Sum256([]byte(u))
	doc, err := h.deps.Upstream.Document(r.Context(), upstream.DocumentRequest{
		Key: "identifiers/" + hex.EncodeToString(sum[:]), URL: "identifiers?url=" + url.QueryEscape(u),
		MaxBytes: maxIdentifiersBytes, Header: accept(AcceptJSON),
	})
	if err != nil {
		return err
	}
	defer doc.Body.Close()
	var d identifiersDoc
	if err := json.NewDecoder(doc.Body).Decode(&d); err != nil {
		return malformed("the lookup of a source repository: %w", err)
	}
	out := identifiersDoc{Identifiers: []string{}}
	for _, id := range d.Identifiers {
		scope, name, ok := splitID(id)
		if !ok || slices.Contains(out.Identifiers, scope+"."+name) {
			continue
		}
		if _, refused := h.patterns.Refusal(scope + "." + name); !refused {
			out.Identifiers = append(out.Identifiers, scope+"."+name)
		}
	}
	if len(out.Identifiers) == 0 {
		writeError(w, http.StatusNotFound, "not found: no package here names that source repository")
		return nil
	}
	writeDocument(w, r, out)
	return nil
}

// failed answers err by its kind.
func (h *Handler) failed(w http.ResponseWriter, r *http.Request, co coord.Coordinates, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	switch {
	case errors.Is(err, errArchive):
		h.log.WarnContext(ctx, "swift: unusable source archive", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, http.StatusBadGateway, "the source archive of "+co.Name+" "+co.Version+" cannot be served: "+strings.TrimPrefix(err.Error(), upstream.ErrIntegrity.Error()+": "))
		return
	case errors.Is(err, upstream.ErrIntegrity):
		h.unverified(w, r, co, err)
		return
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "swift: unusable upstream answer", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "swift: request failed", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "swift: upstream request failed", "repo", h.repo, "coords", co.String(), "err", err)
	}
	format.SetRetryAfter(w, err)
	what := co.Name
	if co.Version != "" {
		what += " " + co.Version
	}
	writeError(w, status, msg+": "+what)
}

// unverified answers a request for a source archive that does not have the
// SHA-256 its registry states: audited as a refusal by
// config.RuleSwiftChecksum, counted, and logged as an error, as somebody
// may have changed it.
func (h *Handler) unverified(w http.ResponseWriter, r *http.Request, co coord.Coordinates, err error) {
	ctx := r.Context()
	h.log.ErrorContext(ctx, "swift: source archive does not match its checksum", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil && !inquiry.Active(ctx) {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: config.RuleSwiftChecksum, Reason: err.Error()})
	writeError(w, http.StatusBadGateway, co.Name+" "+co.Version+" does not have the checksum the upstream registry states; refusing to serve it")
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "swift: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
