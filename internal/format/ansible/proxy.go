package ansible

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	// maxDocBytes bounds one upstream document: an API root, a page of
	// versions, a version.
	maxDocBytes = 16 << 20
	// maxPages is how many pages of a collection's versions are read.
	maxPages = 200
	// maxSignatures is how many signatures of a version are passed on.
	maxSignatures = 16

	keyAPIRoot    = "api-root"
	keyRoot       = "root"
	keyCollection = "collection/"
	keyVersions   = "versions/"
	keyVersion    = "version/"
)

// Handler serves a proxy of one Galaxy server. It is safe for concurrent
// use.
//
// The upstream is asked what the client would ask it: its API root for
// where v3 is, the pages of a collection's versions, and a version's
// document, which says where the tarball is and what its SHA-256 is. What
// is served is written anew from the fields this package knows, with links
// into this repository: a tarball is fetched from where the upstream's
// document says, when that is the upstream's own host or one of
// upstream.artifact_hosts, checked against the SHA-256 and cached.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
}

// New returns the handler for repo, an ansible proxy repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatAnsible {
		return nil, formatError(repo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, patterns: format.NewUpstreamFilter(repo)}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

func (h *Handler) url(r *http.Request) string {
	return strings.TrimSuffix(format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), "/")
}

func (h *Handler) setCaching(hdr http.Header) {
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
}

// ServeHTTP routes requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	f := parsePath(p)
	if !ok || f.kind == kindNone || f.kind == kindImport {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository; publish to a hosted one")
		return
	}
	if f.kind == kindRoot || f.kind == kindAPIRoot {
		writeRoot(w, r, f.kind, h.setCaching)
		return
	}
	if f.kind == kindPublish {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, f.coords()); refused {
		writeError(w, http.StatusForbidden, msg)
		return
	}
	var err error
	switch f.kind {
	case kindCollection:
		err = h.serveCollection(w, r, f)
	case kindVersions:
		err = h.serveVersions(w, r, f)
	case kindVersion:
		err = h.serveVersion(w, r, f)
	default:
		err = h.serveDownload(w, r, f)
	}
	if err != nil {
		h.failed(w, r, f.coords(), err)
	}
}

// errMalformed is wrapped by the errors of an upstream answer that cannot
// be used.
var errMalformed = errors.New("the upstream is no Galaxy server this proxy can read")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errMalformed}, args...)...)
}

func acceptJSON() http.Header { return http.Header{"Accept": {"application/json"}} }

// document reads the upstream document at ref into v.
func (h *Handler) document(ctx context.Context, key, ref string, v any) error {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: key, URL: ref, MaxBytes: maxDocBytes, Header: acceptJSON()})
	if err != nil {
		return err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(io.LimitReader(doc.Body, maxDocBytes+1))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return malformed("%s is not JSON: %v", key, err)
	}
	return nil
}

func notFound(err error) bool {
	return errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable)
}

// v3PathRule is what the path of v3 in an API root may be.
var v3PathRule = regexp.MustCompile(`^[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?$`)

// v3 returns the absolute URL of the upstream's v3 API, with its last
// slash. As the client does, it asks for the API root at api/ below
// upstream.url, and at upstream.url itself when there is none.
func (h *Handler) v3(ctx context.Context) (string, error) {
	var first error
	for _, at := range []struct{ key, ref string }{{keyAPIRoot, "api/"}, {keyRoot, ""}} {
		var d struct {
			Versions map[string]string `json:"available_versions"`
		}
		err := h.document(ctx, at.key, at.ref, &d)
		if notFound(err) || errors.Is(err, errMalformed) {
			continue
		}
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		p, ok := d.Versions["v3"]
		if !ok {
			if len(d.Versions) > 0 {
				return "", malformed("its API root has no v3 among its available_versions, so it serves no collections")
			}
			continue
		}
		if !v3PathRule.MatchString(p) || strings.Contains(p, "..") {
			return "", malformed("its API root says v3 is at %.100q, which is not a path below it", p)
		}
		abs, err := h.deps.Upstream.ResolveURL(at.ref)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(abs, "/") + "/" + strings.Trim(p, "/") + "/", nil
	}
	if first != nil {
		return "", first
	}
	return "", malformed("neither api/ below upstream.url nor upstream.url itself is an API root with available_versions")
}

// origin is the scheme and host of the absolute URL abs.
func origin(abs string) string {
	u, err := url.Parse(abs)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// absolute returns link, of a document at the absolute URL base, as an
// absolute URL: one with a scheme as it is, a path from the root on the
// host of base. ok is false for any other, such as "//host/path" and
// "/\host/path", which some clients read as another host.
func absolute(base, link string) (string, bool) {
	u, err := url.Parse(link)
	switch {
	case err != nil || link == "":
		return "", false
	case u.Scheme != "":
		return link, u.Host != ""
	case strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") && !strings.HasPrefix(link, `/\`):
		return origin(base) + link, true
	}
	return "", false
}

// upstreamVersion is one version as the upstream lists it.
type upstreamVersion struct {
	version  string
	created  time.Time
	updated  string
	requires *string
}

func (v upstreamVersion) info(f ref) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(f.namespace, f.name, v.version), Published: v.created}
}

// parseTime reads a time of the API, which is RFC 3339, or zero.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}

// versions returns every version the upstream lists of a collection,
// highest first.
func (h *Handler) versions(ctx context.Context, f ref) ([]upstreamVersion, error) {
	v3, err := h.v3(ctx)
	if err != nil {
		return nil, err
	}
	key := keyVersions + f.namespace + "/" + f.name
	next := v3 + "collections/" + f.namespace + "/" + f.name + "/versions/?limit=" + strconv.Itoa(DefaultPageSize)
	var out []upstreamVersion
	seen := map[string]bool{}
	for n := 0; next != ""; n++ {
		if n >= maxPages {
			h.log.WarnContext(ctx, "ansible: more pages of versions than are read", "repo", h.repo, "collection", f.fullName(), "pages", maxPages)
			break
		}
		k := key
		if n > 0 {
			k += "/" + strconv.Itoa(n)
		}
		var d struct {
			Links struct {
				Next string `json:"next"`
			} `json:"links"`
			Data    []json.RawMessage `json:"data"`
			Results []json.RawMessage `json:"results"`
		}
		if err := h.document(ctx, k, next, &d); err != nil {
			return nil, err
		}
		for _, raw := range append(d.Data, d.Results...) {
			var e struct {
				Version   string  `json:"version"`
				CreatedAt string  `json:"created_at"`
				UpdatedAt string  `json:"updated_at"`
				Requires  *string `json:"requires_ansible"`
			}
			if json.Unmarshal(raw, &e) != nil || !validVersion(e.Version) || seen[e.Version] {
				continue
			}
			seen[e.Version] = true
			out = append(out, upstreamVersion{version: e.Version, created: parseTime(e.CreatedAt), updated: e.UpdatedAt, requires: e.Requires})
		}
		if d.Links.Next == "" {
			break
		}
		abs, ok := absolute(next, d.Links.Next)
		if !ok {
			return nil, malformed("the next page of %s is at %.200q, which is no absolute URL or path", f.fullName(), d.Links.Next)
		}
		next = abs
	}
	slices.SortStableFunc(out, func(a, b upstreamVersion) int { return -compareVersions(a.version, b.version) })
	return out, nil
}

// judge evaluates the versions as a list is judged, and returns why those
// that may not be served are refused, by version.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, infos []policy.VersionInfo) (map[string]policy.Result, error) {
	cs := make([]coord.Coordinates, len(infos))
	by := make(map[coord.Coordinates]policy.VersionInfo, len(infos))
	for i, in := range infos {
		cs[i] = in.Coordinates
		by[cs[i]] = in
	}
	results, err := h.deps.Policy.EvaluateMany(r.Context(), cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return by[c], nil
	}))
	if err != nil {
		return nil, err
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	refused, would := map[string]policy.Result{}, 0
	for _, res := range results {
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

// allowed returns the versions of a collection that policy allows, highest
// first.
func (h *Handler) allowed(w http.ResponseWriter, r *http.Request, f ref) ([]upstreamVersion, error) {
	all, err := h.versions(r.Context(), f)
	if err != nil {
		return nil, err
	}
	infos := make([]policy.VersionInfo, len(all))
	for i, v := range all {
		infos[i] = v.info(f)
	}
	refused, err := h.judge(w, r, infos)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(v upstreamVersion) bool { _, no := refused[v.version]; return no }), nil
}

// serveVersions answers a page of the versions policy allows.
func (h *Handler) serveVersions(w http.ResponseWriter, r *http.Request, f ref) error {
	vs, err := h.allowed(w, r, f)
	if err != nil {
		return err
	}
	base := h.url(r)
	entries := make([]versionEntry, len(vs))
	for i, v := range vs {
		entries[i] = versionEntry{Version: v.version, Href: base + "/" + versionPath(f.namespace, f.name, v.version),
			CreatedAt: formatTime(v.created), UpdatedAt: v.updated, RequiresAnsible: v.requires}
	}
	writeJSON(w, r, newVersionsDoc(base, f.namespace, f.name, entries, readPage(r)), h.setCaching)
	return nil
}

// serveCollection answers a collection, with the highest version policy
// allows.
func (h *Handler) serveCollection(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	v3, err := h.v3(ctx)
	if err != nil {
		return err
	}
	var up struct {
		Deprecated bool   `json:"deprecated"`
		CreatedAt  string `json:"created_at"`
		UpdatedAt  string `json:"updated_at"`
	}
	if err := h.document(ctx, keyCollection+f.namespace+"/"+f.name, v3+"collections/"+f.namespace+"/"+f.name+"/", &up); err != nil {
		return err
	}
	vs, err := h.allowed(w, r, f)
	if err != nil && !notFound(err) {
		return err
	}
	base := h.url(r)
	d := collectionDoc{Href: base + "/" + collectionPath(f.namespace, f.name), Namespace: f.namespace, Name: f.name, Deprecated: up.Deprecated,
		VersionsURL: base + "/" + versionsPath(f.namespace, f.name), CreatedAt: formatTime(parseTime(up.CreatedAt)), UpdatedAt: formatTime(parseTime(up.UpdatedAt))}
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = v.version
	}
	if best := highest(names); best != "" {
		d.HighestVersion = link{Href: base + "/" + versionPath(f.namespace, f.name, best), Version: best}
	}
	writeJSON(w, r, d, h.setCaching)
	return nil
}

// upstreamDetail is a version's document as the upstream has it.
type upstreamDetail struct {
	created  time.Time
	updated  string
	requires *string
	// sha256 is the tarball's, 64 hex digits, and download its absolute
	// URL.
	sha256     string
	size       int64
	download   string
	metadata   Metadata
	signatures []signature
}

func (d *upstreamDetail) info(co coord.Coordinates) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: co, Published: d.created, Licences: d.metadata.licences()}
}

var sha256Rule = regexp.MustCompile(`^[0-9a-f]{64}$`)

// detail returns the upstream's document of a version.
func (h *Handler) detail(ctx context.Context, f ref) (*upstreamDetail, error) {
	v3, err := h.v3(ctx)
	if err != nil {
		return nil, err
	}
	at := v3 + "collections/" + f.namespace + "/" + f.name + "/versions/" + url.PathEscape(f.version) + "/"
	var d struct {
		Version   string  `json:"version"`
		CreatedAt string  `json:"created_at"`
		UpdatedAt string  `json:"updated_at"`
		Requires  *string `json:"requires_ansible"`
		Artifact  struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		} `json:"artifact"`
		DownloadURL string `json:"download_url"`
		Name        string `json:"name"`
		Namespace   struct {
			Name string `json:"name"`
		} `json:"namespace"`
		Collection struct {
			Name string `json:"name"`
		} `json:"collection"`
		Signatures []signature `json:"signatures"`
		Metadata   Metadata    `json:"metadata"`
	}
	key := keyVersion + f.namespace + "/" + f.name + "/" + f.version
	if err := h.document(ctx, key, at, &d); err != nil {
		return nil, err
	}
	name := d.Name
	if name == "" {
		name = d.Collection.Name
	}
	sum := strings.ToLower(d.Artifact.SHA256)
	switch {
	case d.Version != f.version || name != "" && name != f.name || d.Namespace.Name != "" && d.Namespace.Name != f.namespace:
		return nil, malformed("its document of %s %s is of %.100s.%.100s %.100s", f.fullName(), f.version, d.Namespace.Name, name, d.Version)
	case !sha256Rule.MatchString(sum):
		return nil, malformed("its document of %s %s states no SHA-256 of the tarball, so the tarball cannot be checked", f.fullName(), f.version)
	}
	abs, ok := absolute(at, d.DownloadURL)
	if !ok {
		return nil, malformed("its document of %s %s has the download_url %.200q, which is no absolute URL or path", f.fullName(), f.version, d.DownloadURL)
	}
	out := &upstreamDetail{created: parseTime(d.CreatedAt), updated: d.UpdatedAt, requires: d.Requires, sha256: sum, size: max(d.Artifact.Size, 0), download: abs, metadata: d.Metadata}
	out.metadata.normalize()
	for _, s := range d.Signatures {
		if s.Signature != "" && len(out.signatures) < maxSignatures {
			out.signatures = append(out.signatures, signature{Signature: s.Signature, PubkeyFingerprint: s.PubkeyFingerprint})
		}
	}
	return out, nil
}

// serveVersion answers a version's document, if policy allows the version.
func (h *Handler) serveVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	up, err := h.detail(r.Context(), f)
	if err != nil {
		return err
	}
	co := f.coords()
	refused, err := h.judge(w, r, []policy.VersionInfo{up.info(co)})
	if err != nil {
		return err
	}
	if res, no := refused[f.version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(co, res))
		return nil
	}
	d := newVersionDoc(h.url(r), f.namespace, f.name, f.version)
	d.CreatedAt, d.UpdatedAt, d.RequiresAnsible = formatTime(up.created), up.updated, up.requires
	d.Artifact.SHA256, d.Artifact.Size = up.sha256, up.size
	d.Metadata = up.metadata
	if up.signatures != nil {
		d.Signatures = up.signatures
	}
	writeJSON(w, r, d, h.setCaching)
	return nil
}

// hostError is the error of a tarball on a host the repository may not
// fetch from.
type hostError struct{ host string }

func (e *hostError) Error() string {
	return "the upstream keeps this collection on " + e.host + ", which is neither its own host nor an https host in upstream.artifact_hosts"
}

// serveDownload answers a version's tarball. Policy judges it before it is
// fetched.
func (h *Handler) serveDownload(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx, co := r.Context(), f.coords()
	up, err := h.detail(ctx, f)
	if err != nil {
		return err
	}
	file := tarName(f.namespace, f.name, f.version)
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		info := up.info(co)
		info.ArtifactName, info.ArtifactDigest = file, "sha256:"+up.sha256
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
	if !h.deps.Upstream.ArtifactURLAllowed(up.download) {
		return &hostError{host: origin(up.download)}
	}
	want, err := blob.ParseDigest("sha256:" + up.sha256)
	if err != nil {
		return err
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: file}, URL: up.download, Expect: want, Licences: upstream.Declares(up.metadata.licences()),
	})
	if err != nil {
		return err
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", TarContentType)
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
		h.log.ErrorContext(ctx, "ansible: collection stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, file)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "ansible: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
	return nil
}

// failed answers err by its kind.
func (h *Handler) failed(w http.ResponseWriter, r *http.Request, co coord.Coordinates, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	var he *hostError
	switch {
	case errors.Is(err, upstream.ErrIntegrity):
		h.log.ErrorContext(ctx, "ansible: collection cannot be verified", "repo", h.repo, "coords", co.String(), "err", err)
		if h.deps.Metrics != nil && !inquiry.Active(ctx) {
			h.deps.Metrics.IntegrityFailure(h.repo)
		}
		h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
			policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: config.RuleAnsibleIntegrity, Reason: err.Error()})
		writeError(w, http.StatusBadGateway, co.Name+" "+co.Version+" is not the tarball the upstream's document describes; refusing to serve it")
		return
	case errors.As(err, &he), errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "ansible: unusable upstream answer", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "ansible: request failed", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "ansible: upstream request failed", "repo", h.repo, "coords", co.String(), "err", err)
	}
	format.SetRetryAfter(w, err)
	what := co.Name
	if co.Version != "" {
		what += " " + co.Version
	}
	writeError(w, status, msg+": "+what)
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "ansible: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
