package npm

// Hosted npm repositories (M3) store what `npm publish` sends and serve it
// with the proxy's packument rewrite and policy: the packument is assembled
// from the hosted store, then goes through the same scan, evaluateAll and
// rewrite as an upstream packument, so refused versions disappear from it,
// "latest" is repointed, tarball URLs point at this repository, and the
// abbreviated form is derived the same way.
//
// Under /repository/<name>/ (a scoped name as "@scope/pkg" or
// "@scope%2fpkg"):
//
//   - PUT /<pkg> with "_attachments" publishes one version and its tarball
//     (write). The tarball is checked against dist.shasum and
//     dist.integrity when present; the manifest's name and version must
//     match the request and be a SemVer version. Without dist-tags the
//     version becomes "latest". A version that exists is refused 403
//     "cannot publish over the previously published versions" (npm's
//     convention) unless hosted.deployment is allow_redeploy.
//   - PUT /<pkg>[/-rev/<rev>] without "_attachments" is npm deprecate (a
//     changed "deprecated" message: write) or the first step of npm
//     unpublish <pkg>@<version> (versions left out: delete). Dist-tag
//     changes in it need write, except repointing a tag whose version the
//     same request removes. Versions policy refuses are not in the
//     packument clients see, so leaving them out removes nothing.
//   - DELETE /<pkg>[/-rev/<rev>] removes the package (delete), DELETE
//     /<pkg>/-/<file>.tgz[/-rev/<rev>] the version of that tarball.
//   - GET /<pkg> (packument; ?write=true always gets the full form), GET
//     or HEAD /<pkg>/-/<file>.tgz (tarball, policy evaluated as on a proxy,
//     publish time = upload time).
//   - GET /-/package/<pkg>/dist-tags, PUT and DELETE
//     /-/package/<pkg>/dist-tags/<tag> (write; PUT's body is the JSON
//     version string).
//   - GET /-/ping, GET /-/whoami ({"username": <principal>}).
//   - GET /-/v1/search?text=&size=&from=: npm search over the packages
//     the repository holds (search.go).
//
// A given <rev> must be the packument's current _rev (409 otherwise), so an
// unpublish computed from a stale packument changes nothing. _rev is
// "1-" and a hash of the stored package, so every replica computes the
// same one.
//
// Reads are authorized by the server's guard and then, for the package,
// with its name (path patterns on tokens match "@scope/pkg"). npm GETs the
// packument and dist-tags before it publishes or changes them, so a
// publishing token needs scopes [read, write].

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// tarballContentType is the Content-Type tarballs are stored and served
// with.
const tarballContentType = "application/octet-stream"

var _ format.HostedFormat = Format{}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// HostedHandler serves one npm hosted repository. It is safe for
// concurrent use.
type HostedHandler struct {
	// p holds what the proxy handler's policy evaluation uses (repo,
	// mount, deps, log); its upstream is nil and never used.
	p      *Handler
	hosted *hosted.Repo
	store  meta.Hosted
}

// NewHosted returns the handler for repo, an npm hosted repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatNPM {
		return nil, &formatMismatchError{repo: repo.Name, got: repo.Format}
	}
	hr, err := hosted.New(repo, deps, format.WriteJSONError)
	if err != nil {
		return nil, err
	}
	p := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger}
	if p.log == nil {
		p.log = slog.New(slog.DiscardHandler)
	}
	return &HostedHandler{p: p, hosted: hr, store: deps.Hosted}, nil
}

// ServeHTTP implements http.Handler.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.p.mount, "/"))
	if !ok {
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if isAuditPath(rest) {
		format.WriteJSONError(w, http.StatusNotFound, "a hosted repository offers no audit; use a group with a proxy member, or a proxy (npm's --registry or audit-registry)")
		return
	}
	rt, err := parseHostedPath(rest)
	if err != nil {
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	allow := "GET, HEAD"
	switch {
	case rt.kind == routePing && read:
		writeJSONBody(w, http.StatusOK, struct{}{})
		return
	case rt.kind == routeWhoami && read:
		h.whoami(w, r)
		return
	case rt.kind == routeSearch && read:
		h.searcher(r).serve(w, r, h.p.log.ErrorContext)
		return
	case rt.kind == routePackument:
		allow = "GET, HEAD, PUT, DELETE"
		switch {
		case read && rt.rev == "":
			h.servePackument(w, r, rt.name)
			return
		case r.Method == http.MethodPut:
			h.put(w, r, rt.name, rt.rev)
			return
		case r.Method == http.MethodDelete:
			h.deletePackage(w, r, rt.name, rt.rev)
			return
		}
	case rt.kind == routeTarball:
		allow = "GET, HEAD, DELETE"
		switch {
		case read && rt.rev == "":
			h.serveTarball(w, r, rt.name, rt.file)
			return
		case r.Method == http.MethodDelete:
			h.deleteTarball(w, r, rt.name, rt.file)
			return
		}
	case rt.kind == routeDistTags && read:
		h.serveDistTags(w, r, rt.name)
		return
	case rt.kind == routeKeys && read:
		// A hosted repository signs nothing: a group asking its members
		// for the registry's keys moves on to a proxy.
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	case rt.kind == routeAttestations && read:
		h.serveAttestations(w, r, rt.name, rt.version)
		return
	case rt.kind == routeDistTag:
		allow = "PUT, DELETE"
		switch r.Method {
		case http.MethodPut:
			h.putDistTag(w, r, rt.name, rt.tag)
			return
		case http.MethodDelete:
			h.deleteDistTag(w, r, rt.name, rt.tag)
			return
		}
	}
	w.Header().Set("Allow", allow)
	format.WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// searcher is the npm search of the repository for r's principal: the
// packages it holds whose names the principal may read.
func (h *HostedHandler) searcher(r *http.Request) *searcher {
	return &searcher{
		index:   h.p.deps.Search,
		members: []searchMember{{name: h.p.repo, hosted: true}},
		canRead: func(name string) bool { return h.hosted.CanRead(r, name) },
	}
}

// coords are the coordinates of a package (version "") or version.
func coords(name, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatNPM, Name: name, Version: version}
}

// tarballPath is the hosted file path of a version's tarball.
func tarballPath(name, version string) string {
	return name + "/-/" + tarballFile(name, version)
}

// whoami answers npm whoami: the principal, or 401 for an anonymous
// request (npm then says it is not logged in).
func (h *HostedHandler) whoami(w http.ResponseWriter, r *http.Request) {
	if auth.IdentityFrom(r.Context()).IsAnonymous() {
		if err := h.hosted.Authorize(r, auth.ActionWrite, ""); err != nil {
			h.hosted.Fail(w, r, coord.Coordinates{}, err)
			return
		}
	}
	writeWhoami(w, r)
}

func writeWhoami(w http.ResponseWriter, r *http.Request) {
	writeJSONBody(w, http.StatusOK, struct {
		Username string `json:"username"`
	}{auth.Principal(r.Context())})
}

// pkg is a hosted package as stored.
type pkg struct {
	name string
	// versions are oldest first.
	versions []meta.HostedVersion
	// tags are the stored dist-tags.
	tags map[string]string
}

// load reads the package name; a package without versions has none.
func (h *HostedHandler) load(ctx context.Context, name string) (*pkg, error) {
	vs, err := h.store.ListHostedVersions(ctx, h.p.repo, name)
	if err != nil {
		return nil, err
	}
	tags, err := h.store.GetHostedDistTags(ctx, h.p.repo, name)
	if err != nil {
		return nil, err
	}
	return &pkg{name: name, versions: vs, tags: tags}, nil
}

func (p *pkg) version(v string) (meta.HostedVersion, bool) {
	for _, hv := range p.versions {
		if hv.Version == v {
			return hv, true
		}
	}
	return meta.HostedVersion{}, false
}

// effectiveTags are the stored dist-tags plus, when none is stored,
// "latest" on the highest version (pickLatest), as clients need one. A
// tag naming a missing version is dropped. The packument and the diff of a
// PUT both use this view, so echoing it back changes nothing.
func (p *pkg) effectiveTags() map[string]string {
	out := make(map[string]string, len(p.tags)+1)
	for tag, v := range p.tags {
		if _, ok := p.version(v); ok {
			out[tag] = v
		}
	}
	if _, ok := out["latest"]; !ok && len(p.versions) > 0 {
		vs := make([]string, len(p.versions))
		for i, v := range p.versions {
			vs[i] = v.Version
		}
		if l := pickLatest(vs, nil); l != "" {
			out["latest"] = l
		} else {
			out["latest"] = vs[len(vs)-1]
		}
	}
	return out
}

// hostedDoc is the stored package as a full packument, before the
// rewrite adds tarball URLs and applies policy.
type hostedDoc struct {
	ID       string                     `json:"_id"`
	Rev      string                     `json:"_rev,omitempty"`
	Name     string                     `json:"name"`
	DistTags map[string]string          `json:"dist-tags"`
	Versions map[string]json.RawMessage `json:"versions"`
	Time     map[string]string          `json:"time"`
}

// document returns p as a full packument and its _rev, "1-" and a hash of
// everything else in it.
func (p *pkg) document() (doc []byte, rev string, err error) {
	d := hostedDoc{ID: p.name, Name: p.name, DistTags: p.effectiveTags(),
		Versions: make(map[string]json.RawMessage, len(p.versions)), Time: map[string]string{}}
	var created, modified time.Time
	for _, v := range p.versions {
		m, err := withDeprecated(v.Metadata, v.Deprecated)
		if err != nil {
			return nil, "", fmt.Errorf("npm: stored manifest of %s@%s: %w", p.name, v.Version, err)
		}
		d.Versions[v.Version] = m
		d.Time[v.Version] = rfc3339(v.CreatedAt)
		if created.IsZero() || v.CreatedAt.Before(created) {
			created = v.CreatedAt
		}
		if v.CreatedAt.After(modified) {
			modified = v.CreatedAt
		}
	}
	if len(p.versions) > 0 {
		d.Time["created"], d.Time["modified"] = rfc3339(created), rfc3339(modified)
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	d.Rev = "1-" + hex.EncodeToString(sum[:16])
	b, err = json.Marshal(d)
	return b, d.Rev, err
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// withDeprecated returns the stored manifest with its deprecation message
// (stored apart from it) set.
func withDeprecated(metadata []byte, msg string) (json.RawMessage, error) {
	if msg == "" {
		return metadata, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &m); err != nil {
		return nil, err
	}
	m["deprecated"], _ = json.Marshal(msg)
	return json.Marshal(m)
}

// verdicts is a package with policy applied.
type verdicts struct {
	*pkg
	doc     []byte
	rev     string
	summary *summary
	// refused maps refused versions to "rule: reason"; wouldRefuse are the
	// dry-run findings (nil when enforcing).
	refused     map[string]string
	wouldRefuse map[string]bool
}

// evaluate loads name and evaluates every version with the proxy's
// evaluateAll (which audits refusals). A package without versions returns
// a nil *verdicts.
func (h *HostedHandler) evaluate(ctx context.Context, r *http.Request, name string) (*verdicts, error) {
	p, err := h.load(ctx, name)
	if err != nil || len(p.versions) == 0 {
		return nil, err
	}
	doc, rev, err := p.document()
	if err != nil {
		return nil, err
	}
	sum, err := scan(bytes.NewReader(doc))
	if err != nil {
		return nil, err
	}
	refused, wouldRefuse, err := h.p.evaluateAll(ctx, r, name, sum)
	if err != nil {
		return nil, err
	}
	return &verdicts{pkg: p, doc: doc, rev: rev, summary: sum, refused: refused, wouldRefuse: wouldRefuse}, nil
}

// readable authorizes a read of package name and evaluates it, answering
// the request itself (and returning nil) when it is refused, missing,
// entirely refused by policy, or fails.
func (h *HostedHandler) readable(w http.ResponseWriter, r *http.Request, name string) *verdicts {
	c := coords(name, "")
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return nil
	}
	v, err := h.evaluate(r.Context(), r, name)
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return nil
	case v == nil:
		h.hosted.PackageNotFound(w, r, c, name)
		return nil
	case len(v.refused) == len(v.summary.versions):
		format.WriteJSONError(w, http.StatusForbidden, allRefusedMessage(name, v.summary.versions, v.refused))
		return nil
	}
	return v
}

// refusedSet is v.refused as a set.
func (v *verdicts) refusedSet() map[string]bool {
	set := make(map[string]bool, len(v.refused))
	for ver := range v.refused {
		set[ver] = true
	}
	return set
}

// servePackument answers a packument request.
func (h *HostedHandler) servePackument(w http.ResponseWriter, r *http.Request, name string) {
	v := h.readable(w, r, name)
	if v == nil {
		return
	}
	abbreviated := wantsAbbreviated(r.Header.Values("Accept")) && r.URL.Query().Get("write") != "true"
	base := format.RepoURL(r, h.p.deps.BaseURL, h.p.deps.TrustedProxies, h.p.repo)
	prefix := base + "/" + namePath(name) + "/-/"
	view := &view{
		abbreviated: abbreviated,
		refused:     v.refusedSet(),
		modified:    v.summary.modified,
		tarballURL: func(ver string) string {
			return prefix + url.PathEscape(tarballFile(name, ver))
		},
		attestationsURL: attestationsURLFunc(base, name),
	}
	if len(v.refused) > 0 {
		view.latest = pickLatest(v.summary.versions, view.refused)
	}
	var body bytes.Buffer
	if err := rewrite(bytes.NewReader(v.doc), &body, view); err != nil {
		h.hosted.Fail(w, r, coords(name, ""), err)
		return
	}
	etag := idETag(packumentID(&upstream.Document{Digest: blob.Sum(v.doc)}, abbreviated, base, view.refused, v.wouldRefuse))
	hdr := w.Header()
	setRefused(r, h.p.repo, hdr, view.refused)
	format.SetMetadataCaching(hdr, h.p.deps.BaseURL, h.p.deps.TrustedProxies)
	format.SetDryRunCount(hdr, len(v.wouldRefuse))
	hdr.Set("ETag", etag)
	if abbreviated {
		hdr.Set("Content-Type", contentTypeAbbreviated)
	} else {
		hdr.Set("Content-Type", contentTypeJSON)
	}
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body.Bytes())
	}
}

// serveDistTags answers GET /-/package/<pkg>/dist-tags with the tags the
// packument shows.
func (h *HostedHandler) serveDistTags(w http.ResponseWriter, r *http.Request, name string) {
	v := h.readable(w, r, name)
	if v == nil {
		return
	}
	refused := v.refusedSet()
	latest := pickLatest(v.summary.versions, refused)
	out := map[string]string{}
	for tag, ver := range v.effectiveTags() {
		switch {
		case !refused[ver]:
			out[tag] = ver
		case tag == "latest" && latest != "":
			out[tag] = latest
		}
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSONBody(w, http.StatusOK, out)
}

// serveTarball answers a tarball request: policy decides as for a proxy,
// with the version's upload time as its publish time.
func (h *HostedHandler) serveTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	ctx := r.Context()
	ver, ok := versionFromFile(name, file)
	c := coords(name, ver)
	notFound := func() { format.WriteJSONError(w, http.StatusNotFound, "not found: "+name+"/-/"+file) }
	if !ok || c.Validate() != nil {
		notFound()
		return
	}
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.store.GetHostedFile(ctx, h.p.repo, name+"/-/"+file)
	var hv meta.HostedVersion
	if err == nil {
		hv, err = h.store.GetHostedVersion(ctx, h.p.repo, name, ver)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	req := format.AuditRequest(r, h.p.repo, h.p.deps.TrustedProxies)
	res, err := h.p.deps.Policy.Evaluate(ctx, c, hostedInfo(hv, f))
	switch {
	case errors.Is(err, policy.ErrInvalid):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	case res.Refused():
		if err := h.p.deps.Audit.Decision(ctx, req, res); err != nil {
			h.p.log.ErrorContext(ctx, "npm: audit decision", "repo", h.p.repo, "coords", c.String(), "err", err)
		}
		format.WriteJSONError(w, http.StatusForbidden,
			fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", name, ver, format.RefusalText(res)))
		return
	}
	hdr := w.Header()
	if h.p.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("ETag", `"`+f.Digest.String()+`"`)
	if r.Method == http.MethodHead {
		// HEAD sends no bytes; the blob must still be there.
		if _, err := h.p.deps.Blobs.Stat(ctx, f.Digest); err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("npm: tarball %s: %w", f.Path, err))
			return
		}
		tarballHeaders(hdr, f)
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _, err := h.p.deps.Blobs.Get(ctx, f.Digest)
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("npm: tarball %s: %w", f.Path, err))
		return
	}
	defer body.Close()
	tarballHeaders(hdr, f)
	w.WriteHeader(http.StatusOK)
	n, err := format.CopyHoldingLast(w, body)
	if h.p.deps.Metrics != nil {
		h.p.deps.Metrics.BlobServed(h.p.repo, n)
	}
	if err != nil {
		h.p.log.ErrorContext(ctx, "npm: tarball stream failed", "repo", h.p.repo, "coords", c.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.p.deps.Downloaded(h.p.repo, coords(name, hv.Version), f.Path)
	err = h.p.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c, Policy: &res, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.p.log.ErrorContext(ctx, "npm: audit serve", "repo", h.p.repo, "coords", c.String(), "err", err)
	}
}

func tarballHeaders(hdr http.Header, f meta.HostedFile) {
	hdr.Set("Content-Type", tarballContentType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
}

// activity records an audit event of a change that is neither a publish
// nor a deletion (hosted.Repo records those).
func (h *HostedHandler) activity(ctx context.Context, r *http.Request, action string, c coord.Coordinates, reason string) {
	err := h.p.deps.Audit.Activity(ctx, format.AuditRequest(r, h.p.repo, h.p.deps.TrustedProxies),
		audit.Activity{Action: action, Coordinates: c, Reason: reason})
	if err != nil {
		h.p.log.ErrorContext(ctx, "npm: audit", "repo", h.p.repo, "action", action, "coords", c.String(), "err", err)
	}
}

func writeJSONBody(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// okBody is the body of a successful change, which npm ignores beyond the
// status.
func okBody(name string) any {
	return struct {
		OK      bool   `json:"ok"`
		ID      string `json:"id"`
		Success bool   `json:"success"`
	}{true, name, true}
}

// hostedInfo is versionInfo for the tarball f of the hosted version v,
// whose SHA-256 is known too.
func hostedInfo(v meta.HostedVersion, f meta.HostedFile) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: v.CreatedAt, Licences: manifestLicences(v.Metadata),
			ArtifactDigest: provenance.ArtifactDigest(config.FormatNPM, f), SHA256: f.Digest.String()}, nil
	})
}
