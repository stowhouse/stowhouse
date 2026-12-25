package pub

import (
	"context"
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
	// maxListingBytes bounds an upstream's document of a package. Those of
	// pub.dev with the most versions are a few megabytes.
	maxListingBytes = 64 << 20
	// maxAdvisoriesBytes bounds an upstream's advisories of a package.
	maxAdvisoriesBytes = 16 << 20
)

// errMalformed is wrapped by the errors of an upstream answer that cannot be
// used.
var errMalformed = errors.New("the upstream repository's answer cannot be used")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errMalformed}, args...)...)
}

// Handler serves a proxy of one pub repository, pub.dev by default. It is
// safe for concurrent use.
//
// The upstream's document of a package says which versions there are, when
// each was published, and where its archive is with which SHA-256. The
// versions policy refuses are left out, and the archives' URLs are those of
// this repository. An archive must have the SHA-256 the document states
// before it is kept or served (config.RulePubChecksum); a version is kept
// once, since a published version never changes. A repository that states no
// SHA-256, as those older than the second version of the specification, is
// taken at its word.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
}

// New returns the handler for repo, a pub proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatPub {
		return nil, formatError(repo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, patterns: format.NewUpstreamFilter(repo)}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// url is the URL of the repository, as the client of r knows it.
func (h *Handler) url(r *http.Request) string {
	return strings.TrimSuffix(format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), "/")
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	f := parsePath(p)
	if !ok || f.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead || f.kind >= kindNew {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository; publish to a hosted one")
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
	case kindAdvisories:
		err = h.serveAdvisories(w, r, f)
	default:
		err = h.serveArchive(w, r, f)
	}
	if err != nil {
		h.failed(w, r, f.coords(), err)
	}
}

func acceptJSON() http.Header { return http.Header{"Accept": {ContentType}} }

// release is a version as the upstream describes it.
type release struct {
	versionDoc
	// url is where the upstream keeps the archive, and sum the SHA-256 it
	// states of it, zero for none.
	url string
	sum blob.Digest
	// published is zero when the upstream does not say.
	published time.Time
}

// info is what policy judges the version by. Without a publish time,
// min-age counts from the first time this repository saw the version.
func (rel *release) info(name string) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(name, rel.Version), Published: rel.published, CountFromFirstSeen: rel.published.IsZero()}
}

// upstreamListing is the upstream's document of a package.
type upstreamListing struct {
	listingDoc
	releases []*release
	// latest is the version the upstream names as the latest.
	latest string
	// dropped is how many versions cannot be served, and example why one of
	// them cannot.
	dropped int
	example string
}

// listing returns the upstream's document of a package.
func (h *Handler) listing(ctx context.Context, name string) (*upstreamListing, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: listingPath(name), URL: listingPath(name), MaxBytes: maxListingBytes, Header: acceptJSON(),
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	l, err := parseListing(doc.Body, name, h.deps.Upstream.ResolveURL)
	if err != nil {
		return nil, err
	}
	if l.dropped > 0 {
		h.log.WarnContext(ctx, "pub: versions left out", "repo", h.repo, "package", name, "count", l.dropped, "example", l.example)
	}
	return l, nil
}

// parseListing reads an upstream's document of the package name. resolve
// makes the URL of an archive absolute.
func parseListing(r io.Reader, name string, resolve func(string) (string, error)) (*upstreamListing, error) {
	var d struct {
		Name   string `json:"name"`
		Latest struct {
			Version string `json:"version"`
		} `json:"latest"`
		Versions          []versionDoc `json:"versions"`
		IsDiscontinued    bool         `json:"isDiscontinued"`
		ReplacedBy        string       `json:"replacedBy"`
		AdvisoriesUpdated string       `json:"advisoriesUpdated"`
	}
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return nil, malformed("the document of %s: %w", name, err)
	}
	if d.Name != name {
		return nil, malformed("the document of %s is that of %.100q", name, d.Name)
	}
	out := &upstreamListing{latest: d.Latest.Version}
	out.Name, out.IsDiscontinued, out.AdvisoriesUpdated = name, d.IsDiscontinued, d.AdvisoriesUpdated
	if validName(d.ReplacedBy) {
		out.ReplacedBy = d.ReplacedBy
	}
	if _, err := time.Parse(time.RFC3339, d.AdvisoriesUpdated); err != nil {
		out.AdvisoriesUpdated = ""
	}
	seen := map[string]bool{}
	for _, v := range d.Versions {
		rel, err := readRelease(v, resolve)
		if err == nil && seen[v.Version] {
			err = errors.New("it is listed twice")
		}
		if err != nil {
			out.dropped++
			if out.example == "" {
				out.example = fmt.Sprintf("%.100s: %v", v.Version, err)
			}
			continue
		}
		seen[v.Version] = true
		out.releases = append(out.releases, rel)
	}
	return out, nil
}

func readRelease(v versionDoc, resolve func(string) (string, error)) (*release, error) {
	rel := &release{versionDoc: v}
	if !validVersion(v.Version) {
		return nil, errors.New("not a version this repository can keep")
	}
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(v.Pubspec, &spec); err != nil || spec == nil {
		return nil, errors.New("it has no pubspec")
	}
	var err error
	if rel.url, err = resolve(v.ArchiveURL); err != nil || v.ArchiveURL == "" {
		return nil, errors.New("it has no archive_url that can be used")
	}
	if v.ArchiveSHA256 != "" {
		if rel.sum, err = blob.ParseHex(strings.ToLower(v.ArchiveSHA256)); err != nil {
			return nil, errors.New("its archive_sha256 is not a SHA-256")
		}
		rel.ArchiveSHA256 = rel.sum.Hex()
	}
	if v.Published != "" {
		if rel.published, err = time.Parse(time.RFC3339, v.Published); err != nil {
			rel.published, rel.Published = time.Time{}, ""
		}
	}
	return rel, nil
}

// judge evaluates releases as a list of versions is judged, and returns why
// those that may not be served are refused, by version. listed is false
// when the client asked for the one version.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, name string, listed bool, releases ...*release) (map[string]policy.Result, error) {
	cs := make([]coord.Coordinates, len(releases))
	infos := make(map[coord.Coordinates]policy.VersionInfo, len(releases))
	for i, rel := range releases {
		cs[i] = coords(name, rel.Version)
		infos[cs[i]] = rel.info(name)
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

// serveListing answers the versions of a package that policy allows. A
// package of which none is left is a 403 that says why: the client prints
// it, where it would say of an empty list only that nothing matches.
func (h *Handler) serveListing(w http.ResponseWriter, r *http.Request, f ref) error {
	l, err := h.listing(r.Context(), f.name)
	if err != nil {
		return err
	}
	refused, err := h.judge(w, r, f.name, true, l.releases...)
	if err != nil {
		return err
	}
	base := h.url(r)
	d := l.listingDoc
	d.Versions = make([]versionDoc, 0, len(l.releases))
	var first *policy.Result
	for _, rel := range l.releases {
		if res, no := refused[rel.Version]; no {
			if first == nil {
				first = &res
			}
			continue
		}
		v := rel.versionDoc
		v.ArchiveURL = base + "/" + archivePath(f.name, v.Version)
		d.Versions = append(d.Versions, v)
	}
	switch {
	case len(d.Versions) > 0:
	case first != nil:
		writeError(w, http.StatusForbidden, "no version of "+f.name+" is allowed here; "+refusedMessage(first.Coordinates, *first))
		return nil
	case l.dropped > 0:
		return malformed("no version of %s can be served: %s", f.name, l.example)
	default:
		return fmt.Errorf("%w: %s has no versions", upstream.ErrNotFound, f.name)
	}
	sortVersions(d.Versions)
	d.Latest = latest(d.Versions, l.latest)
	writeDocument(w, r, d)
	return nil
}

// find returns the version f names, as the upstream lists it.
func (h *Handler) find(ctx context.Context, f ref) (*release, error) {
	l, err := h.listing(ctx, f.name)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(l.releases, func(rel *release) bool { return rel.Version == f.version })
	if i < 0 {
		return nil, fmt.Errorf("%w: %s has no version %s", upstream.ErrNotFound, f.name, f.version)
	}
	return l.releases[i], nil
}

// serveVersion answers one version.
func (h *Handler) serveVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	rel, err := h.find(r.Context(), f)
	if err != nil {
		return err
	}
	refused, err := h.judge(w, r, f.name, false, rel)
	if err != nil {
		return err
	}
	if res, no := refused[rel.Version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(f.coords(), res))
		return nil
	}
	v := rel.versionDoc
	v.ArchiveURL = h.url(r) + "/" + archivePath(f.name, v.Version)
	writeDocument(w, r, v)
	return nil
}

// serveAdvisories answers the upstream's security advisories of a package.
// An upstream that has none to say is answered with none.
func (h *Handler) serveAdvisories(w http.ResponseWriter, r *http.Request, f ref) error {
	doc, err := h.deps.Upstream.Document(r.Context(), upstream.DocumentRequest{
		Key: advisoriesPath(f.name), URL: advisoriesPath(f.name), MaxBytes: maxAdvisoriesBytes, Header: acceptJSON(),
	})
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		writeDocument(w, r, advisoriesDoc{Advisories: []json.RawMessage{}})
		return nil
	}
	if err != nil {
		return err
	}
	defer doc.Body.Close()
	var d advisoriesDoc
	if err := json.NewDecoder(doc.Body).Decode(&d); err != nil {
		return malformed("the advisories of %s: %w", f.name, err)
	}
	if d.Advisories == nil {
		d.Advisories = []json.RawMessage{}
	}
	writeDocument(w, r, d)
	return nil
}

// hostError is the error of an archive on a host the repository may not
// fetch from.
type hostError struct{ host string }

func (e *hostError) Error() string {
	return "the upstream repository keeps this package on " + e.host +
		", which is neither its own host nor an https host in upstream.artifact_hosts"
}

func (h *Handler) checkHost(u string) error {
	if h.deps.Upstream.ArtifactURLAllowed(u) {
		return nil
	}
	e := &hostError{host: "another host"}
	if p, err := url.Parse(u); err == nil && p.Host != "" {
		e.host = p.Scheme + "://" + p.Host
	}
	return e
}

// serveArchive answers a version's archive. Policy judges it before it is
// fetched.
func (h *Handler) serveArchive(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx, co := r.Context(), f.coords()
	rel, err := h.find(ctx, f)
	if err != nil {
		return err
	}
	file := archiveName(f.name, f.version)
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		info := rel.info(f.name)
		info.ArtifactName = file
		if !rel.sum.IsZero() {
			info.ArtifactDigest = rel.sum.String()
		}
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
	if err := h.checkHost(rel.url); err != nil {
		return err
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: file}, URL: rel.url, Expect: rel.sum,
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
	hdr.Set("Content-Type", ArchiveContentType)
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
		h.log.ErrorContext(ctx, "pub: archive stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, file)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "pub: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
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
		h.unverified(w, r, co, err)
		return
	case errors.As(err, &he), errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "pub: unusable upstream answer", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "pub: request failed", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "pub: upstream request failed", "repo", h.repo, "coords", co.String(), "err", err)
	}
	format.SetRetryAfter(w, err)
	what := co.Name
	if co.Version != "" {
		what += " " + co.Version
	}
	writeError(w, status, msg+": "+what)
}

// unverified answers a request for an archive that does not have the
// SHA-256 its repository states: audited as a refusal by
// config.RulePubChecksum, counted, and logged as an error, as somebody may
// have changed it.
func (h *Handler) unverified(w http.ResponseWriter, r *http.Request, co coord.Coordinates, err error) {
	ctx := r.Context()
	h.log.ErrorContext(ctx, "pub: archive does not match its archive_sha256", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil && !inquiry.Active(ctx) {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: config.RulePubChecksum, Reason: err.Error()})
	writeError(w, http.StatusBadGateway, co.Name+" "+co.Version+" does not have the archive_sha256 the upstream repository states; refusing to serve it")
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "pub: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
