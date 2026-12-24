package composer

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"crypto/sha1" //nolint:gosec // The digest that Composer repositories state.

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	// maxRootBytes bounds an upstream's packages.json.
	maxRootBytes = 16 << 20
	// maxPinned is how many of a package's cached zips are looked at for one
	// of the version asked for.
	maxPinned = 10_000
)

// Handler serves a proxy of one Composer repository. It is safe for
// concurrent use.
//
// The repository's metadata says where each version's zip is and of which
// commit; on Packagist that is GitHub's archive of the commit, for which
// nobody states a checksum. So what is checked is the SHA-1 when there is
// one, and that the zip says it is of that commit, as an archive that git
// made does. A release whose zip is cached stays that commit: when the
// repository later says another, the new one is not served
// (config.RuleComposerReference).
//
// What a client could use to get a package past this server is not passed
// on: the git repository a version is also in (source), and options for
// how to fetch the zip.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
	include  []string
}

// New returns the handler for repo, a composer proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatComposer {
		return nil, formatError(repo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger,
		patterns: format.NewUpstreamFilter(repo), include: repo.Upstream.Include}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// url is the URL of the repository, as the client of r knows it.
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
	if !ok || f.kind == kindNone || f.kind == kindDist && f.version == "" {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if f.kind == kindAdvisories {
		h.serveAdvisories(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	var err error
	if f.kind == kindRoot {
		err = h.serveRoot(w, r)
	} else {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, f.coords()); refused {
			writeError(w, http.StatusForbidden, msg)
			return
		}
		if f.kind == kindMetadata {
			err = h.serveMetadata(w, r, f)
		} else {
			err = h.serveDist(w, r, f)
		}
	}
	if err != nil {
		h.failed(w, r, f.coords(), err)
	}
}

// upstreamRoot is what a proxy reads of its upstream's packages.json.
type upstreamRoot struct {
	// metadataURL has "%package%" in it.
	metadataURL string
	// origin is the scheme and host links that start with a slash are on.
	origin string
	// inline are the packages that packages.json itself describes.
	inline     map[string]bool
	available  []string
	patterns   []string
	advisories *rootAdvisories
}

// root returns the upstream's packages.json.
func (h *Handler) root(ctx context.Context) (*upstreamRoot, error) {
	abs, err := h.deps.Upstream.ResolveURL(rootPath)
	if err != nil {
		return nil, err
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: rootPath, URL: rootPath, MaxBytes: maxRootBytes, Header: acceptJSON()})
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		return nil, malformed("it has no %s, so upstream.url is no Composer repository", rootPath)
	}
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	u, err := url.Parse(abs)
	if err != nil {
		return nil, err
	}
	return parseRoot(doc.Body, u.Scheme+"://"+u.Host)
}

func acceptJSON() http.Header { return http.Header{"Accept": {"application/json"}} }

func parseRoot(r io.Reader, origin string) (*upstreamRoot, error) {
	var d struct {
		Packages    json.RawMessage `json:"packages"`
		MetadataURL string          `json:"metadata-url"`
		Available   []string        `json:"available-packages"`
		Patterns    []string        `json:"available-package-patterns"`
		Advisories  json.RawMessage `json:"security-advisories"`
	}
	b, err := io.ReadAll(io.LimitReader(r, maxRootBytes+1))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, malformed("%s: %w", rootPath, err)
	}
	if d.MetadataURL == "" {
		return nil, malformed("its %s has no metadata-url, so it speaks only the protocol of Composer 1", rootPath)
	}
	out := &upstreamRoot{origin: origin, metadataURL: d.MetadataURL, available: d.Available, patterns: d.Patterns, inline: map[string]bool{}}
	if strings.HasPrefix(d.MetadataURL, "/") {
		out.metadataURL = origin + d.MetadataURL
	}
	u, err := url.Parse(strings.ReplaceAll(out.metadataURL, "%package%", "a/b"))
	if err != nil || !strings.Contains(out.metadataURL, "%package%") {
		return nil, malformed("its metadata-url %.200q is not one", d.MetadataURL)
	}
	if o, err := url.Parse(origin); err != nil || o.Scheme != u.Scheme || !strings.EqualFold(o.Host, u.Host) {
		return nil, malformed("its metadata is on %s, another host than upstream.url; set upstream.url to %s", u.Scheme+"://"+u.Host, u.Scheme+"://"+u.Host)
	}
	var inline map[string]json.RawMessage
	if json.Unmarshal(d.Packages, &inline) == nil {
		for n := range inline {
			out.inline[strings.ToLower(n)] = true
		}
	}
	var adv rootAdvisories
	if len(d.Advisories) > 0 && json.Unmarshal(d.Advisories, &adv) == nil && (adv.Metadata || adv.APIURL != "") {
		if strings.HasPrefix(adv.APIURL, "/") {
			adv.APIURL = origin + adv.APIURL
		}
		out.advisories = &adv
	}
	return out, nil
}

// serveRoot answers packages.json.
func (h *Handler) serveRoot(w http.ResponseWriter, r *http.Request) error {
	up, err := h.root(r.Context())
	if err != nil {
		return err
	}
	base := h.url(r)
	d := newRoot(base)
	for _, n := range up.available {
		n = strings.ToLower(n)
		if _, refused := h.patterns.Refusal(n); !refused && validName(n) {
			d.Available = append(d.Available, n)
		}
	}
	slices.Sort(d.Available)
	if len(up.available) == 0 {
		if d.AvailablePatterns = clientPatterns(h.include); d.AvailablePatterns == nil {
			d.AvailablePatterns = up.patterns
		}
	}
	if up.advisories != nil {
		d.setAdvisories(base, up.advisories.Metadata)
		if up.advisories.APIURL == "" {
			d.Advisories.APIURL = ""
			if d.Available == nil && d.AvailablePatterns == nil {
				// Composer refuses a repository that says neither.
				d.Advisories = nil
			}
		}
	}
	d.write(w, r, h.setCaching)
	return nil
}

// clientPatterns writes upstream.include as Composer's
// available-package-patterns, in which '*' matches anything: names it
// matches besides are refused when they are asked for. It is nil when a
// pattern has no such form.
func clientPatterns(include []string) []string {
	var out []string
	for _, p := range include {
		if strings.ContainsAny(p, `?[\`) {
			return nil
		}
		for strings.Contains(p, "**") {
			p = strings.ReplaceAll(p, "**", "*")
		}
		if p == "*" {
			return nil
		}
		out = append(out, p)
	}
	return out
}

// packageMetadata is the metadata document of a package or its branches.
type packageMetadata struct {
	releases   []*release
	advisories json.RawMessage
	// dropped is why the versions that cannot be served are not in
	// releases; noZip is how many of them have no zip.
	dropped int
	noZip   int
	example string
}

// metadata returns the versions of a package that can be served.
func (h *Handler) metadata(ctx context.Context, name string, dev bool) (*packageMetadata, error) {
	up, err := h.root(ctx)
	if err != nil {
		return nil, err
	}
	if up.inline[name] {
		return nil, malformed("it describes %s in its %s, which this proxy does not read", name, rootPath)
	}
	asked := name
	if dev {
		asked += devSuffix
	}
	key := metadataPath(name, dev)
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: key, URL: strings.ReplaceAll(up.metadataURL, "%package%", asked), MaxBytes: maxMetadataBytes, Header: acceptJSON(),
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	versions, advisories, err := parseDocument(doc.Body, name)
	if err != nil {
		return nil, err
	}
	out := readReleases(name, versions, up.origin)
	out.advisories = advisories
	if out.dropped > 0 {
		h.log.WarnContext(ctx, "composer: versions left out", "repo", h.repo, "document", key, "count", out.dropped, "without_zip", out.noZip, "example", out.example)
	}
	return out, nil
}

func readReleases(name string, versions []members, origin string) *packageMetadata {
	out := &packageMetadata{}
	seen := map[string]bool{}
	for _, m := range versions {
		vers := m.str("version")
		rel, err := readRelease(name, m, origin)
		if err == nil && seen[rel.version] {
			err = errors.New("it is listed twice")
		}
		if err != nil {
			out.dropped++
			if errors.Is(err, errNoZip) {
				out.noZip++
			}
			if out.example == "" {
				out.example = fmt.Sprintf("%.100s: %v", vers, err)
			}
			continue
		}
		seen[rel.version] = true
		out.releases = append(out.releases, rel)
	}
	return out
}

// judge evaluates releases as a list of versions is judged, and returns why
// those that may not be served are refused, by the coordinates' version.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, releases []*release) (map[string]policy.Result, error) {
	cs := make([]coord.Coordinates, len(releases))
	infos := make(map[coord.Coordinates]policy.VersionInfo, len(releases))
	for i, rel := range releases {
		cs[i] = rel.coords()
		infos[cs[i]] = rel.info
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

// serveMetadata answers the versions of a package that policy allows.
func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	md, err := h.metadata(ctx, f.name, f.dev)
	if err != nil {
		return err
	}
	refused, err := h.judge(w, r, md.releases)
	if err != nil {
		return err
	}
	base := h.url(r)
	served := make([]members, 0, len(md.releases))
	var first *policy.Result
	for _, rel := range md.releases {
		if res, no := refused[rel.coords().Version]; no {
			if first == nil {
				first = &res
			}
			continue
		}
		rel.setDist(f.name, base)
		served = append(served, rel.members)
	}
	internal, err := h.deps.Policy.InternalNames(ctx, ecosystem, standInNames(served))
	if err != nil {
		return err
	}
	withoutStandIns(served, func(name string) bool { return internal[name] })
	b, err := encode(f.name, minify(served), md.advisories, nothingLeft(f, md, len(served), first))
	if err != nil {
		return err
	}
	writeJSON(w, r, b, h.setCaching)
	return nil
}

// nothingLeft says why a package has no versions, when it has some
// upstream. Composer by itself says that there may be a typo in the name.
func nothingLeft(f ref, md *packageMetadata, served int, first *policy.Result) string {
	what := "version"
	if f.dev {
		what = "branch"
	}
	switch {
	case served > 0 || first == nil && md.dropped == 0:
		return ""
	case first != nil:
		return fmt.Sprintf("no %s of %s is allowed here; %s", what, f.name, refusedMessage(first.Coordinates, *first))
	}
	return fmt.Sprintf("no %s of %s can be served: %s", what, f.name, md.example)
}

// wanted returns the version whose zip f asks for, or one that stands for a
// zip that is cached and that the upstream lists no longer.
func (h *Handler) wanted(ctx context.Context, f ref) (*release, error) {
	// Branches are in a document of their own. A repository that says so in
	// the other one is taken at its word.
	branch := version.ComposerBranch(f.version)
	var found *release
	var missing error
	for _, dev := range []bool{branch, !branch} {
		md, err := h.metadata(ctx, f.name, dev)
		if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
			missing = cmp.Or(missing, err)
			continue
		}
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(md.releases, func(rel *release) bool { return rel.version == f.version }); i >= 0 {
			found = md.releases[i]
			break
		}
	}
	if found != nil && found.dist != nil && (f.id == "" || f.id == found.id || f.id == referenceOf(found.id)) {
		return found, nil
	}
	if f.id == "" {
		if missing != nil && found == nil {
			return nil, missing
		}
		return nil, &notListed{fmt.Sprintf("%s has no version %s with a zip", f.name, f.version)}
	}
	// A lock file outlives what the upstream lists: a branch moves on.
	co := f.coords()
	art, err := h.deps.Upstream.Indexed(ctx, meta.ArtifactKey{Coordinates: co, Filename: f.id + zipSuffix})
	if errors.Is(err, meta.ErrNotFound) {
		if missing != nil && found == nil {
			return nil, missing
		}
		return nil, &notListed{fmt.Sprintf("%s %s of commit %s is not what the upstream repository lists now, and is not cached; update the lock file",
			f.name, f.version, referenceOf(f.id))}
	}
	if err != nil {
		return nil, err
	}
	rel := &release{version: f.version, id: f.id, dist: &dist{Type: "zip", URL: art.UpstreamURL},
		info: policy.VersionInfo{Coordinates: co, CountFromFirstSeen: true, Licences: art.Licences}}
	if _, sum, ok := strings.Cut(f.id, "-"); ok {
		rel.dist.SHASum = sum
	}
	if found != nil && !branch {
		// The same release, of another commit.
		rel.info.Published, rel.info.CountFromFirstSeen = found.info.Published, found.info.CountFromFirstSeen
	}
	return rel, nil
}

// notListed is the error of a zip that the upstream does not list.
type notListed struct{ msg string }

func (e *notListed) Error() string { return "not found: " + e.msg }

func (e *notListed) Unwrap() error { return upstream.ErrNotFound }

// errMoved is wrapped by the error of a release that is another commit now
// than when it was first served.
var errMoved = errors.New("the release was changed")

// checkPinned returns an error if another commit of the release rel is
// cached, under this or another spelling of its version: v1.0.0 and 1.0.0
// are one release to Composer.
func (h *Handler) checkPinned(ctx context.Context, name string, rel *release) error {
	co := rel.coords()
	_, err := h.deps.Upstream.Indexed(ctx, meta.ArtifactKey{Coordinates: co, Filename: rel.id + zipSuffix})
	if err == nil || !errors.Is(err, meta.ErrNotFound) {
		return err
	}
	arts, err := h.deps.Upstream.PackageArtifacts(ctx, name, maxPinned)
	if err != nil {
		return err
	}
	same := func(vers string) bool {
		return vers == co.Version || !version.ComposerBranch(co.Version) && sameVersion(vers, co.Version)
	}
	for _, a := range arts {
		if id := strings.TrimSuffix(a.Filename, zipSuffix); same(a.Coordinates.Version) && referenceOf(id) != referenceOf(rel.id) {
			return fmt.Errorf("%w: the upstream repository says it is of commit %s now, and it was served from commit %s before; "+
				"a tag that was moved can be an attack. The one before is still served to lock files that name it, and the new one once retention has removed that", errMoved, referenceOf(rel.id), referenceOf(id))
		}
	}
	return nil
}

// githubArchive matches the URL Packagist has for a package on GitHub.
var githubArchive = regexp.MustCompile(`^https://api\.github\.com/repos/([\w.-]+)/([\w.-]+)/zipball/([0-9a-f]{40})$`)

// fetchURL is where the zip at u is fetched from. GitHub's API sends a
// client to codeload.github.com, and allows few requests in an hour without
// an account; the archive is there without asking.
func (h *Handler) fetchURL(u string) string {
	m := githubArchive.FindStringSubmatch(u)
	if m == nil {
		return u
	}
	direct := "https://codeload.github.com/" + m[1] + "/" + m[2] + "/legacy.zip/" + m[3]
	if !h.deps.Upstream.ArtifactURLAllowed(direct) {
		return u
	}
	return direct
}

// hostError is the error of a zip on a host the repository may not fetch
// from.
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

// serveDist answers a version's zip. Policy judges it before it is fetched.
func (h *Handler) serveDist(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	rel, err := h.wanted(ctx, f)
	if err != nil {
		return err
	}
	co := rel.coords()
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		info := rel.info
		info.ArtifactName = rel.id + zipSuffix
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
	if err := h.checkPinned(ctx, f.name, rel); err != nil {
		return err
	}
	u := h.fetchURL(rel.dist.URL)
	if err := h.checkHost(u); err != nil {
		return err
	}
	req := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: rel.id + zipSuffix}, URL: u, Licences: upstream.Declares(rel.info.Licences),
		Verify: func(_ context.Context, r io.ReaderAt, size int64) error {
			return checkCommit(r, size, referenceOf(rel.id))
		},
	}
	if rel.dist.SHASum != "" {
		sum, _ := hex.DecodeString(rel.dist.SHASum) // sha1Rule or idRule matched it.
		req.Integrity = &upstream.Integrity{Algorithm: "sha1", New: sha1.New, Sum: sum}
	}
	art, err := h.deps.Upstream.Artifact(ctx, req)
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
		h.log.ErrorContext(ctx, "composer: package stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, rel.id+zipSuffix)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "composer: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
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
	var nl *notListed
	switch {
	case errors.Is(err, errMoved):
		h.unverified(w, r, co, config.RuleComposerReference, err)
		return
	case errors.Is(err, upstream.ErrIntegrity):
		h.unverified(w, r, co, config.RuleComposerDigest, err)
		return
	case errors.As(err, &nl):
		writeError(w, http.StatusNotFound, nl.Error())
		return
	case errors.As(err, &he), errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "composer: unusable upstream answer", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "composer: request failed", "repo", h.repo, "coords", co.String(), "err", err)
		writeError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "composer: upstream request failed", "repo", h.repo, "coords", co.String(), "err", err)
	}
	format.SetRetryAfter(w, err)
	what := co.Name
	if co.Version != "" {
		what += " " + co.Version
	}
	if what != "" {
		msg += ": " + what
	}
	writeError(w, status, msg)
}

// unverified answers a request for a zip that is not what the repository
// said: audited as a refusal by rule, counted, and logged as an error, as
// somebody may have changed it.
func (h *Handler) unverified(w http.ResponseWriter, r *http.Request, co coord.Coordinates, rule string, err error) {
	ctx := r.Context()
	h.log.ErrorContext(ctx, "composer: package cannot be verified", "repo", h.repo, "coords", co.String(), "rule", rule, "err", err)
	if h.deps.Metrics != nil && !inquiry.Active(ctx) {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: rule, Reason: err.Error()})
	writeError(w, http.StatusBadGateway, co.Name+" "+co.Version+" cannot be verified; refusing to serve it: "+err.Error())
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "composer: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// withhold removes from names those that must not be told to the upstream,
// and returns them.
func (h *Handler) withhold(ctx context.Context, names map[string]bool) ([]string, error) {
	internal, err := h.deps.Policy.InternalNames(ctx, ecosystem, slices.Collect(maps.Keys(names)))
	if err != nil {
		return nil, err
	}
	var held []string
	for name := range names {
		if _, refused := h.patterns.Refusal(name); refused || internal[name] || !validName(name) {
			held = append(held, name)
			delete(names, name)
		}
	}
	slices.Sort(held)
	return held, nil
}
