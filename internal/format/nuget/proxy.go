package nuget

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/sha512"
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
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// pageFetches is how many pages of one registration are fetched at once.
const pageFetches = 8

// The keys of the upstream documents a proxy caches (see Describe and
// CachedPackage). The last page of a registration has a key of its own:
// it is the one that says what the package is now.
const (
	serviceKey          = "service-index"
	registrationKey     = "registration/"
	pageKey             = "registration-page/"
	lastPageKey         = "registration-last-page/"
	catalogKey          = "catalog/"
	nuspecKey           = "nuspec/"
	vulnerabilityKey    = "vulnerabilities"
	vulnerabilityPageOf = vulnerabilityKey + "/"
)

// Handler serves one proxy of a NuGet v3 feed. It is safe for concurrent
// use.
//
// The upstream's registration is the one source of which versions exist:
// the version list, which carries neither publish times nor hashes, is
// generated from it. A package's bytes are checked against the SHA-512 in
// the registration or, on nuget.org, in the catalog document the
// registration names.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// service is the URL of the upstream's service index.
	service  *url.URL
	patterns format.UpstreamFilter
}

// New returns the handler for repo, a nuget proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatNuGet {
		return nil, wrongFormat(repo)
	}
	service, err := serviceURL(repo.Upstream.URL)
	if err != nil {
		return nil, fmt.Errorf("nuget: repository %s: upstream.url: %w", repo.Name, err)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, service: service,
		patterns: format.NewUpstreamFilter(repo)}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// serviceURL is the service index of the feed at raw, which is that URL
// itself, as a client's nuget.config has it, or the directory it is in.
func serviceURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(strings.ToLower(u.Path), ".json") {
		u = u.JoinPath("index.json")
	}
	return u, nil
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	rt := parseRoute(p)
	if rt.id != "" {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, rt.coords()); refused {
			writeError(w, http.StatusForbidden, msg)
			return
		}
	}
	switch rt.kind {
	case routeService:
		h.serveService(w, r)
	case routeRegistration, routeVersions:
		h.serveVersions(w, r, rt)
	case routeLeaf:
		h.serveLeaf(w, r, rt)
	case routePackage:
		h.servePackage(w, r, rt)
	case routeNuspec:
		h.serveNuspec(w, r, rt)
	case routeSearch:
		// The index says what others have fetched, which reading a package
		// does not: it needs credentials even where reads are open.
		if h.deps.Auth != nil && auth.IdentityFrom(r.Context()).IsAnonymous() {
			h.deps.Auth.Deny(w, r, h.repo, h.deps.Auth.Authorize(auth.Identity{}, h.repo, auth.ActionWrite, ""))
			return
		}
		h.searcher().serve(w, r, h.base(r), h.log)
	case routeVulnerabilities:
		h.serveVulnerabilities(w, r, rt.file)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

// base is the URL the client reaches this repository at, ending in '/'.
func (h *Handler) base(r *http.Request) string {
	return format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + "/"
}

func (h *Handler) serveJSON(w http.ResponseWriter, r *http.Request, body []byte, err error) {
	if err != nil {
		h.failed(r.Context(), w, r.URL.Path, err)
		return
	}
	serveDocument(w, r, h.deps.BaseURL, h.deps.TrustedProxies, jsonContentType, body)
}

// feed is what the upstream's service index names. Every URL is absolute
// and ends in '/', but for vulnerabilities; "" is a resource it lacks.
type feed struct {
	registration, flat, vulnerabilities string
}

// registrationPreference is the order the registration hives are taken in:
// the ones with SemVer 2 versions first.
var registrationPreference = []string{"RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/Versioned", "RegistrationsBaseUrl/3.4.0",
	"RegistrationsBaseUrl/3.0.0-rc", "RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl"}

func parseFeed(r io.Reader, base *url.URL) (feed, error) {
	var idx struct {
		Resources []struct {
			URL  text  `json:"@id"`
			Type texts `json:"@type"`
		} `json:"resources"`
	}
	if err := decode(r, &idx); err != nil {
		return feed{}, err
	}
	first := func(types ...string) string {
		for _, t := range types {
			for _, res := range idx.Resources {
				if !slices.Contains(res.Type, t) {
					continue
				}
				if u, err := base.Parse(string(res.URL)); err == nil && res.URL != "" {
					return u.String()
				}
			}
		}
		return ""
	}
	dir := func(s string) string {
		if s == "" || strings.HasSuffix(s, "/") {
			return s
		}
		return s + "/"
	}
	f := feed{registration: dir(first(registrationPreference...)), flat: dir(first(flatType)), vulnerabilities: first(vulnerabilitiesType)}
	if f.registration == "" {
		return feed{}, fmt.Errorf("%w: the service index has no RegistrationsBaseUrl", errMalformed)
	}
	return f, nil
}

func (h *Handler) feed(ctx context.Context) (feed, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: serviceKey, URL: h.service.String()})
	if err != nil {
		return feed{}, fmt.Errorf("the upstream's service index: %w", err)
	}
	defer doc.Body.Close()
	return parseFeed(doc.Body, h.service)
}

func (h *Handler) serveService(w http.ResponseWriter, r *http.Request) {
	// The index itself needs nothing of the upstream, so an outage does
	// not take it away; only the audit data is left out.
	f, err := h.feed(r.Context())
	if err != nil {
		h.log.WarnContext(r.Context(), "nuget: reading the upstream's service index", "repo", h.repo, "err", err)
	}
	body, err := renderService(h.base(r), false, f.vulnerabilities != "")
	h.serveJSON(w, r, body, err)
}

// pages returns the pages of id's registration, with their versions or
// only their URLs.
func (h *Handler) pages(ctx context.Context, id string) ([]upstreamPage, error) {
	f, err := h.feed(ctx)
	if err != nil {
		return nil, err
	}
	u := joinURL(f.registration, id, "index.json")
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: registrationKey + id, URL: u})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	pages, err := parseIndex(doc.Body)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	for i := range pages {
		if pages[i].inlined() {
			continue
		}
		pu, err := base.Parse(pages[i].URL)
		if err != nil || pages[i].URL == "" {
			return nil, fmt.Errorf("%w: a page without items or URL", errMalformed)
		}
		pages[i].URL = pu.String()
	}
	return pages, nil
}

// pageReleases returns the versions of page i of id's registration.
func (h *Handler) pageReleases(ctx context.Context, id string, pages []upstreamPage, i int, skip *skipped) ([]*release, error) {
	p := pages[i]
	if !p.inlined() {
		key := pageKey + id + "/" + digestOf(p.URL)
		if i == len(pages)-1 {
			key = lastPageKey + id
		}
		doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: key, URL: p.URL})
		if err != nil {
			if errors.Is(err, upstream.ErrNotFound) {
				// The index lists it: this is not a package that does not exist.
				err = fmt.Errorf("%w: a page of the registration is missing", errMalformed)
			}
			return nil, err
		}
		defer doc.Body.Close()
		p = upstreamPage{}
		if err := decode(doc.Body, &p); err != nil {
			return nil, err
		}
		if !p.inlined() {
			return nil, fmt.Errorf("%w: a registration page without items", errMalformed)
		}
	}
	return parseItems(id, p.Items, skip)
}

// digestOf is a short name for a URL in a cache key.
func digestOf(u string) string {
	sum := sha256.Sum256([]byte(u))
	return hex.EncodeToString(sum[:16])
}

// releases returns every version of package id, in order. A page that
// cannot be read fails them all: a client would take the rest for the
// whole truth and resolve to another version.
func (h *Handler) releases(ctx context.Context, id string) ([]*release, error) {
	pages, err := h.pages(ctx, id)
	if err != nil {
		return nil, err
	}
	return h.releasesOf(ctx, id, pages, func(int) bool { return true })
}

// release returns version vers of package id, or nil. It reads only the
// pages whose bounds include the version.
func (h *Handler) release(ctx context.Context, id, vers string) (*release, error) {
	pages, err := h.pages(ctx, id)
	if err != nil {
		return nil, err
	}
	v, _ := parseVersion(vers)
	rels, err := h.releasesOf(ctx, id, pages, func(i int) bool {
		lower, ok1 := parseVersion(pages[i].Lower)
		upper, ok2 := parseVersion(pages[i].Upper)
		return !ok1 || !ok2 || lower.Compare(v) <= 0 && v.Compare(upper) <= 0
	})
	if err != nil {
		return nil, err
	}
	return find(rels, vers), nil
}

func (h *Handler) releasesOf(ctx context.Context, id string, pages []upstreamPage, want func(i int) bool) ([]*release, error) {
	var (
		wg    sync.WaitGroup
		slots = make(chan struct{}, pageFetches)
		parts = make([][]*release, len(pages))
		skips = make([]skipped, len(pages))
		mu    sync.Mutex
		first error
	)
	failed := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return first != nil
	}
	for i := range pages {
		if !want(i) {
			continue
		}
		slots <- struct{}{}
		if failed() {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			rels, err := h.pageReleases(ctx, id, pages, i, &skips[i])
			if err != nil {
				mu.Lock()
				defer mu.Unlock()
				first = cmp.Or(first, err)
				return
			}
			parts[i] = rels
		})
	}
	wg.Wait()
	if first != nil {
		return nil, first
	}
	rels := slices.Concat(parts...)
	if len(rels) > maxListedVersions {
		return nil, fmt.Errorf("%w: more than %d versions", errMalformed, maxListedVersions)
	}
	var skip skipped
	for _, s := range skips {
		skip.first = cmp.Or(skip.first, s.first)
		skip.n += s.n
	}
	if skip.n > 0 {
		h.log.WarnContext(ctx, "nuget: versions left out of the upstream's registration", "repo", h.repo, "id", id, "count", skip.n, "first", skip.first)
		if len(rels) == 0 {
			return nil, fmt.Errorf("%w: the registration of %s has no usable version (%s)", errMalformed, id, skip.first)
		}
	}
	return merge(rels), nil
}

// catalogFacts are what a version's own document adds to its registration.
type catalogFacts struct {
	created time.Time
	sha512  []byte
}

// catalog reads the document rel's registration entry names: on nuget.org
// the catalog leaf, on another stowhouse the version's document. Its facts
// are empty when there is none on the upstream's host, or it is of another
// kind; an upstream that does not answer is an error, since the facts then
// exist but are not known.
func (h *Handler) catalog(ctx context.Context, id string, rel *release) (catalogFacts, error) {
	if rel.catalogURL == "" {
		return catalogFacts{}, nil
	}
	u, err := h.service.Parse(rel.catalogURL)
	if err != nil {
		return catalogFacts{}, nil //nolint:nilerr // No URL: no document.
	}
	u.Fragment, u.RawFragment = "", ""
	f, err := h.feed(ctx)
	if err != nil {
		return catalogFacts{}, err
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: catalogKey + id + "/" + rel.key + "/" + digestOf(u.String()), URL: u.String(),
		// A catalog document is a permalink: a change to the package gets
		// a new one. A feed may name its registration leaf instead, which
		// is no permalink.
		Immutable: !strings.HasPrefix(u.String(), f.registration),
	})
	switch {
	case errors.Is(err, upstream.ErrNotFound), errors.Is(err, upstream.ErrURLRefused):
		return catalogFacts{}, nil
	case err != nil:
		return catalogFacts{}, err
	}
	defer doc.Body.Close()
	var d struct {
		ID        text `json:"id"`
		Version   text `json:"version"`
		Created   text `json:"created"`
		Published text `json:"published"`
		Hash      text `json:"packageHash"`
		Algorithm text `json:"packageHashAlgorithm"`
	}
	if err := decode(doc.Body, &d); err != nil {
		if !errors.Is(err, errMalformed) {
			return catalogFacts{}, err
		}
		return catalogFacts{}, nil
	}
	if d.ID == "" && d.Version == "" {
		return catalogFacts{}, nil
	}
	if NormalizeID(string(d.ID)) != id || NormalizeVersion(string(d.Version)) != rel.key {
		return catalogFacts{}, fmt.Errorf("%w: the catalog entry of %s %s is of %.100q %.100q", errMalformed, id, rel.key, string(d.ID), string(d.Version))
	}
	facts := catalogFacts{created: parseTime(string(d.Created)), sha512: parseHash(string(d.Hash), string(d.Algorithm))}
	if facts.created.IsZero() {
		facts.created = parseTime(string(d.Published))
	}
	return facts, nil
}

// versionInfo is what policy judges rel by. The registration of an
// unlisted version hides its publish time, which its catalog document
// still has; where neither has one, min-age counts from the first time
// this repository saw the version. facts, when not nil, are the catalog's.
func (h *Handler) versionInfo(ctx context.Context, id string, rel *release, facts *catalogFacts) policy.VersionInfo {
	info := policy.VersionInfo{Coordinates: coords(id, rel.key), Published: rel.published, Licences: rel.licences()}
	if info.Published.IsZero() && facts == nil {
		f, err := h.catalog(ctx, id, rel)
		if err != nil {
			h.log.WarnContext(ctx, "nuget: no publish time for a version", "repo", h.repo, "coords", info.Coordinates.String(), "err", err)
		}
		facts = &f
	}
	if info.Published.IsZero() {
		info.Published = facts.created
	}
	info.CountFromFirstSeen = info.Published.IsZero()
	sum := rel.sha512
	if sum == nil && facts != nil {
		sum = facts.sha512
	}
	if sum != nil {
		info.ArtifactDigest = "sha512:" + hex.EncodeToString(sum)
	}
	return info
}

// serveVersions answers the registration index or the version list of a
// package: the versions policy allows, or 403 when it allows none.
func (h *Handler) serveVersions(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	rels, err := h.releases(ctx, rt.id)
	if err != nil {
		h.failed(ctx, w, rt.id, err)
		return
	}
	byKey := make(map[string]*release, len(rels))
	cs := make([]coord.Coordinates, 0, len(rels))
	for _, rel := range rels {
		byKey[rel.key] = rel
		cs = append(cs, coords(rt.id, rel.key))
	}
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return h.versionInfo(ctx, rt.id, byKey[c.Version], nil), nil
	}))
	if err != nil {
		h.failed(ctx, w, rt.id, err)
		return
	}
	refused := map[string]policy.Result{}
	would := 0
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	probe := format.GroupProbe(r, h.repo)
	for _, res := range results {
		if !probe && (res.Refused() || format.DryRunWouldRefuse(res)) {
			h.auditDecision(ctx, req, res)
		}
		if res.Refused() {
			refused[res.Coordinates.Version] = res
		}
		if h.deps.Policy.DryRun() && res.WouldRefuse() {
			would++
		}
	}
	if len(rels) > 0 && len(refused) == len(rels) {
		writeError(w, http.StatusForbidden, allRefusedMessage(rt.id, rels, refused))
		return
	}
	setRefused(w.Header(), r, h.repo, refused)
	format.SetDryRunCount(w.Header(), would)
	body, err := renderAllowed(urls{h.base(r)}, rt, rels, refused)
	h.serveJSON(w, r, body, err)
}

// setRefused names the refused versions to a group that reads repo, so
// that it takes none of them from a later member.
func setRefused(hdr http.Header, r *http.Request, repo string, refused map[string]policy.Result) {
	if len(refused) == 0 || !format.GroupRead(r, repo) {
		return
	}
	keys := make([]string, 0, len(refused))
	for k := range refused {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	format.SetList(hdr, format.HeaderRefusedVersions, keys)
}

// renderAllowed writes the document rt asks for, of the versions of rels
// that are not refused.
func renderAllowed(u urls, rt route, rels []*release, refused map[string]policy.Result) ([]byte, error) {
	kept := make([]*release, 0, len(rels))
	for _, rel := range rels {
		if _, no := refused[rel.key]; !no {
			kept = append(kept, rel)
		}
	}
	if rt.kind == routeVersions {
		return renderVersions(kept)
	}
	return u.renderIndex(rt.id, kept)
}

// judge finds and judges the version rt names. ok is false when the
// request has been answered: there is no such version, or it is refused.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, rt route) (rel *release, facts catalogFacts, res policy.Result, ok bool) {
	ctx := r.Context()
	c := rt.coords()
	rel, err := h.release(ctx, rt.id, rt.version)
	if err != nil {
		h.failed(ctx, w, rt.id, err)
		return nil, facts, res, false
	}
	if rel == nil {
		writeError(w, http.StatusNotFound, "not found: the upstream lists no version "+rt.version+" of "+rt.id)
		return nil, facts, res, false
	}
	var factsErr error
	if rel.sha512 == nil {
		facts, factsErr = h.catalog(ctx, rt.id, rel)
	}
	res, err = h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(ctx context.Context, _ coord.Coordinates) (policy.VersionInfo, error) {
		known := &facts
		if rel.sha512 != nil {
			known = nil // the document was not read
		}
		info := h.versionInfo(ctx, rt.id, rel, known)
		info.ArtifactName = packageFile(rt.id, rt.version)
		return info, nil
	}))
	if err != nil {
		h.failed(ctx, w, r.URL.Path, err)
		return nil, facts, res, false
	}
	if res.Refused() {
		h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
		writeError(w, http.StatusForbidden, refusedMessage(c, res))
		return nil, facts, res, false
	}
	if factsErr != nil {
		// The version has a hash that cannot be read now.
		h.failed(ctx, w, "the catalog entry of "+rt.id+" "+rt.version, factsErr)
		return nil, facts, res, false
	}
	if rel.sha512 == nil {
		rel.sha512 = facts.sha512
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(w.Header(), res.DryRunFindings)
	}
	return rel, facts, res, true
}

func (h *Handler) serveLeaf(w http.ResponseWriter, r *http.Request, rt route) {
	rel, facts, _, ok := h.judge(w, r, rt)
	if !ok {
		return
	}
	created := rel.published
	if created.IsZero() {
		created = facts.created
	}
	body, err := urls{h.base(r)}.renderLeaf(rel, created)
	h.serveJSON(w, r, body, err)
}

// serveNuspec answers the .nuspec the upstream serves beside a package. It
// is metadata, as the registration is: a client that installs the package
// reads the one inside it.
func (h *Handler) serveNuspec(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	rel, _, _, ok := h.judge(w, r, rt)
	if !ok {
		return
	}
	what := rt.id + ".nuspec of " + rt.version
	f, err := h.feed(ctx)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	if f.flat == "" {
		writeError(w, http.StatusNotFound, "not found: the upstream serves no .nuspec files")
		return
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: nuspecKey + rt.id + "/" + rt.version, URL: joinURL(f.flat, rt.id, rel.flatVersion(), rt.id+".nuspec"),
		Immutable: true, MaxBytes: maxNuspecBytes,
	})
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	defer doc.Body.Close()
	raw, err := io.ReadAll(doc.Body)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	if m, err := parseNuspec(raw); err != nil || !m.matches(rt.id, rt.version) {
		h.failed(ctx, w, what, fmt.Errorf("%w: not the .nuspec of %s %s", errMalformed, rt.id, rt.version))
		return
	}
	format.Sandbox(w.Header())
	serveDocument(w, r, h.deps.BaseURL, h.deps.TrustedProxies, nuspecContentType, raw)
}

// contentURL is where the upstream keeps rel, "" when it does not say.
func (h *Handler) contentURL(ctx context.Context, id string, rel *release) (string, error) {
	ref := rel.content
	if ref == "" {
		f, err := h.feed(ctx)
		if err != nil || f.flat == "" {
			return "", err
		}
		ref = joinURL(f.flat, id, rel.flatVersion(), packageFile(id, rel.flatVersion()))
	}
	u, err := h.service.Parse(ref)
	if err != nil {
		return "", nil //nolint:nilerr // No URL: the caller says so.
	}
	return u.String(), nil
}

// servePackage answers a .nupkg. The registration must list the version
// and supplies its URL and hash; nothing in the request but the id and
// version is believed.
func (h *Handler) servePackage(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := rt.coords()
	rel, _, res, ok := h.judge(w, r, rt)
	if !ok {
		return
	}
	file := packageFile(rt.id, rt.version)
	u, err := h.contentURL(ctx, rt.id, rel)
	if err != nil {
		h.failed(ctx, w, file, err)
		return
	}
	if !h.deps.Upstream.ArtifactURLAllowed(u) {
		host := "no usable URL"
		if pu, err := url.Parse(u); err == nil && pu.Host != "" {
			host = pu.Host
		}
		h.log.WarnContext(ctx, "nuget: package on a host that is not allowed", "repo", h.repo, "coords", c.String(), "host", host)
		writeError(w, http.StatusBadGateway, "the upstream keeps "+file+" on "+host+
			", which is neither the upstream's own host nor an https host in upstream.artifact_hosts")
		return
	}
	req := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: c, Filename: file},
		URL: u,
		// As the licence rule reads them.
		Licences: upstream.Declares(rel.licences()),
		Verify: func(_ context.Context, ra io.ReaderAt, size int64) error {
			m, _, err := readPackage(ra, size)
			switch {
			case errors.Is(err, errPackage):
				return fmt.Errorf("%w: %w", upstream.ErrIntegrity, err)
			case err != nil:
				return err
			case !m.matches(rt.id, rt.version):
				return fmt.Errorf("%w: its .nuspec is of %s %s", upstream.ErrIntegrity, m.ID, m.Version)
			}
			return nil
		},
	}
	if rel.sha512 != nil {
		req.Integrity = &upstream.Integrity{Algorithm: "sha512", New: sha512.New, Sum: rel.sha512}
	}
	areq := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	art, err := h.deps.Upstream.Artifact(ctx, req)
	if err != nil {
		h.packageFailed(ctx, w, areq, c, file, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	etag := `"` + art.Digest.Hex() + `"`
	hdr.Set("ETag", etag)
	hdr.Set("X-Content-Type-Options", "nosniff")
	if rel.sha512 == nil {
		hdr.Set("Cache-Control", "no-cache")
	} else {
		hdr.Set("Cache-Control", immutableCaching)
	}
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		h.deps.Touch(h.repo, c)
		w.WriteHeader(http.StatusNotModified)
		return
	}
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
		h.log.ErrorContext(ctx, "nuget: package stream failed", "repo", h.repo, "coords", c.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, file)
	err = h.deps.Audit.Serve(ctx, areq, audit.Serve{Coordinates: c, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "nuget: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// serveVulnerabilities answers the vulnerability index, whose pages it
// moves below this repository, or with name set one page as the upstream
// has it. It is advice for a client's own audit, about public packages;
// what stowhouse refuses is up to its rules.
func (h *Handler) serveVulnerabilities(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	const what = "vulnerability data"
	pages, err := h.vulnerabilities(ctx)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	if name == "" {
		for i := range pages {
			pages[i].URL = joinURL(h.base(r)+vulnerabilitiesDir, pages[i].Name+".json")
		}
		body, err := json.Marshal(pages)
		h.serveJSON(w, r, body, err)
		return
	}
	i := slices.IndexFunc(pages, func(p vulnerabilityPage) bool { return p.Name+".json" == name })
	if i < 0 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: vulnerabilityPageOf + pages[i].Name, URL: pages[i].URL})
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	defer doc.Body.Close()
	body, err := io.ReadAll(doc.Body)
	if err == nil && !json.Valid(body) {
		err = fmt.Errorf("%w: %s", errMalformed, what)
	}
	h.serveJSON(w, r, body, err)
}

// vulnerabilities returns the pages of the upstream's vulnerability data,
// with absolute URLs.
func (h *Handler) vulnerabilities(ctx context.Context) ([]vulnerabilityPage, error) {
	f, err := h.feed(ctx)
	if err != nil {
		return nil, err
	}
	if f.vulnerabilities == "" {
		return nil, fmt.Errorf("%w: the upstream has none", upstream.ErrNotFound)
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: vulnerabilityKey, URL: f.vulnerabilities, MaxBytes: 1 << 20})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return nil, err
	}
	pages, err := parseVulnerabilityIndex(b)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(f.vulnerabilities)
	if err != nil {
		return nil, err
	}
	for i := range pages {
		u, err := base.Parse(pages[i].URL)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errMalformed, err)
		}
		pages[i].URL = u.String()
	}
	return pages, nil
}

// failed answers err by its kind: a document stowhouse cannot read (502),
// an upstream failure (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "nuget: unusable upstream document", "repo", h.repo, "what", what, "err", err)
		writeError(w, http.StatusBadGateway, "the upstream's answer cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "nuget: request failed", "repo", h.repo, "what", what, "err", err)
		writeError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "nuget: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	writeError(w, status, msg+": "+what)
}

// packageFailed answers a failed fetch of a package. Bytes that are not
// what the feed says are audited as a refusal by IntegrityRule, counted
// and logged as an error: upstream is serving something it should not.
func (h *Handler) packageFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, file string, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, file, err)
		return
	}
	h.log.ErrorContext(ctx, "nuget: package failed its integrity check", "repo", h.repo, "coords", c.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, req, policy.Result{Coordinates: c, Verdict: policy.Deny, Rule: IntegrityRule,
		Reason: fmt.Sprintf("%s is not what its feed says it is: %v", file, err)})
	writeError(w, http.StatusBadGateway, file+" failed its integrity check; refusing to serve it")
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "nuget: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
