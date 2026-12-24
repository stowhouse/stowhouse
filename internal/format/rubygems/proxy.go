package rubygems

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Bounds of what is read of an upstream. rubygems.org has 25 MB of
// versions, and 300 KB of info for the gem with the most.
const (
	maxVersionsBytes = 256 << 20
	maxInfoBytes     = 64 << 20
	maxQuickBytes    = 1 << 20
	maxQuickOpen     = 8 << 20
)

// Handler serves one proxy of a gem repository. It is safe for concurrent
// use.
//
// The upstream's info files say which versions exist and which checksum
// each has: a gem is served only while its info file lists it. The
// versions file is only passed on, filtered.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	upstream config.Upstream
	patterns format.UpstreamFilter
	judge    *judge
	view     live.Value[view]
}

// view is the upstream's versions file as policy lets it be served.
type view struct {
	doc    blob.Digest
	rules  string
	period int64
	// names are the gems the upstream's file has, and sums the MD5s it
	// states, as it was at asked.
	names []string
	sums  checksums
	asked time.Time
	*catalog
}

// New returns the handler for repo, a rubygems proxy repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatRubyGems {
		return nil, errors.New("rubygems: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatRubyGems)
	}
	h := &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger,
		upstream: repo.Upstream, patterns: format.NewUpstreamFilter(repo),
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.judge = &judge{repo: repo.Name, deps: deps, log: h.log, now: time.Now}
	return h, nil
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	switch rt := parsePath(p); rt.kind {
	case routeRoot:
		serveRoot(w, r)
	case routeVersions, routeNames, routeSpecs:
		h.serveCatalog(w, r, rt)
	case routeInfo:
		h.serveInfo(w, r, rt.name)
	case routeQuick:
		h.serveQuick(w, r, rt)
	case routeGem:
		h.serveGem(w, r, rt)
	default:
		notServed(w)
	}
}

// excluded reports whether the upstream's patterns keep a gem out.
func (h *Handler) excluded(name string) bool {
	_, refused := h.patterns.Refusal(name)
	return refused
}

// catalog returns the versions file as policy lets it be served now. While
// a newer one is made, the last one made under the same rules and
// approvals is served.
func (h *Handler) catalog(ctx context.Context) (*view, error) {
	if inquiry.Active(ctx) {
		return nil, errInquiry
	}
	usable := func(v *view) bool { return v.rules == h.judge.rules() }
	for {
		v, err := h.view.Get(ctx, patience, usable, h.load)
		// A load that began before a rule or an approval changed answers
		// for the old ones.
		if err != nil || usable(v) {
			return v, err
		}
	}
}

func (h *Handler) load(ctx context.Context, last *view) (*view, error) {
	next := &view{rules: h.judge.rules(), period: h.judge.period()}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: pathVersions, URL: pathVersions, MaxBytes: maxVersionsBytes, Append: true})
	if err != nil {
		return nil, err
	}
	next.doc, next.asked = doc.Digest, doc.FetchedAt
	_ = doc.Body.Close()
	if last != nil && last.doc == next.doc {
		next.names, next.sums = last.names, last.sums
		if last.rules == next.rules && last.period == next.period {
			next.catalog = last.catalog
			return next, nil
		}
	}
	return next, building(ctx, builds, func() error { return h.build(ctx, next) })
}

// read calls fn with the upstream's versions file doc.
func (h *Handler) read(ctx context.Context, doc blob.Digest, fn func(r io.Reader) error) error {
	body, _, err := h.deps.Blobs.Get(ctx, doc)
	if err != nil {
		return fmt.Errorf("rubygems: reading the versions file: %w", err)
	}
	defer body.Close()
	return fn(body)
}

// build makes the catalog of v.
func (h *Handler) build(ctx context.Context, v *view) error {
	if v.sums == nil {
		if err := h.read(ctx, v.doc, func(r io.Reader) (err error) {
			v.names, v.sums, err = namesOf(r)
			return err
		}); err != nil {
			return err
		}
	}
	var failed error
	screened, err := h.deps.Policy.Screen(ctx, ecosystem, v.names, func(names map[string]bool) (all map[string][]string) {
		failed = h.read(ctx, v.doc, func(r io.Reader) (err error) {
			all, err = allVersions(r, names)
			return err
		})
		return all
	})
	switch {
	case failed != nil:
		return failed
	case err != nil && ctx.Err() == nil:
		return fmt.Errorf("%w: %w", errUndecided, err)
	case err != nil:
		return err
	}
	f := &lister{excluded: h.excluded, screened: screened, seen: map[string][]string{}, had: counter{}}
	if err := h.read(ctx, v.doc, func(r io.Reader) (err error) {
		v.catalog, err = makeCatalog([]io.Reader{r}, f.take)
		return err
	}); err != nil {
		return err
	}
	v.withhold(f.had)
	return nil
}

// serveCatalog answers the documents that list every gem.
func (h *Handler) serveCatalog(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	v, err := h.catalog(ctx)
	if err != nil {
		h.failed(ctx, w, pathVersions, err)
		return
	}
	if format.GroupRead(r, h.repo) {
		setGroupHeaders(w.Header(), v.withheld, &h.upstream)
	}
	if err := v.serve(w, r, rt); err != nil {
		h.failed(ctx, w, pathVersions, err)
	}
}

// serve answers what rt asks for of c.
func (c *catalog) serve(w http.ResponseWriter, r *http.Request, rt route) error {
	if rt.kind == routeVersions {
		c.versions.serve(w, r, textContentType)
		return nil
	}
	d, err := c.derive(r.Context())
	if err != nil {
		return err
	}
	if rt.kind == routeNames {
		d.names.serve(w, r, textContentType)
	} else {
		d.specs[rt.specs].serve(w, r, "application/gzip")
	}
	return nil
}

// setGroupHeaders tells a group which gems the member keeps out.
func setGroupHeaders(hdr http.Header, withheld []string, up *config.Upstream) {
	var patterns []string
	if up != nil {
		for _, p := range up.Include {
			patterns = append(patterns, "+"+p)
		}
		for _, p := range up.Exclude {
			patterns = append(patterns, "-"+p)
		}
	}
	format.SetList(hdr, format.HeaderRefusedPackages, withheld)
	format.SetList(hdr, format.HeaderUpstreamPatterns, patterns)
}

// info returns the upstream's info file of a gem. The versions file says
// which one is current: one fetched before it that is another is fetched
// again, or a client that has read of a new version would not find it.
func (h *Handler) info(ctx context.Context, name string) (*info, error) {
	req := upstream.DocumentRequest{Key: infoDir + name, URL: infoDir + name, MaxBytes: maxInfoBytes}
	x, at, err := h.fetchInfo(ctx, req)
	if v := h.view.Last(); err == nil && v != nil && at.Before(v.asked) && !inquiry.Active(ctx) {
		if sum, ok := v.sums.find(name); ok && sum != x.md5 {
			req.TTL = time.Nanosecond
			x, _, err = h.fetchInfo(ctx, req)
		}
	}
	return x, err
}

func (h *Handler) fetchInfo(ctx context.Context, req upstream.DocumentRequest) (*info, time.Time, error) {
	doc, err := h.deps.Upstream.Document(ctx, req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("rubygems: reading the cached %s: %w", req.Key, err)
	}
	x, err := parseInfo(b)
	if err == nil && len(x.lines) == 0 && x.dropped > 0 {
		err = fmt.Errorf("%w: none of its lines has a version and a checksum", errMalformed)
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	if x.dropped > 0 {
		h.log.WarnContext(ctx, "rubygems: lines of an info file left out", "repo", h.repo, "path", req.Key, "count", x.dropped)
	}
	return x, doc.FetchedAt, nil
}

// serveInfo answers the versions of a gem that policy allows. A gem of
// which none is left has an empty file: Bundler gives up on a 403, also
// when it only looks whether another gem could depend on it.
func (h *Handler) serveInfo(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	if l := lookupOf(ctx); l != nil {
		h.lookup(w, r, l)
		return
	}
	if _, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coords(name, "")); refused {
		bytesDocument([]byte(indexHead)).serve(w, r, textContentType)
		return
	}
	x, err := h.info(ctx, name)
	if err != nil {
		h.failed(ctx, w, infoDir+name, err)
		return
	}
	body := x.body
	if x.dropped > 0 || h.deps.Policy.JudgesMetadata() {
		infos := make([]policy.VersionInfo, 0, len(x.lines))
		for i := range x.lines {
			infos = append(infos, x.lines[i].versionInfo(name))
		}
		refused, would, err := h.judge.versions(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), infos)
		if err != nil {
			h.failed(ctx, w, infoDir+name, err)
			return
		}
		format.SetDryRunCount(w.Header(), would)
		body = x.render(func(l *infoLine) bool {
			_, no := refused[coords(name, l.token)]
			return !no
		})
	}
	bytesDocument(body).serve(w, r, textContentType)
}

// resolve finds which gem the file of rt is, by the info files of what it
// may be. ok is false when it answered the request itself: no info file
// lists it (404), the upstream's patterns keep it out (403) or the
// upstream fails.
func (h *Handler) resolve(w http.ResponseWriter, r *http.Request, rt route) (g gemRef, l *infoLine, ok bool) {
	ctx := r.Context()
	kept := -1
	for i, g := range rt.refs {
		if h.excluded(g.name) {
			if kept < 0 {
				kept = i
			}
			continue
		}
		x, err := h.info(ctx, g.name)
		switch {
		case errors.Is(err, upstream.ErrNotFound):
			continue
		case err != nil:
			h.failed(ctx, w, infoDir+g.name, err)
			return g, nil, false
		}
		if l := x.find(g.token); l != nil {
			return g, l, true
		}
	}
	if kept >= 0 {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, rt.refs[kept].coordinates()); refused {
			format.WriteTextError(w, http.StatusForbidden, msg)
			return rt.refs[kept], nil, false
		}
	}
	format.WriteTextError(w, http.StatusNotFound, "not found: the upstream index lists no gem "+rt.full)
	return rt.refs[0], nil, false
}

// serveGem answers a gem: policy judges the version its info file lists,
// then the file comes from the cache or the upstream, verified against the
// checksum in that file.
func (h *Handler) serveGem(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	g, l, ok := h.resolve(w, r, rt)
	if !ok {
		return
	}
	co := g.coordinates()
	// The index states no licence. A licence rule asks for it, and the gem
	// is then fetched before the verdict: a failure to is answered as one,
	// not as a policy refusal.
	var fetchErr error
	firstFetch := upstream.CacheResult("")
	provider := policy.WithLicences(facts{co: l.versionInfo(g.name)}, func(ctx context.Context, _ coord.Coordinates) ([]string, error) {
		art, err := h.fetchGem(ctx, g, l)
		if err != nil {
			fetchErr = err
			return nil, err
		}
		defer art.Body.Close()
		firstFetch = art.Result
		gs, err := readGem(art.Body)
		switch {
		case errors.Is(err, errGem):
			return []string{unreadableLicence}, nil
		case err != nil:
			return nil, err
		}
		return gs.Licences, nil
	})
	res, err := h.deps.Policy.Evaluate(ctx, co, provider)
	if err != nil {
		h.failed(ctx, w, g.path(), err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if fetchErr != nil {
		h.gemFailed(ctx, w, req, g, fetchErr)
		return
	}
	if res.Refused() {
		h.judge.audit(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(g, res))
		return
	}
	art, err := h.fetchGem(ctx, g, l)
	if err != nil {
		h.gemFailed(ctx, w, req, g, err)
		return
	}
	defer art.Body.Close()
	if firstFetch != "" {
		// The licence check fetched it; this second open hits the cache.
		art.Result = firstFetch
	}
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
		h.log.ErrorContext(ctx, "rubygems: gem stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, g.path())
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "rubygems: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
}

func (h *Handler) fetchGem(ctx context.Context, g gemRef, l *infoLine) (*upstream.Artifact, error) {
	return h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: g.coordinates(), Filename: g.full() + gemExt}, URL: g.path(), Expect: l.checksum,
		Licences: func(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error) {
			return storedLicences(ctx, blobs, a.Digest)
		},
	})
}

// serveQuick answers a gemspec, which gem install reads before it fetches
// the gem. No index states its digest, so it is read before it is passed
// on: a gemspec of another gem, or one that holds what no gemspec does, is
// not served.
func (h *Handler) serveQuick(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	g, l, ok := h.resolve(w, r, rt)
	if !ok {
		return
	}
	results, err := h.judge.many(ctx, []policy.VersionInfo{l.versionInfo(g.name)})
	if err != nil {
		h.failed(ctx, w, rt.full+quickExt, err)
		return
	}
	if res := results[0]; res.Refused() {
		res.Listed = false // The client asked for this one version.
		h.judge.audit(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(g, res))
		return
	}
	p := quickDir + rt.full + quickExt
	b, err := h.quick(ctx, p, g)
	if err != nil {
		h.failed(ctx, w, p, err)
		return
	}
	bytesDocument(b).serve(w, r, ContentType)
}

func (h *Handler) quick(ctx context.Context, p string, g gemRef) ([]byte, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: p, URL: p, MaxBytes: maxQuickBytes})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return nil, fmt.Errorf("rubygems: reading the cached %s: %w", p, err)
	}
	if err := checkQuick(b, g); err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformed, err)
	}
	return b, nil
}

// checkQuick returns why b is not the gemspec of g, or nil.
func checkQuick(b []byte, g gemRef) error {
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return badMarshal("%v", err)
	}
	open, err := io.ReadAll(io.LimitReader(zr, maxQuickOpen+1))
	switch {
	case err != nil:
		return badMarshal("%v", err)
	case len(open) > maxQuickOpen:
		return badMarshal("it has more than %d bytes", maxQuickOpen)
	}
	m, err := readGemspec(open)
	if err != nil {
		return err
	}
	if m.name != g.name || !slices.ContainsFunc(m.platforms, func(p string) bool { return token(m.version, p) == g.token }) {
		return badMarshal("it is of %.200s %.200s for %.200s, and not of %s", m.name, m.version, strings.Join(m.platforms, " or "), g.full())
	}
	return nil
}

// failed answers err by its kind: an index stowhouse cannot read (502), a
// policy that cannot decide (503), an upstream failure
// (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	switch {
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "rubygems: unusable upstream index", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream "+what+" cannot be used: "+err.Error())
		return
	case errors.Is(err, errUndecided):
		h.log.ErrorContext(ctx, "rubygems: index not served", "repo", h.repo, "what", what, "err", err)
		w.Header().Set("Retry-After", "60")
		format.WriteTextError(w, http.StatusServiceUnavailable, what+": "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "rubygems: request failed", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "rubygems: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// gemFailed answers a failed fetch of a gem. Bytes that do not have the
// checksum of the info file are audited as a refusal by IntegrityRule,
// counted and logged as an error: upstream is serving something it should
// not.
func (h *Handler) gemFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, g gemRef, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, g.path(), err)
		return
	}
	co := g.coordinates()
	h.log.ErrorContext(ctx, "rubygems: gem does not match its checksum", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.judge.audit(ctx, req, policy.Result{
		Coordinates: co, Verdict: policy.Deny, Rule: IntegrityRule,
		Reason: fmt.Sprintf("%s does not match the checksum of its info file: %v", g.full()+gemExt, err),
	})
	format.WriteTextError(w, http.StatusBadGateway, g.full()+gemExt+" does not match the checksum in the upstream index; refusing to serve it")
}
