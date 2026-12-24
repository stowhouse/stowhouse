package conan

import (
	"cmp"
	"context"
	"encoding/json"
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
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Bounds on an upstream's documents.
const (
	maxRevisionsBytes = 8 << 20
	maxFilesBytes     = 8 << 20
	maxInfosBytes     = 64 << 20
	maxRevisions      = 10_000
)

// errMalformed is wrapped by the errors of an upstream's document that
// cannot be read.
var errMalformed = errors.New("the upstream's answer is not one of a Conan 2 remote")

func malformed(msg string, args ...any) error {
	return fmt.Errorf("%w: %w", errMalformed, fmt.Errorf(msg, args...))
}

// Handler serves a proxy of one Conan remote. It is safe for concurrent
// use.
//
// The remote's list of a recipe's revisions says which there are and since
// when; those policy refuses are left out of it, so that a client takes the
// newest that is allowed. A revision is the MD5 of the MD5s of its files,
// which is what files are checked against before they are cached.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
	// excludes is patterns without upstream.include, and users whether
	// that names references with a user or a channel.
	excludes format.UpstreamFilter
	users    bool
	audited  format.AuditMemory
	now      func() time.Time
}

// New returns the handler for repo, a conan proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatConan {
		return nil, formatError(repo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, now: time.Now,
		patterns: format.NewUpstreamFilter(repo),
		users:    slices.ContainsFunc(repo.Upstream.Include, func(p string) bool { return strings.Contains(p, "/") })}
	only := repo
	only.Upstream.Include = nil
	h.excludes = format.NewUpstreamFilter(only)
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP routes requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	t := parsePath(p)
	if !ok || t.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if serveUser(w, r, t) {
		return
	}
	if !reading(r) {
		methodNotAllowed(w, "GET, HEAD", "method not allowed: this is a read-only proxy repository")
		return
	}
	var err error
	if t.kind == kindSearch {
		err = h.serveSearch(w, r)
	} else {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, t.coords()); refused {
			writeError(w, http.StatusForbidden, msg)
			return
		}
		switch t.kind {
		case kindLatest, kindRevisions:
			err = h.serveRevisions(w, r, t)
		case kindSearchInfos:
			err = h.serveInfos(w, r, t)
		case kindFiles:
			err = h.serveFiles(w, r, t)
		case kindFile:
			err = h.serveFile(w, r, t)
		default:
			writeError(w, http.StatusNotFound, notFoundMessage)
		}
	}
	if err != nil {
		h.failed(w, r, t, err)
	}
}

// document reads the upstream's JSON document at path into v.
func (h *Handler) document(ctx context.Context, path, query string, limit int64, v any) error {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: path + query, URL: escapePath(path) + query, MaxBytes: limit, Header: http.Header{"Accept": {"application/json"}},
	})
	if err != nil {
		return err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return fmt.Errorf("conan: reading the cached %s: %w", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return malformed("%s: %w", path, err)
	}
	return nil
}

// revisions returns the revisions the upstream lists of t's recipe, or of
// its binary, newest first.
func (h *Handler) revisions(ctx context.Context, t target) ([]revision, error) {
	path := t.dir() + "/revisions"
	if t.pkg != "" {
		path = t.revisionDir() + "/packages/" + t.pkg + "/revisions"
	}
	var d struct {
		Revisions []jsonRevision `json:"revisions"`
	}
	if err := h.document(ctx, path, "", maxRevisionsBytes, &d); err != nil {
		return nil, err
	}
	if d.Revisions == nil || len(d.Revisions) > maxRevisions {
		return nil, malformed("%s: it has no list of revisions, or one of more than %d", path, maxRevisions)
	}
	out := make([]revision, 0, len(d.Revisions))
	seen := map[string]bool{}
	for _, r := range d.Revisions {
		if !revisionRule.MatchString(r.Revision) || seen[r.Revision] {
			h.log.WarnContext(ctx, "conan: a revision left out", "repo", h.repo, "document", path, "revision", fmt.Sprintf("%.100q", r.Revision))
			continue
		}
		seen[r.Revision] = true
		rev := revision{id: r.Revision, time: parseTime(r.Time)}
		if !rev.time.IsZero() {
			rev.stated = r.Time
		}
		out = append(out, rev)
	}
	newestFirst(out)
	return out, nil
}

// find returns the revision of t's recipe, or binary, that t names: as the
// upstream lists it, or as the cache has it when the upstream lists it no
// longer, since a lock file outlives that.
func (h *Handler) find(ctx context.Context, t target, id string) (revision, error) {
	revs, err := h.revisions(ctx, t)
	gone := errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable)
	if err != nil && !gone {
		return revision{}, err
	}
	if i := slices.IndexFunc(revs, func(r revision) bool { return r.id == id }); i >= 0 {
		return revs[i], nil
	}
	art, cerr := h.deps.Upstream.Indexed(ctx, meta.ArtifactKey{Coordinates: t.coords(), Filename: t.unit() + manifestFile})
	switch {
	case cerr == nil:
		return revision{id: id, time: art.CreatedAt}, nil
	case !errors.Is(cerr, meta.ErrNotFound):
		return revision{}, cerr
	case err != nil:
		return revision{}, err
	}
	return revision{}, fmt.Errorf("%w: the upstream does not list the revision %s", upstream.ErrNotFound, id)
}

// info is what the upstream says of a recipe revision. Min-age counts from
// the first sight of one without a time.
func (rev revision) info(co coord.Coordinates) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: co, Published: rev.time, CountFromFirstSeen: rev.time.IsZero()}
}

type facts map[coord.Coordinates]policy.VersionInfo

func (f facts) VersionInfo(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
	return f[c], nil
}

// judged is what policy says of a list of recipe revisions.
type judged struct {
	allowed []revision
	refused []policy.Result
	would   int
}

// judge evaluates revisions of the recipe rec as a list is judged.
func (h *Handler) judge(ctx context.Context, rec recipe, revs []revision) (*judged, error) {
	f := facts{}
	cs := make([]coord.Coordinates, len(revs))
	for i, rev := range revs {
		cs[i] = rec.coords(rev.id)
		f[cs[i]] = rev.info(cs[i])
	}
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, f)
	if err != nil {
		return nil, err
	}
	out := &judged{}
	for i, rev := range revs {
		res := results[i]
		if res.WouldRefuse() {
			out.would++
		}
		if res.Refused() {
			out.refused = append(out.refused, res)
		} else {
			out.allowed = append(out.allowed, rev)
		}
	}
	return out, nil
}

// listed audits what was left out of a list. A client asks for lists on
// every run, so that is not every time.
func (h *Handler) listed(r *http.Request, refused []policy.Result) {
	ctx := r.Context()
	if inquiry.Active(ctx) || format.GroupProbe(r, h.repo) {
		return
	}
	for _, res := range refused {
		if h.audited.First(res, h.deps.Policy.RuleSetHash(), h.now()) {
			h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
		}
	}
}

// refuse answers a request for the one revision res is about.
func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, t target, res policy.Result) {
	res.Listed = false
	if !format.GroupProbe(r, h.repo) {
		h.auditDecision(r.Context(), format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
	}
	msg := refusedMessage(res.Coordinates, res)
	if t.pkg != "" {
		msg = "the binary " + t.pkg + " of " + msg
	}
	writeError(w, http.StatusForbidden, msg)
}

// errAnswered is returned by what has answered the request itself.
var errAnswered = errors.New("answered")

func answered(err error) error {
	if errors.Is(err, errAnswered) {
		return nil
	}
	return err
}

// serveRevisions answers the revisions of a recipe or a binary that policy
// allows, or the newest of them.
func (h *Handler) serveRevisions(w http.ResponseWriter, r *http.Request, t target) error {
	ctx := r.Context()
	var revs []revision
	var err error
	if t.pkg != "" {
		if err := h.allow(w, r, t.recipeOnly()); err != nil {
			return answered(err)
		}
		revs, err = h.binaries(ctx, t)
	} else {
		revs, err = h.recipes(w, r, t)
	}
	if err != nil {
		return answered(err)
	}
	if len(revs) == 0 {
		return fmt.Errorf("%w: %s has no revision", upstream.ErrNotFound, t)
	}
	if t.kind == kindLatest {
		writeJSON(w, r, revs[0].json())
	} else {
		writeRevisions(w, r, revs)
	}
	return nil
}

// recipes returns the revisions of t's recipe that policy allows. When it
// allows none, the request is answered with why the newest is refused: a
// client told that there is no such recipe would look for it elsewhere.
func (h *Handler) recipes(w http.ResponseWriter, r *http.Request, t target) ([]revision, error) {
	ctx := r.Context()
	revs, err := h.revisions(ctx, t)
	if err != nil {
		return nil, err
	}
	j, err := h.judge(ctx, t.recipe, revs)
	if err != nil {
		return nil, err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), j.would)
	}
	if t.kind == kindLatest && inquiry.Active(ctx) && len(revs) > 0 {
		// What an install does next: it asks for the files of this one.
		next := revs[0]
		if len(j.allowed) > 0 {
			next = j.allowed[0]
		}
		if err := h.permit(w, r, t, next); err != nil {
			return nil, err
		}
		return []revision{next}, nil
	}
	if len(j.allowed) == 0 && len(j.refused) > 0 {
		h.listed(r, j.refused[1:])
		h.refuse(w, r, t, j.refused[0])
		return nil, errAnswered
	}
	h.listed(r, j.refused)
	return j.allowed, nil
}

// binaries returns the revisions of t's binary that are old enough. A
// client finds none of a binary whose every revision is refused, and
// builds it.
func (h *Handler) binaries(ctx context.Context, t target) ([]revision, error) {
	revs, err := h.revisions(ctx, t)
	if err != nil {
		return nil, err
	}
	out := make([]revision, 0, len(revs))
	for _, rev := range revs {
		res, err := h.deps.Policy.EvaluateUpload(ctx, t.coords(), t.pkg+"#"+rev.id, rev.time)
		if err != nil {
			return nil, err
		}
		if !res.Refused() {
			out = append(out, rev)
		}
	}
	return out, nil
}

// allow judges the one recipe revision t names as a list is judged. It
// answers the request, and returns errAnswered, when that is refused.
func (h *Handler) allow(w http.ResponseWriter, r *http.Request, t target) error {
	rev, err := h.find(r.Context(), t, t.rrev)
	if err != nil {
		return err
	}
	j, err := h.judge(r.Context(), t.recipe, []revision{rev})
	if err != nil {
		return err
	}
	if len(j.refused) > 0 {
		h.refuse(w, r, t, j.refused[0])
		return errAnswered
	}
	return nil
}

// permit judges the recipe revision rev as a download is judged, the
// licence that its conanfile.py states included. It answers the request,
// and returns errAnswered, when that is refused.
func (h *Handler) permit(w http.ResponseWriter, r *http.Request, t target, rev revision) error {
	_, err := h.evaluate(w, r, t, rev)
	return err
}

func (h *Handler) evaluate(w http.ResponseWriter, r *http.Request, t target, rev revision) (*policy.Result, error) {
	ctx := r.Context()
	t.rrev = rev.id
	co := t.coords()
	var fetchErr error
	provider := policy.WithLicences(facts{co: rev.info(co)}, func(ctx context.Context, _ coord.Coordinates) ([]string, error) {
		art, err := h.fetch(ctx, t.recipeOnly().withFile(recipeFile))
		if err != nil {
			fetchErr = err
			return nil, err
		}
		defer art.Body.Close()
		return readLicences(art.Body)
	})
	res, err := h.deps.Policy.Evaluate(ctx, co, provider)
	switch {
	case err != nil:
		return nil, err
	case fetchErr != nil:
		// The recipe could not be read: no verdict of policy's.
		return nil, fetchErr
	case res.Refused():
		h.refuse(w, r, t.recipeOnly(), res)
		return nil, errAnswered
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(w.Header(), res.DryRunFindings)
	}
	return &res, nil
}

func readLicences(r io.Reader) ([]string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxRecipeBytes))
	if err != nil {
		return nil, fmt.Errorf("conan: reading a recipe: %w", err)
	}
	return readRecipe(string(b)).licences, nil
}

// content judges the recipe revision, and the binary's, whose files t is
// about.
func (h *Handler) content(w http.ResponseWriter, r *http.Request, t target) (*policy.Result, error) {
	ctx := r.Context()
	rev, err := h.find(ctx, t.recipeOnly(), t.rrev)
	if err != nil {
		return nil, err
	}
	var prev revision
	if t.pkg != "" {
		if prev, err = h.find(ctx, t, t.prev); err != nil {
			return nil, err
		}
	}
	res, err := h.evaluate(w, r, t, rev)
	if err != nil || t.pkg == "" {
		return res, err
	}
	up, err := h.deps.Policy.EvaluateUpload(ctx, t.coords(), t.unit()+t.file, prev.time)
	if err != nil {
		return nil, err
	}
	if up.Refused() {
		h.refuse(w, r, t, up)
		return nil, errAnswered
	}
	return res, nil
}

// serveInfos answers the binaries of a recipe revision, the newest that is
// allowed if t names none. They are listed as the upstream has them: a
// refused one is refused when it is asked for.
func (h *Handler) serveInfos(w http.ResponseWriter, r *http.Request, t target) error {
	if t.rrev == "" {
		revs, err := h.recipes(w, r, t)
		if err != nil {
			return answered(err)
		}
		if len(revs) == 0 {
			return fmt.Errorf("%w: %s has no revision", upstream.ErrNotFound, t)
		}
		t.rrev = revs[0].id
	} else if err := h.allow(w, r, t); err != nil {
		return answered(err)
	}
	query := ""
	if listOnly(r) {
		query = "?list_only=True"
	}
	var d map[string]json.RawMessage
	if err := h.document(r.Context(), t.revisionDir()+"/search", query, maxInfosBytes, &d); err != nil {
		return err
	}
	for id := range d {
		if !packageRule.MatchString(id) {
			delete(d, id)
		}
	}
	if d == nil {
		d = map[string]json.RawMessage{}
	}
	writeJSON(w, r, d)
	return nil
}

func listOnly(r *http.Request) bool {
	return strings.EqualFold(r.URL.Query().Get("list_only"), "true")
}

// files returns the names of the files the upstream lists of t's recipe
// revision, or of its binary's.
func (h *Handler) files(ctx context.Context, t target) ([]string, error) {
	path := strings.TrimSuffix(t.filesDir(), "/")
	var d struct {
		Files map[string]json.RawMessage `json:"files"`
	}
	if err := h.document(ctx, path, "", maxFilesBytes, &d); err != nil {
		return nil, err
	}
	if d.Files == nil {
		return nil, malformed("%s: it has no files", path)
	}
	var out []string
	for name := range d.Files {
		if validFile(name, t.pkg != "") {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// serveFiles answers which files there are, which is what a client asks
// before it downloads them. So it is judged as a download is.
func (h *Handler) serveFiles(w http.ResponseWriter, r *http.Request, t target) error {
	ctx := r.Context()
	if _, err := h.content(w, r, t); err != nil {
		return answered(err)
	}
	if q := inquiry.From(ctx); q != nil {
		q.Reach(h.repo)
		w.WriteHeader(http.StatusOK)
		return nil
	}
	names, err := h.files(ctx, t)
	if err != nil {
		return err
	}
	writeFiles(w, r, names)
	return nil
}

// fetch returns the file t names from the cache, or the upstream. What
// comes from there is checked against the manifest first, and the manifest
// against the revision.
func (h *Handler) fetch(ctx context.Context, t target) (*upstream.Artifact, error) {
	req := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: t.coords(), Filename: t.unit() + t.file},
		URL: escapePath(t.path()),
		Verify: func(ctx context.Context, r io.ReaderAt, size int64) error {
			err := h.verify(ctx, t, r, size)
			if errors.Is(err, errContent) {
				return fmt.Errorf("%w: %w", upstream.ErrIntegrity, err)
			}
			return err
		},
	}
	switch t.file {
	case manifestFile:
		req.MaxBytes = maxManifestBytes
	case recipeFile:
		req.MaxBytes = maxRecipeBytes
		req.Licences = func(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error) {
			rc, _, err := blobs.Get(ctx, a.Digest)
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return readLicences(rc)
		}
	}
	return h.deps.Upstream.Artifact(ctx, req)
}

func (h *Handler) verify(ctx context.Context, t target, r io.ReaderAt, size int64) error {
	if t.file == manifestFile {
		b, err := io.ReadAll(io.NewSectionReader(r, 0, size))
		if err != nil {
			return err
		}
		m, err := parseManifest(b)
		if err != nil {
			return err
		}
		return m.checkRevision(cmp.Or(t.prev, t.rrev))
	}
	art, err := h.fetch(ctx, t.withFile(manifestFile))
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		return mismatch("there is no %s to check it with", manifestFile)
	}
	if err != nil {
		return err
	}
	defer art.Body.Close()
	b, err := io.ReadAll(art.Body)
	if err != nil {
		return fmt.Errorf("conan: reading the manifest: %w", err)
	}
	m, err := parseManifest(b)
	if err != nil {
		return err
	}
	return m.checkFile(t.file, section(r, size), size)
}

// serveFile answers one file. Policy judges its revision before it is
// fetched.
func (h *Handler) serveFile(w http.ResponseWriter, r *http.Request, t target) error {
	ctx := r.Context()
	res, err := h.content(w, r, t)
	if err != nil {
		return answered(err)
	}
	if strings.HasPrefix(t.file, metadataDir) {
		return h.serveMetadata(w, r, t)
	}
	art, err := h.fetch(ctx, t)
	if err != nil {
		return err
	}
	defer art.Body.Close()
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", contentType(t.file))
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	co := t.coords()
	if err != nil {
		h.log.ErrorContext(ctx, "conan: file stream failed", "repo", h.repo, "coords", co.String(), "file", t.file, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, t.unit()+t.file)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: co, Policy: res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "conan: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
	return nil
}

// serveMetadata answers a file of metadata/ (logs, signatures, SBOMs):
// what was added to a revision, in no manifest, and may be replaced. So it
// is cached as a document.
func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request, t target) error {
	ctx := r.Context()
	if inquiry.Active(ctx) {
		inquiry.From(ctx).Reach(h.repo)
		w.WriteHeader(http.StatusOK)
		return nil
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: t.path(), URL: escapePath(t.path())})
	if err != nil {
		return err
	}
	defer doc.Body.Close()
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+doc.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", contentType(t.file))
	hdr.Set("Content-Length", strconv.FormatInt(doc.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}
	n, err := format.CopyHoldingLast(w, doc.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "conan: file stream failed", "repo", h.repo, "coords", t.coords().String(), "file", t.file, "err", err)
		panic(http.ErrAbortHandler)
	}
	return nil
}

func contentType(file string) string {
	switch file {
	case recipeFile, infoFile, manifestFile:
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// failed answers err by its kind.
func (h *Handler) failed(w http.ResponseWriter, r *http.Request, t target, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	co := t.coords()
	what := t.String()
	if t.kind == kindSearch {
		what = "search"
	}
	switch {
	case errors.Is(err, upstream.ErrIntegrity):
		h.log.ErrorContext(ctx, "conan: a file cannot be verified", "repo", h.repo, "what", what, "file", t.file, "err", err)
		if h.deps.Metrics != nil && !inquiry.Active(ctx) {
			h.deps.Metrics.IntegrityFailure(h.repo)
		}
		h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
			policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: config.RuleConanManifest, Reason: err.Error()})
		writeError(w, http.StatusBadGateway, what+" cannot be verified; refusing to serve it: "+err.Error())
		return
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "conan: unusable upstream answer", "repo", h.repo, "what", what, "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	case errors.Is(err, errUndecided):
		h.log.ErrorContext(ctx, "conan: search not answered", "repo", h.repo, "err", err)
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "conan: request failed", "repo", h.repo, "what", what, "err", err)
		writeError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "conan: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	writeError(w, status, msg+": "+what)
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "conan: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
