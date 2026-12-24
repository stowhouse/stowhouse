package rubygems

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"context"
	"crypto/md5" //nolint:gosec // The index states it.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// filesPage is how many files one query of an index build lists.
	filesPage = 1000
	// listingTTL is how long an unchanged revision marker alone vouches
	// for the stored files being unchanged. The marker moves with every
	// write, but two writes may leave it equal when a clock steps back.
	listingTTL = 30 * time.Second
	// maxYankForm bounds the form of gem yank.
	maxYankForm = 4 << 10
)

// HostedHandler serves one hosted gem repository. It is safe for
// concurrent use. Beside what every gem repository answers:
//
//   - POST api/v1/gems, the gem as its body: gem push.
//   - DELETE api/v1/gems/yank with the form fields gem_name, version and
//     platform: gem yank. The version is deleted.
//   - PUT and DELETE of gems/<file>.gem do the same for other clients.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	now    func() time.Time
	judge  *judge

	// turn holds one token while an index is built, and guards snap and view.
	turn chan struct{}
	snap *snapshot
	view *hostedView

	restricted live.Recent[live.Value[catalog]]
}

// snapshot is what the repository stores, for one state of its files.
type snapshot struct {
	id       string
	revision time.Time
	listed   time.Time
	gems     map[string]builtGem
}

// builtGem has the lines of a gem's info file, and what they were built
// from: the next build reads only the gems that changed.
type builtGem struct {
	key   string
	lines []storedLine
}

// storedLine is the line of a stored version in its gem's info file.
type storedLine struct {
	info    policy.VersionInfo
	line    []byte
	created time.Time
}

// hostedView is a catalog as policy lets it be served.
type hostedView struct {
	id     string
	rules  string
	period int64
	*catalog
}

// NewHosted returns the handler for repo, a hosted rubygems repository
// that passed config validation, to be mounted at
// format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatRubyGems {
		return nil, errors.New("rubygems: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatRubyGems)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger, now: time.Now, turn: make(chan struct{}, 1),
		restricted: live.Recent[live.Value[catalog]]{Max: maxRestricted},
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.judge = &judge{repo: repo.Name, deps: deps, log: h.log, now: time.Now}
	return h, nil
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	rt := parsePath(p)
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	allow := ""
	switch {
	case rt.kind == routePush:
		if allow = http.MethodPost; r.Method == allow {
			h.push(w, r)
			return
		}
	case rt.kind == routeYank:
		if allow = http.MethodDelete; r.Method == allow {
			h.yank(w, r)
			return
		}
	case r.Method == http.MethodPut && rt.kind == routeGem:
		h.put(w, r, rt)
		return
	case r.Method == http.MethodPut:
		format.WriteTextError(w, http.StatusBadRequest, "upload a gem with gem push, or as gems/<name>-<version>.gem, or gems/<name>-<version>-<platform>.gem")
		return
	case r.Method == http.MethodDelete && rt.kind == routeGem:
		h.deleteFile(w, r, rt)
		return
	case !read && r.Method != http.MethodDelete:
		allow = "GET, HEAD, PUT, DELETE"
	case read:
		h.read(w, r, rt)
		return
	}
	if allow != "" {
		w.Header().Set("Allow", allow)
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	notServed(w)
}

func (h *HostedHandler) read(w http.ResponseWriter, r *http.Request, rt route) {
	switch rt.kind {
	case routeRoot:
		serveRoot(w, r)
	case routeVersions, routeNames, routeSpecs:
		h.serveCatalog(w, r, rt)
	case routeInfo:
		h.serveInfo(w, r, rt.name)
	case routeQuick, routeGem:
		h.serveFile(w, r, rt)
	default:
		notServed(w)
	}
}

// beginUpload is what an upload checks before it is stored.
func (h *HostedHandler) beginUpload(r *http.Request, g gemRef) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, g.name); err != nil {
		return err
	}
	if h.hosted.Redeploy() {
		return nil
	}
	if err := h.hosted.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
		return err
	}
	return h.hosted.CheckAbsent(r.Context(), g.path())
}

// push answers gem push. The request does not name the gem, so its gemspec
// is read before anything is stored: a token may write some gems and not
// others.
func (h *HostedHandler) push(w http.ResponseWriter, r *http.Request) {
	var co coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, co, err) }
	if auth.IdentityFrom(r.Context()).IsAnonymous() {
		if err := h.hosted.Authorize(r, auth.ActionWrite, ""); err != nil {
			fail(err)
			return
		}
	}
	if err := cmp.Or(h.hosted.CheckWrite(), h.hosted.CheckSize(r)); err != nil {
		fail(err)
		return
	}
	g, head, err := peekGem(r.Body)
	if err == nil {
		err = g.checkStorable()
	}
	if err != nil {
		fail(uploadError(err))
		return
	}
	ref := g.ref()
	co = ref.coordinates()
	if err := h.beginUpload(r, ref); err != nil {
		fail(err)
		return
	}
	if _, err := h.upload(r, io.MultiReader(bytes.NewReader(head), r.Body), func(got gemRef) error {
		if got != ref {
			return badGem("it is of %s, and its first %s of %s", got.full(), metadataFile, ref.full())
		}
		return nil
	}); err != nil {
		fail(err)
		return
	}
	// gem prints what it is answered.
	writeText(w, http.StatusOK, "Successfully registered gem: "+describe(ref))
}

// put answers a PUT of a gem.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, rt route) {
	ref := h.permitted(r, auth.ActionWrite, rt)
	fail := func(err error) { h.hosted.FailUpload(w, r, ref.coordinates(), err) }
	if err := cmp.Or(h.hosted.CheckWrite(), h.hosted.CheckSize(r), h.beginUpload(r, ref)); err != nil {
		fail(err)
		return
	}
	replaced, err := h.upload(r, r.Body, func(got gemRef) error {
		if got.full() != rt.full {
			return badGem("it is of %s, and the file is named %s", got.full(), rt.full+gemExt)
		}
		ref = got
		return h.hosted.Authorize(r, auth.ActionWrite, got.name)
	})
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+ref.path())
	}
	writeText(w, status, "Successfully registered gem: "+describe(ref))
}

// permitted returns the first of what the file of rt may be of that the
// request may do action to, or the first of all.
func (h *HostedHandler) permitted(r *http.Request, action auth.Action, rt route) gemRef {
	for _, g := range rt.refs {
		if h.hosted.Authorize(r, action, g.name) == nil {
			return g
		}
	}
	return rt.refs[0]
}

// describe names g as gem does.
func describe(g gemRef) string {
	v, platform, _ := SplitVersion(g.token)
	s := g.name + " (" + v
	if platform != AnyPlatform {
		s += "-" + platform
	}
	return s + ")"
}

func writeText(w http.ResponseWriter, status int, s string) {
	w.Header().Set("Content-Type", textContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, s+"\n")
}

// uploadError makes what is wrong with a gem the client's error.
func uploadError(err error) error {
	if errors.Is(err, errGem) {
		return hosted.Invalid("%v", err)
	}
	return err
}

// upload stores body, checks that it is a gem that accept accepts, and
// publishes it.
func (h *HostedHandler) upload(r *http.Request, body io.Reader, accept func(gemRef) error) (replaced bool, err error) {
	ctx := r.Context()
	stored, err := h.hosted.Upload(ctx, body, hosted.Expect{})
	if err != nil {
		return false, err
	}
	g, err := readStoredGem(ctx, h.deps.Blobs, stored.Digest)
	if err == nil {
		err = g.checkStorable()
	}
	if err == nil {
		err = accept(g.ref())
	}
	var metadata []byte
	if err == nil {
		metadata, err = g.marshal()
	}
	if err != nil {
		return false, uploadError(err)
	}
	ref := g.ref()
	if err := h.checkDistinct(ctx, ref); err != nil {
		return false, err
	}
	co := ref.coordinates()
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: ref.full() + gemExt, Licences: g.Licences,
	})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name: ref.name, Version: &meta.HostedVersion{Version: ref.token, Metadata: metadata},
		Files: []meta.HostedFile{stored.File(ref.path(), ContentType)}, Claim: true, ExactFiles: true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, format.Description{Name: ref.name, Version: ref.token, Description: cmp.Or(g.Summary, g.Description)})
	return replaced, nil
}

// checkDistinct refuses a gem that clients could not tell from one that is
// stored: a version equal to it for the same platform ("1.0" and "1.0.0"),
// or another gem with the same file name ("a-1" 2 for x and "a" 1 for
// "2-x" have).
func (h *HostedHandler) checkDistinct(ctx context.Context, g gemRef) error {
	conflict := func(f string, args ...any) error {
		return &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict, Msg: fmt.Sprintf(f, args...)}
	}
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, g.path())
	switch {
	case errors.Is(err, meta.ErrNotFound):
	case err != nil:
		return err
	case f.Name != g.name || f.Version != g.token:
		return conflict("%s is stored as version %s of the gem %s: give this one another version", g.path(), f.Version, f.Name)
	}
	versions, err := h.deps.Hosted.ListHostedVersionSummaries(ctx, h.repo, g.name)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v.Version != g.token && SameVersion(v.Version, g.token) {
			return conflict("%s exists as version %s, which gem takes for the same one", describe(g), v.Version)
		}
	}
	return nil
}

// yank answers gem yank.
func (h *HostedHandler) yank(w http.ResponseWriter, r *http.Request) {
	// A DELETE's body is not parsed as a form by net/http.
	b, err := io.ReadAll(io.LimitReader(r.Body, maxYankForm+1))
	form, ferr := url.ParseQuery(string(b))
	if err != nil || ferr != nil || len(b) > maxYankForm {
		format.WriteTextError(w, http.StatusBadRequest, "send gem_name, version and platform as a form")
		return
	}
	get := func(key string) string { return cmp.Or(form.Get(key), r.URL.Query().Get(key)) }
	g := gemRef{get("gem_name"), token(get("version"), get("platform"))}
	if !validName(g.name) || !validToken(g.token) {
		format.WriteTextError(w, http.StatusBadRequest, "gem_name and version name no gem")
		return
	}
	if h.delete(w, r, g) {
		writeText(w, http.StatusOK, "Successfully deleted gem: "+describe(g))
	}
}

// deleteFile answers a DELETE of a gem's file.
func (h *HostedHandler) deleteFile(w http.ResponseWriter, r *http.Request, rt route) {
	g, err := h.stored(r.Context(), rt)
	if errors.Is(err, meta.ErrNotFound) {
		g, err = h.permitted(r, auth.ActionDelete, rt), nil
	}
	if err != nil {
		h.hosted.Fail(w, r, coord.Coordinates{}, err)
		return
	}
	if h.delete(w, r, g) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// delete deletes the version g, or answers why not.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, g gemRef) bool {
	ctx := r.Context()
	co := g.coordinates()
	if err := cmp.Or(h.hosted.Authorize(r, auth.ActionDelete, g.name), h.hosted.CheckWrite()); err != nil {
		h.hosted.Fail(w, r, co, err)
		return false
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, g.name, g.token)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+describe(g))
		return false
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return false
	}
	h.hosted.Deleted(ctx, r, co, files)
	return true
}

// stored returns which gem the file of rt is, or meta.ErrNotFound.
func (h *HostedHandler) stored(ctx context.Context, rt route) (gemRef, error) {
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, gemsDir+rt.full+gemExt)
	if err != nil {
		return gemRef{}, err
	}
	return gemRef{f.Name, f.Version}, nil
}

// serveCatalog answers the documents that list every gem.
func (h *HostedHandler) serveCatalog(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		fail(err)
		return
	}
	v, err := h.catalog(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies))
	if err != nil {
		fail(err)
		return
	}
	c := v.catalog
	if format.GroupRead(r, h.repo) {
		// The group lists what its own reader may see.
		setGroupHeaders(w.Header(), c.withheld, nil)
	} else if c, err = c.restrict(ctx, &h.restricted, func(name string) bool { return h.hosted.CanRead(r, name) }); err != nil {
		fail(err)
		return
	}
	if err := c.serve(w, r, rt); err != nil {
		fail(err)
	}
}

// catalog returns the catalog of the gems stored now. Builds are
// serialized: concurrent requests after a publish wait for one.
func (h *HostedHandler) catalog(ctx context.Context, req audit.Request) (*hostedView, error) {
	if inquiry.Active(ctx) {
		return nil, errInquiry
	}
	// A request whose client has gone does not wait for the build before
	// this one.
	select {
	case h.turn <- struct{}{}:
		defer func() { <-h.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), live.LoadTimeout)
	defer cancel()
	snap, err := h.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	next := &hostedView{id: snap.id, rules: h.judge.rules(), period: h.judge.period()}
	if v := h.view; v != nil && v.id == next.id && v.rules == next.rules && v.period == next.period {
		return v, nil
	}
	if err := building(ctx, hostedBuilds, func() (err error) {
		next.catalog, err = h.build(ctx, req, snap)
		return err
	}); err != nil {
		return nil, err
	}
	h.view = next
	return next, nil
}

// build writes the versions file of snap.
func (h *HostedHandler) build(ctx context.Context, req audit.Request, snap *snapshot) (*catalog, error) {
	names := make([]string, 0, len(snap.gems))
	var infos []policy.VersionInfo
	for name := range snap.gems {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, l := range snap.gems[name].lines {
			infos = append(infos, l.info)
		}
	}
	refused, _, err := h.judge.versions(ctx, req, infos)
	if err != nil {
		return nil, err
	}
	var text bytes.Buffer
	var newest time.Time
	var withheld []string
	for _, name := range names {
		body, tokens, last := infoFile(snap.gems[name].lines, refused)
		if len(tokens) == 0 {
			if len(snap.gems[name].lines) > 0 {
				withheld = append(withheld, name)
			}
			continue
		}
		if last.After(newest) {
			newest = last
		}
		sum := md5.Sum(body) //nolint:gosec // The index states it.
		fmt.Fprintf(&text, "%s %s %s\n", name, strings.Join(tokens, ","), hex.EncodeToString(sum[:]))
	}
	head := ""
	if !newest.IsZero() {
		head = createdAt + newest.UTC().Format(time.RFC3339) + "\n"
	}
	c, err := makeCatalog([]io.Reader{io.MultiReader(strings.NewReader(head+indexHead), &text)}, wholly)
	if err != nil {
		return nil, err
	}
	c.withheld = withheld
	return c, nil
}

// infoFile is the info file of a stored gem without the versions refused:
// its text, the versions it lists and when the newest was published.
func infoFile(lines []storedLine, refused map[coord.Coordinates]policy.Result) (body []byte, tokens []string, newest time.Time) {
	body = []byte(indexHead)
	for _, l := range lines {
		if _, no := refused[l.info.Coordinates]; no {
			continue
		}
		body = append(body, l.line...)
		tokens = append(tokens, l.info.Coordinates.Version)
		if l.created.After(newest) {
			newest = l.created
		}
	}
	return body, tokens, newest
}

// snapshot returns what is stored now.
func (h *HostedHandler) snapshot(ctx context.Context) (*snapshot, error) {
	// Read before the files: a change after it moves it again.
	revision, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	now := h.now()
	if s := h.snap; s != nil && s.revision.Equal(revision) && now.Sub(s.listed) < listingTTL {
		return s, nil
	}
	files := map[string][]meta.HostedFile{}
	for after := ""; ; {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, After: after, Limit: filesPage})
		if err != nil {
			return nil, fmt.Errorf("rubygems: listing gems: %w", err)
		}
		for _, f := range page {
			files[f.Name] = append(files[f.Name], f)
		}
		if len(page) < filesPage {
			break
		}
		after = page[len(page)-1].Path
	}
	next := &snapshot{revision: revision, listed: now, gems: make(map[string]builtGem, len(files))}
	var ids []string
	for name, files := range files {
		var key strings.Builder
		for _, f := range files {
			fmt.Fprintf(&key, "%s\x00%s\x00%d\x00", f.Path, f.Digest, f.CreatedAt.UnixNano())
		}
		built := builtGem{key: key.String()}
		if h.snap != nil && h.snap.gems[name].key == built.key {
			built = h.snap.gems[name]
		} else if built.lines, err = h.lines(ctx, name, files); err != nil {
			return nil, err
		}
		next.gems[name] = built
		ids = append(ids, name+"\x00"+built.key)
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	next.id = hex.EncodeToString(sum[:])
	h.snap = next
	return next, nil
}

// lines returns the info lines of the gem name, whose stored files are
// files, in the order they were published.
func (h *HostedHandler) lines(ctx context.Context, name string, files []meta.HostedFile) ([]storedLine, error) {
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
	if err != nil {
		return nil, fmt.Errorf("rubygems: versions of %s: %w", name, err)
	}
	digests := map[string]blob.Digest{}
	for _, f := range files {
		if HostedFilePath(f.Name, f.Version, f.Path) {
			digests[f.Version] = f.Digest
		}
	}
	var out []storedLine
	for _, v := range versions {
		ref := gemRef{name, v.Version}
		d, ok := digests[v.Version]
		if !ok {
			continue // deleted since; the next request sees it
		}
		g, err := storedGemspec(v.Metadata)
		if err == nil && g.ref() != ref {
			err = fmt.Errorf("it is of %s", g.ref().full())
		}
		if err != nil {
			h.log.ErrorContext(ctx, "rubygems: stored metadata is not a gem's", "repo", h.repo, "coords", ref.coordinates().String(), "err", err)
			continue
		}
		out = append(out, storedLine{info: storedInfo(ref, v, g, d), line: renderInfoLine(nil, g, d, v.CreatedAt), created: v.CreatedAt})
	}
	slices.SortFunc(out, func(a, b storedLine) int {
		return cmp.Or(a.created.Compare(b.created), cmp.Compare(a.info.Coordinates.Version, b.info.Coordinates.Version))
	})
	return out, nil
}

// storedInfo is what policy judges a stored gem by.
func storedInfo(ref gemRef, v meta.HostedVersion, g *gemspec, d blob.Digest) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: ref.coordinates(), Published: v.CreatedAt, Licences: g.Licences, ArtifactDigest: d.String(), ArtifactName: ref.full() + gemExt}
}

// serveInfo answers the versions of a stored gem that policy allows, an
// empty file for a gem of which it allows none (Handler.serveInfo).
func (h *HostedHandler) serveInfo(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	co := coords(name, "")
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		fail(err)
		return
	}
	if l := lookupOf(ctx); l != nil {
		if err := h.lookup(w, r, l); err != nil {
			fail(err)
		}
		return
	}
	files, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: name})
	if err != nil {
		fail(err)
		return
	}
	if len(files) == 0 {
		h.hosted.PackageNotFound(w, r, co, name)
		return
	}
	lines, err := h.lines(ctx, name, files)
	if err != nil {
		fail(err)
		return
	}
	infos := make([]policy.VersionInfo, 0, len(lines))
	for _, l := range lines {
		infos = append(infos, l.info)
	}
	refused, would, err := h.judge.versions(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), infos)
	if err != nil {
		fail(err)
		return
	}
	format.SetDryRunCount(w.Header(), would)
	body, _, _ := infoFile(lines, refused)
	bytesDocument(body).serve(w, r, textContentType)
}

// serveFile answers a stored gem or its gemspec, which is written from
// what is stored of it.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	g, err := h.stored(ctx, rt)
	missing := errors.Is(err, meta.ErrNotFound)
	if missing {
		g, err = h.permitted(r, auth.ActionRead, rt), nil
	}
	co := g.coordinates()
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err == nil {
		err = h.hosted.Authorize(r, auth.ActionRead, g.name)
	}
	if err != nil {
		fail(err)
		return
	}
	var v meta.HostedVersion
	var f meta.HostedFile
	if !missing {
		if v, err = h.deps.Hosted.GetHostedVersion(ctx, h.repo, g.name, g.token); err == nil {
			f, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, g.path())
		}
		missing = errors.Is(err, meta.ErrNotFound)
	}
	switch {
	case missing:
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.full)
		return
	case err != nil:
		fail(err)
		return
	}
	spec, err := storedGemspec(v.Metadata)
	if err != nil {
		fail(err)
		return
	}
	info := storedInfo(g, v, spec, f.Digest)
	if rt.kind == routeQuick {
		results, err := h.judge.many(ctx, []policy.VersionInfo{info})
		if err != nil {
			fail(err)
			return
		}
		if res := results[0]; res.Refused() {
			res.Listed = false // The client asked for this one version.
			h.judge.audit(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
			format.WriteTextError(w, http.StatusForbidden, refusedMessage(g, res))
			return
		}
		bytesDocument(quickGemspec(spec)).serve(w, r, ContentType)
		return
	}
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(g, res) })
	if !ok {
		return
	}
	format.Sandbox(w.Header())
	h.hosted.ServeJudged(w, r, f, co, res)
}

// quickGemspec is g as gem install reads it from an index.
func quickGemspec(g *gemspec) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	_, _ = zw.Write(marshalGemspec(g)) // a bytes.Buffer: nothing here can fail
	_ = zw.Close()
	return out.Bytes()
}
