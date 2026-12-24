package conda

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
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
)

// HostedHandler serves one hosted conda channel. It is safe for concurrent
// use. Beside what every conda repository answers:
//
//   - PUT <subdir>/<name>-<version>-<build>.conda, or .tar.bz2, stores a
//     package: 201 (200 when it replaced one under allow_redeploy). The
//     info/index.json in the package must name the same package, version,
//     build and subdir.
//   - DELETE of the same path removes it.
//
// Every subdir a platform could have is answered, an empty one with no
// packages: conda refuses a channel without noarch.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	now    func() time.Time
	judge  *judge

	// lock serializes index builds and guards what follows. It is held by
	// who has sent to it, so that a request can stop waiting for it.
	lock  chan struct{}
	snap  *snapshot
	views map[string]*hostedView // by subdir
	empty map[string]*served     // of the subdirs nothing is stored for

	restricted live.Recent[live.Value[served]]
}

// snapshot is what the repository stores, for one state of its files.
type snapshot struct {
	revision time.Time
	listed   time.Time
	// packages have what each package's records were built from: the next
	// build reads only the ones that changed.
	packages map[string]builtPackage
	// dirs are the records of each subdir, by file name.
	dirs map[string]*hostedDir
}

type builtPackage struct {
	key     string
	records []hostedRecord
}

// hostedRecord is the repodata record of one stored file.
type hostedRecord struct {
	ref     packageRef
	raw     []byte
	created time.Time // of the version
}

type hostedDir struct {
	id      string
	records []hostedRecord
	created map[build]time.Time
}

// hostedView is a subdir's index as policy lets it be served.
type hostedView struct {
	id     string
	rules  string
	period int64
	served *served
}

// NewHosted returns the handler for repo, a hosted conda repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatConda {
		return nil, errors.New("conda: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatConda)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger, now: time.Now,
		lock: make(chan struct{}, 1), views: map[string]*hostedView{}, empty: map[string]*served{}, restricted: live.Recent[live.Value[served]]{Max: maxRestricted},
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
	pkg, isPackage := parsePackagePath(p)
	subdir, zst, isIndex := parseIndexPath(p)
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.Method == http.MethodPut && isPackage:
		h.put(w, r, pkg)
	case r.Method == http.MethodPut:
		format.WriteTextError(w, http.StatusBadRequest, "upload a package as <subdir>/<name>-<version>-<build>.conda or .tar.bz2, with a lowercase name; the subdir is its platform, such as linux-64 or noarch")
	case read && isIndex:
		h.serveRepodata(w, r, subdir, zst)
	case read && isPackage:
		h.servePackage(w, r, pkg)
	case r.Method == http.MethodDelete && isPackage:
		h.delete(w, r, pkg)
	case read || r.Method == http.MethodDelete:
		notServed(w)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// beginUpload is what an upload checks before its body is read.
func (h *HostedHandler) beginUpload(r *http.Request, p packageRef) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, p.name); err != nil {
		return err
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
		if err := h.hosted.CheckAbsent(r.Context(), p.path()); err != nil {
			return err
		}
	}
	return h.hosted.CheckSize(r)
}

// put answers a PUT of a package.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, p packageRef) {
	fail := func(err error) { h.hosted.FailUpload(w, r, p.coordinates(), err) }
	if err := h.beginUpload(r, p); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, p, stored)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+p.path())
	}
	b, _ := json.Marshal(map[string]string{
		"path": p.path(), "name": p.name, "version": p.version, "build": p.build.build, "subdir": p.subdir, "sha256": stored.Digest.Hex(),
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// checkInfo returns why a package that says info of itself cannot be
// stored as p, or nil.
func checkInfo(info packageInfo, p packageRef) error {
	switch {
	case info.build != p.build:
		return badPackage("its %s is of %s, and the file is named %s", indexJSON, info.stem(), p.file())
	case info.subdir != "" && info.subdir != p.subdir:
		return badPackage("its %s says it is for %s, and not for %s", indexJSON, info.subdir, p.subdir)
	}
	return nil
}

// errOtherIndex is the error of a file whose build is stored with another
// info/index.json.
var errOtherIndex = errors.New("the build is stored with another info/index.json")

// publish checks the stored file and publishes it as p.
func (h *HostedHandler) publish(r *http.Request, p packageRef, stored hosted.Stored) (replaced bool, err error) {
	ctx := r.Context()
	co := p.coordinates()
	info, err := readPackage(ctx, h.deps.Blobs, stored.Digest, stored.Size, p.ext, p.stem())
	if err == nil {
		err = checkInfo(info, p)
	}
	switch {
	case errors.Is(err, errPackage):
		return false, hosted.Invalid("%v", err)
	case err != nil:
		return false, err
	}
	// The .conda and the .tar.bz2 of a build share its record. One that
	// says something else is another build. The store asks again with the
	// version locked, as both may be uploaded at once.
	same := func(v meta.HostedVersion) error {
		if !sameJSON(v.Metadata, info.metadata) {
			return errOtherIndex
		}
		return nil
	}
	pub := meta.HostedPublish{
		Name:         p.name,
		Version:      &meta.HostedVersion{Version: co.Version, Metadata: info.metadata},
		AddToVersion: true,
		CheckVersion: same,
		Files:        []meta.HostedFile{stored.File(p.path(), p.contentType())},
		Claim:        true,
	}
	conflict := &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
		Msg: fmt.Sprintf("build %s is stored for %s with another info/index.json: give a new build a new build number", p.stem(), p.subdir)}
	replace := func() { pub.AddToVersion, pub.CheckVersion, pub.ExactFiles = false, nil, true }
	existing, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, p.name, co.Version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
	case err != nil:
		return false, err
	case same(existing) != nil:
		if !h.hosted.Redeploy() {
			return false, conflict
		}
		replace()
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: p.file(), Licences: licences(info.licence),
	})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, pub, check)
	if errors.Is(err, errOtherIndex) {
		if !h.hosted.Redeploy() {
			return false, conflict
		}
		replace()
		replaced, err = h.hosted.Publish(ctx, r, co, pub, check)
	}
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, format.Description{Name: p.name, Version: co.Version, Description: info.summary, Keywords: info.keywords})
	return replaced, nil
}

func sameJSON(a, b []byte) bool {
	x, y := jsontext.Value(slices.Clone(a)), jsontext.Value(slices.Clone(b))
	return x.Canonicalize() == nil && y.Canonicalize() == nil && bytes.Equal(x, y)
}

// delete removes a package's file, and its version with the last of its
// files.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, p packageRef) {
	ctx := r.Context()
	co := p.coordinates()
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, p.name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	files, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: p.name, Version: co.Version})
	if err != nil {
		fail(err)
		return
	}
	switch {
	case !slices.ContainsFunc(files, func(f meta.HostedFile) bool { return f.Path == p.path() }):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.path())
		return
	case len(files) > 1:
		h.hosted.DeleteFile(w, r, p.path(), co)
		return
	}
	files, err = h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, p.name, co.Version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.path())
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// serveRepodata answers the index of the packages stored for subdir.
func (h *HostedHandler) serveRepodata(w http.ResponseWriter, r *http.Request, subdir string, zst bool) {
	ctx := r.Context()
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		fail(err)
		return
	}
	if name, ok := lookup(ctx); ok {
		if err := h.lookup(w, r, name, subdir); err != nil {
			fail(err)
		}
		return
	}
	s, err := h.view(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), subdir)
	if err != nil {
		fail(err)
		return
	}
	extra := strconv.Itoa(s.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), s.would)
	}
	if format.GroupRead(r, h.repo) {
		// The group lists what its own reader may see.
		extra += setGroupHeaders(w.Header(), s.withheld, nil)
	} else if s, err = s.restrict(ctx, &h.restricted, hostedBuilds, func(name string) bool { return h.hosted.CanRead(r, name) }); err != nil {
		fail(err)
		return
	}
	serveRepodata(w, r, h.log, s, zst, extra)
}

// view returns the index of subdir for the files stored now. Builds are
// serialized: concurrent requests after a publish wait for one.
func (h *HostedHandler) view(ctx context.Context, req audit.Request, subdir string) (*served, error) {
	if inquiry.Active(ctx) {
		return nil, errInquiry
	}
	select {
	case h.lock <- struct{}{}:
		defer func() { <-h.lock }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// The next request needs what this one has begun.
	waiting := ctx
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), live.LoadTimeout)
	defer cancel()
	snap, err := h.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	d := snap.dirs[subdir]
	if d == nil {
		delete(h.views, subdir)
		return h.nothing(subdir)
	}
	next := &hostedView{id: d.id, rules: h.judge.rules(), period: h.judge.period()}
	if v := h.views[subdir]; v != nil && v.id == next.id && v.rules == next.rules && v.period == next.period {
		return v.served, nil
	}
	if err := building(waiting, hostedBuilds, func() (err error) {
		next.served, err = h.build(ctx, req, subdir, d)
		return err
	}); err != nil {
		return nil, err
	}
	h.views[subdir] = next
	return next.served, nil
}

// maxEmpty is how many empty indexes are kept: a client asks for the
// platforms it has, but any name of the right form is answered.
const maxEmpty = 32

// nothing returns the index of a subdir nothing is stored for, which is
// always the same.
func (h *HostedHandler) nothing(subdir string) (*served, error) {
	if s := h.empty[subdir]; s != nil {
		return s, nil
	}
	s, err := newServed(subdir, func(*repodataWriter) error { return nil })
	if err != nil {
		return nil, err
	}
	if len(h.empty) >= maxEmpty {
		clear(h.empty)
	}
	h.empty[subdir] = s
	return s, nil
}

// build writes the repodata of d and, when policy refuses some of it, what
// is left.
func (h *HostedHandler) build(ctx context.Context, req audit.Request, subdir string, d *hostedDir) (*served, error) {
	all, err := newServed(subdir, func(w *repodataWriter) error {
		for _, rec := range d.records {
			if err := w.record(rec.ref.ext, rec.ref.file(), rec.raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	reading := func(fn func(r *zstdBody) error) error {
		r, err := all.open()
		if err != nil {
			return err
		}
		defer r.Close()
		return fn(&zstdBody{r})
	}
	var cat *catalog
	if err := reading(func(r *zstdBody) (err error) {
		cat, err = buildCatalog(r)
		return err
	}); err != nil {
		return nil, err
	}
	if cat.dropped > 0 {
		h.log.ErrorContext(ctx, "conda: stored packages without a usable record", "repo", h.repo, "subdir", subdir, "count", cat.dropped, "examples", cat.examples)
	}
	v, err := h.judge.evaluate(ctx, req, cat, nil, func(files []entry) policy.VersionInfo {
		info := versionInfo(files, subdir)
		// This repository knows when it was published.
		info.Published, info.CountFromFirstSeen = d.created[files[0].build], false
		return info
	})
	if err != nil {
		return nil, err
	}
	out := all
	for i := range cat.ordinals {
		if !v.keep.has(i) {
			err = reading(func(r *zstdBody) (err error) {
				out, err = newServed(subdir, func(w *repodataWriter) error { return filterRepodata(r, w, v.keep) })
				return err
			})
			break
		}
	}
	if err != nil {
		return nil, err
	}
	out.names, out.withheld, out.would = v.names, v.withheld, v.would
	return out, nil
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
	stored, err := h.packages(ctx)
	if err != nil {
		return nil, err
	}
	next := &snapshot{revision: revision, listed: now, packages: make(map[string]builtPackage, len(stored)), dirs: map[string]*hostedDir{}}
	for name, files := range stored {
		var key strings.Builder
		for _, f := range files {
			fmt.Fprintf(&key, "%s\x00%s\x00%d\x00", f.Path, f.Digest, f.CreatedAt.UnixNano())
		}
		built := builtPackage{key: key.String()}
		if h.snap != nil && h.snap.packages[name].key == built.key {
			built = h.snap.packages[name]
		} else if built.records, err = h.records(ctx, name, files); err != nil {
			return nil, err
		}
		next.packages[name] = built
		for _, rec := range built.records {
			d := next.dirs[rec.ref.subdir]
			if d == nil {
				d = &hostedDir{created: map[build]time.Time{}}
				next.dirs[rec.ref.subdir] = d
			}
			d.records = append(d.records, rec)
			d.created[rec.ref.build] = rec.created
		}
	}
	for _, d := range next.dirs {
		slices.SortFunc(d.records, func(a, b hostedRecord) int {
			// The .tar.bz2 files are a member of their own, the first.
			return cmp.Or(-cmp.Compare(a.ref.ext, b.ref.ext), cmp.Compare(a.ref.file(), b.ref.file()))
		})
		id := sha256.New()
		for _, rec := range d.records {
			fmt.Fprintf(id, "%s\x00%d\x00%s\n", rec.ref.file(), rec.created.UnixNano(), rec.raw)
		}
		d.id = hex.EncodeToString(id.Sum(nil))
	}
	h.snap = next
	return next, nil
}

// packages returns the stored files by package.
func (h *HostedHandler) packages(ctx context.Context) (map[string][]meta.HostedFile, error) {
	out := map[string][]meta.HostedFile{}
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, After: after, Limit: filesPage})
		if err != nil {
			return nil, fmt.Errorf("conda: listing packages: %w", err)
		}
		for _, f := range page {
			if HostedFilePath(f.Name, f.Version, f.Path) {
				out[f.Name] = append(out[f.Name], f)
			}
		}
		if len(page) < filesPage {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// records builds the repodata records of files, the stored files of
// package name.
func (h *HostedHandler) records(ctx context.Context, name string, files []meta.HostedFile) ([]hostedRecord, error) {
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
	if err != nil {
		return nil, fmt.Errorf("conda: versions of %s: %w", name, err)
	}
	byVersion := make(map[string]meta.HostedVersion, len(versions))
	for _, v := range versions {
		byVersion[v.Version] = v
	}
	var out []hostedRecord
	for _, f := range files {
		v, ok := byVersion[f.Version]
		if !ok {
			continue // deleted since; the next request sees it
		}
		ref, _ := parsePackagePath(f.Path)
		raw, err := storedRecord(v.Metadata, f.Digest, f.Size)
		if err != nil {
			h.log.ErrorContext(ctx, "conda: stored metadata is not a package's", "repo", h.repo, "coords", ref.coordinates().String(), "err", err)
			continue
		}
		out = append(out, hostedRecord{ref: ref, raw: raw, created: v.CreatedAt})
	}
	return out, nil
}

// servePackage answers a stored package.
func (h *HostedHandler) servePackage(w http.ResponseWriter, r *http.Request, p packageRef) {
	ctx := r.Context()
	co := p.coordinates()
	if err := h.hosted.Authorize(r, auth.ActionRead, p.name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, p.name, co.Version)
	var f meta.HostedFile
	if err == nil {
		f, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, p.path())
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.path())
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	info := policy.VersionInfo{Coordinates: co, Published: v.CreatedAt, Licences: StoredLicences(v.Metadata), ArtifactDigest: f.Digest.String(), ArtifactName: p.file()}
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(p, res) })
	if !ok {
		return
	}
	format.Sandbox(w.Header())
	h.hosted.ServeJudged(w, r, f, co, res)
}
