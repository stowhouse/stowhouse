package conan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// page is how many files or names one query lists.
	page = 1000
	// maxInfoBytes bounds a conaninfo.txt, and maxListed what a list of
	// binaries holds of them.
	maxInfoBytes = 1 << 20
	maxListed    = 64 << 20

	// pendingDir is where the files of an upload are noted until its
	// manifest comes, for pendingFor at most: after that their content is
	// no longer safe from garbage collection. pendingBytes bounds the
	// notes, each of some 400 bytes.
	pendingDir   = "conan-upload/"
	pendingFor   = 24 * time.Hour
	pendingBytes = 16 << 20
)

// HostedHandler serves the recipes and binaries of one hosted repository.
// It is safe for concurrent use.
//
// A client uploads a recipe revision, or a revision of a binary, file by
// file, conanmanifest.txt last but for metadata/. Until that comes nothing
// is there for anybody; then the files are checked against it, and it
// against the revision, and all are published at once. A revision does not
// change after that, whatever hosted.deployment says: a file uploaded again
// is accepted when it is of the revision, and what is stored stays.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	now    func() time.Time
}

// NewHosted returns the handler for repo, a hosted conan repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatConan {
		return nil, formatError(repo)
	}
	hr, err := hosted.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	if deps.HostedIndexes == nil {
		return nil, errors.New("conan: a hosted repository needs HostedIndexes")
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger, now: time.Now}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	t := parsePath(p)
	if !ok || t.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if serveUser(w, r, t) {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPut:
		if !t.storable() {
			methodNotAllowed(w, "GET, HEAD", "a file is uploaded below files/ of a revision: use conan upload")
			return
		}
		if err := h.put(r, t); err != nil {
			h.hosted.FailUpload(w, r, t.coords(), err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	case http.MethodDelete:
		if err := h.delete(r, t); err != nil {
			h.hosted.Fail(w, r, t.coords(), err)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	default:
		methodNotAllowed(w, "GET, HEAD, PUT, DELETE", "method not allowed")
		return
	}
	var err error
	switch t.kind {
	case kindSearch:
		err = h.serveSearch(w, r)
	case kindLatest, kindRevisions, kindSearchInfos, kindFiles, kindFile:
		if err = h.hosted.Authorize(r, auth.ActionRead, t.packageName()); err == nil {
			err = h.serveRead(w, r, t)
		}
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
	}
	if err != nil {
		h.hosted.Fail(w, r, t.coords(), err)
	}
}

func (h *HostedHandler) serveRead(w http.ResponseWriter, r *http.Request, t target) error {
	switch {
	case format.GroupProbe(r, h.repo):
		return h.probe(w, r, t)
	case t.kind == kindFile:
		return h.serveFile(w, r, t)
	case t.kind == kindFiles:
		return h.serveFiles(w, r, t)
	case t.kind == kindSearchInfos:
		return h.serveInfos(w, r, t)
	case t.pkg != "":
		return h.serveBinaries(w, r, t)
	}
	revs, err := h.recipes(w, r, t)
	if err != nil || revs == nil {
		return err
	}
	if t.kind == kindLatest {
		writeJSON(w, r, revs[0].json())
	} else {
		writeRevisions(w, r, revs)
	}
	return nil
}

// probe answers a group that asks whether the repository has the name, in
// any version.
func (h *HostedHandler) probe(w http.ResponseWriter, r *http.Request, t target) error {
	files, err := h.deps.Hosted.ListHostedFiles(r.Context(), meta.HostedFileFilter{Repo: h.repo, Name: t.packageName(), Limit: 1})
	if err != nil {
		return err
	}
	if len(files) == 0 {
		h.hosted.PackageNotFound(w, r, t.coords(), t.packageName())
		return nil
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

func hostedInfo(name string, v meta.HostedVersion) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: v.Version}, Published: v.CreatedAt, Licences: StoredLicences(v.Metadata)}
}

// recipes returns the revisions of t's recipe that policy allows, newest
// first. It is nil when the request is answered: there is none, or all are
// refused.
func (h *HostedHandler) recipes(w http.ResponseWriter, r *http.Request, t target) ([]revision, error) {
	name := t.packageName()
	all, err := h.deps.Hosted.ListHostedVersions(r.Context(), h.repo, name)
	if err != nil {
		return nil, err
	}
	var infos []policy.VersionInfo
	var revs []revision
	for _, v := range all {
		if rec, rrev, ok := recipeOf(name, v.Version); ok && rec == t.recipe && rrev != "" {
			infos = append(infos, hostedInfo(name, v))
			revs = append(revs, revision{id: rrev, time: v.CreatedAt})
		}
	}
	if len(revs) == 0 {
		h.hosted.PackageNotFound(w, r, t.coords(), name)
		return nil, nil
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return nil, err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	newestFirst(revs)
	left := slices.DeleteFunc(slices.Clone(revs), func(rev revision) bool { _, no := refused[t.recipe.coords(rev.id).Version]; return no })
	if t.kind == kindLatest && inquiry.Active(r.Context()) {
		// What an install does next: it asks for the files of this one.
		next := revs[0]
		if len(left) > 0 {
			next = left[0]
		}
		i := slices.IndexFunc(infos, func(in policy.VersionInfo) bool { return in.Coordinates == t.recipe.coords(next.id) })
		c := infos[i].Coordinates
		if _, ok := h.hosted.Judge(w, r, infos[i], func(res policy.Result) string { return refusedMessage(c, res) }); !ok {
			return nil, nil
		}
		return []revision{next}, nil
	}
	if len(left) == 0 {
		c := t.recipe.coords(revs[0].id)
		writeError(w, http.StatusForbidden, refusedMessage(c, refused[c.Version]))
		return nil, nil
	}
	return left, nil
}

// revisionFiles are the stored files of a recipe revision, by path.
func (h *HostedHandler) revisionFiles(ctx context.Context, t target) (map[string]meta.HostedFile, error) {
	out := map[string]meta.HostedFile{}
	c := t.coords()
	filter := meta.HostedFileFilter{Repo: h.repo, Name: c.Name, Version: c.Version, Limit: page}
	for {
		files, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			out[f.Path] = f
		}
		if len(files) < page {
			return out, nil
		}
		filter.After = files[len(files)-1].Path
	}
}

// binaries returns the revisions of the binaries in files, those of one
// recipe revision, newest first, by package id. A binary without its
// manifest is being deleted.
func binaries(files map[string]meta.HostedFile) map[string][]revision {
	out := map[string][]revision{}
	for _, f := range files {
		if t := parsePath(f.Path); t.pkg != "" && t.file == manifestFile {
			out[t.pkg] = append(out[t.pkg], revision{id: t.prev, time: f.CreatedAt})
		}
	}
	for _, revs := range out {
		newestFirst(revs)
	}
	return out
}

// old returns those of a binary's revisions that are old enough.
func (h *HostedHandler) old(ctx context.Context, t target, revs []revision) ([]revision, error) {
	var out []revision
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

// allow judges the recipe revision t names, for a document about it, and
// reports whether the request may go on.
func (h *HostedHandler) allow(w http.ResponseWriter, r *http.Request, t target) (bool, error) {
	c := t.coords()
	v, err := h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, c.Name, c.Version)
	if errors.Is(err, meta.ErrNotFound) {
		h.hosted.PackageNotFound(w, r, c, c.Name)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	refused, would, err := h.hosted.JudgeDocument(r, hostedInfo(c.Name, v))
	if err != nil {
		return false, err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	if res, no := refused[c.Version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(c, res))
		return false, nil
	}
	return true, nil
}

// serveBinaries answers the revisions of one binary, or the newest.
func (h *HostedHandler) serveBinaries(w http.ResponseWriter, r *http.Request, t target) error {
	if ok, err := h.allow(w, r, t); err != nil || !ok {
		return err
	}
	files, err := h.revisionFiles(r.Context(), t)
	if err != nil {
		return err
	}
	revs, err := h.old(r.Context(), t, binaries(files)[t.pkg])
	if err != nil {
		return err
	}
	switch {
	case len(revs) == 0:
		h.notFound(w, t)
	case t.kind == kindLatest:
		writeJSON(w, r, revs[0].json())
	default:
		writeRevisions(w, r, revs)
	}
	return nil
}

func (h *HostedHandler) notFound(w http.ResponseWriter, t target) {
	what := t.String()
	if t.file != "" {
		what += " " + t.file
	}
	h.hosted.WriteError(w, http.StatusNotFound, "not found: "+what)
}

// serveInfos answers the binaries of a recipe revision, the newest if t
// names none, with the conaninfo.txt of each.
func (h *HostedHandler) serveInfos(w http.ResponseWriter, r *http.Request, t target) error {
	ctx := r.Context()
	if t.rrev == "" {
		revs, err := h.recipes(w, r, t)
		if err != nil || revs == nil {
			return err
		}
		t.rrev = revs[0].id
	} else if ok, err := h.allow(w, r, t); err != nil || !ok {
		return err
	}
	files, err := h.revisionFiles(ctx, t)
	if err != nil {
		return err
	}
	type info struct {
		Content *string `json:"content,omitempty"`
	}
	out := map[string]info{}
	left := int64(maxListed)
	all := binaries(files)
	for _, pkg := range slices.Sorted(maps.Keys(all)) {
		b := t
		b.pkg = pkg
		revs, err := h.old(ctx, b, all[pkg])
		if err != nil {
			return err
		}
		if len(revs) == 0 {
			continue
		}
		x := info{}
		b.prev = revs[0].id
		if f, ok := files[b.withFile(infoFile).path()]; ok && !listOnly(r) {
			if left -= f.Size; left < 0 {
				return &hosted.Error{Status: http.StatusInsufficientStorage, Result: hosted.ResultError,
					Msg: fmt.Sprintf("the binaries of %s have more than %d bytes of %s", t, maxListed, infoFile)}
			}
			text, err := readSmall(ctx, h.deps.Blobs, f, maxInfoBytes)
			if err != nil {
				return err
			}
			s := strings.ToValidUTF8(string(text), "?")
			x.Content = &s
		}
		out[pkg] = x
	}
	writeJSON(w, r, out)
	return nil
}

// serveFiles answers which files a recipe revision, or a binary's, has.
func (h *HostedHandler) serveFiles(w http.ResponseWriter, r *http.Request, t target) error {
	files, err := h.revisionFiles(r.Context(), t)
	if err != nil {
		return err
	}
	mf, ok := files[t.withFile(manifestFile).path()]
	if !ok {
		h.missing(w, r, t)
		return nil
	}
	if _, ok, err := h.judge(w, r, t, mf); err != nil || !ok {
		return err
	}
	var names []string
	for p := range files {
		if name, ok := strings.CutPrefix(p, t.filesDir()); ok {
			names = append(names, name)
		}
	}
	writeFiles(w, r, names)
	return nil
}

func (h *HostedHandler) missing(w http.ResponseWriter, r *http.Request, t target) {
	if t.pkg == "" && t.kind == kindFiles {
		h.hosted.PackageNotFound(w, r, t.coords(), t.packageName())
		return
	}
	h.notFound(w, t)
}

// judge judges a download of t, a file or the list of them, by the recipe
// revision it is of and, for a binary, by when that was uploaded: with the
// manifest mf. It reports whether the request may go on.
func (h *HostedHandler) judge(w http.ResponseWriter, r *http.Request, t target, mf meta.HostedFile) (policy.Result, bool, error) {
	ctx, c := r.Context(), t.coords()
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, c.Name, c.Version)
	if errors.Is(err, meta.ErrNotFound) {
		h.missing(w, r, t)
		return policy.Result{}, false, nil
	}
	if err != nil {
		return policy.Result{}, false, err
	}
	res, ok := h.hosted.Judge(w, r, hostedInfo(c.Name, v), func(res policy.Result) string { return refusedMessage(c, res) })
	if !ok || t.pkg == "" {
		return res, ok, nil
	}
	up, err := h.deps.Policy.EvaluateUpload(ctx, c, t.unit()+t.file, mf.CreatedAt)
	if err != nil {
		return res, false, err
	}
	if up.Refused() {
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), up); err != nil {
			h.log.ErrorContext(ctx, "conan: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		writeError(w, http.StatusForbidden, "the binary "+t.pkg+" of "+refusedMessage(c, up))
		return res, false, nil
	}
	return res, true, nil
}

// serveFile answers a stored file.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, t target) error {
	ctx := r.Context()
	file, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, t.path())
	mf := file
	if err == nil && t.pkg != "" && t.file != manifestFile {
		mf, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, t.withFile(manifestFile).path())
	}
	if errors.Is(err, meta.ErrNotFound) {
		h.missing(w, r, t)
		return nil
	}
	if err != nil {
		return err
	}
	res, ok, err := h.judge(w, r, t, mf)
	if err != nil || !ok {
		return err
	}
	format.Sandbox(w.Header())
	w.Header().Set("Cache-Control", "no-cache")
	h.hosted.ServeJudged(w, r, file, t.coords(), res)
	return nil
}

// serveSearch answers the recipes that match, with a revision that policy
// allows, of what the client may read.
func (h *HostedHandler) serveSearch(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		return err
	}
	q, err := parseQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil
	}
	var out []recipe
	filter := meta.HostedNameFilter{Repo: h.repo, Limit: page}
	for {
		names, err := h.deps.Hosted.ListHostedNames(ctx, filter)
		if err != nil {
			return err
		}
		for _, n := range names {
			if !q.mayMatch(n) || !h.hosted.CanRead(r, n) {
				continue
			}
			found, err := h.matching(r, q, n)
			if err != nil {
				return err
			}
			out = append(out, found...)
		}
		if len(names) < page {
			break
		}
		filter.After = names[len(names)-1]
	}
	writeSearch(w, r, out)
	return nil
}

// mayMatch reports whether a version of the package can match.
func (q query) mayMatch(packageName string) bool {
	name := packageName[strings.LastIndexByte(packageName, '/')+1:]
	if q.name != "" {
		return strings.EqualFold(q.name, name)
	}
	fixed := q.pattern
	if i := strings.IndexAny(fixed, "*?["); i >= 0 {
		fixed = fixed[:i]
	}
	n := min(len(fixed), len(name))
	return strings.EqualFold(fixed[:n], name[:n])
}

// matching returns the versions of the package that match q.
func (h *HostedHandler) matching(r *http.Request, q query, name string) ([]recipe, error) {
	all, err := h.deps.Hosted.ListHostedVersions(r.Context(), h.repo, name)
	if err != nil {
		return nil, err
	}
	var infos []policy.VersionInfo
	var recipes []recipe
	for _, v := range all {
		if rec, rrev, ok := recipeOf(name, v.Version); ok && rrev != "" && q.matches(rec) {
			infos = append(infos, hostedInfo(name, v))
			recipes = append(recipes, rec)
		}
	}
	if len(infos) == 0 || !h.deps.Policy.JudgesMetadata() {
		return recipes, nil
	}
	refused, _, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return nil, err
	}
	var out []recipe
	for i, rec := range recipes {
		if _, no := refused[infos[i].Coordinates.Version]; !no {
			out = append(out, rec)
		}
	}
	return out, nil
}

func conflict(msg string, args ...any) error {
	return &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict, Msg: fmt.Sprintf(msg, args...)}
}

func absent(msg string, args ...any) error {
	return &hosted.Error{Status: http.StatusNotFound, Result: hosted.ResultInvalid, Msg: fmt.Sprintf(msg, args...)}
}

// put takes an uploaded file.
func (h *HostedHandler) put(r *http.Request, t target) error {
	ctx := r.Context()
	if err := cmp.Or(h.hosted.Authorize(r, auth.ActionWrite, t.packageName()), h.hosted.CheckWrite()); err != nil {
		return err
	}
	if r.Header.Get("X-Checksum-Deploy") != "" {
		return absent("a file is not uploaded by its checksum alone")
	}
	if ref := t.recipe.String(); ref != strings.ToLower(ref) || !validVersion(t.version) {
		return hosted.Invalid("%s is not a reference Conan 2 takes: it is lowercase, with letters, digits, '_', '.', '+' and '-'", ref)
	}
	if err := h.hosted.CheckSize(r); err != nil {
		return err
	}
	if t.pkg != "" {
		// A binary is of a recipe that is here.
		if _, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, t.recipeOnly().withFile(manifestFile).path()); errors.Is(err, meta.ErrNotFound) {
			return absent("upload the recipe %s before its binaries", t.recipeOnly())
		} else if err != nil {
			return err
		}
	}
	manifest, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, t.withFile(manifestFile).path())
	complete := err == nil
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return err
	}
	inMetadata := strings.HasPrefix(t.file, metadataDir)
	if !complete && inMetadata {
		return conflict("%s has no files yet: %s is uploaded after them", t, t.file)
	}
	if !complete || inMetadata {
		if err := h.hosted.CheckQuota(ctx, cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
	}
	up, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{})
	if err != nil {
		return err
	}
	file := up.File(t.path(), contentType(t.file))
	switch {
	case inMetadata:
		return h.addMetadata(r, t, file)
	case complete:
		return h.again(ctx, t, manifest, file)
	case t.file == manifestFile:
		return h.finish(r, t, file)
	}
	return h.note(ctx, file)
}

// again answers a file uploaded to a revision that is complete: it is
// accepted when it is of the revision, and not stored. The client's
// archives of the same files differ in their bytes.
func (h *HostedHandler) again(ctx context.Context, t target, manifest, file meta.HostedFile) error {
	old, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, t.path())
	switch {
	case err == nil && old.Digest == file.Digest:
		return nil
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return err
	}
	m, err := readManifest(ctx, h.deps.Blobs, manifest)
	if err != nil {
		return err
	}
	if t.file == manifestFile {
		var got map[string]string
		if got, err = readManifest(ctx, h.deps.Blobs, file); err == nil && !maps.Equal(got, m) {
			err = mismatch("%s lists other files", manifestFile)
		}
	} else {
		err = m.checkFile(t.file, stored(ctx, h.deps.Blobs, file), file.Size)
	}
	if errors.Is(err, errContent) {
		return conflict("%s is stored with other content, and a revision does not change: %v", t, err)
	}
	return err
}

// addMetadata stores a file of metadata/, which a revision may get later.
func (h *HostedHandler) addMetadata(r *http.Request, t target, file meta.HostedFile) error {
	ctx, c := r.Context(), t.coords()
	old, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, file.Path)
	switch {
	case err == nil && old.Digest == file.Digest:
		return nil
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return err
	}
	_, err = h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name: c.Name, Version: &meta.HostedVersion{Version: c.Version}, AddToVersion: true, Files: []meta.HostedFile{file},
	})
	if err != nil {
		return err
	}
	return h.stillThere(ctx, t)
}

// stillThere undoes what was added to a recipe revision that was deleted
// meanwhile: adding makes the version anew.
func (h *HostedHandler) stillThere(ctx context.Context, t target) error {
	_, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, t.recipeOnly().withFile(manifestFile).path())
	if !errors.Is(err, meta.ErrNotFound) {
		return err
	}
	c := t.coords()
	if _, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, c.Name, c.Version); err != nil && !errors.Is(err, meta.ErrNotFound) {
		return err
	}
	return absent("the recipe %s was deleted", t.recipeOnly())
}

// pending is a file that was uploaded, of a revision whose manifest has
// not come. Which requests of one upload reach which replica is open, so
// it is kept in the store.
type pending struct {
	Digest      blob.Digest `json:"digest"`
	Size        int64       `json:"size"`
	SHA1        []byte      `json:"sha1"`
	SHA512      []byte      `json:"sha512"`
	Pin         blob.PinID  `json:"pin"`
	ContentType string      `json:"content_type"`
}

func (h *HostedHandler) note(ctx context.Context, f meta.HostedFile) error {
	body, err := json.Marshal(pending{f.Digest, f.Size, f.SHA1, f.SHA512, f.Pin, f.ContentType})
	if err != nil {
		return err
	}
	now := h.now()
	if err := h.deps.HostedIndexes.PutHostedIndex(ctx, meta.HostedIndex{Repo: h.repo, Path: pendingDir + f.Path, Body: body, CurrentAt: now}); err != nil {
		return fmt.Errorf("conan: noting an upload: %w", err)
	}
	// What was never finished goes with the next upload.
	return h.prune(ctx, pendingDir, []string{pendingDir + f.Path}, now.Add(-pendingFor), pendingBytes)
}

func (h *HostedHandler) prune(ctx context.Context, prefix string, keep []string, expired time.Time, bytes int64) error {
	_, err := h.deps.HostedIndexes.TouchHostedIndexes(ctx, meta.HostedIndexTouch{
		Repo: h.repo, Prefix: prefix, Paths: keep, At: h.now(), Expired: expired, KeepBytes: bytes,
	})
	if err != nil {
		return fmt.Errorf("conan: pruning uploads: %w", err)
	}
	return nil
}

// noted returns the files uploaded of the revision t is in, by name. Of an
// archive that came in several compressions it is the last one.
func (h *HostedHandler) noted(ctx context.Context, t target) (map[string]meta.HostedFile, error) {
	groups := [][]string{{recipeFile}, archiveNames(exportArchive), archiveNames(sourceArchive)}
	if t.pkg != "" {
		groups = [][]string{{infoFile}, archiveNames(binaryArchive)}
	}
	out := map[string]meta.HostedFile{}
	for _, names := range groups {
		var last time.Time
		var name string
		var file meta.HostedFile
		for _, n := range names {
			path := t.withFile(n).path()
			x, err := h.deps.HostedIndexes.GetHostedIndex(ctx, h.repo, pendingDir+path)
			if errors.Is(err, meta.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("conan: reading an upload: %w", err)
			}
			if h.now().Sub(x.CurrentAt) > pendingFor || !x.CurrentAt.After(last) {
				continue
			}
			var p pending
			if err := json.Unmarshal(x.Body, &p); err != nil {
				return nil, fmt.Errorf("conan: reading an upload: %w", err)
			}
			last, name = x.CurrentAt, n
			file = meta.HostedFile{Path: path, Digest: p.Digest, Size: p.Size, SHA1: p.SHA1, SHA512: p.SHA512, Pin: p.Pin, ContentType: p.ContentType}
		}
		if name != "" {
			out[name] = file
		}
	}
	return out, nil
}

func archiveNames(archive string) []string {
	var out []string
	for _, s := range archiveSuffixes {
		out = append(out, archive+s)
	}
	return out
}

// finish publishes a revision whose manifest has come.
func (h *HostedHandler) finish(r *http.Request, t target, manifest meta.HostedFile) error {
	ctx, c := r.Context(), t.coords()
	files, err := h.noted(ctx, t)
	if err != nil {
		return err
	}
	files[manifestFile] = manifest
	md, err := checkUnit(ctx, h.deps.Blobs, t, files)
	if errors.Is(err, errContent) {
		return hosted.Invalid("%v", err)
	}
	if err != nil {
		return err
	}
	info := policy.VersionInfo{Coordinates: c}
	p := meta.HostedPublish{Name: c.Name, Version: &meta.HostedVersion{Version: c.Version, Metadata: md}, Claim: true}
	if t.pkg == "" {
		info.ArtifactName, info.ArtifactDigest, info.Licences = recipeFile, files[recipeFile].Digest.String(), StoredLicences(md)
	} else {
		p.AddToVersion = true
		archive := archivesIn(files, binaryArchive)[0]
		info.ArtifactName, info.ArtifactDigest = archive, files[archive].Digest.String()
		v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, c.Name, c.Version)
		if errors.Is(err, meta.ErrNotFound) {
			return absent("the recipe %s was deleted", t.recipeOnly())
		}
		if err != nil {
			return err
		}
		info.Licences = StoredLicences(v.Metadata)
	}
	check, err := h.hosted.CheckPublish(ctx, info)
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		p.Files = append(p.Files, files[name])
	}
	if t.pkg != "" {
		// What a deletion that did not end left of the same revision.
		if err := h.deleteFiles(r, t, t.filesDir()); err != nil && !isAbsent(err) {
			return err
		}
	}
	if _, err = h.hosted.Publish(ctx, r, c, p, check); err != nil {
		var exists *meta.ExistsError
		if errors.As(err, &exists) {
			// Somebody else uploaded the same revision at the same time.
			if stored, gerr := h.deps.Hosted.GetHostedFile(ctx, h.repo, manifest.Path); gerr == nil {
				return h.again(ctx, t, stored, manifest)
			}
		}
		return err
	}
	if t.pkg != "" {
		if err := h.stillThere(ctx, t); err != nil {
			return err
		}
	} else {
		d := readMetadata(md)
		h.hosted.Index(ctx, format.Description{Name: c.Name, Version: t.version, Description: d.Description, Keywords: d.Topics})
	}
	if err := h.prune(ctx, pendingDir+t.filesDir(), nil, h.now(), -1); err != nil {
		h.log.WarnContext(ctx, "conan: upload notes left", "repo", h.repo, "coords", c.String(), "err", err)
	}
	return nil
}

func isAbsent(err error) bool {
	var he *hosted.Error
	return errors.As(err, &he) && he.Status == http.StatusNotFound
}

// delete removes a recipe revision with its binaries, or binaries.
func (h *HostedHandler) delete(r *http.Request, t target) error {
	ctx, c := r.Context(), t.coords()
	prefix := t.revisionDir() + "/packages/"
	switch {
	case t.kind == kindRevision && t.pkg != "":
		prefix += t.pkg + "/revisions/" + t.prev + "/"
	case t.kind == kindPackage:
		prefix += t.pkg + "/"
	case t.kind == kindRevision, t.kind == kindPackages:
	default:
		return &hosted.Error{Status: http.StatusMethodNotAllowed, Result: hosted.ResultInvalid,
			Msg: "a revision of a recipe or of a binary is deleted, not a file of it: use conan remove"}
	}
	if err := cmp.Or(h.hosted.Authorize(r, auth.ActionDelete, c.Name), h.hosted.CheckWrite()); err != nil {
		return err
	}
	if t.kind != kindRevision || t.pkg != "" {
		return h.deleteFiles(r, t, prefix)
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, c.Name, c.Version)
	if errors.Is(err, meta.ErrNotFound) {
		return absent("not found: %s", t)
	}
	if err != nil {
		return err
	}
	h.hosted.Deleted(ctx, r, c, files)
	return nil
}

// deleteFiles removes the files of binaries, those below prefix. The
// manifests go first: a binary without one is no longer there.
func (h *HostedHandler) deleteFiles(r *http.Request, t target, prefix string) error {
	ctx := r.Context()
	files, err := h.revisionFiles(ctx, t)
	if err != nil {
		return err
	}
	var paths []string
	for p := range files {
		if strings.HasPrefix(p, prefix) {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return absent("not found: %s", t)
	}
	rank := func(p string) int {
		if strings.HasSuffix(p, "/files/"+manifestFile) {
			return 0
		}
		return 1
	}
	slices.SortFunc(paths, func(a, b string) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a, b)) })
	var gone []meta.HostedFile
	var failed error
	for _, p := range paths {
		f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, p)
		if errors.Is(err, meta.ErrNotFound) {
			continue
		}
		if err != nil {
			failed = err
			break
		}
		gone = append(gone, f)
	}
	if len(gone) > 0 {
		h.hosted.Deleted(ctx, r, t.coords(), gone)
	}
	return failed
}
