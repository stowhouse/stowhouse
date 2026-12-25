package ansible

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Bounds of the publish form. Variables so that tests can shrink them.
var (
	// maxFieldBytes bounds one field of the form other than the file.
	maxFieldBytes int64 = 4 << 10
	// maxFormParts bounds the parts of one form.
	maxFormParts = 16
)

// Fields of the publish form.
const (
	fieldSHA256 = "sha256"
	fieldFile   = "file"
)

// HostedHandler serves the collections of one hosted repository. It is
// safe for concurrent use. Beside what every ansible repository answers:
//
//   - POST api/v3/artifacts/collections/ publishes the tarball of a
//     multipart form, as ansible-galaxy collection publish sends it: the
//     field "sha256" and the file in the part "file", whose file name is
//     <namespace>-<name>-<version>.tar.gz. It is answered 202 with the URL
//     of an import task.
//   - GET api/v3/imports/collections/<namespace>-<name>-<version>/ is that
//     task, completed: the import is done when the publish is answered.
//   - PUT download/<namespace>-<name>-<version>.tar.gz stores a tarball
//     without the form.
//   - DELETE api/v3/collections/<namespace>/<name>/versions/<version>/
//     removes a version.
//
// A tarball is published as what its MANIFEST.json says it is, which must
// be what its file name says.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// NewHosted returns the handler for repo, a hosted ansible repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatAnsible {
		return nil, formatError(repo)
	}
	hr, err := hosted.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

func (h *HostedHandler) url(r *http.Request) string {
	return strings.TrimSuffix(format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), "/")
}

func (h *HostedHandler) setCaching(hdr http.Header) {
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
}

const uploadMessage = "a collection is published with ansible-galaxy collection publish (a POST of api/v3/artifacts/collections/), or stored with a PUT of download/<namespace>-<name>-<version>.tar.gz"

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	f := parsePath(p)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if f.kind != kindPublish {
			writeError(w, http.StatusBadRequest, uploadMessage)
			return
		}
		h.post(w, r)
		return
	case http.MethodPut:
		if f.kind != kindDownload {
			writeError(w, http.StatusBadRequest, uploadMessage)
			return
		}
		h.put(w, r, f)
		return
	case http.MethodDelete:
		if f.kind != kindVersion {
			writeError(w, http.StatusBadRequest, "a version is deleted at api/v3/collections/<namespace>/<name>/versions/<version>/")
			return
		}
		h.delete(w, r, f)
		return
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var err error
	switch f.kind {
	case kindRoot, kindAPIRoot:
		if err = h.hosted.Authorize(r, auth.ActionRead, ""); err == nil {
			writeRoot(w, r, f.kind, h.setCaching)
		}
	case kindCollection:
		err = h.serveCollection(w, r, f)
	case kindVersions:
		err = h.serveVersions(w, r, f)
	case kindVersion:
		err = h.serveVersion(w, r, f)
	case kindDownload:
		err = h.serveFile(w, r, f)
	case kindImport:
		err = h.serveImport(w, r, f)
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if err != nil {
		h.hosted.Fail(w, r, f.coords(), err)
	}
}

// beginUpload is what an upload of f checks before its content is read.
func (h *HostedHandler) beginUpload(r *http.Request, f ref) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, f.fullName()); err != nil {
		return err
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
		if err := h.hosted.CheckAbsent(r.Context(), downloadPath(f.namespace, f.name, f.version)); err != nil {
			return err
		}
	}
	return h.hosted.CheckSize(r)
}

// put answers a PUT of a tarball at its path.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, f ref) {
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	if err := h.beginUpload(r, f); err != nil {
		fail(err)
		return
	}
	st, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, f, st)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+downloadPath(f.namespace, f.name, f.version))
	}
	b, _ := json.Marshal(map[string]string{"path": downloadPath(f.namespace, f.name, f.version), "name": f.fullName(), "version": f.version, "sha256": st.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// formError maps an error of reading the form to the Error to answer.
func formError(err error) error {
	var he *hosted.Error
	var mbe *http.MaxBytesError
	var de *auth.DeniedError
	switch {
	case errors.As(err, &he):
		return he
	case errors.As(err, &de):
		return err
	case errors.As(err, &mbe):
		return &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge, Msg: "the upload is larger than this repository accepts"}
	}
	return hosted.Invalid("malformed multipart upload: %v", err)
}

// post answers the publish of ansible-galaxy.
func (h *HostedHandler) post(w http.ResponseWriter, r *http.Request) {
	var f ref
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		fail(hosted.Invalid("a publish is a multipart/form-data form with the fields %s and %s", fieldSHA256, fieldFile))
		return
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	var want hosted.Expect
	var st *hosted.Stored
	for n := 0; ; n++ {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			fail(formError(err))
			return
		}
		if n >= maxFormParts {
			fail(hosted.Invalid("the form has more than %d parts", maxFormParts))
			return
		}
		switch part.FormName() {
		case fieldSHA256:
			b, err := io.ReadAll(io.LimitReader(part, maxFieldBytes+1))
			if err != nil {
				fail(formError(err))
				return
			}
			d, err := blob.ParseHex(strings.ToLower(strings.TrimSpace(string(b))))
			if err != nil || int64(len(b)) > maxFieldBytes {
				fail(hosted.Invalid("the field %s is not a SHA-256 in hexadecimal", fieldSHA256))
				return
			}
			want.SHA256 = d
		case fieldFile:
			if st != nil {
				fail(hosted.Invalid("the form has two files"))
				return
			}
			// The file name says what is published before the content is
			// read, so that a principal that may not write it is refused
			// without storing anything; the MANIFEST.json must agree.
			ns, name, vers, ok := parseTarName(path.Base(strings.ReplaceAll(part.FileName(), `\`, "/")))
			if !ok {
				fail(hosted.Invalid("the file of a publish is named <namespace>-<name>-<version>.tar.gz, as ansible-galaxy collection build names it; this one is %.200q", part.FileName()))
				return
			}
			f = ref{kind: kindDownload, namespace: ns, name: name, version: vers}
			if err := h.beginUpload(r, f); err != nil {
				fail(err)
				return
			}
			s, err := h.hosted.Upload(r.Context(), part, want)
			if err != nil {
				fail(formError(err))
				return
			}
			st = &s
		default:
			if _, err := io.Copy(io.Discard, io.LimitReader(part, maxFieldBytes+1)); err != nil {
				fail(formError(err))
				return
			}
		}
	}
	if st == nil {
		fail(hosted.Invalid("the form has no file: the part %q", fieldFile))
		return
	}
	// The digest may follow the file.
	if err := st.Check(want); err != nil {
		fail(err)
		return
	}
	if _, err := h.publish(r, f, *st); err != nil {
		fail(err)
		return
	}
	b, _ := json.Marshal(map[string]string{"task": h.url(r) + "/" + importsDir + f.namespace + "-" + f.name + "-" + f.version + "/"})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write(append(b, '\n'))
}

// publish publishes the stored tarball st as f.
func (h *HostedHandler) publish(r *http.Request, f ref, st hosted.Stored) (replaced bool, err error) {
	ctx, co := r.Context(), f.coords()
	m, err := readStored(ctx, h.deps.Blobs, st.Digest)
	if err == nil {
		err = checkManifest(m, f.namespace, f.name, f.version)
	}
	if errors.Is(err, errArchive) {
		return false, hosted.Invalid("%v", err)
	}
	if err != nil {
		return false, err
	}
	md, err := m.stored()
	if err != nil {
		return false, err
	}
	file := tarName(f.namespace, f.name, f.version)
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: st.Digest.String(), ArtifactName: file, Licences: m.Metadata.licences(),
	})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    co.Name,
		Version: &meta.HostedVersion{Version: f.version, Metadata: md},
		Files:   []meta.HostedFile{st.File(downloadPath(f.namespace, f.name, f.version), TarContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, m.Metadata.describe(co.Name, f.version))
	return replaced, nil
}

// describe is what search indexes of the collection.
func (m Metadata) describe(name, vers string) format.Description {
	return format.Description{Name: name, Version: vers, Description: m.Description, Keywords: m.Tags}
}

// delete removes a version.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, co.Name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, co.Name, f.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+co.Name+" "+f.version)
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// readStoredMetadata reads what a hosted version keeps. One that cannot be
// read says nothing.
func readStoredMetadata(b []byte) stored {
	var s stored
	_ = json.Unmarshal(b, &s)
	s.Metadata.normalize()
	return s
}

func hostedInfo(v meta.HostedVersion) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coordsOf(v.Name, v.Version), Published: v.CreatedAt, Licences: StoredLicences(v.Metadata)}
}

// listed returns the versions of a collection that have a tarball, highest
// first.
func (h *HostedHandler) listed(ctx context.Context, f ref) ([]meta.HostedVersion, error) {
	all, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, f.fullName())
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(v meta.HostedVersion) bool { return !validVersion(v.Version) })
	slices.SortStableFunc(all, func(a, b meta.HostedVersion) int { return -compareVersions(a.Version, b.Version) })
	return all, nil
}

// allowed returns the versions of a collection policy allows, highest
// first. ok is false when it answered the request: the collection has
// none at all.
func (h *HostedHandler) allowed(w http.ResponseWriter, r *http.Request, f ref) (vs []meta.HostedVersion, ok bool, err error) {
	if err := h.hosted.Authorize(r, auth.ActionRead, f.fullName()); err != nil {
		return nil, false, err
	}
	all, err := h.listed(r.Context(), f)
	if err != nil {
		return nil, false, err
	}
	if len(all) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.fullName())
		return nil, false, nil
	}
	infos := make([]policy.VersionInfo, len(all))
	for i, v := range all {
		infos[i] = hostedInfo(v)
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return nil, false, err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	return slices.DeleteFunc(all, func(v meta.HostedVersion) bool { _, no := refused[v.Version]; return no }), true, nil
}

func requires(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// serveVersions answers a page of a collection's versions.
func (h *HostedHandler) serveVersions(w http.ResponseWriter, r *http.Request, f ref) error {
	vs, ok, err := h.allowed(w, r, f)
	if err != nil || !ok {
		return err
	}
	base := h.url(r)
	entries := make([]versionEntry, len(vs))
	for i, v := range vs {
		at := formatTime(v.CreatedAt)
		entries[i] = versionEntry{Version: v.Version, Href: base + "/" + versionPath(f.namespace, f.name, v.Version),
			CreatedAt: at, UpdatedAt: at, RequiresAnsible: requires(readStoredMetadata(v.Metadata).RequiresAnsible)}
	}
	writeJSON(w, r, newVersionsDoc(base, f.namespace, f.name, entries, readPage(r)), h.setCaching)
	return nil
}

// serveCollection answers a collection.
func (h *HostedHandler) serveCollection(w http.ResponseWriter, r *http.Request, f ref) error {
	vs, ok, err := h.allowed(w, r, f)
	if err != nil || !ok {
		return err
	}
	base := h.url(r)
	d := collectionDoc{Href: base + "/" + collectionPath(f.namespace, f.name), Namespace: f.namespace, Name: f.name,
		VersionsURL: base + "/" + versionsPath(f.namespace, f.name)}
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = v.Version
		at := formatTime(v.CreatedAt)
		if d.CreatedAt == "" || at < d.CreatedAt {
			d.CreatedAt = at
		}
		d.UpdatedAt = max(d.UpdatedAt, at)
	}
	if best := highest(names); best != "" {
		d.HighestVersion = link{Href: base + "/" + versionPath(f.namespace, f.name, best), Version: best}
	}
	writeJSON(w, r, d, h.setCaching)
	return nil
}

// version returns a stored version and its tarball, or an error wrapping
// meta.ErrNotFound.
func (h *HostedHandler) version(ctx context.Context, f ref) (meta.HostedVersion, meta.HostedFile, error) {
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.fullName(), f.version)
	if err != nil {
		return v, meta.HostedFile{}, err
	}
	file, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, downloadPath(f.namespace, f.name, f.version))
	return v, file, err
}

// serveVersion answers a version's document.
func (h *HostedHandler) serveVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx, co := r.Context(), f.coords()
	if err := h.hosted.Authorize(r, auth.ActionRead, co.Name); err != nil {
		return err
	}
	v, file, err := h.version(ctx, f)
	if errors.Is(err, meta.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found: "+co.Name+" "+f.version)
		return nil
	}
	if err != nil {
		return err
	}
	refused, would, err := h.hosted.JudgeDocument(r, hostedInfo(v))
	if err != nil {
		return err
	}
	if res, no := refused[f.version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(co, res))
		return nil
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	s := readStoredMetadata(v.Metadata)
	d := newVersionDoc(h.url(r), f.namespace, f.name, f.version)
	d.CreatedAt = formatTime(v.CreatedAt)
	d.UpdatedAt, d.RequiresAnsible = d.CreatedAt, requires(s.RequiresAnsible)
	d.Artifact.SHA256, d.Artifact.Size = file.Digest.Hex(), file.Size
	d.Metadata = s.Metadata
	writeJSON(w, r, d, h.setCaching)
	return nil
}

// serveFile answers a stored tarball.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx, co := r.Context(), f.coords()
	if err := h.hosted.Authorize(r, auth.ActionRead, co.Name); err != nil {
		return err
	}
	v, file, err := h.version(ctx, f)
	if errors.Is(err, meta.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found: "+co.Name+" "+f.version)
		return nil
	}
	if err != nil {
		return err
	}
	info := hostedInfo(v)
	info.ArtifactDigest, info.ArtifactName = file.Digest.String(), tarName(f.namespace, f.name, f.version)
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(co, res) })
	if !ok {
		return nil
	}
	format.Sandbox(w.Header())
	w.Header().Set("Cache-Control", "no-cache")
	h.hosted.ServeJudged(w, r, file, co, res)
	return nil
}

// importTask is the answer of an import task: the import of a version
// that is stored is completed.
type importTask struct {
	ID         string     `json:"id"`
	State      string     `json:"state"`
	StartedAt  string     `json:"started_at"`
	FinishedAt string     `json:"finished_at"`
	Error      *struct{}  `json:"error"`
	Messages   []struct{} `json:"messages"`
}

// serveImport answers the import task of a publish.
func (h *HostedHandler) serveImport(w http.ResponseWriter, r *http.Request, f ref) error {
	co := f.coords()
	if err := h.hosted.Authorize(r, auth.ActionRead, co.Name); err != nil {
		return err
	}
	v, err := h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, co.Name, f.version)
	if errors.Is(err, meta.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found: no import of "+co.Name+" "+f.version)
		return nil
	}
	if err != nil {
		return err
	}
	at := formatTime(v.CreatedAt)
	writeJSON(w, r, importTask{ID: f.namespace + "-" + f.name + "-" + f.version, State: "completed", StartedAt: at, FinishedAt: at, Messages: []struct{}{}}, h.setCaching)
	return nil
}
