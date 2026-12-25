package goproxy

// Hosted Go repositories (ADR 0053) store module versions a client
// uploads and serve them through the GOPROXY protocol, as a proxy does.
// Under /repository/<name>/, with the module path and version
// case-encoded as the go command sends them:
//
//   - PUT <module>/@v/<version>.zip: publishes a version from its module
//     zip, the file `go mod download` would unpack (every entry under
//     "<module>@<version>/"). The zip is checked as the go command checks
//     one it creates (golang.org/x/mod/zip.CheckZip: names, sizes, one
//     module), may hold no directory entries, and its go.mod must declare
//     the module path; a zip without a go.mod gets the one the go command
//     would synthesize. 201 with the
//     version's h1: hashes when new, 200 when it replaced a version, 400
//     for a zip that is not this module version, 409 when the version
//     exists and the repository does not redeploy (hosted.deployment), 405
//     in a read_only repository, 413 over hosted.max_upload_bytes or the
//     go command's own 500 MiB limit, 403 when a publish rule or the quota
//     refuses it. The GOPROXY protocol has no upload, so this is
//     stowhouse's own; the version must be canonical (v1.2.3, a
//     pre-release or a pseudo-version, valid for the path's major
//     version; 404 otherwise) and not +incompatible (400).
//   - GET or HEAD <module>/@v/list: the stored versions policy allows,
//     without pseudo-versions (the protocol lists none).
//   - GET or HEAD <module>/@latest: the highest allowed version (the
//     highest release, else pre-release, else pseudo-version); 404 when
//     there is none.
//   - GET or HEAD <module>/@v/<version>.info, .mod, .zip: the version's
//     info (its Time is when it was published here), its go.mod and its
//     zip, judged by policy with that time; 403 with the reason when
//     refused, 404 when not stored. A version query (a branch name) is
//     404: there is no repository to resolve it in.
//   - DELETE <module>/@v/<version>.zip: removes the version (delete
//     scope).
//
// There is no checksum database for hosted modules: /sumdb/ is 404, and
// the modules are not in sum.golang.org. Clients name them in GONOSUMDB
// (not GOPRIVATE, which would also bypass the proxy); go.sum still pins
// what was first downloaded, and a version cannot change under
// disable_redeploy, the default.
//
// The package name, for authorization paths, name claims and audit
// coordinates, is the module path: a token scoped to "example.com/team/*"
// may publish every module below it.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	modzip "golang.org/x/mod/zip"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

var _ format.HostedFormat = Format{}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// Content types of a hosted version's stored files.
const (
	zipContentType = "application/zip"
	modContentType = "text/plain; charset=utf-8"
)

// HostedHandler serves one hosted Go repository. It is safe for
// concurrent use.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// NewHosted returns the handler for repo, a hosted go repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatGo {
		return nil, errors.New("goproxy: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatGo)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: log}, nil
}

// hostedVersion is the metadata stored with a hosted version: the h1:
// hashes of its zip and go.mod, as go.sum records them.
type hostedVersion struct {
	H1    string `json:"h1"`
	ModH1 string `json:"gomod_h1"`
}

// hostedPath is the stored path of a version's file: the request path,
// case-encoded, with ext ".zip" or ".mod".
func hostedPath(rt route, ext string) string {
	return rt.escModule + "/@v/" + rt.escVersion + ext
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.mount, "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	rt, err := parsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if rt.kind == routeSumDB {
		format.WriteTextError(w, http.StatusNotFound,
			"not found: a hosted repository has no checksum database; name its modules in GONOSUMDB")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		switch {
		case rt.kind == routeList:
			h.serveList(w, r, rt)
		case rt.kind == routeLatest:
			h.serveLatest(w, r, rt)
		case !rt.canonical:
			format.WriteTextError(w, http.StatusNotFound,
				"not found: "+rt.module+"@"+rt.version+": a hosted repository holds published versions only, not branches or commits")
		case rt.kind == routeInfo:
			h.serveInfo(w, r, rt)
		default:
			h.serveFile(w, r, rt)
		}
	case http.MethodPut:
		if rt.kind != routeZip {
			h.notAllowed(w, "GET, HEAD", "publish a version with PUT of its module zip (<module>/@v/<version>.zip)")
			return
		}
		h.publish(w, r, rt)
	case http.MethodDelete:
		if rt.kind != routeZip {
			h.notAllowed(w, "GET, HEAD", "delete a version with DELETE of its module zip (<module>/@v/<version>.zip)")
			return
		}
		h.delete(w, r, rt)
	default:
		allow := "GET, HEAD"
		if rt.kind == routeZip {
			allow += ", PUT, DELETE"
		}
		h.notAllowed(w, allow, "")
	}
}

func (h *HostedHandler) notAllowed(w http.ResponseWriter, allow, hint string) {
	w.Header().Set("Allow", allow)
	msg := "method not allowed"
	if hint != "" {
		msg += ": " + hint
	}
	format.WriteTextError(w, http.StatusMethodNotAllowed, msg)
}

// spool copies body, at most limit bytes of it, into a temporary file and
// returns it at offset 0 with its size. The caller removes it (discard).
// A longer body is errSpoolTooLarge.
func spool(body io.Reader, limit int64) (*os.File, int64, error) {
	f, err := os.CreateTemp("", "stowhouse-gomod-*.zip")
	if err != nil {
		return nil, 0, fmt.Errorf("goproxy: spooling the upload: %w", err)
	}
	n, err := io.Copy(f, io.LimitReader(body, limit+1))
	switch {
	case err != nil:
		discard(f)
		return nil, 0, hosted.Invalid("reading the upload: %v", err)
	case n > limit:
		discard(f)
		return nil, 0, errSpoolTooLarge
	}
	return f, n, nil
}

var errSpoolTooLarge = errors.New("goproxy: upload over the limit")

func discard(f *os.File) {
	_ = f.Close()
	_ = os.Remove(f.Name())
}

// checkModuleZip checks that the file f of size bytes is the module zip
// of mod at ver, as the go command would accept it, and returns its go.mod
// (synthesized when the zip has none, as the go command does).
func checkModuleZip(f *os.File, size int64, mod, ver string) ([]byte, error) {
	mv := module.Version{Path: mod, Version: ver}
	cf, err := modzip.CheckZip(mv, f.Name())
	if err == nil {
		err = cf.Err()
	}
	if err != nil {
		return nil, hosted.Invalid("not the module zip of %s@%s: %v", mod, ver, err)
	}
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return nil, hosted.Invalid("not the module zip of %s@%s: %v", mod, ver, err)
	}
	// The go command hashes every entry of a zip for go.sum but only the
	// files of the directory it unpacks to (go mod verify), so a zip with
	// directory entries, which zip tools write and the go command does
	// not, would never verify.
	for _, zf := range zr.File {
		if strings.HasSuffix(zf.Name, "/") {
			return nil, hosted.Invalid("not the module zip of %s@%s: it has the directory entry %q; a module zip lists files only", mod, ver, zf.Name)
		}
	}
	want := mod + "@" + ver + "/go.mod"
	for _, zf := range zr.File {
		if zf.Name != want {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, hosted.Invalid("reading go.mod of %s@%s: %v", mod, ver, err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, modzip.MaxGoMod+1))
		_ = rc.Close()
		switch {
		case err != nil:
			return nil, hosted.Invalid("reading go.mod of %s@%s: %v", mod, ver, err)
		case len(b) > modzip.MaxGoMod:
			return nil, hosted.Invalid("go.mod of %s@%s is larger than %d bytes", mod, ver, modzip.MaxGoMod)
		}
		if got := modfile.ModulePath(b); got != mod {
			return nil, hosted.Invalid("go.mod declares module %q, not %q", got, mod)
		}
		return b, nil
	}
	return []byte("module " + modfile.AutoQuote(mod) + "\n"), nil
}

// publish stores a version from its module zip.
func (h *HostedHandler) publish(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := coords(rt.module, rt.version)
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, rt.module); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	// +incompatible marks a v2+ tag of a repository without a go.mod, read
	// from version control. A published module declares its path.
	if strings.HasSuffix(rt.version, "+incompatible") {
		fail(&hosted.Error{Status: http.StatusBadRequest, Result: hosted.ResultInvalid,
			Msg: fmt.Sprintf("%s is a +incompatible version: publish major version 2 and above under a module path that ends in its major version", rt.version)})
		return
	}
	zipPath := hostedPath(rt, ".zip")
	// A version that may replace another may free its bytes, so only the
	// publish's transaction can judge the quota.
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, r.ContentLength); err != nil {
			fail(err)
			return
		}
		if err := h.hosted.CheckAbsent(ctx, zipPath); err != nil {
			fail(err)
			return
		}
	}
	// The zip is checked before anything is stored, and checking it needs
	// random access: it is spooled to a temporary file first.
	limit := min(h.hosted.MaxUploadBytes(), int64(maxZipBytes))
	f, size, err := spool(r.Body, limit)
	switch {
	case errors.Is(err, errSpoolTooLarge) && limit < h.hosted.MaxUploadBytes():
		fail(&hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
			Msg: fmt.Sprintf("a module zip is at most %d bytes, the go command's limit", int64(maxZipBytes))})
		return
	case errors.Is(err, errSpoolTooLarge):
		fail(h.hosted.TooLarge())
		return
	case err != nil:
		fail(err)
		return
	}
	defer discard(f)
	gomod, err := checkModuleZip(f, size, rt.module, rt.version)
	if err != nil {
		fail(err)
		return
	}
	var md hostedVersion
	if md.H1, err = hashZip(ctx, f, size); err != nil {
		if errors.Is(err, errZipTooLarge) {
			err = hosted.Invalid("%v", err)
		}
		fail(err)
		return
	}
	if md.ModH1, err = hashMod(bytes.NewReader(gomod), int64(len(gomod))); err != nil {
		fail(err)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		fail(fmt.Errorf("goproxy: spooled upload: %w", err))
		return
	}
	stored, err := h.hosted.Upload(ctx, f, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	storedMod, err := h.hosted.Upload(ctx, bytes.NewReader(gomod), hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: stored.Digest.String()})
	if err != nil {
		fail(err)
		return
	}
	raw, _ := json.Marshal(md)
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:    rt.module,
		Version: &meta.HostedVersion{Version: rt.version, Metadata: raw},
		Files:   []meta.HostedFile{stored.File(zipPath, zipContentType), storedMod.File(hostedPath(rt, ".mod"), modContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		fail(err)
		return
	}
	h.hosted.Index(ctx, format.Description{Name: rt.module, Version: rt.version})
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+zipPath)
	}
	b, _ := json.Marshal(map[string]string{"module": rt.module, "version": rt.version,
		"h1": md.H1, "gomod_h1": md.ModH1, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// delete removes a version with its files.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := coords(rt.module, rt.version)
	if err := h.hosted.Authorize(r, auth.ActionDelete, rt.module); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, rt.module, rt.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.module+"@"+rt.version)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, files)
	w.WriteHeader(http.StatusNoContent)
}

// refusedBy is the 403 body of a refused version of mod.
func refusedBy(mod string) func(policy.Result) string {
	return func(res policy.Result) string { return refusedMessage(mod, res.Coordinates.Version, res) }
}

// version returns the stored version rt names, once the request may read
// the module. It answers the request itself and returns false when it may
// not, the version is not stored (404) or the store fails.
func (h *HostedHandler) version(w http.ResponseWriter, r *http.Request, rt route) (meta.HostedVersion, bool) {
	c := coords(rt.module, rt.version)
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.module); err != nil {
		h.hosted.Fail(w, r, c, err)
		return meta.HostedVersion{}, false
	}
	v, err := h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, rt.module, rt.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.module+"@"+rt.version)
		return v, false
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return v, false
	}
	return v, true
}

// serveInfo answers a version's .info.
func (h *HostedHandler) serveInfo(w http.ResponseWriter, r *http.Request, rt route) {
	v, ok := h.version(w, r, rt)
	if !ok {
		return
	}
	res, ok := h.hosted.Judge(w, r, policy.VersionInfo{Coordinates: coords(rt.module, rt.version), Published: v.CreatedAt}, refusedBy(rt.module))
	if !ok {
		return
	}
	would := 0
	if h.deps.Policy.DryRun() && res.WouldRefuse() {
		would = 1
	}
	h.writeMetadata(w, r, "application/json", marshalInfo(info{Version: v.Version, Time: v.CreatedAt}), would)
}

// serveFile answers a version's go.mod or zip.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := coords(rt.module, rt.version)
	v, ok := h.version(w, r, rt)
	if !ok {
		return
	}
	ext := ".zip"
	if rt.kind == routeMod {
		ext = ".mod"
	}
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, hostedPath(rt, ext))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.module+"@"+rt.version)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	res, ok := h.hosted.Judge(w, r, policy.VersionInfo{Coordinates: c, Published: v.CreatedAt, ArtifactDigest: f.Digest.String()}, refusedBy(rt.module))
	if !ok {
		return
	}
	h.hosted.ServeJudged(w, r, f, c, res)
}

// allowed returns the stored versions of rt's module that policy allows,
// with their publish times, and the number with a dry-run finding. It
// answers the request itself and returns false when the request may not
// read the module, the module has no version (404) or something fails.
func (h *HostedHandler) allowed(w http.ResponseWriter, r *http.Request, rt route) (map[string]time.Time, int, bool) {
	ctx := r.Context()
	c := coords(rt.module, "")
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.module); err != nil {
		h.hosted.Fail(w, r, c, err)
		return nil, 0, false
	}
	stored, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, rt.module)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return nil, 0, false
	}
	if len(stored) == 0 {
		h.hosted.PackageNotFound(w, r, c, rt.module)
		return nil, 0, false
	}
	infos := make([]policy.VersionInfo, 0, len(stored))
	for _, v := range stored {
		infos = append(infos, policy.VersionInfo{Coordinates: coords(rt.module, v.Version), Published: v.CreatedAt})
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return nil, 0, false
	}
	if format.GroupRead(r, h.repo) && len(refused) > 0 {
		// A group does not take these from a later member (ADR 0154).
		format.SetList(w.Header(), format.HeaderRefusedVersions, slices.Sorted(maps.Keys(refused)))
	}
	out := make(map[string]time.Time, len(stored))
	for _, v := range stored {
		if _, no := refused[v.Version]; !no {
			out[v.Version] = v.CreatedAt
		}
	}
	return out, would, true
}

// serveList answers /@v/list: the allowed versions in semver order,
// pseudo-versions left out.
func (h *HostedHandler) serveList(w http.ResponseWriter, r *http.Request, rt route) {
	allowed, would, ok := h.allowed(w, r, rt)
	if !ok {
		return
	}
	versions := make([]string, 0, len(allowed))
	for v := range allowed {
		if !module.IsPseudoVersion(v) {
			versions = append(versions, v)
		}
	}
	semver.Sort(versions)
	var body strings.Builder
	for _, v := range versions {
		body.WriteString(v)
		body.WriteByte('\n')
	}
	h.writeMetadata(w, r, "text/plain; charset=utf-8", []byte(body.String()), would)
}

// serveLatest answers /@latest: the info of the highest allowed version.
func (h *HostedHandler) serveLatest(w http.ResponseWriter, r *http.Request, rt route) {
	allowed, would, ok := h.allowed(w, r, rt)
	if !ok {
		return
	}
	var tagged, pseudo []string
	for v := range allowed {
		if module.IsPseudoVersion(v) {
			pseudo = append(pseudo, v)
		} else {
			tagged = append(tagged, v)
		}
	}
	latest := highest(tagged)
	if latest == "" {
		latest = highest(pseudo)
	}
	if latest == "" {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.module+"@latest: every stored version is refused by stowhouse policy")
		return
	}
	h.writeMetadata(w, r, "application/json", marshalInfo(info{Version: latest, Time: allowed[latest]}), would)
}

// writeMetadata writes a generated document, revalidated on every use,
// with the dry-run count.
func (h *HostedHandler) writeMetadata(w http.ResponseWriter, r *http.Request, contentType string, body []byte, would int) {
	format.SetDryRunCount(w.Header(), would)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	hosted.WriteGenerated(w, r, contentType, body)
}
