package nuget

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// UnlistedMark is what an unlisted version's meta.HostedVersion.Deprecated
// holds; "" is listed.
const UnlistedMark = "unlisted"

const (
	// filesPage is how many files one query lists.
	filesPage = 1000
	// maxFormParts bounds the parts of a push.
	maxFormParts = 16
)

// HostedHandler serves one hosted NuGet repository. It is safe for
// concurrent use. Beside what every nuget repository answers:
//
//   - PUT api/v2/package stores a package (`dotnet nuget push`): a form
//     with the .nupkg as its file. Its .nuspec says which package and
//     version it is.
//   - DELETE api/v2/package/<id>/<version> unlists a version (`dotnet
//     nuget delete`), and POST lists it again. As on nuget.org nothing is
//     deleted: a project that names the version still restores it, and
//     the version cannot be pushed again. It needs the right to write.
//   - DELETE of a .nupkg's own path deletes the version. It needs the
//     right to delete.
//   - PUT api/v2/symbolpackage stores the symbol package (.snupkg) of a
//     version that is stored already (`dotnet nuget push` sends it after
//     the package), served beside the package as <id>.<version>.snupkg.
//     DELETE of that path removes it alone.
//
// The package is stored and served as it was pushed, signature included.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// NewHosted returns the handler for repo, a hosted nuget repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatNuGet {
		return nil, wrongFormat(repo)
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

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	rt := parseRoute(p)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.serveWrite(w, r, rt)
		return
	}
	switch rt.kind {
	case routeService:
		if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
			h.hosted.Fail(w, r, coord.Coordinates{}, err)
			return
		}
		body, err := renderService(h.base(r), true, false)
		h.serveJSON(w, r, coord.Coordinates{}, body, err)
	case routeRegistration, routeVersions:
		h.serveVersions(w, r, rt)
	case routeLeaf, routePackage, routeNuspec, routeSymbols:
		h.serveVersion(w, r, rt)
	case routeSearch:
		h.searcher(r).serve(w, r, h.base(r), h.log)
	case routePublish:
		w.Header().Set("Allow", "PUT, POST, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: PUT a package here")
	case routeSymbolPublish:
		w.Header().Set("Allow", "PUT")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed: PUT a symbol package here")
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (h *HostedHandler) serveWrite(w http.ResponseWriter, r *http.Request, rt route) {
	switch {
	case rt.kind == routePublish && rt.id == "" && r.Method == http.MethodPut:
		h.push(w, r)
	case rt.kind == routePublish && rt.id != "" && r.Method == http.MethodDelete:
		h.list(w, r, rt, false)
	case rt.kind == routePublish && rt.id != "" && r.Method == http.MethodPost:
		h.list(w, r, rt, true)
	case rt.kind == routePackage && r.Method == http.MethodDelete:
		h.delete(w, r, rt)
	case rt.kind == routeSymbolPublish && r.Method == http.MethodPut:
		h.pushSymbols(w, r)
	case rt.kind == routeSymbols && r.Method == http.MethodDelete:
		h.deleteSymbols(w, r, rt)
	case rt.kind == routeNone:
		writeError(w, http.StatusNotFound, "not found: push packages to "+publishPath)
	default:
		allow := "GET, HEAD"
		switch {
		case rt.kind == routePackage, rt.kind == routeSymbols:
			allow = "GET, HEAD, DELETE"
		case rt.kind == routePublish && rt.id == "", rt.kind == routeSymbolPublish:
			allow = "PUT"
		case rt.kind == routePublish:
			allow = "POST, DELETE"
		}
		w.Header().Set("Allow", allow)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *HostedHandler) base(r *http.Request) string {
	return format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + "/"
}

func (h *HostedHandler) serveJSON(w http.ResponseWriter, r *http.Request, c coord.Coordinates, body []byte, err error) {
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	serveDocument(w, r, h.deps.BaseURL, h.deps.TrustedProxies, jsonContentType, body)
}

func (h *HostedHandler) searcher(r *http.Request) *searcher {
	return &searcher{
		index:   h.deps.Search,
		members: []searchMember{{name: h.repo, hosted: true}},
		canRead: func(id string) bool { return h.hosted.CanRead(r, id) },
	}
}

// storedPackage is a hosted version's meta.HostedVersion.Metadata: what
// its .nuspec says. Its URLs, publish time, listing and hash are the
// store's to say.
type storedPackage struct {
	entry
}

// storedMetadata is the metadata a version with manifest m is stored with.
func storedMetadata(m *manifest) ([]byte, error) { return json.Marshal(storedPackage{m.entry}) }

// StoredLicences returns the licence a hosted version's .nuspec declares,
// from its stored metadata, or nil: what its publish was judged by, and so
// what its promotion is.
func StoredLicences(metadata []byte) []string {
	var s storedPackage
	if json.Unmarshal(metadata, &s) != nil {
		return nil
	}
	return s.licences()
}

// ReadCached reads the package with digest d, size bytes that a proxy
// cached as version vers of id, and returns the metadata a hosted
// repository stores for it.
func ReadCached(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, id, vers string) ([]byte, error) {
	m, err := readStored(ctx, blobs, d, size)
	if err != nil {
		return nil, err
	}
	if !m.matches(id, vers) {
		return nil, badPackage("its .nuspec is of %s %s", m.ID, m.Version)
	}
	return storedMetadata(m)
}

// VersionPath is where every nuget repository serves the document of
// version vers of package id, both as stored.
func VersionPath(id, vers string) string { return registrationDir + id + "/" + vers + ".json" }

// ListingMark is the meta.HostedVersion.Deprecated of the version doc, the
// document at its VersionPath, describes.
func ListingMark(doc []byte) string {
	var l servedLeaf
	if json.Unmarshal(doc, &l) == nil && l.Listed != nil && !*l.Listed {
		return UnlistedMark
	}
	return ""
}

// storedRelease is version v, whose package is f, as metadata lists it.
func storedRelease(v meta.HostedVersion, f meta.HostedFile) (*release, error) {
	var s storedPackage
	if err := json.Unmarshal(v.Metadata, &s); err != nil {
		return nil, err
	}
	rel, err := newRelease(v.Name, s.entry)
	if err != nil {
		return nil, err
	}
	if rel.key != v.Version {
		return nil, fmt.Errorf("its metadata is of version %s", rel.key)
	}
	// An unlisted version keeps its true publish time. nuget.org's 1900
	// would only hide it from another stowhouse's min-age.
	rel.published, rel.listed, rel.sha512 = v.CreatedAt, v.Deprecated == "", f.SHA512
	rel.Published = text(v.CreatedAt.UTC().Format(time.RFC3339Nano))
	return rel, nil
}

// storedInfo is what policy judges a stored version by when it is read.
func storedInfo(rel *release, id string, f meta.HostedFile) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(id, rel.key), Published: rel.published, Licences: rel.licences(),
		ArtifactDigest: f.Digest.String(), ArtifactName: packageFile(id, rel.key)}
}

// serveVersions answers the registration index or the version list.
func (h *HostedHandler) serveVersions(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := rt.coords()
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.id); err != nil {
		fail(err)
		return
	}
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, rt.id)
	if err != nil {
		fail(err)
		return
	}
	files, err := h.packages(ctx, rt.id)
	if err != nil {
		fail(err)
		return
	}
	var rels []*release
	var infos []policy.VersionInfo
	for _, v := range versions {
		f, ok := files[HostedPackagePath(rt.id, v.Version)]
		if !ok {
			continue // deleted since, or published since
		}
		rel, err := storedRelease(v, f)
		if err != nil {
			h.log.ErrorContext(ctx, "nuget: stored metadata is not a package's", "repo", h.repo, "coords", coords(rt.id, v.Version).String(), "err", err)
			continue
		}
		rels = append(rels, rel)
		infos = append(infos, storedInfo(rel, rt.id, f))
	}
	if len(rels) == 0 {
		h.hosted.PackageNotFound(w, r, c, rt.id)
		return
	}
	rels = merge(rels)
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		fail(err)
		return
	}
	if len(refused) == len(rels) {
		writeError(w, http.StatusForbidden, allRefusedMessage(rt.id, rels, refused))
		return
	}
	setRefused(w.Header(), r, h.repo, refused)
	format.SetDryRunCount(w.Header(), would)
	body, err := renderAllowed(urls{h.base(r)}, rt, rels, refused)
	h.serveJSON(w, r, c, body, err)
}

// packages returns the stored files of package id by path.
func (h *HostedHandler) packages(ctx context.Context, id string) (map[string]meta.HostedFile, error) {
	out := map[string]meta.HostedFile{}
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: flatDir + id + "/", After: after, Limit: filesPage})
		if err != nil {
			return nil, fmt.Errorf("nuget: listing the packages of %s: %w", id, err)
		}
		for _, f := range page {
			out[f.Path] = f
		}
		if len(page) < filesPage {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// serveVersion answers one version's document, package or .nuspec.
func (h *HostedHandler) serveVersion(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := rt.coords()
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.id); err != nil {
		fail(err)
		return
	}
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, rt.id, rt.version)
	var f meta.HostedFile
	if err == nil {
		f, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, HostedPackagePath(rt.id, rt.version))
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+rt.id+" "+rt.version)
		return
	case err != nil:
		fail(err)
		return
	}
	rel, err := storedRelease(v, f)
	if err != nil {
		fail(fmt.Errorf("nuget: stored metadata of %s: %w", c, err))
		return
	}
	res, ok := h.hosted.Judge(w, r, storedInfo(rel, rt.id, f), func(res policy.Result) string { return refusedMessage(c, res) })
	if !ok {
		return
	}
	switch rt.kind {
	case routePackage:
		h.hosted.ServeJudged(w, r, f, c, res)
	case routeSymbols:
		// Judged as its package is: the symbols of a refused version are
		// refused with it.
		sf, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, HostedSymbolsPath(rt.id, rt.version))
		switch {
		case errors.Is(err, meta.ErrNotFound):
			writeError(w, http.StatusNotFound, "not found: "+rt.id+" "+rt.version+" has no symbol package")
		case err != nil:
			fail(err)
		default:
			h.hosted.ServeJudged(w, r, sf, c, res)
		}
	case routeNuspec:
		m, err := readStored(ctx, h.deps.Blobs, f.Digest, f.Size)
		if err != nil {
			fail(err)
			return
		}
		format.Sandbox(w.Header())
		serveDocument(w, r, h.deps.BaseURL, h.deps.TrustedProxies, nuspecContentType, m.raw)
	default:
		body, err := urls{h.base(r)}.renderLeaf(rel, rel.published)
		h.serveJSON(w, r, c, body, err)
	}
}

// push answers PUT api/v2/package. Which package it is, is known only once
// the whole form has been read, so it is spooled, inspected and only then
// authorized by its name: the guard has already refused a token that may
// write nothing here.
func (h *HostedHandler) push(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var c coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	body, err := pushedFile(r)
	if err != nil {
		fail(err)
		return
	}
	f, size, err := spool(body, h.hosted.MaxUploadBytes())
	switch {
	case errors.Is(err, errSpoolTooLarge):
		fail(h.hosted.TooLarge())
		return
	case err != nil:
		fail(err)
		return
	}
	defer discard(f)
	m, err := readPushed(f, size)
	switch {
	case errors.Is(err, errPackage):
		fail(hosted.Invalid("%v", err))
		return
	case err != nil:
		fail(err)
		return
	case m.symbols:
		fail(hosted.Invalid("%s %s is a symbol package: push it to %s, which the service index names as SymbolPackagePublish", m.ID, m.Version, symbolPublishPath))
		return
	}
	vers := m.parsed.String()
	c = coords(m.id, vers)
	path := HostedPackagePath(m.id, vers)
	if err := h.hosted.Authorize(r, auth.ActionWrite, m.id); err != nil {
		fail(err)
		return
	}
	// A version that may replace another may free its bytes, so only the
	// publish's transaction can judge the quota.
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, size); err != nil {
			fail(err)
			return
		}
		if err := h.hosted.CheckAbsent(ctx, path); err != nil {
			fail(err)
			return
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		fail(fmt.Errorf("nuget: spooled upload: %w", err))
		return
	}
	stored, err := h.hosted.Upload(ctx, f, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: c, ArtifactDigest: stored.Digest.String(), ArtifactName: packageFile(m.id, vers), Licences: m.licences(),
	})
	if err != nil {
		fail(err)
		return
	}
	md, err := storedMetadata(m)
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:    m.id,
		Version: &meta.HostedVersion{Version: vers, Metadata: md},
		Files:   []meta.HostedFile{stored.File(path, ContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		fail(err)
		return
	}
	h.reindex(ctx, m.id)
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+path)
	}
	b, _ := json.Marshal(map[string]string{"id": m.ID, "version": m.parsed.Normalized(), "path": path, "sha256": stored.Digest.Hex(),
		"packageHash": base64.StdEncoding.EncodeToString(stored.SHA512), "packageHashAlgorithm": "SHA512"})
	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// reindex describes package id for search by its newest listed version. A
// package without one stays found as it was: it still has versions.
func (h *HostedHandler) reindex(ctx context.Context, id string) {
	d, ok, err := describeStored(ctx, h.deps.Hosted, h.repo, id)
	if err != nil {
		h.log.ErrorContext(ctx, "nuget: describing a package for search", "repo", h.repo, "id", id, "err", err)
		return
	}
	if ok {
		h.hosted.Index(ctx, d)
	}
}

// describeStored describes package id by the versions repo holds.
func describeStored(ctx context.Context, store meta.Hosted, repo, id string) (format.Description, bool, error) {
	versions, err := store.ListHostedVersions(ctx, repo, id)
	if err != nil {
		return format.Description{}, false, err
	}
	var rels []*release
	for _, v := range versions {
		if rel, err := storedRelease(v, meta.HostedFile{}); err == nil {
			rels = append(rels, rel)
		}
	}
	d, ok := describe(merge(rels))
	return d, ok, nil
}

// pushedFile is the package in the body of a push: the first file of a
// multipart form, whatever its field and name are, which clients differ
// in, or the body itself.
func pushedFile(r *http.Request) (io.Reader, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mt, "multipart/") {
		return r.Body, nil //nolint:nilerr // No form: curl -T sends the package alone.
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, hosted.Invalid("not a multipart form: %v", err)
	}
	for range maxFormParts {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, hosted.Invalid("reading the form: %v", err)
		}
		if part.FileName() != "" || part.FormName() == "package" {
			return part, nil
		}
	}
	return nil, hosted.Invalid("the form has no file: send the .nupkg as one")
}

// spool copies body, at most limit bytes of it, into a temporary file and
// returns it with its size. The caller removes it (discard). A longer body
// is errSpoolTooLarge.
func spool(body io.Reader, limit int64) (*os.File, int64, error) {
	f, err := os.CreateTemp("", "stowhouse-nuget-*.nupkg")
	if err != nil {
		return nil, 0, fmt.Errorf("nuget: spooling the upload: %w", err)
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

var errSpoolTooLarge = errors.New("nuget: upload over the limit")

func discard(f *os.File) {
	_ = f.Close()
	_ = os.Remove(f.Name())
}

// list lists a version, or unlists it.
func (h *HostedHandler) list(w http.ResponseWriter, r *http.Request, rt route, listed bool) {
	ctx := r.Context()
	c := rt.coords()
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, rt.id); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	mark, verb, status := "", "listed ", http.StatusOK
	if !listed {
		mark, verb, status = UnlistedMark, "unlisted ", http.StatusNoContent
	}
	err := h.deps.Hosted.SetHostedDeprecated(ctx, h.repo, rt.id, rt.version, mark)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+rt.id+" "+rt.version)
		return
	case err != nil:
		fail(err)
		return
	}
	err = h.deps.Audit.Activity(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Activity{Action: meta.ActionHostedDeprecate, Coordinates: c, Reason: verb + rt.id + " " + rt.version})
	if err != nil {
		h.log.ErrorContext(ctx, "nuget: audit", "repo", h.repo, "coords", c.String(), "err", err)
	}
	h.reindex(ctx, rt.id)
	w.WriteHeader(status)
}

// delete removes a version with its package.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := rt.coords()
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, rt.id); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, rt.id, rt.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+rt.id+" "+rt.version)
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, c, files)
	h.reindex(ctx, rt.id)
	w.WriteHeader(http.StatusNoContent)
}

// pushSymbols answers PUT api/v2/symbolpackage: the symbol package of a
// version that is stored already, kept with it and deleted with it. As on
// nuget.org the package comes first: `dotnet nuget push` sends the .nupkg
// and then the .snupkg beside it.
func (h *HostedHandler) pushSymbols(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var c coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	body, err := pushedFile(r)
	if err != nil {
		fail(err)
		return
	}
	f, size, err := spool(body, h.hosted.MaxUploadBytes())
	switch {
	case errors.Is(err, errSpoolTooLarge):
		fail(h.hosted.TooLarge())
		return
	case err != nil:
		fail(err)
		return
	}
	defer discard(f)
	m, err := readPushed(f, size)
	switch {
	case errors.Is(err, errPackage):
		fail(hosted.Invalid("%v", err))
		return
	case err != nil:
		fail(err)
		return
	case !m.symbols:
		fail(hosted.Invalid("%s %s is not a symbol package (its .nuspec has no packageType SymbolsPackage): push it to %s", m.ID, m.Version, publishPath))
		return
	}
	vers := m.parsed.String()
	c = coords(m.id, vers)
	path := HostedSymbolsPath(m.id, vers)
	if err := h.hosted.Authorize(r, auth.ActionWrite, m.id); err != nil {
		fail(err)
		return
	}
	switch _, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, m.id, vers); {
	case errors.Is(err, meta.ErrNotFound):
		fail(&hosted.Error{Status: http.StatusNotFound, Result: hosted.ResultInvalid,
			Msg: fmt.Sprintf("%s %s is not stored here: push the package before its symbols", m.ID, m.parsed.Normalized())})
		return
	case err != nil:
		fail(err)
		return
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, size); err != nil {
			fail(err)
			return
		}
		if err := h.hosted.CheckAbsent(ctx, path); err != nil {
			fail(err)
			return
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		fail(fmt.Errorf("nuget: spooled upload: %w", err))
		return
	}
	stored, err := h.hosted.Upload(ctx, f, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: c, ArtifactDigest: stored.Digest.String(), ArtifactName: symbolFile(m.id, vers),
	})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:         m.id,
		Version:      &meta.HostedVersion{Version: vers},
		AddToVersion: true,
		Files:        []meta.HostedFile{stored.File(path, ContentType)},
	}, check)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+path)
	}
	b, _ := json.Marshal(map[string]string{"id": m.ID, "version": m.parsed.Normalized(), "path": path, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// deleteSymbols removes a version's symbol package and leaves the version.
func (h *HostedHandler) deleteSymbols(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := rt.coords()
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, rt.id); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, HostedSymbolsPath(rt.id, rt.version))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+rt.id+" "+rt.version+" has no symbol package")
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, c, []meta.HostedFile{f})
	w.WriteHeader(http.StatusNoContent)
}
