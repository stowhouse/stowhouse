package pypi

// Hosted PyPI repositories store what clients upload and serve it through
// the same simple repository API as a proxy. Under /repository/<name>/:
//
//   - POST / and POST /legacy/ take the legacy upload API's multipart form
//     (twine, uv publish; see upload.go): one distribution file per
//     request, stored at "<project>/<version>/<file>". 200 on success, 409
//     when the file exists and the repository does not redeploy, 405 in a
//     read_only repository, 413 over hosted.max_upload_bytes, 400 for a
//     malformed form or a file that does not match its sha256_digest.
//   - GET /simple/ lists the projects the principal may read, and GET
//     /simple/<project>/ the project's files, in PEP 691 JSON or PEP 503
//     HTML by the Accept header. The proxy's renderer renders both from a
//     PEP 691 document built from the stored files, so both apply policy
//     the same way: refused versions and files are left out, and a project
//     whose every version is refused is 403. Each file carries its
//     "#sha256=", its version's Requires-Python and its upload time, which
//     the min-age rule treats as its publish time.
//   - GET /pypi/<project>/json and /pypi/<project>/<version>/json are the
//     JSON API (ADR 0104): the page's versions and files, with the core
//     metadata of the release's first upload.
//   - GET or HEAD /files/<project>/<version>/<file> serves a file, judged
//     by policy as the proxy judges a download, and
//     /integrity/<project>/<version>/<file>/provenance its stored PEP 740
//     attestations (attestations.go), which the page lists.
//   - DELETE /files/<project>/<version>/<file> removes a file (delete
//     scope); the release goes with its last file, in the same store
//     transaction.
//   - GET /files/<project>/<version>/<wheel>.metadata is the wheel's core
//     metadata (PEP 658), read out of the stored wheel; the page says
//     "core-metadata" for every wheel that has one.
//   - POST /yank/<project>/<version> yanks a release (PEP 592), with an
//     optional "reason" form field, and DELETE of the same path takes the
//     yank back (write scope; yank.go). The page then marks every file of
//     the release yanked, with the reason.
//
// Authorization paths are the normalized project name, so a token scoped to
// "acme-*" may publish, delete and read only those projects.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

var _ format.HostedFormat = Format{}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// fileContentType is the Content-Type of stored distribution files, as
// PyPI serves them.
const fileContentType = "application/octet-stream"

// uploadTimeLayout is PEP 700's upload-time format.
const uploadTimeLayout = "2006-01-02T15:04:05.000000Z"

// Listing bounds: the rows read per store query, and the most one page
// reads. Variables so that tests can shrink them.
var (
	listPage    = 1000
	maxListScan = 100_000
)

// HostedHandler serves one hosted PyPI repository. It is safe for
// concurrent use.
type HostedHandler struct {
	// page is the proxy handler's page writer and policy evaluation,
	// shared so that hosted pages apply policy exactly as proxy pages do.
	page   *Handler
	repo   string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	wheels *wheelMetadata
}

// NewHosted returns the handler for repo, a hosted pypi repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatPyPI {
		return nil, errors.New("pypi: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatPyPI)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	page := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: log}
	return &HostedHandler{page: page, repo: repo.Name, deps: deps, hosted: hr, log: log,
		wheels: &wheelMetadata{m: map[blob.Digest]bool{}}}, nil
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.page.mount, "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if rest == "/" || rest == "/legacy/" || rest == "/legacy" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: upload with POST")
			return
		}
		h.upload(w, r)
		return
	}
	if name, ok := formUploadName(r, rest); ok {
		h.uploadFile(w, r, name)
		return
	}
	if project, release, ok := yankPath(rest); ok {
		h.serveYank(w, r, project, release)
		return
	}
	rt, err := parsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	switch {
	case r.Method == http.MethodDelete && rt.kind == routeFile && !rt.metadata:
		h.deleteFile(w, r, rt)
		return
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		allow := "GET, HEAD"
		if rt.kind == routeFile && !rt.metadata {
			allow += ", DELETE"
		}
		w.Header().Set("Allow", allow)
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch rt.kind {
	case routeRoot:
		h.serveProjects(w, r)
	case routeRedirect:
		loc := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + projectPath(rt.project)
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusMovedPermanently)
	case routeProject:
		h.serveProject(w, r, rt.project)
	case routeFile:
		h.serveFile(w, r, rt)
	case routeIntegrity:
		h.serveIntegrity(w, r, rt)
	case routeJSON:
		h.serveJSON(w, r, rt)
	}
}

// coords are the audit and policy coordinates of a project, and of one of
// its versions when version is not "".
func coords(project, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatPyPI, Name: project, Version: version}
}

// storedPath is the repository path of a distribution file: the
// normalized project, the version as the file name spells it, the file
// name. It is also the file's URL below /files/.
func storedPath(project, fileVer, file string) string {
	return project + "/" + fileVer + "/" + file
}

// negotiated returns the representation r asks for, or answers 406 and
// returns false.
func negotiated(w http.ResponseWriter, r *http.Request) (string, bool) {
	media, ok := negotiate(r.Header.Values("Accept"))
	if !ok {
		w.Header().Set("Vary", "Accept")
		format.WriteTextError(w, http.StatusNotAcceptable,
			"not acceptable: this index serves "+mediaJSON+", "+mediaHTMLv1+" and "+mediaHTML)
	}
	return media, ok
}

// serveProjects answers /simple/: the projects the principal may read.
func (h *HostedHandler) serveProjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	media, ok := negotiated(w, r)
	if !ok {
		return
	}
	var names []string
	after, scanned := "", 0
	for scanned < maxListScan {
		page, err := h.deps.Hosted.ListHostedNames(ctx, meta.HostedNameFilter{Repo: h.repo, After: after, Limit: listPage})
		if err != nil {
			h.hosted.Fail(w, r, coord.Coordinates{}, err)
			return
		}
		for _, name := range page {
			if h.hosted.CanRead(r, name) {
				names = append(names, name)
			}
		}
		scanned += len(page)
		if len(page) < listPage {
			break
		}
		after = page[len(page)-1]
	}
	writeProjectList(w, r, media, format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), names, h.deps.BaseURL, h.deps.TrustedProxies)
}

// writeProjectList answers a /simple/ project list of names in media,
// linking each project below base (the repository's URL). A hosted
// repository and a group write it alike.
func writeProjectList(w http.ResponseWriter, r *http.Request, media, base string, names []string, baseURL string, trusted []netip.Prefix) {
	hdr := w.Header()
	format.SetMetadataCaching(hdr, baseURL, trusted)
	hdr.Set("Cache-Control", "no-cache")
	setPageType(hdr, media)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	// A failure is the client's connection's.
	l := newListWriter(w, media, base)
	_ = l.begin()
	for _, n := range names {
		_ = l.project(n)
	}
	_ = l.finish()
}

// pageFile is a file object of the PEP 691 document a hosted project page
// is rendered from.
type pageFile struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython *string           `json:"requires-python,omitempty"`
	Size           int64             `json:"size"`
	UploadTime     string            `json:"upload-time"`
	// Yanked is PEP 592's: absent, true, or the reason.
	Yanked any `json:"yanked,omitempty"`
	// CoreMetadata says the file's METADATA is served beside it (PEP 658,
	// under PEP 714's name; the page writer adds the older one).
	CoreMetadata bool `json:"core-metadata,omitempty"`
	// Provenance is set for a file with a stored attestation; the page
	// writer replaces it with the file's Integrity API URL. A file
	// without has none, rather than null: an attestation may still be
	// uploaded for it.
	Provenance string `json:"provenance,omitempty"`
}

// serveProject answers /simple/<project>/: the stored files of project
// rendered through writePage, as a proxy renders its upstream page.
func (h *HostedHandler) serveProject(w http.ResponseWriter, r *http.Request, project string) {
	media, ok := negotiated(w, r)
	if !ok {
		return
	}
	doc, sum, ok := h.readProject(w, r, project)
	if !ok {
		return
	}
	open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(doc)), nil }
	h.page.writePage(w, r, project, media, sum, &upstream.Document{Digest: blob.Sum(doc)}, open,
		func(err error) { h.hosted.Fail(w, r, coords(project, ""), err) })
}

// serveJSON answers a JSON API request (ADR 0104) from the same page, and
// the metadata of the release described.
func (h *HostedHandler) serveJSON(w http.ResponseWriter, r *http.Request, rt route) {
	doc, sum, ok := h.readProject(w, r, rt.project)
	if !ok {
		return
	}
	open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(doc)), nil }
	h.page.writeJSONAPI(w, r, rt, sum, open, func(ctx context.Context, key string, _ []fileEntry) (described, error) {
		return h.describeRelease(ctx, rt.project, key)
	}, func(err error) { h.hosted.Fail(w, r, coords(rt.project, ""), err) })
}

// describeRelease tells of version key of project what its release was
// first uploaded with. Nobody was asked about its vulnerabilities.
func (h *HostedHandler) describeRelease(ctx context.Context, project, key string) (described, error) {
	release, _ := canonicalVersion(key)
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, project, release)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return described{}, err
	}
	return described{info: infoFrom(project, storedFields(v.Metadata))}, nil
}

// storedFields are the core metadata fields of a release's stored metadata
// (uploadForm.metadata): strings, and lists of them.
func storedFields(metadata []byte) infoFields {
	var md map[string]json.RawMessage
	if json.Unmarshal(metadata, &md) != nil {
		return nil
	}
	out := infoFields{}
	for name := range md {
		if s := memberOf[*string](md, name); s != nil {
			out[name] = []string{*s}
		} else if l := memberOf[[]string](md, name); len(l) > 0 {
			out[name] = l
		}
	}
	return out
}

// readProject authorizes a read of project and returns the PEP 691 page of
// its stored files with its scan, or answers the request itself and returns
// false.
func (h *HostedHandler) readProject(w http.ResponseWriter, r *http.Request, project string) ([]byte, *summary, bool) {
	c := coords(project, "")
	if err := h.hosted.Authorize(r, auth.ActionRead, project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return nil, nil, false
	}
	doc, err := h.projectDocument(r.Context(), project)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return nil, nil, false
	}
	if doc == nil {
		h.hosted.PackageNotFound(w, r, c, project)
		return nil, nil, false
	}
	sum, err := scan(bytes.NewReader(doc), project, "")
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("pypi: hosted page of %s: %w", project, err))
		return nil, nil, false
	}
	return doc, sum, true
}

// projectDocument builds the PEP 691 JSON page of project's stored files,
// in path order, or returns nil when it has none.
func (h *HostedHandler) projectDocument(ctx context.Context, project string) ([]byte, error) {
	var files []meta.HostedFile
	after := ""
	for len(files) < maxListScan {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: project, After: after, Limit: listPage})
		if err != nil {
			return nil, err
		}
		files = append(files, page...)
		if len(page) < listPage {
			break
		}
		after = page[len(page)-1].Path
	}
	if len(files) == 0 {
		return nil, nil
	}
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, project)
	if err != nil {
		return nil, err
	}
	attested := h.attestedFiles(ctx, project)
	requires := make(map[string]string, len(versions))
	yanks := map[string]any{}
	for _, v := range versions {
		if yanked, reason := Yanked(v.Deprecated); yanked && reason != "" {
			yanks[v.Version] = reason
		} else if yanked {
			yanks[v.Version] = true
		}
		var md struct {
			RequiresPython string `json:"requires_python"`
		}
		if json.Unmarshal(v.Metadata, &md) == nil && md.RequiresPython != "" {
			requires[v.Version] = md.RequiresPython
		}
	}
	doc := struct {
		Meta struct {
			APIVersion string `json:"api-version"`
		} `json:"meta"`
		Name  string     `json:"name"`
		Files []pageFile `json:"files"`
	}{Name: project, Files: make([]pageFile, 0, len(files))}
	doc.Meta.APIVersion = apiVersion
	for _, f := range files {
		pf := pageFile{
			Filename:   f.Path[strings.LastIndexByte(f.Path, '/')+1:],
			URL:        "files/" + f.Path,
			Hashes:     map[string]string{"sha256": f.Digest.Hex()},
			Size:       f.Size,
			UploadTime: f.CreatedAt.UTC().Format(uploadTimeLayout),
		}
		if rp, ok := requires[f.Version]; ok {
			pf.RequiresPython = &rp
		}
		pf.Yanked = yanks[f.Version]
		pf.CoreMetadata = h.hasCoreMetadata(ctx, f, pf.Filename)
		if fileVer, ok := fileVersion(project, pf.Filename); ok && attested[[2]string{f.Version, f.Digest.String()}] {
			pf.Provenance = integrityPath(project, fileVer, pf.Filename)[1:]
		}
		doc.Files = append(doc.Files, pf)
	}
	return json.Marshal(doc)
}

// serveFile answers a stored distribution file. Policy judges its version,
// published when the version's first file was uploaded, and then the file
// by its own upload time, as the proxy judges a download. A wheel's core
// metadata (PEP 658) is judged as the wheel is and read out of it.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	path := storedPath(rt.project, rt.version, rt.file)
	c := coords(rt.project, "")
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	notFound := "not found: " + path
	if rt.metadata && !isWheel(rt.file) {
		format.WriteTextError(w, http.StatusNotFound, notFound+metadataSuffix)
		return
	}
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, notFound)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	c = coords(rt.project, versionKey(rt.version))
	res, ok := h.judged(w, r, c, f, rt.file)
	if !ok {
		return
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	if rt.metadata {
		md, err := coreMetadata(ctx, h.deps.Blobs, f.Digest, f.Size, rt.file, 0)
		switch {
		case err != nil:
			h.hosted.Fail(w, r, c, err)
		case len(md) == 0:
			format.WriteTextError(w, http.StatusNotFound, notFound+metadataSuffix+": the wheel has no METADATA that can be read")
		default:
			hdr.Set("X-Content-Type-Options", "nosniff")
			hosted.WriteGenerated(w, r, fileContentType, md)
		}
		return
	}
	etag := `"` + f.Digest.Hex() + `"`
	hdr.Set("ETag", etag)
	hdr.Set("Last-Modified", f.CreatedAt.UTC().Format(http.TimeFormat))
	// Retention keys a hosted version by its stored (canonical) version,
	// not by the coordinates policy judges ("1" for a 1.0.0 file).
	unit := coords(f.Name, f.Version)
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		h.deps.Touch(h.repo, unit)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var body io.ReadCloser
	if r.Method == http.MethodHead {
		// HEAD sends no bytes; the blob must still be there.
		_, err = h.deps.Blobs.Stat(ctx, f.Digest)
	} else {
		body, _, err = h.deps.Blobs.Get(ctx, f.Digest)
	}
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("pypi: reading the content of %s: %w", path, err))
		return
	}
	hdr.Set("Content-Type", fileContentType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.WriteHeader(http.StatusOK)
	if body == nil {
		return
	}
	defer body.Close()
	n, err := format.CopyHoldingLast(w, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "pypi: file stream failed", "repo", h.repo, "path", path, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, unit, f.Path)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: c, Policy: &res, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "pypi: audit serve", "repo", h.repo, "path", path, "err", err)
	}
}

// judged judges a request for stored file f (its download or its
// provenance, named name in messages) at coordinates c (evaluateFile). It
// answers the request itself and returns false when the evaluation fails
// or refuses (403, audited); otherwise it returns the result.
func (h *HostedHandler) judged(w http.ResponseWriter, r *http.Request, c coord.Coordinates, f meta.HostedFile, name string) (policy.Result, bool) {
	ctx := r.Context()
	res, err := h.evaluateFile(ctx, c, f)
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return res, false
	case res.Refused():
		req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
		if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
			h.log.ErrorContext(ctx, "pypi: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteTextError(w, http.StatusForbidden,
			fmt.Sprintf("%s==%s (%s) is refused by stowhouse policy rule %s", c.Name, f.Version, name, format.RefusalText(res)))
		return res, false
	}
	return res, true
}

// evaluateFile judges a download of f, at coordinates c: its version
// first, published when the release was (its first upload), with the
// file's SHA-256 as the artifact digest the provenance rules bind
// attestations to, then the file by its own upload time. The result
// carries the file check's dry-run findings too.
func (h *HostedHandler) evaluateFile(ctx context.Context, c coord.Coordinates, f meta.HostedFile) (policy.Result, error) {
	published := f.CreatedAt
	var licences []string
	if v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.Name, f.Version); err == nil {
		published, licences = v.CreatedAt, StoredLicences(v.Metadata)
	} else if !errors.Is(err, meta.ErrNotFound) {
		return policy.Result{}, err
	}
	name := f.Path[strings.LastIndexByte(f.Path, '/')+1:]
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: published, Licences: licences, ArtifactDigest: f.Digest.String(), ArtifactName: name}, nil
	}))
	if err != nil || res.Refused() {
		return res, err
	}
	fres, err := h.deps.Policy.EvaluateUpload(ctx, c, name, f.CreatedAt)
	if err != nil || fres.Refused() {
		return fres, err
	}
	return withFileFindings(res, fres), nil
}

// deleteFile removes a stored file, and its release when no file of the
// release is left. The store does both in one transaction, so a file
// being uploaded to the release at the same time keeps it. The project
// list therefore never names a project without files.
func (h *HostedHandler) deleteFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	path := storedPath(rt.project, rt.version, rt.file)
	c := coords(rt.project, versionKey(rt.version))
	if err := h.hosted.Authorize(r, auth.ActionDelete, rt.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+path)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, []meta.HostedFile{f})
	w.WriteHeader(http.StatusNoContent)
}
