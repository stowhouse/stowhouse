package pub

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// filesPage is how many files of a package one query lists.
const filesPage = 1000

// HostedHandler serves the packages of one hosted repository. It is safe for
// concurrent use. Beside what every pub repository answers:
//
//   - GET api/packages/versions/new, POST api/packages/versions/newUpload and
//     GET api/packages/versions/newUploadFinish are the three steps of `dart
//     pub publish`. The archive is checked and published by the POST; the
//     last step only says so.
//   - PUT packages/<package>/versions/<version>.tar.gz stores an archive
//     without the client, and is answered 201, or 200 when it replaced a
//     version under allow_redeploy.
//   - DELETE of that path removes the version.
//
// The name and the version of a package are those of the pubspec.yaml in its
// archive.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// NewHosted returns the handler for repo, a hosted pub repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatPub {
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

const uploadMessage = "an archive is published with `dart pub publish`, or stored at packages/<package>/versions/<version>.tar.gz, " +
	"with the name and the version of its pubspec.yaml"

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
		if f.kind != kindUpload {
			writeError(w, http.StatusBadRequest, uploadMessage)
			return
		}
		h.post(w, r)
		return
	case http.MethodPut, http.MethodDelete:
		if f.kind != kindArchive || p != archivePath(f.name, f.version) {
			writeError(w, http.StatusBadRequest, uploadMessage)
			return
		}
		if r.Method == http.MethodPut {
			h.put(w, r, f)
		} else {
			h.delete(w, r, f)
		}
		return
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var err error
	switch f.kind {
	case kindNew:
		err = h.serveNew(w, r)
	case kindFinish:
		err = h.serveFinish(w, r)
	case kindListing:
		err = h.serveListing(w, r, f)
	case kindVersion:
		err = h.serveVersion(w, r, f)
	case kindAdvisories:
		err = h.serveAdvisories(w, r, f)
	case kindArchive:
		err = h.serveArchive(w, r, f)
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if err != nil {
		h.hosted.Fail(w, r, f.coords(), err)
	}
}

// newDoc is the answer to the first step of a publish: where the archive is
// sent, and with which form fields before it.
type newDoc struct {
	URL    string            `json:"url"`
	Fields map[string]string `json:"fields"`
}

// serveNew answers the first step of a publish. Which package it is of is
// known only from the archive, so what the token may write is decided when
// that arrives.
func (h *HostedHandler) serveNew(w http.ResponseWriter, r *http.Request) error {
	if h.deps.Auth != nil && auth.IdentityFrom(r.Context()).IsAnonymous() {
		// The 401 that makes the client say how a token is added.
		return h.deps.Auth.Authorize(auth.Identity{}, h.repo, auth.ActionWrite, "")
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	writeDocument(w, r, newDoc{URL: h.url(r) + "/" + uploadPath, Fields: map[string]string{}})
	return nil
}

// successDoc is the answer to the last step of a publish. The client prints
// the message.
type successDoc struct {
	Success struct {
		Message string `json:"message"`
	} `json:"success"`
}

// serveFinish answers the last step of a publish: the version the POST
// published is there.
func (h *HostedHandler) serveFinish(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	name, vers := q.Get("name"), q.Get("version")
	if !validName(name) || !validVersion(vers) {
		return hosted.Invalid("this is the last step of a publish, which the answer to the upload names")
	}
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		return err
	}
	if _, err := h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, name, vers); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			return hosted.Invalid("%s %s was not published: the upload did not succeed", name, vers)
		}
		return err
	}
	var d successDoc
	d.Success.Message = "Published " + name + " " + vers + " to " + h.repo + "."
	w.Header().Set("Cache-Control", "no-store")
	writeDocument(w, r, d)
	return nil
}

// beginUpload is what an upload checks before its body is read. name is ""
// when only the archive says it.
func (h *HostedHandler) beginUpload(r *http.Request, f ref) error {
	if f.name != "" {
		if err := h.hosted.Authorize(r, auth.ActionWrite, f.name); err != nil {
			return err
		}
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
		if f.name != "" {
			if err := h.hosted.CheckAbsent(r.Context(), archivePath(f.name, f.version)); err != nil {
				return err
			}
		}
	}
	return h.hosted.CheckSize(r)
}

// post answers the second step of a publish: a form with the archive as its
// file. The answer to a published archive is 204 with the URL of the last
// step, as an object store answers the upload on pub.dev.
//
// A refusal is answered as an object store answers one, in XML: the client
// prints the code and the message of that, and nothing of another body.
func (h *HostedHandler) post(w http.ResponseWriter, r *http.Request) {
	var f ref
	xw := &storeErrors{ResponseWriter: w}
	defer xw.finish()
	w = xw
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	if err := h.beginUpload(r, f); err != nil {
		fail(err)
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		fail(hosted.Invalid("the upload is not a multipart form; %s", uploadMessage))
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		fail(hosted.Invalid("the upload is not a multipart form: %v", err))
		return
	}
	var stored *hosted.Stored
	for stored == nil {
		part, err := mr.NextPart()
		if err != nil {
			fail(hosted.Invalid("the form has no part named file with the archive"))
			return
		}
		if part.FormName() != "file" {
			continue
		}
		s, err := h.hosted.Upload(r.Context(), part, hosted.Expect{})
		if err != nil {
			fail(err)
			return
		}
		stored = &s
	}
	spec, err := h.check(r, &f, *stored)
	if err == nil {
		_, err = h.publish(r, f, *stored, spec)
	}
	if err != nil {
		fail(err)
		return
	}
	q := url.Values{"name": {f.name}, "version": {f.version}}
	w.Header().Set("Location", h.url(r)+"/"+finishPath+"?"+q.Encode())
	w.WriteHeader(http.StatusNoContent)
}

// check reads the pubspec of a stored archive. f is the version the request
// names, which the pubspec must be of, or is set to the pubspec's when the
// request names none; the token must then be allowed to write it.
func (h *HostedHandler) check(r *http.Request, f *ref, stored hosted.Stored) (pubspec, error) {
	spec, err := readStored(r.Context(), h.deps.Blobs, stored.Digest)
	if errors.Is(err, errArchive) {
		return nil, hosted.Invalid("%v", err)
	}
	if err != nil {
		return nil, err
	}
	name, vers := spec.str("name"), spec.str("version")
	if f.name == "" {
		f.kind, f.name, f.version = kindArchive, name, vers
		if err := h.hosted.Authorize(r, auth.ActionWrite, name); err != nil {
			return nil, err
		}
		if !h.hosted.Redeploy() {
			if err := h.hosted.CheckAbsent(r.Context(), archivePath(name, vers)); err != nil {
				return nil, err
			}
		}
		return spec, nil
	}
	if name != f.name || vers != f.version {
		return nil, hosted.Invalid("the archive's %s says it is %s %s, not %s %s", pubspecName, name, vers, f.name, f.version)
	}
	return spec, nil
}

// put answers a PUT of an archive.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, f ref) {
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	if err := h.beginUpload(r, f); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	spec, err := h.check(r, &f, stored)
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, f, stored, spec)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+archivePath(f.name, f.version))
	}
	b, _ := json.Marshal(map[string]string{"path": archivePath(f.name, f.version), "name": f.name, "version": f.version, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// publish publishes the stored archive, whose pubspec is spec, as f.
func (h *HostedHandler) publish(r *http.Request, f ref, stored hosted.Stored, spec pubspec) (replaced bool, err error) {
	ctx, co := r.Context(), f.coords()
	// 1.0.0 and 1.0.0+1 are one version to the client's solver.
	sums, err := h.deps.Hosted.ListHostedVersionSummaries(ctx, h.repo, f.name)
	if err != nil {
		return false, err
	}
	for _, s := range sums {
		if s.Version != f.version && SameVersion(s.Version, f.version) {
			return false, &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
				Msg: f.name + " is stored as version " + s.Version + ", which differs from " + f.version + " only in what follows the '+'"}
		}
	}
	md, err := json.Marshal(spec)
	if err != nil {
		return false, err
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: archiveName(f.name, f.version),
	})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    f.name,
		Version: &meta.HostedVersion{Version: f.version, Metadata: md},
		Files:   []meta.HostedFile{stored.File(archivePath(f.name, f.version), ArchiveContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, spec.describe(f.name, f.version))
	return replaced, nil
}

// describe is what search indexes of the package.
func (p pubspec) describe(name, vers string) format.Description {
	d := format.Description{Name: name, Version: vers, Description: p.str("description")}
	_ = json.Unmarshal(p["topics"], &d.Keywords)
	return d
}

// delete removes a version.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, f.name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, f.name, f.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+f.name+" "+f.version)
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// archives returns the archives of the package name by version.
func (h *HostedHandler) archives(ctx context.Context, name string) (map[string]meta.HostedFile, error) {
	out := map[string]meta.HostedFile{}
	filter := meta.HostedFileFilter{Repo: h.repo, Name: name, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return nil, err
		}
		for _, f := range page {
			if HostedFilePath(name, f.Version, f.Path) {
				out[f.Version] = f
			}
		}
		if len(page) < filesPage {
			return out, nil
		}
		filter.After = page[len(page)-1].Path
	}
}

func hostedInfo(name string, v meta.HostedVersion) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(name, v.Version), Published: v.CreatedAt}
}

// hostedDoc is a stored version as the API describes it.
func hostedDoc(v meta.HostedVersion, file meta.HostedFile, base string) versionDoc {
	spec := json.RawMessage(v.Metadata)
	if !json.Valid(spec) {
		spec = json.RawMessage(`{}`)
	}
	return versionDoc{
		Version: v.Version, ArchiveURL: base + "/" + file.Path, ArchiveSHA256: file.Digest.Hex(),
		Pubspec: spec, Published: v.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

// serveListing answers the versions of a package that policy allows.
func (h *HostedHandler) serveListing(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		return err
	}
	all, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, f.name)
	if err != nil {
		return err
	}
	files, err := h.archives(ctx, f.name)
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(v meta.HostedVersion) bool { _, ok := files[v.Version]; return !ok })
	if len(all) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.name)
		return nil
	}
	infos := make([]policy.VersionInfo, len(all))
	for i, v := range all {
		infos[i] = hostedInfo(f.name, v)
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	base := h.url(r)
	d := listingDoc{Name: f.name, Versions: make([]versionDoc, 0, len(all))}
	var first *policy.Result
	for _, v := range all {
		if res, no := refused[v.Version]; no {
			if first == nil {
				first = &res
			}
			continue
		}
		d.Versions = append(d.Versions, hostedDoc(v, files[v.Version], base))
	}
	if len(d.Versions) == 0 {
		writeError(w, http.StatusForbidden, "no version of "+f.name+" is allowed here; "+refusedMessage(first.Coordinates, *first))
		return nil
	}
	sortVersions(d.Versions)
	d.Latest = latest(d.Versions, "")
	writeDocument(w, r, d)
	return nil
}

// stored returns the version f names and its archive.
func (h *HostedHandler) stored(r *http.Request, f ref) (v meta.HostedVersion, file meta.HostedFile, err error) {
	if err = h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		return v, file, err
	}
	if v, err = h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, f.name, f.version); err == nil {
		file, err = h.deps.Hosted.GetHostedFile(r.Context(), h.repo, archivePath(f.name, f.version))
	}
	return v, file, err
}

func (h *HostedHandler) notFound(w http.ResponseWriter, r *http.Request, f ref) {
	// With the claim of a name that has no versions left, for a group.
	if sums, err := h.deps.Hosted.ListHostedVersionSummaries(r.Context(), h.repo, f.name); err == nil && len(sums) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.name)
		return
	}
	writeError(w, http.StatusNotFound, "not found: "+f.name+" "+f.version)
}

// serveVersion answers one version.
func (h *HostedHandler) serveVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	v, file, err := h.stored(r, f)
	if errors.Is(err, meta.ErrNotFound) {
		h.notFound(w, r, f)
		return nil
	}
	if err != nil {
		return err
	}
	refused, would, err := h.hosted.JudgeDocument(r, hostedInfo(f.name, v))
	if err != nil {
		return err
	}
	if res, no := refused[v.Version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(f.coords(), res))
		return nil
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	writeDocument(w, r, hostedDoc(v, file, h.url(r)))
	return nil
}

// serveAdvisories answers that a package of this repository has no security
// advisories: nobody publishes any for it.
func (h *HostedHandler) serveAdvisories(w http.ResponseWriter, r *http.Request, f ref) error {
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		return err
	}
	sums, err := h.deps.Hosted.ListHostedVersionSummaries(r.Context(), h.repo, f.name)
	if err != nil {
		return err
	}
	if len(sums) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.name)
		return nil
	}
	writeDocument(w, r, advisoriesDoc{Advisories: []json.RawMessage{}})
	return nil
}

// serveArchive answers a stored archive.
func (h *HostedHandler) serveArchive(w http.ResponseWriter, r *http.Request, f ref) error {
	co := f.coords()
	v, file, err := h.stored(r, f)
	if errors.Is(err, meta.ErrNotFound) {
		h.notFound(w, r, f)
		return nil
	}
	if err != nil {
		return err
	}
	info := hostedInfo(f.name, v)
	info.ArtifactDigest, info.ArtifactName = file.Digest.String(), archiveName(f.name, f.version)
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(co, res) })
	if !ok {
		return nil
	}
	format.Sandbox(w.Header())
	w.Header().Set("Cache-Control", "no-cache")
	h.hosted.ServeJudged(w, r, file, co, res)
	return nil
}

// storeErrors passes an answer through, with an error of this package's
// form (writeError) written as the XML of an object store's instead:
//
//	<?xml version='1.0' encoding='UTF-8'?><Error><Code>...</Code><Message>...</Message></Error>
type storeErrors struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (s *storeErrors) WriteHeader(code int) {
	if s.status != 0 {
		return
	}
	if s.status = code; code < http.StatusBadRequest {
		s.ResponseWriter.WriteHeader(code)
	}
}

func (s *storeErrors) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.WriteHeader(http.StatusOK)
	}
	if s.status < http.StatusBadRequest {
		return s.ResponseWriter.Write(p)
	}
	return s.body.Write(p)
}

// finish writes the error that was held back.
func (s *storeErrors) finish() {
	if s.status < http.StatusBadRequest {
		return
	}
	var d errorDoc
	if json.Unmarshal(s.body.Bytes(), &d) != nil || d.Error.Message == "" {
		d.Error.Code, d.Error.Message = format.ErrorCode(s.status), strings.TrimSpace(s.body.String())
	}
	var out bytes.Buffer
	out.WriteString("<?xml version='1.0' encoding='UTF-8'?><Error><Code>")
	_ = xml.EscapeText(&out, []byte(d.Error.Code))
	out.WriteString("</Code><Message>")
	_ = xml.EscapeText(&out, []byte(d.Error.Message))
	out.WriteString("</Message></Error>\n")
	hdr := s.Header()
	hdr.Set("Content-Type", "application/xml; charset=utf-8")
	hdr.Del("Content-Length")
	s.ResponseWriter.WriteHeader(s.status)
	_, _ = s.ResponseWriter.Write(out.Bytes())
}
