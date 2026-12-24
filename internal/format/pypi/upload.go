package pypi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// The legacy upload API (what twine and uv publish speak, PyPI's
// "/legacy/") is one multipart/form-data POST per distribution file: the
// form fields ":action" (file_upload), "protocol_version" (1), "name",
// "version", "filetype" (sdist or bdist_wheel), "sha256_digest", the
// file's core metadata ("requires_python", "summary", "classifiers" and
// the rest, multi-valued fields repeated), and the file itself in the part
// named "content". A PEP 740 client adds the file's attestations, a JSON
// array, in the field "attestations" (see attestations.go), which is read
// once the whole form is.
//
// The file streams into the blob store, never held in memory or on local
// disk: twine and uv send it after every field it is checked against
// (uv publish sends "attestations" after it), so when
// "content" arrives the request is checked and authorized and the part
// handed to hosted.Repo.Upload as it is read. A "content" part that
// arrives before every field it is checked against (distutils' upload
// sent the file first) is refused with 400: accepting it would mean
// spooling up to hosted.max_upload_bytes before knowing whether the
// principal may write the project at all. Every other part is a field read
// into memory, each bounded by maxFieldBytes and all of them together by
// maxFormBytes, so a giant field cannot exhaust memory.
//
// A release is keyed by its canonical version (canonicalVersion: "1.0" and
// "1.0.0" are one release, as pip treats them), and holds at most one
// sdist and one wheel per wheel tag set (sameDistribution), whatever the
// file names' spelling: without allow_redeploy a second one is 409, with
// it the new file replaces the old. Files keep the path
// "<project>/<version as the file name spells it>/<file name>".
//
// md5_digest and blake2_256_digest are not checked: sha256_digest is
// required, and checked against the bytes before anything is stored.

// Form bounds. Variables so that tests can shrink them.
var (
	// maxFieldBytes bounds one form field. A long README (the
	// "description" field) is the largest field clients send.
	maxFieldBytes = 1 << 20
	// maxFormBytes bounds all the fields of one upload together.
	maxFormBytes = 4 << 20
	// maxFormParts bounds the parts of one upload.
	maxFormParts = 1000
)

// Upload form field names the handler interprets.
const (
	fieldAction   = ":action"
	fieldProtocol = "protocol_version"
	fieldName     = "name"
	fieldVersion  = "version"
	fieldFiletype = "filetype"
	fieldSHA256   = "sha256_digest"
	fieldContent  = "content"
)

// requiredFields are what an upload must carry, besides its content.
var requiredFields = [...]string{fieldAction, fieldProtocol, fieldName, fieldVersion, fieldFiletype, fieldSHA256}

// metadataFields are the core metadata fields stored with a version, by
// whether they may repeat. Fields outside the list are ignored.
var metadataFields = map[string]bool{
	"metadata_version": false, "name": false, "version": false, "summary": false, "description": false,
	"description_content_type": false, "author": false, "author_email": false, "maintainer": false,
	"maintainer_email": false, "license": false, "license_expression": false, "keywords": false,
	"home_page": false, "download_url": false, "requires_python": false,
	"classifiers": true, "platform": true, "supported_platform": true, "requires_dist": true,
	"provides_dist": true, "obsoletes_dist": true, "requires_external": true, "project_urls": true,
	"provides_extra": true, "dynamic": true, "license_file": true, "license_files": true,
}

// uploadForm holds the fields of an upload form read so far.
type uploadForm struct {
	fields map[string][]string
	bytes  int
	parts  int
}

func newUploadForm() *uploadForm { return &uploadForm{fields: map[string][]string{}} }

// tooLarge is the 413 Error of a form part over a limit.
func tooLarge(format string, args ...any) *hosted.Error {
	return &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge, Msg: fmt.Sprintf(format, args...)}
}

// formError maps an error reading the multipart body to the Error to
// answer: 413 when the body passed its overall limit, 400 otherwise.
func formError(err error) error {
	var he *hosted.Error
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &he):
		return he
	case errors.As(err, &mbe):
		return tooLarge("upload body is larger than %d bytes", mbe.Limit)
	}
	return hosted.Invalid("malformed multipart upload: %v", err)
}

// count counts one more part.
func (f *uploadForm) count() error {
	f.parts++
	if f.parts > maxFormParts {
		return hosted.Invalid("upload form has more than %d parts", maxFormParts)
	}
	return nil
}

// add reads the field part p into f.
func (f *uploadForm) add(p io.Reader, name string) error {
	if name == "" {
		return hosted.Invalid("upload form part without a field name")
	}
	b, err := io.ReadAll(io.LimitReader(p, int64(maxFieldBytes)+1))
	switch {
	case err != nil:
		return formError(err)
	case len(b) > maxFieldBytes:
		return tooLarge("upload form field %q is larger than %d bytes", name, maxFieldBytes)
	}
	f.bytes += len(b)
	if f.bytes > maxFormBytes {
		return tooLarge("upload form fields are larger than %d bytes together", maxFormBytes)
	}
	if !utf8.Valid(b) || strings.IndexByte(string(b), 0) >= 0 {
		return hosted.Invalid("upload form field %q is not UTF-8 text", name)
	}
	f.fields[name] = append(f.fields[name], string(b))
	return nil
}

// missing returns the first required field that has not arrived, or ""
// when the content can be checked as it streams.
func (f *uploadForm) missing() string {
	for _, name := range requiredFields {
		if len(f.fields[name]) == 0 {
			return name
		}
	}
	return ""
}

// describe is the package search description of an upload of version of
// project: the "summary" and "keywords" core metadata fields (keywords
// separated by commas, or by spaces in older metadata). The version is the
// one uploaded, the release the project was last published with.
func (f *uploadForm) describe(project, version string) format.Description {
	return describeFields(f.fields, project, version)
}

// describeFields is describe of a release with the core metadata fields.
func describeFields(fields map[string][]string, project, version string) format.Description {
	first := func(name string) string {
		if v := fields[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	kw := first("keywords")
	sep := func(r rune) bool { return r == ',' }
	if !strings.Contains(kw, ",") {
		sep = func(r rune) bool { return r == ' ' }
	}
	return format.Description{Name: project, Version: version, Description: first("summary"), Keywords: strings.FieldsFunc(kw, sep)}
}

// single returns the one value of a required field.
func (f *uploadForm) single(name string) (string, error) {
	switch v := f.fields[name]; len(v) {
	case 0:
		return "", hosted.Invalid("upload form field %q is required", name)
	case 1:
		return strings.TrimSpace(v[0]), nil
	}
	return "", hosted.Invalid("upload form field %q is given more than once", name)
}

// maxFilenameBytes bounds an uploaded file's name, which is part of the
// file's stored path, a primary key: PyPI's own limit.
const maxFilenameBytes = 255

// upload is a checked upload: where its file goes and what it must hash to.
type upload struct {
	// project is the normalized project name, version the canonical
	// version (canonicalVersion), the release's key in the store, and
	// coordVersion the PEP 440 normalized version of the file name
	// (versionKey), the version policy judges, as for a proxy.
	project, version, coordVersion string
	// filename is the distribution file name; path its repository path,
	// under the version as the file name spells it.
	filename, path string
	want           hosted.Expect
}

func (u upload) coords() coord.Coordinates { return coords(u.project, u.coordVersion) }

// check validates the form's fields against the uploaded file's name:
// the action and protocol version, a project name and a PEP 440 version
// that make valid coordinates, a supported filetype whose file extension
// matches, a file name of at most maxFilenameBytes that is a distribution
// of that project and version (uploadFileVersion), and a SHA-256 digest.
func (f *uploadForm) check(filename string) (upload, error) {
	var vals [len(requiredFields)]string
	for i, name := range requiredFields {
		v, err := f.single(name)
		if err != nil {
			return upload{}, err
		}
		vals[i] = v
	}
	action, protocol, name, ver, filetype, digest := vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]
	switch {
	case action != "file_upload":
		return upload{}, hosted.Invalid("unsupported :action %q: this repository accepts file_upload only", action)
	case protocol != "1":
		return upload{}, hosted.Invalid("unsupported protocol_version %q: want 1", protocol)
	case !validProject(name):
		return upload{}, hosted.Invalid("invalid project name %q", name)
	case !safeVersion(ver):
		return upload{}, hosted.Invalid("invalid version %q", ver)
	case len(filename) > maxFilenameBytes:
		return upload{}, hosted.Invalid("file name is longer than %d bytes", maxFilenameBytes)
	case !safeFilename(filename):
		return upload{}, hosted.Invalid("invalid file name %q", filename)
	}
	canonical, ok := canonicalVersion(ver)
	if !ok {
		return upload{}, hosted.Invalid("version %q is not a valid PEP 440 version", ver)
	}
	lower := strings.ToLower(filename)
	switch filetype {
	case "bdist_wheel":
		if !strings.HasSuffix(lower, ".whl") {
			return upload{}, hosted.Invalid("a bdist_wheel upload must be a .whl file, not %q", filename)
		}
	case "sdist":
		if !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".zip") {
			return upload{}, hosted.Invalid("an sdist upload must be a .tar.gz or .zip file, not %q", filename)
		}
	default:
		return upload{}, hosted.Invalid("unsupported filetype %q: want sdist or bdist_wheel", filetype)
	}
	project := normalize(name)
	fileVer, ok := uploadFileVersion(project, filename, canonical)
	if !ok {
		return upload{}, hosted.Invalid("file %q is not a distribution of %s %s", filename, name, ver)
	}
	d, err := blob.ParseHex(strings.ToLower(digest))
	if err != nil {
		return upload{}, hosted.Invalid("sha256_digest is not 64 hex digits")
	}
	u := upload{project: project, version: canonical, coordVersion: versionKey(fileVer), filename: filename,
		path: storedPath(project, fileVer, filename), want: hosted.Expect{SHA256: d}}
	if policy.CheckCoordinates(u.coords()) != nil {
		return upload{}, hosted.Invalid("%s %s is not a valid package version", name, ver)
	}
	return u, nil
}

// metadata returns the version's metadata: the core metadata fields of
// the form as a JSON object, multi-valued ones as arrays.
func (f *uploadForm) metadata() []byte {
	md := map[string]any{}
	for name, vals := range f.fields {
		multi, ok := metadataFields[name]
		switch {
		case !ok:
		case multi:
			md[name] = vals
		default:
			md[name] = vals[0]
		}
	}
	b, _ := json.Marshal(md)
	return b
}

// partReader reads an upload's content part, turning a failure to read
// the body into the Error to answer, so that hosted.Repo.Upload passes it
// through instead of answering 500.
type partReader struct{ r io.Reader }

func (p partReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, formError(err)
	}
	return n, err
}

// upload answers a legacy upload POST: read the form, check it, authorize
// the write to its project, store the file and publish it.
func (h *HostedHandler) upload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var c coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	// The multipart form overstates the file, so only a repository at its
	// quota is refused before the body is read, and not a redeploy, which
	// can free bytes: then the transaction decides.
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, meta.UnknownSize); err != nil {
			fail(err)
			return
		}
	}
	limit := h.hosted.MaxUploadBytes() + int64(maxFormBytes) + 1<<20
	if r.ContentLength > limit {
		fail(tooLarge("upload body is larger than %d bytes", limit))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	mr, err := r.MultipartReader()
	if err != nil {
		fail(hosted.Invalid("an upload must be a multipart/form-data body: %v", err))
		return
	}
	form := newUploadForm()
	var (
		up     upload
		stored *hosted.Stored
	)
	err = readForm(mr, form, func(p io.Reader, filename string) error {
		if stored != nil {
			return hosted.Invalid("upload form has more than one %q part", fieldContent)
		}
		if missing := form.missing(); missing != "" {
			return hosted.Invalid("upload form field %q is required before the %q part (twine and uv send every field first)",
				missing, fieldContent)
		}
		// Check the form, authorize the write and refuse a file that
		// exists before any of it is stored.
		u, err := form.check(filename)
		if err != nil {
			return err
		}
		up, c = u, u.coords()
		if err := h.hosted.Authorize(r, auth.ActionWrite, u.project); err != nil {
			return err
		}
		if err := h.checkAbsent(ctx, u); err != nil {
			return err
		}
		s, err := h.hosted.Upload(ctx, p, up.want)
		if err != nil {
			return err
		}
		stored = &s
		return nil
	})
	if err != nil {
		fail(err)
		return
	}
	if stored == nil {
		fail(hosted.Invalid("upload form has no %q part", fieldContent))
		return
	}
	// Fields after the content must agree with those it was checked
	// against.
	u, err := form.check(up.filename)
	if err == nil && (u.path != up.path || u.version != up.version || u.want.SHA256 != up.want.SHA256) {
		err = hosted.Invalid("upload form fields changed after the %q part", fieldContent)
	}
	if err != nil {
		fail(err)
		return
	}
	var checked []*provenance.Checked
	if vals := form.fields[fieldAttestations]; len(vals) > 0 {
		if checked, err = h.checkAttestations(vals, *stored, up.filename); err != nil {
			fail(err)
			return
		}
	}
	if _, err := h.publish(ctx, r, up, form, *stored, checked); err != nil {
		fail(err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK\n"))
}

// publish asks the rules about the stored upload up and publishes it,
// adding it to its version (created by the release's first file, whose
// metadata, form's, the version keeps), and reports whether it replaced a
// file.
func (h *HostedHandler) publish(ctx context.Context, r *http.Request, up upload, form *uploadForm, stored hosted.Stored, checked []*provenance.Checked) (replaced bool, err error) {
	c := up.coords()
	// The rules see the upload's own attestations without them being
	// stored, so a refused upload leaves nothing (ADR 0034).
	checkCtx := ctx
	for _, chk := range checked {
		checkCtx = provenance.WithPending(checkCtx, c, chk, provenance.SourcePyPIUpload)
	}
	check, err := h.hosted.CheckPublish(checkCtx, policy.VersionInfo{
		Coordinates: c, ArtifactDigest: stored.Digest.String(), ArtifactName: up.filename, Licences: form.licences(),
	})
	if err != nil {
		return false, err
	}
	// Stored under the release key, as the release is (ADR 0034): what
	// retention, bundle export and the facts sweep match them by.
	if err := h.saveAttestations(ctx, coords(up.project, up.version), checked); err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:         up.project,
		Version:      &meta.HostedVersion{Version: up.version, Metadata: form.metadata()},
		AddToVersion: true,
		SameFile:     SameFile,
		Files:        []meta.HostedFile{stored.File(up.path, fileContentType)},
		Claim:        true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, form.describe(up.project, up.version))
	return replaced, nil
}

// checkAbsent refuses, before anything is stored, an upload of a file the
// release has already, at its path or under another spelling
// (sameDistribution), in a repository that does not redeploy. Publish
// checks again in its transaction, which decides a race.
func (h *HostedHandler) checkAbsent(ctx context.Context, u upload) error {
	if err := h.hosted.CheckAbsent(ctx, u.path); err != nil || h.hosted.Redeploy() {
		return err
	}
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: u.project, After: after, Limit: listPage})
		if err != nil {
			return err
		}
		for _, f := range page {
			if f.Version == u.version && sameDistribution(baseName(f.Path), u.filename) {
				return &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
					Msg: fmt.Sprintf("%s %s already has %s, the same distribution as %s (a release has one sdist, and one wheel per tag set), and repository %s does not allow redeploying",
						u.project, u.version, baseName(f.Path), u.filename, h.repo)}
			}
		}
		if len(page) < listPage {
			return nil
		}
		after = page[len(page)-1].Path
	}
}

// SameFile is meta.HostedPublish.SameFile for PyPI: two files of a release
// are the same distribution by sameDistribution.
func SameFile(existing, published meta.HostedFile) bool {
	return sameDistribution(baseName(existing.Path), baseName(published.Path))
}

// baseName is the file name of a stored path.
func baseName(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }

// readForm reads the parts of an upload form into form, handing the
// content part to content, with its file name, as it arrives: a reader
// over the part that reports a failure to read the body as the Error to
// answer. It returns the first error, from the body or from content.
func readForm(mr *multipart.Reader, form *uploadForm, content func(p io.Reader, filename string) error) error {
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err == nil {
			err = form.count()
		}
		if err != nil {
			return formError(err)
		}
		if p.FormName() != fieldContent {
			if err := form.add(p, p.FormName()); err != nil {
				return err
			}
			continue
		}
		filename := p.FileName()
		if filename == "" {
			return hosted.Invalid("the %q part has no file name", fieldContent)
		}
		if err := content(partReader{p}, filename); err != nil {
			return err
		}
	}
}
