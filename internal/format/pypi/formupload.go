package pypi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// A file uploaded in the web UI (format.WithFormUpload, ADR 0084) comes
// alone: a browser reads no core metadata from it and computes no digest.
// Its name says which project and release it is of, which is what the write
// is authorized, checked and stored by, as for a client's upload; the core
// metadata is read from the stored file before it is published, and must
// say the same.

// uploadOfFile returns the upload a distribution file's name describes,
// with the checks a client's form gets.
func uploadOfFile(filename string) (upload, error) {
	switch {
	case len(filename) > maxFilenameBytes:
		return upload{}, hosted.Invalid("file name is longer than %d bytes", maxFilenameBytes)
	case !safeFilename(filename):
		return upload{}, hosted.Invalid("invalid file name %q", filename)
	}
	lower := strings.ToLower(filename)
	project, canonical, ok := ProjectOfFile(filename)
	if !ok || !strings.HasSuffix(lower, ".whl") && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".zip") {
		return upload{}, hosted.Invalid("%q is not the name of a wheel (<name>-<version>-<python>-<abi>-<platform>.whl) or an sdist (<name>-<version>.tar.gz)", filename)
	}
	fileVer, ok := uploadFileVersion(project, filename, canonical)
	if !ok {
		return upload{}, hosted.Invalid("%q is not a valid distribution file name", filename)
	}
	u := upload{project: project, version: canonical, coordVersion: versionKey(fileVer), filename: filename, path: storedPath(project, fileVer, filename)}
	if policy.CheckCoordinates(u.coords()) != nil {
		return upload{}, hosted.Invalid("%s %s is not a valid package version", project, fileVer)
	}
	return u, nil
}

// uploadFile answers the web UI's PUT of one distribution file.
func (h *HostedHandler) uploadFile(w http.ResponseWriter, r *http.Request, escaped string) {
	ctx := r.Context()
	var c coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	filename, err := url.PathUnescape(escaped)
	if err != nil {
		fail(hosted.Invalid("invalid file name %q", escaped))
		return
	}
	up, err := uploadOfFile(filename)
	if err != nil {
		fail(err)
		return
	}
	c = up.coords()
	if err := h.hosted.Authorize(r, auth.ActionWrite, up.project); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, r.ContentLength); err != nil {
			fail(err)
			return
		}
	}
	if err := h.checkAbsent(ctx, up); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(ctx, r.Body, up.want)
	if err != nil {
		fail(err)
		return
	}
	raw, err := coreMetadata(ctx, h.deps.Blobs, stored.Digest, stored.Size, filename, maxSdistScan)
	if err != nil {
		fail(err)
		return
	}
	form := newUploadForm()
	parseCoreMetadata(raw, form.fields)
	if err := form.describes(up); err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(ctx, r, up, form, stored, nil)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
	}
	b, _ := json.Marshal(map[string]string{"path": up.path, "name": up.project, "version": up.version, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// describes checks that f, read from the file of up, is the metadata of
// that release.
func (f *uploadForm) describes(up upload) error {
	name, nerr := f.single(fieldName)
	ver, verr := f.single(fieldVersion)
	if errors.Join(nerr, verr) != nil {
		what := "PKG-INFO"
		if strings.HasSuffix(strings.ToLower(up.filename), ".whl") {
			what = "METADATA"
		}
		return hosted.Invalid("%s holds no readable %s with one name and one version: it is not a complete distribution file", up.filename, what)
	}
	if canonical, ok := canonicalVersion(ver); !ok || canonical != up.version || !validProject(name) || normalize(name) != up.project {
		return hosted.Invalid("the file name %s says %s %s, but the metadata in the file says %q %q", up.filename, up.project, up.version, name, ver)
	}
	return nil
}

// formUploadName returns the escaped file name of the web UI's PUT to rest,
// the escaped path below the mount, and whether r is one.
func formUploadName(r *http.Request, rest string) (string, bool) {
	name, ok := strings.CutPrefix(rest, "/")
	return name, ok && name != "" && !strings.Contains(name, "/") && r.Method == http.MethodPut && format.FormUpload(r)
}
