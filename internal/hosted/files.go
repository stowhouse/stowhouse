package hosted

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// What the package repository formats whose indexes stowhouse generates
// and signs (hosted apt, ADR 0048, and rpm, ADR 0050) share: serving and
// deleting one stored package file, the date their indexes carry, and
// writing a generated index.

// ServeFile answers a GET or HEAD of the stored file at path with
// contentType, once the request may read c.Name. c names the package for
// refusals; the file's own name and version are what is touched (for
// retention), counted (format.CountsAsDownload) and audited as served. A
// missing file is a 404.
func (h *Repo) ServeFile(w http.ResponseWriter, r *http.Request, path, contentType string, c coord.Coordinates) {
	ctx := r.Context()
	if err := h.Authorize(r, auth.ActionRead, c.Name); err != nil {
		h.Fail(w, r, c, err)
		return
	}
	f, err := h.store.GetHostedFile(ctx, h.name, path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.writeError(w, http.StatusNotFound, "not found: "+path)
		return
	case err != nil:
		h.Fail(w, r, c, err)
		return
	}
	c = coord.Coordinates{Ecosystem: c.Ecosystem, Name: f.Name, Version: f.Version}
	hdr := w.Header()
	hdr.Set("ETag", `"`+f.Digest.Hex()+`"`)
	hdr.Set("Last-Modified", f.CreatedAt.UTC().Format(http.TimeFormat))
	if ETagMatches(r.Header.Get("If-None-Match"), hdr.Get("ETag")) {
		h.touch(h.name, c)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body, _, err := h.blobs.Get(ctx, f.Digest)
	if err != nil {
		h.Fail(w, r, c, fmt.Errorf("hosted: reading the content of %s: %w", path, err))
		return
	}
	defer body.Close()
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, body)
	if h.metrics != nil {
		h.metrics.BlobServed(h.name, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "hosted: file stream failed", "repo", h.name, "path", path, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.downloaded(h.name, c, f.Path)
	err = h.audit.Serve(ctx, format.AuditRequest(r, h.name, h.trusted), audit.Serve{
		Coordinates: c, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "hosted: audit serve", "repo", h.name, "path", path, "err", err)
	}
}

// DeleteFile answers a DELETE of the stored file at path (204), once the
// request may delete c.Name and the repository is writable. The deletion
// is audited, and the store advances the repository's revision marker
// with it, so the next index request dates after it (Revision). A
// missing file is a 404.
func (h *Repo) DeleteFile(w http.ResponseWriter, r *http.Request, path string, c coord.Coordinates) {
	ctx := r.Context()
	if err := h.Authorize(r, auth.ActionDelete, c.Name); err != nil {
		h.Fail(w, r, c, err)
		return
	}
	if err := h.CheckWrite(); err != nil {
		h.Fail(w, r, c, err)
		return
	}
	f, err := h.store.DeleteHostedFile(ctx, h.name, path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.writeError(w, http.StatusNotFound, "not found: "+path)
		return
	case err != nil:
		h.Fail(w, r, c, err)
		return
	}
	h.Deleted(ctx, r, coord.Coordinates{Ecosystem: c.Ecosystem, Name: f.Name, Version: f.Version}, []meta.HostedFile{f})
	w.WriteHeader(http.StatusNoContent)
}

// Revision returns the repository's revision marker
// (meta.Hosted.HostedRevision): the time of the last change to its files,
// zero when none was ever written. A generated index is dated by it, so
// its date moves forward on every change (an upload, a deletion, a
// promotion into or out of the repository, a bundle import or
// replication, which may replace a file with one uploaded earlier) and
// never back: apt and dnf treat older signed metadata as a replay and
// keep what they have. The store advances it in the transaction of the
// write, so it does not depend on the audit log, and every replica dates
// the same.
func (h *Repo) Revision(ctx context.Context) (time.Time, error) {
	rev, err := h.store.HostedRevision(ctx, h.name)
	if err != nil {
		return time.Time{}, fmt.Errorf("hosted: reading the revision of %s: %w", h.name, err)
	}
	return rev, nil
}

// WriteGenerated answers b, a file stowhouse generated (an index), with
// an ETag of its SHA-256 and no-cache, so that clients revalidate it.
func WriteGenerated(w http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	sum := sha256.Sum256(b)
	tag := `"` + hex.EncodeToString(sum[:]) + `"`
	hdr := w.Header()
	hdr.Set("ETag", tag)
	hdr.Set("Cache-Control", "no-cache")
	if ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// Gzip compresses b deterministically: no name, no modification time.
func Gzip(b []byte) []byte {
	var out bytes.Buffer
	// A valid level and a bytes.Buffer: nothing here can fail.
	zw, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return out.Bytes()
}

// ETagMatches implements If-None-Match's weak comparison against tag.
func ETagMatches(header, tag string) bool {
	if header == "" {
		return false
	}
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == tag {
			return true
		}
	}
	return false
}

// DropEmptyVersion removes the version c names when no file of it is
// left: a redeploy that moved a file to another version (apt's "1.0" and
// "1:1.0" share a file name, as rpm's EVRs that differ only in epoch do).
// A failure is logged: the publish succeeded, and an empty version only
// lingers in listings.
func (h *Repo) DropEmptyVersion(r *http.Request, c coord.Coordinates) {
	ctx := r.Context()
	files, err := h.store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.name, Name: c.Name})
	if err == nil {
		for _, f := range files {
			if f.Version == c.Version {
				return
			}
		}
		_, err = h.store.DeleteHostedVersion(ctx, h.name, c.Name, c.Version)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
	case err != nil:
		h.log.ErrorContext(ctx, "hosted: removing an emptied version", "repo", h.name, "coords", c.String(), "err", err)
	default:
		h.Deleted(ctx, r, c, nil)
	}
}
