package generic

import (
	"archive/tar"
	"archive/zip"
	"compress/flate"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The values of the archive parameter.
const (
	archiveZip = "zip"
	archiveTar = "tar"
)

// archiveMode is the mode of every file in an archive: a repository stores
// none.
const archiveMode = 0o644

// archive streams the files below p as one archive of the given kind. Each
// file is read from the blob store as it is sent, so only the list of files
// is held in memory. Nothing is compressed: stored files mostly are already,
// and a tar's length is then known, which makes a cut one recognizable over
// HTTP/1.0 as well. There is no ETag and no range: an archive is made anew
// for every request.
//
// A file the principal may not read refuses the archive before its first
// byte (folderFiles); a generic file has no other check on a GET. A blob that
// cannot be read once the archive has begun aborts the connection. Every
// file sent whole is counted and audited as its own GET would be.
func (h *Handler) archive(w http.ResponseWriter, r *http.Request, p Path, kind string) {
	ctx := r.Context()
	c := coords(p.Name)
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	files, err := h.folderFiles(r, p, auth.ActionRead, "read", maxArchiveFiles, maxArchiveBytes)
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	case len(files) == 0:
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.String())
		return
	}
	// The folder's own name is the archive's one top directory.
	top := h.repo
	if p.Name != "" {
		top = p.Name[strings.LastIndexByte(p.Name, '/')+1:]
	}
	names, err := archiveNames(top, p.String(), files)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	hdr := w.Header()
	if kind == archiveTar {
		n, err := tarLength(names, files)
		if err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("generic: archive of %s: %w", p.String(), err))
			return
		}
		hdr.Set("Content-Length", strconv.FormatInt(n, 10))
	}
	// A blob store that is down shows here, while there can be an answer.
	first, _, err := h.deps.Blobs.Get(ctx, files[0].Digest)
	if err != nil {
		hdr.Del("Content-Length")
		h.blobFailed(w, r, coords(files[0].Path), err)
		return
	}
	defer first.Close()
	hdr.Set("Content-Type", map[string]string{archiveZip: "application/zip", archiveTar: "application/x-tar"}[kind])
	hdr.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": top + "." + kind}))
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Accept-Ranges", "none")
	format.Sandbox(hdr)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	var aw archiveWriter = &tarArchive{tar.NewWriter(w)}
	if kind == archiveZip {
		aw = newZipArchive(w)
	}
	abort := func(path string, err error) {
		h.log.ErrorContext(ctx, "generic: archive stream failed", "repo", h.repo, "path", path, "err", err)
		panic(http.ErrAbortHandler)
	}
	for i, f := range files {
		body := first
		if i > 0 {
			if body, _, err = h.deps.Blobs.Get(ctx, f.Digest); err != nil {
				abort(f.Path, err)
			}
		}
		if err := h.archiveFile(r, aw, names[i], f, body); err != nil {
			abort(f.Path, err)
		}
		if (i+1)%auditFlushEvery == 0 {
			_ = h.deps.Audit.Flush(ctx)
		}
	}
	if err := aw.Close(); err != nil {
		abort(p.String(), err)
	}
}

// archiveFile adds f, whose content is body, to aw as name, and accounts for
// it as get does. It closes body.
func (h *Handler) archiveFile(r *http.Request, aw archiveWriter, name string, f meta.HostedFile, body io.ReadCloser) error {
	defer body.Close()
	dst, err := aw.Add(name, f)
	if err != nil {
		return err
	}
	n, err := format.CopyHoldingLast(dst, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	switch {
	case err != nil:
		return err
	case n != f.Size:
		return fmt.Errorf("the blob has %d bytes, the file %d", n, f.Size)
	}
	ctx, c := r.Context(), coords(f.Path)
	h.deps.Downloaded(h.repo, c, f.Path)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: c, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "generic: audit serve", "repo", h.repo, "path", f.Path, "err", err)
	}
	return nil
}

// archiveNames returns the names of files, those below prefix, in an
// archive whose one top directory is top. It refuses files that would not
// extract as they are stored: at a path no PUT takes (rows written by
// other means are checked here again), at one with a drive letter, or both
// at "a" and below "a/", which a repository can hold and a file system
// cannot.
func archiveNames(top, prefix string, files []meta.HostedFile) ([]string, error) {
	names := make([]string, len(files))
	taken := make(map[string]bool, len(files))
	for i, f := range files {
		if _, err := ReplayPath(f.Path, ""); err != nil {
			return nil, hosted.Invalid("%q cannot be in an archive: %v", f.Path, err)
		}
		name := top + "/" + strings.TrimPrefix(f.Path, prefix)
		if c := name[0] | 0x20; name[1] == ':' && c >= 'a' && c <= 'z' {
			return nil, hosted.Invalid("%q cannot be in an archive: its folder reads as a drive letter", f.Path)
		}
		names[i], taken[name] = name, true
	}
	last := ""
	for _, name := range names {
		dir := name[:strings.LastIndexByte(name, '/')]
		if dir == last {
			continue
		}
		last = dir
		for i := strings.LastIndexByte(dir, '/'); i >= 0; i = strings.LastIndexByte(dir, '/') {
			if taken[dir] {
				return nil, hosted.Invalid("%s%s is both a file and a folder, which no archive can extract; name one of its subfolders",
					prefix, strings.TrimPrefix(dir, top+"/"))
			}
			dir = dir[:i]
		}
	}
	return names, nil
}

// archiveWriter writes one archive format.
type archiveWriter interface {
	// Add begins the file f as name and returns where its content goes,
	// until the next Add or Close.
	Add(name string, f meta.HostedFile) (io.Writer, error)
	Close() error
}

type tarArchive struct{ *tar.Writer }

func tarHeader(name string, f meta.HostedFile) *tar.Header {
	return &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: f.Size, Mode: archiveMode,
		ModTime: f.CreatedAt.UTC().Truncate(time.Second)}
}

func (a *tarArchive) Add(name string, f meta.HostedFile) (io.Writer, error) {
	return a.Writer, a.WriteHeader(tarHeader(name, f))
}

// tarLength is the length of the tar of files under names: the headers,
// each content padded to a block, and the two empty blocks at the end.
func tarLength(names []string, files []meta.HostedFile) (int64, error) {
	const block = 512
	var n countingWriter
	for i, f := range files {
		// A writer per header, as one waits for the content after each.
		if err := tar.NewWriter(&n).WriteHeader(tarHeader(names[i], f)); err != nil {
			return 0, err
		}
		n += countingWriter((f.Size + block - 1) / block * block)
	}
	return int64(n) + 2*block, nil
}

type countingWriter int64

func (c *countingWriter) Write(p []byte) (int, error) {
	*c += countingWriter(len(p))
	return len(p), nil
}

type zipArchive struct{ *zip.Writer }

// newZipArchive returns a zip writer whose files are deflated without
// compression: a streamed file's size and checksum follow it, and readers
// that stream too (java.util.zip) take that of a deflated file only, whose
// end the data itself marks.
func newZipArchive(w io.Writer) *zipArchive {
	zw := zip.NewWriter(w)
	var fw *flate.Writer // Large, so one serves every file in turn.
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		if fw == nil {
			var err error
			fw, err = flate.NewWriter(w, flate.NoCompression)
			return fw, err
		}
		fw.Reset(w)
		return fw, nil
	})
	return &zipArchive{zw}
}

func (a *zipArchive) Add(name string, f meta.HostedFile) (io.Writer, error) {
	hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: f.CreatedAt.UTC().Truncate(time.Second)}
	hdr.SetMode(archiveMode)
	return a.CreateHeader(hdr)
}
