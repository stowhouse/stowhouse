package generic

// Whole folders of a hosted generic repository (ADR 0018, amendment of
// 2026-12-24). A directory URL takes two parameters:
//
//   - GET <dir>/?archive=zip|tar streams the folder as one archive
//     (archive.go).
//   - GET <dir>/?recursive=1 lists every file below the directory, at
//     most limit (1 to maxRecursivePage, the default) after the path after,
//     in path order. A listing that stopped early is truncated, and
//     next_after is the after of the next page.
//   - DELETE <dir>/?recursive=1 deletes every file below the directory.
//
// An archive and a recursive delete are all or nothing in what they accept:
// a folder over the limits below, or with a file the principal may not read
// (delete) beside one it can see, is refused before the first byte is sent
// or the first file deleted. A folder in which the principal can see nothing
// is 404, as its listing is.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// maxRecursivePage is the default and the greatest limit of a recursive
// listing.
const maxRecursivePage = 1000

// Folder bounds: the most files and bytes of content one archive takes, and
// the most files one recursive delete removes. Variables so that tests can
// shrink them.
var (
	maxArchiveFiles       = 10_000
	maxArchiveBytes int64 = 10 << 30
	maxDeleteFiles        = 10_000
)

// auditFlushEvery is how many files an archive or a recursive delete
// records before it waits for their audit rows to be written: the
// recorder's queue is shared by every request and drops what does not fit.
const auditFlushEvery = 500

// fileDeleteTimeout bounds one file's deletion, which a client that goes
// away does not cancel.
const fileDeleteTimeout = time.Minute

// folderQuery are the folder parameters of a request; the zero value is a
// request without any.
type folderQuery struct {
	// archive is archiveZip, archiveTar or "".
	archive   string
	recursive bool
	// after and limit are the page of a recursive listing.
	after string
	limit int
}

// parseFolderQuery reads the folder parameters of a request for p. Without
// archive or recursive a query string means what it always did, nothing;
// with one of them, everything the request says about the folder must be
// understood, so that a mistake is never taken for a smaller or a larger
// request than the one meant.
func parseFolderQuery(r *http.Request, p Path) (folderQuery, error) {
	var fq folderQuery
	raw := r.URL.RawQuery
	if raw == "" {
		return fq, nil
	}
	q, err := url.ParseQuery(raw)
	if !q.Has("archive") && !q.Has("recursive") {
		if err != nil && (strings.Contains(raw, "archive") || strings.Contains(raw, "recursive")) {
			return fq, errors.New("the query string is malformed")
		}
		return fq, nil
	}
	if err != nil {
		return fq, errors.New("the query string is malformed")
	}
	for name, values := range q {
		switch name {
		case "archive", "recursive", "after", "limit":
			if len(values) > 1 {
				return fq, fmt.Errorf("%s is given more than once", name)
			}
		default:
			// A dry_run=1 that is ignored deletes the folder.
			return fq, fmt.Errorf("unknown parameter %q beside archive or recursive", name)
		}
	}
	if !p.Dir {
		return fq, errors.New("archive and recursive apply to a directory, whose path ends in '/'")
	}
	paged := q.Has("after") || q.Has("limit")
	if q.Has("archive") {
		switch v := q.Get("archive"); {
		case v != archiveZip && v != archiveTar:
			return fq, fmt.Errorf("archive must be %s or %s", archiveZip, archiveTar)
		case q.Has("recursive") || paged:
			return fq, errors.New("archive takes the whole directory; it cannot be combined with recursive, after or limit")
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			return fq, errors.New("archive applies to GET and HEAD")
		default:
			fq.archive = v
			return fq, nil
		}
	}
	if q.Get("recursive") != "1" {
		return fq, errors.New("recursive must be 1")
	}
	fq.recursive, fq.limit = true, maxRecursivePage
	if !paged {
		return fq, nil
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return fq, errors.New("after and limit apply to a listing")
	}
	if q.Has("limit") {
		if fq.limit, err = strconv.Atoi(q.Get("limit")); err != nil || fq.limit < 1 || fq.limit > maxRecursivePage {
			return fq, fmt.Errorf("limit must be between 1 and %d", maxRecursivePage)
		}
	}
	if fq.after = q.Get("after"); fq.after != "" {
		if len(fq.after) > MaxPathLen || !utf8.ValidString(fq.after) || strings.ContainsRune(fq.after, 0) || !strings.HasPrefix(fq.after, p.String()) {
			return fq, errors.New("after must be a path below the directory, the next_after of the previous page")
		}
	}
	return fq, nil
}

// listRecursive answers one page of the files below p, those the principal
// may read.
func (h *Handler) listRecursive(w http.ResponseWriter, r *http.Request, p Path, fq folderQuery) {
	ctx := r.Context()
	c := coords(p.Name)
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	prefix := p.String()
	out := listing{Path: prefix, Entries: []entry{}}
	for after, scanned := fq.after, 0; !out.Truncated; {
		if scanned >= maxListScan {
			// Only files the principal may not read followed. The last
			// one's path is not for it to know, so there is no next page
			// when this one is empty.
			out.Truncated = true
			break
		}
		files, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: prefix, After: after, Limit: listPage})
		if err != nil {
			h.hosted.Fail(w, r, c, err)
			return
		}
		for _, f := range files {
			after = f.Path
			if !h.hosted.CanRead(r, f.Path) {
				continue
			}
			if len(out.Entries) == fq.limit {
				out.Truncated = true
				break
			}
			out.Entries = append(out.Entries, fileEntry(f, strings.TrimPrefix(f.Path, prefix)))
		}
		scanned += len(files)
		if len(files) < listPage {
			break
		}
	}
	if n := len(out.Entries); out.Truncated && n > 0 {
		out.NextAfter = out.Entries[n-1].Path
	}
	if len(out.Entries) == 0 && p.Name != "" && fq.after == "" {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+prefix)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, out)
}

// folderFiles returns the files below p, in path order, when the principal
// may do action to every one of them and they are at most maxFiles files of
// maxBytes bytes together: otherwise the refusal, for hosted.Repo.Fail.
// None, without an error, means there is nothing the principal can see.
// verb names the action in the messages.
func (h *Handler) folderFiles(r *http.Request, p Path, action auth.Action, verb string, maxFiles int, maxBytes int64) ([]meta.HostedFile, error) {
	prefix := p.String()
	var out []meta.HostedFile
	var size int64
	denied, seen := false, false
	var anonymous error
	for after, scanned := "", 0; scanned < maxListScan; {
		files, err := h.deps.Hosted.ListHostedFiles(r.Context(), meta.HostedFileFilter{Repo: h.repo, Prefix: prefix, After: after, Limit: listPage})
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			after = f.Path
			if err := h.hosted.Authorize(r, action, f.Path); err != nil {
				if denied = true; errors.Is(err, auth.ErrUnauthenticated) {
					anonymous = err // 401: credentials may do.
				}
				seen = seen || h.hosted.CanRead(r, f.Path)
			} else {
				seen = true
				out = append(out, f)
				size += f.Size
			}
			switch {
			case anonymous != nil && seen:
				return nil, anonymous
			case denied && seen:
				return nil, &hosted.Error{Status: http.StatusForbidden, Result: hosted.ResultDenied,
					Msg: fmt.Sprintf("%q holds files this principal may not %s, and a folder is taken whole or not at all; name a subfolder it may %s", prefix, verb, verb)}
			case len(out) > maxFiles:
				return nil, hosted.Invalid("%q holds more than %d files, the most one request may %s; name its subfolders one by one", prefix, maxFiles, verb)
			case size > maxBytes:
				return nil, hosted.Invalid("%q holds more than %d bytes, the most one request may %s; name its subfolders one by one", prefix, maxBytes, verb)
			}
		}
		scanned += len(files)
		if len(files) < listPage {
			break
		}
	}
	return out, nil
}

// deleteFolder removes every file below p. The files are listed and
// authorized first and then deleted one by one, each as a DELETE of it
// would: its own transaction, audit event and search entry. A failure stops
// the deletion there; what is deleted stays deleted, the answer counts it,
// and the same request deletes the rest. A file published below p after the
// listing is kept.
func (h *Handler) deleteFolder(w http.ResponseWriter, r *http.Request, p Path) {
	if p.Name == "" {
		// Most likely a script whose folder variable is empty.
		format.WriteTextError(w, http.StatusBadRequest, "the root of a repository is not deleted as a folder; name the folders in it")
		return
	}
	c := coords(p.Name)
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	files, err := h.folderFiles(r, p, auth.ActionDelete, "delete", maxDeleteFiles, math.MaxInt64)
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	case len(files) == 0:
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.String())
		return
	}
	stopped := func(done, status int, why string, err error) {
		h.log.ErrorContext(r.Context(), "generic: folder deletion stopped", "repo", h.repo, "path", p.String(),
			"deleted", done, "files", len(files), "err", err)
		h.hosted.WriteError(w, status, fmt.Sprintf("%s after deleting %d of the %d files of %s; repeat the request to delete the rest",
			why, done, len(files), p.String()))
	}
	for i, f := range files {
		if err := r.Context().Err(); err != nil {
			stopped(i, http.StatusServiceUnavailable, "stopped", err)
			return
		}
		if err := h.deleteListed(r, f.Path); err != nil {
			stopped(i, http.StatusInternalServerError, "internal error", err)
			return
		}
		if (i+1)%auditFlushEvery == 0 {
			_ = h.deps.Audit.Flush(r.Context())
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteListed deletes the file at path, whose deletion is authorized, and
// records it. A file that is gone already is no error. A client that goes
// away does not cancel it halfway, between the deletion and its audit event.
func (h *Handler) deleteListed(r *http.Request, path string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), fileDeleteTimeout)
	defer cancel()
	f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	h.hosted.Deleted(ctx, r, coords(path), []meta.HostedFile{f})
	return nil
}
