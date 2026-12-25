package gitlfs

import (
	"errors"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The file locking API. A lock is advisory, as in every Git LFS server: it
// says who is editing a file, and the client refuses to push another's
// locked file. Reading the locks needs read on the project, taking and
// releasing one write, and releasing another's ("git lfs unlock --force")
// delete.

const defaultLockPage = 100

type lockOwner struct {
	Name string `json:"name"`
}

type lockJSON struct {
	ID       string    `json:"id"`
	Path     string    `json:"path"`
	LockedAt string    `json:"locked_at"`
	Owner    lockOwner `json:"owner"`
}

func lockOf(l meta.LFSLock) lockJSON {
	return lockJSON{ID: strconv.FormatInt(l.ID, 10), Path: l.Path, LockedAt: l.LockedAt.UTC().Format(time.RFC3339), Owner: lockOwner{Name: l.Owner}}
}

type lockRef struct {
	Name string `json:"name"`
}

// locking reports whether the locking API is served, and answers 501
// when it is not: a client then goes on without locks.
func (h *Handler) locking(w http.ResponseWriter) bool {
	if h.deps.LFSLocks == nil {
		writeError(w, http.StatusNotImplemented, "this server has no file locking")
		return false
	}
	return true
}

// page reads a cursor and a limit: the ID after which to list, and how
// many locks.
func page(cursor string, limit int) (after int64, n int, ok bool) {
	if cursor != "" {
		v, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || v < 0 {
			return 0, 0, false
		}
		after = v
	}
	if limit <= 0 || limit > defaultLockPage {
		limit = defaultLockPage
	}
	return after, limit, true
}

// locksPage lists one page of the project's locks and the cursor of the
// next, "" on the last.
func (h *Handler) locksPage(r *http.Request, f meta.LFSLockFilter) ([]meta.LFSLock, string, error) {
	n := f.Limit
	f.Limit = n + 1
	locks, err := h.deps.LFSLocks.ListLFSLocks(r.Context(), f)
	if err != nil {
		return nil, "", err
	}
	if len(locks) <= n {
		return locks, "", nil
	}
	return locks[:n], strconv.FormatInt(locks[n-1].ID, 10), nil
}

func (h *Handler) listLocks(w http.ResponseWriter, r *http.Request, rf ref) {
	c := coords(rf.project, "")
	if err := h.hosted.Authorize(r, auth.ActionRead, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.locking(w) {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	after, limit, ok := page(q.Get("cursor"), limit)
	f := meta.LFSLockFilter{Repo: h.repo, Project: rf.project, Path: q.Get("path"), After: after, Limit: limit}
	if v := q.Get("id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			// No lock has such an ID.
			writeJSON(w, http.StatusOK, map[string]any{"locks": []lockJSON{}})
			return
		}
		f.ID = id
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "the cursor is not one this server gave")
		return
	}
	locks, next, err := h.locksPage(r, f)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	out := make([]lockJSON, 0, len(locks))
	for _, l := range locks {
		out = append(out, lockOf(l))
	}
	resp := map[string]any{"locks": out}
	if next != "" {
		resp["next_cursor"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) verifyLocks(w http.ResponseWriter, r *http.Request, rf ref) {
	c := coords(rf.project, "")
	if err := h.hosted.Authorize(r, auth.ActionWrite, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.locking(w) {
		return
	}
	var req struct {
		Cursor string `json:"cursor"`
		Limit  int    `json:"limit"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	after, limit, ok := page(req.Cursor, req.Limit)
	if !ok {
		writeError(w, http.StatusBadRequest, "the cursor is not one this server gave")
		return
	}
	locks, next, err := h.locksPage(r, meta.LFSLockFilter{Repo: h.repo, Project: rf.project, After: after, Limit: limit})
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	me := auth.Principal(r.Context())
	ours, theirs := []lockJSON{}, []lockJSON{}
	for _, l := range locks {
		if l.Owner == me {
			ours = append(ours, lockOf(l))
		} else {
			theirs = append(theirs, lockOf(l))
		}
	}
	resp := map[string]any{"ours": ours, "theirs": theirs}
	if next != "" {
		resp["next_cursor"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) lock(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	c := coords(rf.project, "")
	if err := h.hosted.Authorize(r, auth.ActionWrite, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.locking(w) {
		return
	}
	var req struct {
		Path string  `json:"path"`
		Ref  lockRef `json:"ref"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	l := meta.LFSLock{Repo: h.repo, Project: rf.project, Path: req.Path, Owner: auth.Principal(ctx), Ref: req.Ref.Name, LockedAt: h.now()}
	if !utf8.ValidString(req.Path) || l.Validate() != nil {
		writeError(w, http.StatusBadRequest, "a lock names a path of 1 to "+strconv.Itoa(meta.MaxLFSLockPath)+" bytes")
		return
	}
	got, err := h.deps.LFSLocks.CreateLFSLock(ctx, l)
	switch {
	case errors.Is(err, meta.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"lock": lockOf(got), "message": "the path is locked by " + got.Owner})
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.log.InfoContext(ctx, "gitlfs: locked", "repo", h.repo, "project", rf.project, "path", got.Path, "lock", got.ID, "principal", got.Owner)
	writeJSON(w, http.StatusCreated, map[string]any{"lock": lockOf(got)})
}

func (h *Handler) unlock(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	c := coords(rf.project, "")
	if err := h.hosted.Authorize(r, auth.ActionWrite, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.locking(w) {
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := strconv.ParseInt(rf.lock, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "the project has no such lock")
		return
	}
	me := auth.Principal(ctx)
	owner := me
	if req.Force {
		// Another's lock is released only by who may delete here.
		if err := h.hosted.Authorize(r, auth.ActionDelete, rf.project); err != nil {
			h.hosted.Fail(w, r, c, err)
			return
		}
		owner = ""
	}
	got, err := h.deps.LFSLocks.DeleteLFSLock(ctx, h.repo, rf.project, id, owner)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "the project has no such lock")
		return
	case errors.Is(err, meta.ErrConflict):
		writeError(w, http.StatusForbidden, "the lock is held by "+got.Owner+"; releasing another's lock takes --force and a token that may delete")
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.log.InfoContext(ctx, "gitlfs: unlocked", "repo", h.repo, "project", rf.project, "path", got.Path, "lock", got.ID, "owner", got.Owner, "principal", me, "force", req.Force)
	writeJSON(w, http.StatusOK, map[string]any{"lock": lockOf(got)})
}
