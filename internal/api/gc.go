package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// GC is blob garbage collection as the admin API drives it (ADR 0038).
type GC interface {
	// StartBackground starts a run and returns its id; it fails with
	// gc.ErrBusy while another run holds the lock.
	StartBackground(req gc.Request) (int64, error)
	// Runs returns the newest runs first, at most limit.
	Runs(ctx context.Context, limit int) ([]meta.GCRun, error)
	// RunByID returns one run, or an error wrapping meta.ErrNotFound.
	RunByID(ctx context.Context, id int64) (meta.GCRun, error)
	// ReleasePins releases every pin of owner on behalf of principal and
	// returns how many; an empty or overlong owner wraps meta.ErrInvalid.
	ReleasePins(ctx context.Context, owner, principal string) (int64, error)
}

// maxGCRuns is the most runs GET gc/runs returns.
const maxGCRuns = 100

// SetGC enables the gc/runs and gc/pins routes. Without it they answer
// 404.
func (h *Handler) SetGC(g GC) { h.gc = g }

// gcRunJSON is a run's report.
type gcRunJSON struct {
	ID            int64            `json:"id"`
	StartedAt     time.Time        `json:"started_at"`
	FinishedAt    *time.Time       `json:"finished_at"`
	Mode          string           `json:"mode"`
	Trigger       string           `json:"trigger"`
	Principal     string           `json:"principal"`
	Listed        int64            `json:"listed"`
	ListedBytes   int64            `json:"listed_bytes"`
	Eligible      int64            `json:"eligible"`
	EligibleBytes int64            `json:"eligible_bytes"`
	Marked        int64            `json:"marked"`
	Deleted       int64            `json:"deleted"`
	DeletedBytes  int64            `json:"deleted_bytes"`
	Skipped       map[string]int64 `json:"skipped"`
	Forced        bool             `json:"forced"`
	Error         string           `json:"error"`
}

// gcErrorHidden is the error a viewer sees for a failed run: the full text
// can name marker identities, database session names and database errors.
const gcErrorHidden = "the run failed; an admin can see why"

// toGCRunJSON is r's report; full says whether the caller may see the
// error's text (an admin).
func toGCRunJSON(r meta.GCRun, full bool) gcRunJSON {
	if r.Error != "" && !full {
		r.Error = gcErrorHidden
	}
	out := gcRunJSON{ID: r.ID, StartedAt: r.StartedAt, Mode: r.Mode, Trigger: r.Trigger, Principal: r.Principal,
		Listed: r.Listed, ListedBytes: r.ListedBytes, Eligible: r.Eligible, EligibleBytes: r.EligibleBytes,
		Marked: r.Marked, Deleted: r.Deleted, DeletedBytes: r.DeletedBytes, Skipped: r.Skipped, Forced: r.Forced, Error: r.Error}
	if !r.FinishedAt.IsZero() {
		f := r.FinishedAt
		out.FinishedAt = &f
	}
	if out.Skipped == nil {
		out.Skipped = map[string]int64{}
	}
	return out
}

func (h *Handler) noGC(w http.ResponseWriter) bool {
	if h.gc == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "blob garbage collection is not available on this server"})
		return true
	}
	return false
}

// startGCRun starts a run: {"mode": "dry-run" (default) or "delete",
// "force": N}. It answers 202 with the run's id, 409 while a run is in
// progress.
func (h *Handler) startGCRun(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noGC(w) {
		return
	}
	if err := Authorize(id, ActionGC); err != nil {
		h.fail(w, r, err)
		return
	}
	b, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var spec struct {
		Mode  string `json:"mode"`
		Force int64  `json:"force"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "the body must be a JSON object with mode and force: " + err.Error()})
		return
	}
	runID, err := h.gc.StartBackground(gc.Request{Mode: spec.Mode, Force: spec.Force, Trigger: gc.TriggerAPI, Principal: id.Principal, OwnerUserID: id.OwnerUserID})
	switch {
	case errors.Is(err, gc.ErrBusy):
		writeError(w, Problem{Status: http.StatusConflict, Message: "a garbage collection run is in progress", Code: CodeBusy})
		return
	case errors.Is(err, gc.ErrUnsupported):
		writeError(w, Problem{Status: http.StatusConflict, Message: gc.ErrUnsupported.Error(), Code: CodeUnsupported})
		return
	case errors.Is(err, meta.ErrInvalid):
		writeError(w, Problem{Status: http.StatusBadRequest, Message: err.Error()})
		return
	case err != nil:
		h.fail(w, r, err)
		return
	}
	loc := Prefix + "gc/runs/" + strconv.FormatInt(runID, 10)
	w.Header().Set("Location", loc)
	writeJSON(w, http.StatusAccepted, struct {
		ID       int64  `json:"id"`
		Location string `json:"location"`
	}{runID, loc})
}

// listGCRuns returns the newest runs first (?limit, default and at most
// 100).
func (h *Handler) listGCRuns(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noGC(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	limit := int64(maxGCRuns)
	if r.URL.Query().Has("limit") {
		n, err := queryInt(r.URL.Query(), "limit")
		if err != nil || n < 1 || n > maxGCRuns {
			writeError(w, Problem{Status: http.StatusBadRequest, Message: "limit must be 1 to 100", Field: "limit"})
			return
		}
		limit = n
	}
	runs, err := h.gc.Runs(r.Context(), int(limit))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Runs []gcRunJSON `json:"runs"`
	}{Runs: make([]gcRunJSON, 0, len(runs))}
	for _, run := range runs {
		out.Runs = append(out.Runs, toGCRunJSON(run, Authorize(id, ActionGC) == nil))
	}
	writeJSON(w, http.StatusOK, out)
}

// getGCRun returns one run's report.
func (h *Handler) getGCRun(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noGC(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	runID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || runID < 1 {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "no such garbage collection run"})
		return
	}
	run, err := h.gc.RunByID(r.Context(), runID)
	if errors.Is(err, meta.ErrNotFound) {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "no such garbage collection run"})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toGCRunJSON(run, Authorize(id, ActionGC) == nil))
}

// releaseGCPins releases the pins of ?owner (admin): those a replication
// round, bundle import or export took and did not release because it
// stopped. It answers with how many it released.
func (h *Handler) releaseGCPins(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noGC(w) {
		return
	}
	if err := Authorize(id, ActionGC); err != nil {
		h.fail(w, r, err)
		return
	}
	owner := r.URL.Query().Get("owner")
	if owner == "" || len(owner) > meta.MaxPinOwner {
		writeError(w, Problem{Status: http.StatusBadRequest, Field: "owner",
			Message: fmt.Sprintf("owner must name the pins' owner, at most %d bytes", meta.MaxPinOwner)})
		return
	}
	n, err := h.gc.ReleasePins(r.Context(), owner, id.Principal)
	switch {
	case errors.Is(err, meta.ErrInvalid):
		writeError(w, Problem{Status: http.StatusBadRequest, Field: "owner", Message: err.Error()})
		return
	case err != nil:
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Owner    string `json:"owner"`
		Released int64  `json:"released"`
	}{owner, n})
}
