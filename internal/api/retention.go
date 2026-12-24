package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Retention is retention as the admin API drives it (ADR 0040).
type Retention interface {
	// StartBackground starts a run and returns its id; it fails with
	// retention.ErrBusy while another run holds the lock.
	StartBackground(req retention.Request) (int64, error)
	// Runs returns the newest runs first, at most limit.
	Runs(ctx context.Context, limit int) ([]meta.RetentionRun, error)
	// RunByID returns one run, or an error wrapping meta.ErrNotFound.
	RunByID(ctx context.Context, id int64) (meta.RetentionRun, error)
	// Items returns a page of a run's items.
	Items(ctx context.Context, f meta.RetentionItemFilter) (meta.RetentionItemPage, error)
}

// maxRetentionRuns is the most runs GET retention/runs returns, and
// maxRetentionItems the most items a page holds.
const (
	maxRetentionRuns  = 100
	maxRetentionItems = 1000
)

// SetRetention enables the retention/runs routes. Without it they answer
// 404.
func (h *Handler) SetRetention(r Retention) { h.retention = r }

// retentionRunJSON is a run's report.
type retentionRunJSON struct {
	ID         int64                 `json:"id"`
	StartedAt  time.Time             `json:"started_at"`
	FinishedAt *time.Time            `json:"finished_at"`
	Mode       string                `json:"mode"`
	Trigger    string                `json:"trigger"`
	Principal  string                `json:"principal"`
	State      string                `json:"state"`
	Forced     bool                  `json:"forced"`
	Summary    meta.RetentionSummary `json:"summary"`
	Error      string                `json:"error"`
}

// toRetentionRunJSON is r's report; full says whether the caller may see
// error texts (an admin): they can hold database errors.
func toRetentionRunJSON(r meta.RetentionRun, full bool) retentionRunJSON {
	if r.Error != "" && !full {
		r.Error = gcErrorHidden
	}
	sum := r.Summary
	sum.Repos = append([]meta.RetentionRepoSummary{}, sum.Repos...)
	for i := range sum.Repos {
		if sum.Repos[i].Error != "" && !full {
			sum.Repos[i].Error = gcErrorHidden
		}
	}
	out := retentionRunJSON{ID: r.ID, StartedAt: r.StartedAt, Mode: r.Mode, Trigger: r.Trigger, Principal: r.Principal,
		State: r.State, Forced: r.Forced, Summary: sum, Error: r.Error}
	if !r.FinishedAt.IsZero() {
		f := r.FinishedAt
		out.FinishedAt = &f
	}
	return out
}

// retentionItemJSON is one item of a run.
type retentionItemJSON struct {
	Seq       int64      `json:"seq"`
	Repo      string     `json:"repo"`
	Ecosystem string     `json:"ecosystem"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Action    string     `json:"action"`
	Reason    string     `json:"reason"`
	Bytes     int64      `json:"bytes"`
	Age       *time.Time `json:"age"`
	LastUsed  *time.Time `json:"last_used"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (h *Handler) noRetention(w http.ResponseWriter) bool {
	if h.retention == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "retention is not available on this server"})
		return true
	}
	return false
}

// startRetentionRun starts a run: {"dry_run": true (default) or false,
// "force": false, "repo": ""}. It answers 202 with the run's id, 409 while
// a run is in progress.
func (h *Handler) startRetentionRun(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noRetention(w) {
		return
	}
	if err := Authorize(id, ActionRetention); err != nil {
		h.fail(w, r, err)
		return
	}
	b, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	spec := struct {
		DryRun *bool  `json:"dry_run"`
		Force  bool   `json:"force"`
		Repo   string `json:"repo"`
	}{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "the body must be a JSON object with dry_run, force and repo: " + err.Error()})
		return
	}
	mode := meta.RetentionModeDryRun
	if spec.DryRun != nil && !*spec.DryRun {
		mode = meta.RetentionModeDelete
	}
	runID, err := h.retention.StartBackground(retention.Request{Mode: mode, Force: spec.Force, Repo: spec.Repo,
		Trigger: retention.TriggerAPI, Principal: id.Principal, OwnerUserID: id.OwnerUserID})
	switch {
	case errors.Is(err, retention.ErrBusy):
		writeError(w, Problem{Status: http.StatusConflict, Message: "a retention run is in progress", Code: CodeBusy})
		return
	case errors.Is(err, retention.ErrUnknownRepo):
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "repo has no retention block", Field: "repo"})
		return
	case errors.Is(err, meta.ErrInvalid):
		writeError(w, Problem{Status: http.StatusBadRequest, Message: err.Error()})
		return
	case err != nil:
		h.fail(w, r, err)
		return
	}
	loc := Prefix + "retention/runs/" + strconv.FormatInt(runID, 10)
	w.Header().Set("Location", loc)
	writeJSON(w, http.StatusAccepted, struct {
		ID       int64  `json:"id"`
		Location string `json:"location"`
	}{runID, loc})
}

// listRetentionRuns returns the newest runs first (?limit, default and at
// most 100).
func (h *Handler) listRetentionRuns(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noRetention(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	limit := int64(maxRetentionRuns)
	if r.URL.Query().Has("limit") {
		n, err := queryInt(r.URL.Query(), "limit")
		if err != nil || n < 1 || n > maxRetentionRuns {
			writeError(w, Problem{Status: http.StatusBadRequest, Message: "limit must be 1 to 100", Field: "limit"})
			return
		}
		limit = n
	}
	runs, err := h.retention.Runs(r.Context(), int(limit))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Runs []retentionRunJSON `json:"runs"`
	}{Runs: make([]retentionRunJSON, 0, len(runs))}
	for _, run := range runs {
		out.Runs = append(out.Runs, toRetentionRunJSON(run, Authorize(id, ActionRetention) == nil))
	}
	writeJSON(w, http.StatusOK, out)
}

// retentionRunID parses the {id} of a run route, answering 404 when it is
// not one.
func (h *Handler) retentionRunID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	runID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || runID < 1 {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "no such retention run"})
		return 0, false
	}
	return runID, true
}

// getRetentionRun returns one run's report.
func (h *Handler) getRetentionRun(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noRetention(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	runID, ok := h.retentionRunID(w, r)
	if !ok {
		return
	}
	run, err := h.retention.RunByID(r.Context(), runID)
	if errors.Is(err, meta.ErrNotFound) {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "no such retention run"})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toRetentionRunJSON(run, Authorize(id, ActionRetention) == nil))
}

// listRetentionItems returns a page of a run's items (?repo, ?action,
// ?after, ?limit: default and at most 1000), with the cursor of the next
// page in next (0 when there is none).
func (h *Handler) listRetentionItems(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noRetention(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	runID, ok := h.retentionRunID(w, r)
	if !ok {
		return
	}
	if _, err := h.retention.RunByID(r.Context(), runID); errors.Is(err, meta.ErrNotFound) {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "no such retention run"})
		return
	} else if err != nil {
		h.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := meta.RetentionItemFilter{RunID: runID, Repo: q.Get("repo"), Action: q.Get("action"), Limit: maxRetentionItems}
	if q.Has("limit") {
		n, err := queryInt(q, "limit")
		if err != nil || n < 1 || n > maxRetentionItems {
			writeError(w, Problem{Status: http.StatusBadRequest, Message: "limit must be 1 to 1000", Field: "limit"})
			return
		}
		f.Limit = int(n)
	}
	if q.Has("after") {
		n, err := queryInt(q, "after")
		if err != nil || n < 0 {
			writeError(w, Problem{Status: http.StatusBadRequest, Message: "after must be a cursor from next", Field: "after"})
			return
		}
		f.After = n
	}
	page, err := h.retention.Items(r.Context(), f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Items []retentionItemJSON `json:"items"`
		Next  int64               `json:"next"`
	}{Items: make([]retentionItemJSON, 0, len(page.Items))}
	for i, it := range page.Items {
		out.Items = append(out.Items, retentionItemJSON{Seq: page.Seqs[i], Repo: it.Repo, Ecosystem: it.Ecosystem, Kind: it.Kind,
			Name: it.Name, Version: it.Version, Action: it.Action, Reason: it.Reason, Bytes: it.Bytes,
			Age: timePtr(it.Age), LastUsed: timePtr(it.LastUsed)})
	}
	if len(page.Items) == f.Limit {
		out.Next = page.Seqs[len(page.Seqs)-1]
	}
	writeJSON(w, http.StatusOK, out)
}
