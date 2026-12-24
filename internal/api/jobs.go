package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Jobs is what the admin API does with the background jobs (ADR 0116).
// Their schedules are in the configuration file only.
type Jobs interface {
	List(ctx context.Context) ([]jobs.Status, error)
	Get(ctx context.Context, id string) (jobs.Status, error)
	Run(ctx context.Context, id string, c jobs.Caller) error
}

// SetJobs enables the background job routes. Without it they answer 404.
func (h *Handler) SetJobs(j Jobs) { h.jobs = j }

type jobJSON struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	// Setting is the configuration key of the schedule, null for a fixed
	// one, and Interval a duration, null for a job without one.
	Setting  *string `json:"setting"`
	Interval *string `json:"interval"`
	Mode     *string `json:"mode"`
	Deletes  bool    `json:"deletes"`
	// Running is null for a job that takes no lock: nobody knows.
	Running  *bool `json:"running"`
	Runnable bool  `json:"runnable"`
	// Reason says why a job that is not runnable is not.
	Reason        string      `json:"reason"`
	LastRun       *jobRunJSON `json:"last_run"`
	LastSuccessAt *time.Time  `json:"last_success_at"`
	NextRunBy     *time.Time  `json:"next_run_by"`
}

type jobRunJSON struct {
	Trigger    *string    `json:"trigger"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Outcome    string     `json:"outcome"`
	Error      string     `json:"error"`
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func toJobJSON(s jobs.Status) jobJSON {
	out := jobJSON{ID: s.ID, Description: s.Description, Enabled: s.Disabled == "", Setting: strPtr(s.Setting), Mode: strPtr(s.Mode),
		Deletes: s.Deletes, Runnable: s.Runnable, Reason: s.Why(), LastSuccessAt: timePtr(s.Last.LastSuccessAt), NextRunBy: timePtr(s.NextBy)}
	if s.Interval > 0 {
		out.Interval = strPtr(config.Duration(s.Interval).String())
	}
	if s.Lock != "" {
		out.Running = &s.Running
	}
	if !s.Last.StartedAt.IsZero() {
		out.LastRun = &jobRunJSON{Trigger: strPtr(s.Last.Trigger), StartedAt: s.Last.StartedAt, FinishedAt: timePtr(s.Last.FinishedAt),
			Outcome: s.Outcome(), Error: s.Last.Error}
	}
	return out
}

// jobRoute wraps a handler that needs the jobs and action a.
func (h *Handler) jobRoute(a Action, fn func(w http.ResponseWriter, r *http.Request, id session.Identity)) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if err := Authorize(id, a); err != nil {
			h.fail(w, r, err)
			return
		}
		if h.jobs == nil {
			writeError(w, Problem{Status: http.StatusNotFound, Message: "background jobs are not available on this server"})
			return
		}
		fn(w, r, id)
	}
}

// JobProblem describes an error of Jobs to its caller; ok is false for one
// that is not the caller's doing.
func JobProblem(err error) (p Problem, ok bool) {
	switch {
	case errors.Is(err, jobs.ErrUnknown):
		return Problem{Status: http.StatusNotFound, Message: "no such background job"}, true
	case errors.Is(err, jobs.ErrDisabled):
		return Problem{Status: http.StatusConflict, Message: err.Error(), Code: CodeDisabled}, true
	case errors.Is(err, jobs.ErrNotRunnable):
		return Problem{Status: http.StatusConflict, Message: err.Error(), Code: CodeUnsupported}, true
	case errors.Is(err, jobs.ErrBusy):
		return Problem{Status: http.StatusConflict, Message: jobs.ErrBusy.Error(), Code: CodeBusy}, true
	case errors.Is(err, jobs.ErrStopping):
		return Problem{Status: http.StatusConflict, Message: "this server is stopping; try again", Code: CodeBusy}, true
	}
	return Problem{}, false
}

func (h *Handler) failJob(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := JobProblem(err); ok {
		writeError(w, p)
		return
	}
	h.fail(w, r, err)
}

func (h *Handler) listJobs(w http.ResponseWriter, r *http.Request, _ session.Identity) {
	all, err := h.jobs.List(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Jobs []jobJSON `json:"jobs"`
	}{Jobs: make([]jobJSON, 0, len(all))}
	for _, s := range all {
		out.Jobs = append(out.Jobs, toJobJSON(s))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getJob(w http.ResponseWriter, r *http.Request, _ session.Identity) {
	s, err := h.jobs.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		h.failJob(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toJobJSON(s))
}

func (h *Handler) runJob(w http.ResponseWriter, r *http.Request, id session.Identity) {
	job := r.PathValue("id")
	if err := h.jobs.Run(r.Context(), job, jobs.Caller{Principal: id.Principal, OwnerUserID: id.OwnerUserID}); err != nil {
		h.failJob(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"jobs/"+url.PathEscape(job))
	writeJSON(w, http.StatusAccepted, struct {
		ID string `json:"id"`
	}{job})
}
