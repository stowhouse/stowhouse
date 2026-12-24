package ui

import (
	"net/http"
	"net/url"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/session"
)

// JobsPath lists the background jobs (ADR 0116).
const JobsPath = "/ui/jobs"

func (h *Handler) jobRoutes() []route {
	return []route{
		{"GET " + JobsPath, h.jobsPage},
		{"POST " + JobsPath + "/{id}/run", h.runJob},
	}
}

type jobsView struct {
	Enabled bool
	CanRun  bool
	Jobs    []jobView
}

type jobView struct {
	jobs.Status
	// Link is the page with the job's own history, empty for none.
	Link string
}

// jobLinks are the pages that say more about a job.
var jobLinks = map[string]string{jobs.BlobGC: GCPath, jobs.Retention: RetentionPath, jobs.UsageReconcile: StoragePath, jobs.WebhookDelivery: WebhooksPath}

func (h *Handler) jobsPage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := api.Authorize(id, api.ActionRead); err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := jobsView{Enabled: h.jobs != nil, CanRun: api.Authorize(id, api.ActionJobs) == nil}
	v := view{Title: "Background jobs", Nav: "jobs", ID: id}
	if r.URL.Query().Get("done") == "started" {
		v.Notice = "The job is started. Reload the page to see how it went."
	}
	if p.Enabled {
		all, err := h.jobs.List(r.Context())
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		for _, s := range all {
			p.Jobs = append(p.Jobs, jobView{Status: s, Link: jobLinks[s.ID]})
		}
	}
	v.Page = p
	h.render(w, r, http.StatusOK, "jobs.html", v)
}

// runJob starts a job. One that deletes is confirmed on a page of its own
// first.
func (h *Handler) runJob(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := api.Authorize(id, api.ActionJobs); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if h.jobs == nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "Background jobs are not available on this server."})
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	s, err := h.jobs.Get(r.Context(), r.PathValue("id"))
	if err == nil {
		if s.Runnable && s.Deletes && r.PostForm.Get("confirm") != "yes" {
			h.render(w, r, http.StatusOK, "jobconfirm.html", view{Title: "Start " + s.ID + "?", Nav: "jobs", ID: id, Page: s})
			return
		}
		err = h.jobs.Run(r.Context(), s.ID, jobs.Caller{Principal: id.Principal, OwnerUserID: id.OwnerUserID})
	}
	if err != nil {
		if p, ok := api.JobProblem(err); ok {
			h.problem(w, r, id, p)
			return
		}
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, JobsPath+"?"+url.Values{"done": {"started"}}.Encode(), http.StatusSeeOther)
}
