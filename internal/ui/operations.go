package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// Paths of the storage operations pages.
const (
	// StoragePath lists every repository's storage usage.
	StoragePath = "/ui/storage"
	// RetentionPath lists retention runs; a run's report is under it.
	RetentionPath = "/ui/retention"
	// GCPath lists garbage collection runs; a run's report is under it.
	GCPath = "/ui/gc"
)

// operationsRuns is how many runs a list page shows, the API's most.
const operationsRuns = 100

// retentionItemsPage is how many items a retention report page lists.
const retentionItemsPage = 100

// runErrorHidden is what a viewer sees of a failed run, as in the API: the
// full text can name database details.
const runErrorHidden = "The run failed; an admin can see why."

// operationsRoutes returns the pages for storage operations: usage, retention runs and garbage collection runs.
func (h *Handler) operationsRoutes() []route {
	return []route{
		{"GET " + StoragePath, h.storage},
		{"POST " + StoragePath + "/reconcile", h.reconcileUsage},
		{"GET " + RetentionPath, h.retentionRuns},
		{"POST " + RetentionPath, h.startRetention},
		{"GET " + RetentionPath + "/{id}", h.retentionRun},
		{"GET " + GCPath, h.gcRuns},
		{"POST " + GCPath, h.startGC},
		{"GET " + GCPath + "/{id}", h.gcRun},
	}
}

// notEnabled answers a run page or a start on a server without the
// feature: there is nothing to show or start, which is not a failure.
func (h *Handler) notEnabled(w http.ResponseWriter, r *http.Request, id session.Identity, what string) {
	h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: what + " is not enabled on this server."})
}

// runID parses the {id} of a run page; anything but a positive number is
// no run, as in the API.
func runID(r *http.Request) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return n, err == nil && n > 0
}

// usageRow is one repository on the storage page.
type usageRow struct {
	usage.Entry
	// Format is the repository's format, "" when it is no longer
	// configured but still holds content.
	Format string
	// Percent is Bytes of LimitBytes, and High the meter's warning mark:
	// retention evicts a cache down to 90% of its budget.
	Percent, High int64
	Over          bool
	// Namespaces are the repository's namespaces that have a limit, and
	// NamespacesOver how many of them are at it.
	Namespaces     []namespaceRow
	NamespacesOver int
}

type storagePage struct {
	Enabled bool
	Rows    []usageRow
	// Bytes and Files are the totals; Over counts the rows over their
	// limit; Reconciled is the newest recount, zero when none ran.
	Bytes, Files int64
	Over         int
	Reconciled   time.Time
	// Alert says why a recount did not run.
	Alert string
}

func (h *Handler) storage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	v := view{Title: "Storage usage", Nav: "storage", ID: id}
	if r.URL.Query().Get("done") == "recounted" {
		v.Notice = "Usage recounted."
		if n, err := strconv.Atoi(r.URL.Query().Get("fixed")); err == nil && n > 0 {
			v.Notice += " " + strconv.Itoa(n) + " " + plural(n, "repository", "repositories") + " had drifted and now show the measured usage."
		}
	}
	h.storagePage(w, r, http.StatusOK, v, "")
}

// storagePage renders the storage page with status, and alert above the
// recount button.
func (h *Handler) storagePage(w http.ResponseWriter, r *http.Request, status int, v view, alert string) {
	if err := api.Authorize(v.ID, api.ActionRead); err != nil {
		h.fail(w, r, v.ID, err)
		return
	}
	p := storagePage{Enabled: h.usageList != nil, Alert: alert}
	if !p.Enabled {
		v.Page = p
		h.render(w, r, status, "storage.html", v)
		return
	}
	formats, err := h.formats(r, v.ID)
	if err != nil {
		h.fail(w, r, v.ID, err)
		return
	}
	es, err := h.usageList.List(r.Context())
	if err != nil {
		h.fail(w, r, v.ID, err)
		return
	}
	for _, e := range es {
		row := usageRow{Entry: e, Format: formats[e.Repo]}
		if e.LimitBytes > 0 {
			row.Percent = e.Bytes * 100 / e.LimitBytes
			row.High = e.LimitBytes * 9 / 10
			row.Over = e.Bytes >= e.LimitBytes
		}
		row.Namespaces = namespaceRowsOf(e.Namespaces)
		for _, n := range row.Namespaces {
			if n.Over {
				row.NamespacesOver++
			}
		}
		if row.Over || row.NamespacesOver > 0 {
			p.Over++
		}
		if e.ReconciledAt != nil && e.ReconciledAt.After(p.Reconciled) {
			p.Reconciled = *e.ReconciledAt
		}
		p.Bytes += e.Bytes
		p.Files += e.Files
		p.Rows = append(p.Rows, row)
	}
	slices.SortStableFunc(p.Rows, func(a, b usageRow) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), strings.Compare(a.Repo, b.Repo))
	})
	v.Page = p
	h.render(w, r, status, "storage.html", v)
}

// formats returns every repository's format by name, for the plates
// before repository names.
func (h *Handler) formats(r *http.Request, id session.Identity) (map[string]string, error) {
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(repos))
	for _, repo := range repos {
		out[repo.Name] = repo.Config.Format
	}
	return out, nil
}

func (h *Handler) reconcileUsage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.usageList == nil {
		h.notEnabled(w, r, id, "Storage usage")
		return
	}
	if err := api.Authorize(id, api.ActionReconcileUsage); err != nil {
		h.fail(w, r, id, err)
		return
	}
	rep, err := h.usageList.Reconcile(r.Context())
	switch {
	case errors.Is(err, usage.ErrBusy):
		h.storagePage(w, r, http.StatusConflict, view{Title: "Storage usage", Nav: "storage", ID: id},
			"Another replica is recounting usage right now. Wait a minute, then reload this page to see its result.")
		return
	case err != nil:
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, StoragePath+"?"+url.Values{"done": {"recounted"}, "fixed": {strconv.Itoa(len(rep.Corrections))}}.Encode(), http.StatusSeeOther)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// retentionRunRow is a run with its summary added up over repositories.
type retentionRunRow struct {
	meta.RetentionRun
	Repos                                               int
	Considered, Delete, Deleted, Protected, Kept, Bytes int64
}

func newRetentionRunRow(run meta.RetentionRun) retentionRunRow {
	row := retentionRunRow{RetentionRun: run, Repos: len(run.Summary.Repos)}
	for _, s := range run.Summary.Repos {
		row.Considered += s.Considered
		row.Delete += s.Delete
		row.Deleted += s.Deleted
		row.Protected += s.Protected
		row.Kept += s.KeptOnRecheck
		row.Bytes += s.Bytes
	}
	return row
}

// hideRetentionErrors replaces a run's error texts for a caller who may
// not see them, as the API does.
func hideRetentionErrors(run meta.RetentionRun, full bool) meta.RetentionRun {
	if full {
		return run
	}
	if run.Error != "" {
		run.Error = runErrorHidden
	}
	run.Summary.Repos = slices.Clone(run.Summary.Repos)
	for i := range run.Summary.Repos {
		if run.Summary.Repos[i].Error != "" {
			run.Summary.Repos[i].Error = runErrorHidden
		}
	}
	return run
}

// retentionForm is the start form as submitted.
type retentionForm struct {
	DryRun, Force bool
	Repo          string
}

type retentionRunsPage struct {
	Enabled bool
	Runs    []retentionRunRow
	// Repos are the repositories a run can be limited to: those retention
	// touches.
	Repos  []string
	Form   retentionForm
	Errors map[string]string
	Alert  string
}

func (h *Handler) retentionRuns(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.retentionRunsPage(w, r, id, http.StatusOK, retentionRunsPage{Form: retentionForm{DryRun: true}})
}

// retentionRunsPage renders the runs list with status around p's form,
// errors and alert.
func (h *Handler) retentionRunsPage(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p retentionRunsPage) {
	if err := api.Authorize(id, api.ActionRead); err != nil {
		h.fail(w, r, id, err)
		return
	}
	v := view{Title: "Retention runs", Nav: "retention", ID: id}
	p.Enabled = h.runs != nil
	if !p.Enabled {
		v.Page = p
		h.render(w, r, status, "retentionruns.html", v)
		return
	}
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	for _, repo := range repos {
		// The repositories retention.Start accepts: a block on a
		// non-group, or a proxy cache budget it evicts down to.
		c := repo.Config
		if (c.Retention != nil && c.Type != config.TypeGroup) || (c.Type == config.TypeProxy && c.CacheBytes() > 0) {
			p.Repos = append(p.Repos, repo.Name)
		}
	}
	runs, err := h.runs.Runs(r.Context(), operationsRuns)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	full := api.Authorize(id, api.ActionRetention) == nil
	for _, run := range runs {
		p.Runs = append(p.Runs, newRetentionRunRow(hideRetentionErrors(run, full)))
	}
	v.Page = p
	h.render(w, r, status, "retentionruns.html", v)
}

// retentionConfirm is the data of the delete run confirmation.
type retentionConfirm struct{ Form retentionForm }

func (h *Handler) startRetention(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.runs == nil {
		h.notEnabled(w, r, id, "Retention")
		return
	}
	if err := api.Authorize(id, api.ActionRetention); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read. Go back and try again."})
		return
	}
	f := retentionForm{DryRun: r.PostForm.Get("dry_run") == "on", Force: r.PostForm.Get("force") == "on", Repo: strings.TrimSpace(r.PostForm.Get("repo"))}
	mode := meta.RetentionModeDryRun
	if !f.DryRun {
		mode = meta.RetentionModeDelete
		// A deleting run removes content, so it asks once more, on a
		// page of its own that works without popover support.
		if r.PostForm.Get("confirm") != "yes" {
			h.render(w, r, http.StatusOK, "retentionrunconfirm.html", view{Title: "Start a deleting retention run?", Nav: "retention", ID: id,
				Page: retentionConfirm{Form: f}})
			return
		}
	}
	runID, err := h.runs.StartBackground(retention.Request{Mode: mode, Force: f.Force, Repo: f.Repo,
		Trigger: retention.TriggerAPI, Principal: id.Principal, OwnerUserID: id.OwnerUserID})
	p := retentionRunsPage{Form: f}
	switch {
	case errors.Is(err, retention.ErrBusy):
		p.Alert = "A retention run is in progress, so this one did not start. Wait until the run below finishes, then start it again."
		h.retentionRunsPage(w, r, id, http.StatusConflict, p)
		return
	case errors.Is(err, retention.ErrUnknownRepo):
		p.Errors = map[string]string{"repo": "Retention does not touch " + f.Repo + ": it has no retention block. Choose a repository from the list, or every repository."}
		h.retentionRunsPage(w, r, id, http.StatusBadRequest, p)
		return
	case errors.Is(err, meta.ErrInvalid) && f.Force && f.DryRun:
		p.Errors = map[string]string{"force": "Force only applies to a run that deletes. Clear Dry run to delete, or clear Force."}
		h.retentionRunsPage(w, r, id, http.StatusBadRequest, p)
		return
	case errors.Is(err, meta.ErrInvalid):
		p.Alert = "The run did not start: " + err.Error()
		h.retentionRunsPage(w, r, id, http.StatusBadRequest, p)
		return
	case err != nil:
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, RetentionPath+"/"+strconv.FormatInt(runID, 10)+"?done=started", http.StatusSeeOther)
}

// retentionAction is one choice of the report's action filter.
type retentionAction struct{ Value, Label string }

var retentionActions = []retentionAction{
	{meta.RetentionDeleted, "deleted"},
	{meta.RetentionWouldDelete, "would delete"},
	{meta.RetentionProtected, "protected"},
	{meta.RetentionKeptOnRecheck, "kept on recheck"},
}

type retentionRunPage struct {
	Run     retentionRunRow
	Running bool
	// Repo and Action are the item filter; Repos and Actions its choices.
	Repo, Action string
	Repos        []string
	Actions      []retentionAction
	Items        []meta.RetentionItem
	// Formats are the configured repositories' formats, for the plates.
	Formats map[string]string
	// Self is this page's link (for Refresh), FirstURL the first page of
	// the filtered items when this is a later one, NextURL the next page.
	Self, FirstURL, NextURL string
}

func (h *Handler) retentionRun(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.runs == nil {
		h.notEnabled(w, r, id, "Retention")
		return
	}
	if err := api.Authorize(id, api.ActionRead); err != nil {
		h.fail(w, r, id, err)
		return
	}
	n, ok := runID(r)
	if !ok {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such retention run."})
		return
	}
	run, err := h.runs.RunByID(r.Context(), n)
	if errors.Is(err, meta.ErrNotFound) {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such retention run."})
		return
	}
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	q := r.URL.Query()
	base := RetentionPath + "/" + strconv.FormatInt(n, 10)
	f := meta.RetentionItemFilter{RunID: n, Repo: q.Get("repo"), Action: q.Get("action"), Limit: retentionItemsPage}
	if q.Has("after") {
		if f.After, err = strconv.ParseInt(q.Get("after"), 10, 64); err != nil || f.After < 0 {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest,
				Message: "The page position is not one this report gave. Open the report from its first page: " + base})
			return
		}
	}
	items, err := h.runs.Items(r.Context(), f)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	formats, err := h.formats(r, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	run = hideRetentionErrors(run, api.Authorize(id, api.ActionRetention) == nil)
	p := retentionRunPage{Run: newRetentionRunRow(run), Running: run.FinishedAt.IsZero(), Repo: f.Repo, Action: f.Action,
		Actions: retentionActions, Items: items.Items, Formats: formats, Self: selfURL(r)}
	for _, s := range run.Summary.Repos {
		p.Repos = append(p.Repos, s.Repo)
	}
	filter := url.Values{}
	if f.Repo != "" {
		filter.Set("repo", f.Repo)
	}
	if f.Action != "" {
		filter.Set("action", f.Action)
	}
	if f.After > 0 {
		p.FirstURL = base + "?" + filter.Encode()
	}
	if len(items.Items) == f.Limit && len(items.Seqs) == len(items.Items) {
		filter.Set("after", strconv.FormatInt(items.Seqs[len(items.Seqs)-1], 10))
		p.NextURL = base + "?" + filter.Encode()
	}
	v := view{Title: "Retention run " + strconv.FormatInt(n, 10), Nav: "retention", ID: id, Page: p}
	if q.Get("done") == "started" {
		v.Notice = "Retention run started."
	}
	h.render(w, r, http.StatusOK, "retentionrun.html", v)
}

// selfURL is the page's own link without its one-off notice, for a
// Refresh link.
func selfURL(r *http.Request) string {
	q := r.URL.Query()
	q.Del("done")
	if len(q) == 0 {
		return r.URL.Path
	}
	return r.URL.Path + "?" + q.Encode()
}

// gcForm is the start form as submitted, every value as typed.
type gcForm struct{ Mode, Force string }

type gcRunsPage struct {
	Enabled bool
	Runs    []meta.GCRun
	Form    gcForm
	Errors  map[string]string
	Alert   string
}

// hideGCError replaces a run's error text for a caller who may not see
// it, as the API does.
func hideGCError(run meta.GCRun, full bool) meta.GCRun {
	if run.Error != "" && !full {
		run.Error = runErrorHidden
	}
	return run
}

func (h *Handler) gcRuns(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.gcRunsPage(w, r, id, http.StatusOK, gcRunsPage{Form: gcForm{Mode: meta.GCModeDryRun}})
}

func (h *Handler) gcRunsPage(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p gcRunsPage) {
	v := view{Title: "Garbage collection", Nav: "gc", ID: id}
	p.Enabled = h.gc != nil
	if p.Enabled {
		if err := api.Authorize(id, api.ActionRead); err != nil {
			h.fail(w, r, id, err)
			return
		}
		runs, err := h.gc.Runs(r.Context(), operationsRuns)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		full := api.Authorize(id, api.ActionGC) == nil
		for _, run := range runs {
			p.Runs = append(p.Runs, hideGCError(run, full))
		}
	}
	v.Page = p
	h.render(w, r, status, "gcruns.html", v)
}

// gcConfirm is the data of the delete run confirmation.
type gcConfirm struct{ Form gcForm }

func (h *Handler) startGC(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.gc == nil {
		h.notEnabled(w, r, id, "Garbage collection")
		return
	}
	if err := api.Authorize(id, api.ActionGC); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read. Go back and try again."})
		return
	}
	f := gcForm{Mode: r.PostForm.Get("mode"), Force: strings.TrimSpace(r.PostForm.Get("force"))}
	p := gcRunsPage{Form: f}
	var force int64
	if f.Force != "" {
		var err error
		if force, err = strconv.ParseInt(f.Force, 10, 64); err != nil || force < 0 {
			p.Errors = map[string]string{"force": "Enter a whole number: the eligible count of a recent dry run. Leave it empty to keep the brake."}
			h.gcRunsPage(w, r, id, http.StatusBadRequest, p)
			return
		}
	}
	// A delete run removes blobs, so it asks once more, on a page of its
	// own that works without popover support. Requests the service will
	// refuse anyway go straight to it, for its message.
	if f.Mode == meta.GCModeDelete && r.PostForm.Get("confirm") != "yes" {
		h.render(w, r, http.StatusOK, "gcconfirm.html", view{Title: "Start a deleting garbage collection?", Nav: "gc", ID: id,
			Page: gcConfirm{Form: f}})
		return
	}
	runID, err := h.gc.StartBackground(gc.Request{Mode: f.Mode, Force: force, Trigger: gc.TriggerAPI, Principal: id.Principal, OwnerUserID: id.OwnerUserID})
	switch {
	case errors.Is(err, gc.ErrBusy):
		p.Alert = "A garbage collection run is in progress, so this one did not start. Wait until the run below finishes, then start it again."
		h.gcRunsPage(w, r, id, http.StatusConflict, p)
		return
	case errors.Is(err, gc.ErrUnsupported):
		p.Alert = "This server's blob store cannot list blobs or hold the ownership marker, so garbage collection cannot run here."
		h.gcRunsPage(w, r, id, http.StatusConflict, p)
		return
	case errors.Is(err, meta.ErrInvalid) && force != 0 && f.Mode != meta.GCModeDelete:
		p.Errors = map[string]string{"force": "Force only applies to a delete run. Choose Delete, or clear Force."}
		h.gcRunsPage(w, r, id, http.StatusBadRequest, p)
		return
	case errors.Is(err, meta.ErrInvalid):
		p.Errors = map[string]string{"mode": "Choose dry run or delete."}
		h.gcRunsPage(w, r, id, http.StatusBadRequest, p)
		return
	case err != nil:
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, GCPath+"/"+strconv.FormatInt(runID, 10)+"?done=started", http.StatusSeeOther)
}

// gcSkip is one skip reason and its count.
type gcSkip struct {
	Reason string
	Count  int64
}

type gcRunPage struct {
	Run     meta.GCRun
	Running bool
	Skipped []gcSkip
	Self    string
}

func (h *Handler) gcRun(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.gc == nil {
		h.notEnabled(w, r, id, "Garbage collection")
		return
	}
	if err := api.Authorize(id, api.ActionRead); err != nil {
		h.fail(w, r, id, err)
		return
	}
	n, ok := runID(r)
	if !ok {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such garbage collection run."})
		return
	}
	run, err := h.gc.RunByID(r.Context(), n)
	if errors.Is(err, meta.ErrNotFound) {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such garbage collection run."})
		return
	}
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := gcRunPage{Run: hideGCError(run, api.Authorize(id, api.ActionGC) == nil), Running: run.FinishedAt.IsZero(), Self: selfURL(r)}
	for reason, count := range run.Skipped {
		p.Skipped = append(p.Skipped, gcSkip{reason, count})
	}
	slices.SortFunc(p.Skipped, func(a, b gcSkip) int { return strings.Compare(a.Reason, b.Reason) })
	v := view{Title: "Garbage collection run " + strconv.FormatInt(n, 10), Nav: "gc", ID: id, Page: p}
	if r.URL.Query().Get("done") == "started" {
		v.Notice = "Garbage collection started."
	}
	h.render(w, r, http.StatusOK, "gcrun.html", v)
}
