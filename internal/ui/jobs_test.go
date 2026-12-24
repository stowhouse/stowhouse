package ui_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/ui"
)

// fakeJobs has one job of each kind the page tells apart.
type fakeJobs struct {
	err error
	ran string
}

func (f *fakeJobs) List(context.Context) ([]jobs.Status, error) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return []jobs.Status{
		{Job: jobs.Job{ID: jobs.BlobGC, Setting: "gc.interval", Interval: 24 * time.Hour, Mode: "delete", Deletes: true}, Runnable: true,
			Last: meta.JobRun{Trigger: "schedule", StartedAt: at, FinishedAt: at, Failed: true, Error: jobs.ReasonOther}, NextBy: at.Add(24 * time.Hour)},
		{Job: jobs.Job{ID: "osv-sync:npm", Description: "Syncs <npm>."}, Runnable: true, Running: true},
		{Job: jobs.Job{ID: jobs.SessionGC}, Runnable: true},
		{Job: jobs.Job{ID: jobs.BlobScrub, Disabled: "gc.scrub.enabled is false"}},
		{Job: jobs.Job{ID: jobs.WebhookDelivery, Manual: "it runs all the time"}},
	}, f.err
}

func (f *fakeJobs) Get(ctx context.Context, id string) (jobs.Status, error) {
	all, _ := f.List(ctx)
	for _, s := range all {
		if s.ID == id {
			return s, nil
		}
	}
	return jobs.Status{}, jobs.ErrUnknown
}

func (f *fakeJobs) Run(_ context.Context, id string, c jobs.Caller) error {
	if f.err == nil {
		f.ran = id + " by " + c.Principal
	}
	return f.err
}

func newJobsEnv(t *testing.T, j api.Jobs) *opsEnv {
	t.Helper()
	o := newOpsEnv(t, nil, nil, nil)
	cfg, err := config.Parse(strings.NewReader(testConfig(t, o.url, o.idp.URL, true)))
	if err != nil {
		t.Fatal(err)
	}
	h, err := ui.New(ui.Options{Config: cfg, API: o.srv.API(), Sessions: o.srv.Sessions(), Jobs: j})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Mount(mux.Handle)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	o.base = ts.URL
	return o
}

func TestJobsPage(t *testing.T) {
	o := newJobsEnv(t, &fakeJobs{})
	r := o.get(t, "/ui/jobs", o.admin)
	expect(t, "admin", r, http.StatusOK, `aria-current="page">Background jobs`, `<a href="/ui/gc">blob-gc</a>`, "gc.interval", "mode delete", jobs.ReasonOther,
		`datetime="2026-12-02T10:00:00Z"`, "Syncs &lt;npm&gt;.", "gc.scrub.enabled is false", "it runs all the time",
		`action="/ui/jobs/blob-gc/run"`, `aria-label="Run osv-sync:npm now" disabled`)
	opsLacks(t, "admin", r, `action="/ui/jobs/blob-scrub/run"`, `action="/ui/jobs/webhook-delivery/run"`, "ZgotmplZ")
	r = o.get(t, "/ui/jobs", o.viewer)
	expect(t, "viewer", r, http.StatusOK, "blob-gc", "gc.scrub.enabled is false")
	opsLacks(t, "viewer", r, "/run\"", "Run now")
	expect(t, "started", o.get(t, "/ui/jobs?done=started", o.admin), http.StatusOK, "The job is started.")

	none := newJobsEnv(t, nil)
	expect(t, "none", none.get(t, "/ui/jobs", none.admin), http.StatusOK, "Background jobs are not available on this server.")
	expect(t, "none, run", none.post(t, "/ui/jobs/blob-gc/run", url.Values{"csrf": {none.adminCSRF}}, none.admin), http.StatusNotFound, "not available")
}

func TestJobRun(t *testing.T) {
	f := &fakeJobs{}
	o := newJobsEnv(t, f)
	csrf := url.Values{"csrf": {o.adminCSRF}}
	const session, gc = "/ui/jobs/session-gc/run", "/ui/jobs/blob-gc/run"
	for _, path := range []string{session, gc} {
		expect(t, "viewer", o.post(t, path, url.Values{"csrf": {o.viewerCSRF}, "confirm": {"yes"}}, o.viewer), http.StatusForbidden, "Forbidden")
		expect(t, "no CSRF", o.post(t, path, url.Values{"confirm": {"yes"}}, o.admin), http.StatusForbidden, "Request refused")
	}
	expect(t, "a deleting job asks first", o.post(t, gc, csrf, o.admin), http.StatusOK, "Start blob-gc?", `name="confirm" value="yes"`, `action="/ui/jobs/blob-gc/run"`)
	if f.ran != "" {
		t.Fatalf("a refused or unconfirmed request ran %s", f.ran)
	}
	opsRedirect(t, "session", o.post(t, session, csrf, o.admin), "/ui/jobs?done=started")
	if !strings.HasPrefix(f.ran, "session-gc by ") {
		t.Errorf("ran %q", f.ran)
	}
	opsRedirect(t, "confirmed", o.post(t, gc, url.Values{"csrf": {o.adminCSRF}, "confirm": {"yes"}}, o.admin), "/ui/jobs?done=started")
	if !strings.HasPrefix(f.ran, "blob-gc by ") {
		t.Errorf("ran %q", f.ran)
	}
	expect(t, "unknown", o.post(t, "/ui/jobs/nope/run", csrf, o.admin), http.StatusNotFound, "no such background job")
	f.err = jobs.ErrBusy
	expect(t, "busy", o.post(t, session, csrf, o.admin), http.StatusConflict, "lock is held")
	f.err = fmt.Errorf("%w: gc.scrub.enabled is false", jobs.ErrDisabled)
	expect(t, "disabled", o.post(t, "/ui/jobs/blob-scrub/run", csrf, o.admin), http.StatusConflict, "gc.scrub.enabled is false")
	f.err = errors.New("db down at 10.1.2.3")
	expectInternal(t, "fails", o.post(t, session, csrf, o.admin))
}
