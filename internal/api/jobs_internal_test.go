package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// fakeJobs has the jobs "gc", which failed, and "always"; every call ends
// with err.
type fakeJobs struct {
	err error
	ran string
}

func (f *fakeJobs) List(context.Context) ([]jobs.Status, error) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return []jobs.Status{
		{Job: jobs.Job{ID: "gc", Description: "Collects.", Setting: "gc.interval", Interval: 24 * time.Hour, Mode: "delete", Deletes: true, Lock: "l"}, Running: true, Runnable: true,
			Last: meta.JobRun{Trigger: "api", StartedAt: at, FinishedAt: at.Add(time.Second), Failed: true, Error: jobs.ReasonOther}},
		{Job: jobs.Job{ID: "always", Manual: "it runs all the time"}},
	}, f.err
}

func (f *fakeJobs) Get(ctx context.Context, id string) (jobs.Status, error) {
	l, _ := f.List(ctx)
	if id != "gc" {
		return jobs.Status{}, jobs.ErrUnknown
	}
	return l[0], f.err
}

func (f *fakeJobs) Run(_ context.Context, id string, c jobs.Caller) error {
	if f.err == nil {
		f.ran = fmt.Sprintf("%s by %s of %d", id, c.Principal, c.OwnerUserID)
	}
	return f.err
}

func TestJobRoutes(t *testing.T) {
	const (
		list = "GET /api/v1/jobs"
		get  = "GET /api/v1/jobs/{id}"
		run  = "POST /api/v1/jobs/{id}/run"
	)
	spec, err := LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		f       *fakeJobs
		role    oidc.Role
		key, id string
		code    int
		want    string
	}{
		{"list", &fakeJobs{}, oidc.RoleViewer, list, "", 200, `"interval":"24h0m0s"`},
		{"list, no lock", &fakeJobs{}, oidc.RoleViewer, list, "", 200, `"running":null`},
		{"list, no role", &fakeJobs{}, oidc.RoleNone, list, "", 403, CodeForbidden},
		{"list fails", &fakeJobs{err: errors.New("db at 10.1.2.3")}, oidc.RoleAdmin, list, "", 500, CodeInternal},
		{"get", &fakeJobs{}, oidc.RoleViewer, get, "gc", 200, `"outcome":"failed"`},
		{"get unknown", &fakeJobs{}, oidc.RoleViewer, get, "nope", 404, CodeNotFound},
		{"run", &fakeJobs{}, oidc.RoleAdmin, run, "osv-sync:npm", 202, `"id":"osv-sync:npm"`},
		{"run as a viewer", &fakeJobs{}, oidc.RoleViewer, run, "gc", 403, CodeForbidden},
		{"run unknown", &fakeJobs{err: jobs.ErrUnknown}, oidc.RoleAdmin, run, "nope", 404, CodeNotFound},
		{"run disabled", &fakeJobs{err: fmt.Errorf("%w: gc.enabled is false", jobs.ErrDisabled)}, oidc.RoleAdmin, run, "gc", 409, `"code":"disabled"`},
		{"run disabled says why", &fakeJobs{err: fmt.Errorf("%w: gc.enabled is false", jobs.ErrDisabled)}, oidc.RoleAdmin, run, "gc", 409, "gc.enabled is false"},
		{"run continuous", &fakeJobs{err: jobs.ErrNotRunnable}, oidc.RoleAdmin, run, "gc", 409, `"code":"unsupported"`},
		{"run busy", &fakeJobs{err: jobs.ErrBusy}, oidc.RoleAdmin, run, "gc", 409, `"code":"busy"`},
		{"run stopping", &fakeJobs{err: jobs.ErrStopping}, oidc.RoleAdmin, run, "gc", 409, `"code":"busy"`},
		{"run fails", &fakeJobs{err: errors.New("db at 10.1.2.3")}, oidc.RoleAdmin, run, "gc", 500, CodeInternal},
		{"none", nil, oidc.RoleAdmin, list, "", 404, "not available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{log: slog.New(slog.DiscardHandler)}
			if tc.f != nil {
				h.SetJobs(tc.f)
			}
			fn := map[string]func(http.ResponseWriter, *http.Request, session.Identity){
				list: h.jobRoute(ActionRead, h.listJobs), get: h.jobRoute(ActionRead, h.getJob), run: h.jobRoute(ActionJobs, h.runJob)}[tc.key]
			method, _, _ := strings.Cut(tc.key, " ")
			r := httptest.NewRequestWithContext(t.Context(), method, "/", nil)
			r.SetPathValue("id", tc.id)
			w := httptest.NewRecorder()
			fn(w, r, session.Identity{Principal: "alice", OwnerUserID: 7, Role: tc.role})
			body := w.Body.String()
			if w.Code != tc.code || !strings.Contains(body, tc.want) || strings.Contains(body, "10.1.2.3") {
				t.Errorf("%d %s, want %d with %q", w.Code, body, tc.code, tc.want)
			}
			if !json.Valid(w.Body.Bytes()) {
				t.Errorf("not JSON: %s", body)
			}
			if err := spec.CheckResponse(tc.key, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
				t.Errorf("contract: %v", err)
			}
			if tc.key != run {
				return
			}
			if want := map[bool]string{true: "osv-sync:npm by alice of 7"}[tc.code == 202]; tc.f.ran != want {
				t.Errorf("ran %q, want %q", tc.f.ran, want)
			}
			if loc := w.Header().Get("Location"); tc.code == 202 && loc != "/api/v1/jobs/osv-sync:npm" {
				t.Errorf("Location = %q", loc)
			}
		})
	}
}
