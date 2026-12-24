package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// fakeGC is a GC whose results the test sets.
type fakeGC struct {
	startErr   error
	runsErr    error
	getErr     error
	releaseErr error
	got        gc.Request
}

func (f *fakeGC) StartBackground(req gc.Request) (int64, error) {
	f.got = req
	return 7, f.startErr
}

func (f *fakeGC) Runs(context.Context, int) ([]meta.GCRun, error) {
	return []meta.GCRun{{ID: 1, Mode: meta.GCModeDryRun, Error: "gc: the ownership marker refuses delete mode: install abc"}}, f.runsErr
}

func (f *fakeGC) RunByID(context.Context, int64) (meta.GCRun, error) {
	return meta.GCRun{ID: 1, Error: "gc: the ownership marker refuses delete mode: install abc"}, f.getErr
}

func (f *fakeGC) ReleasePins(context.Context, string, string) (int64, error) { return 2, f.releaseErr }

// TestGCRunErrorHiddenFromViewers checks a failed run's error text, which
// can name marker identities and database details, reaches admins only.
func TestGCRunErrorHiddenFromViewers(t *testing.T) {
	h := &Handler{log: slog.New(slog.DiscardHandler), gc: &fakeGC{}}
	for _, tc := range []struct {
		role oidc.Role
		want string
	}{
		{oidc.RoleAdmin, "install abc"},
		{oidc.RoleViewer, gcErrorHidden},
	} {
		id := session.Identity{Principal: "p", Role: tc.role}
		for name, f := range map[string]func(http.ResponseWriter, *http.Request, session.Identity){"get": h.getGCRun, "list": h.listGCRuns} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.SetPathValue("id", "1")
			w := httptest.NewRecorder()
			f(w, req, id)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
				t.Errorf("%s as %s: %d %s, want %q", name, tc.role, w.Code, w.Body.String(), tc.want)
			}
			if tc.role == oidc.RoleViewer && strings.Contains(w.Body.String(), "install abc") {
				t.Errorf("%s as viewer leaked the error: %s", name, w.Body.String())
			}
		}
	}
}

// TestGCRunsHandler checks the answers to GC's errors: 409 while a run
// is in progress, 500 for a store failure, and 404 without GC.
func TestGCRunsHandler(t *testing.T) {
	adminID := session.Identity{Principal: "alice", Role: oidc.RoleAdmin}
	boom := errors.New("db down")
	type route func(h *Handler) func(http.ResponseWriter, *http.Request, session.Identity)
	start := func(h *Handler) func(http.ResponseWriter, *http.Request, session.Identity) { return h.startGCRun }
	list := func(h *Handler) func(http.ResponseWriter, *http.Request, session.Identity) { return h.listGCRuns }
	get := func(h *Handler) func(http.ResponseWriter, *http.Request, session.Identity) { return h.getGCRun }
	for _, tc := range []struct {
		name  string
		g     *fakeGC
		route route
		body  string
		want  int
	}{
		{"start", &fakeGC{}, start, `{"mode":"delete","force":3}`, http.StatusAccepted},
		{"busy", &fakeGC{startErr: gc.ErrBusy}, start, "{}", http.StatusConflict},
		{"unsupported", &fakeGC{startErr: gc.ErrUnsupported}, start, "{}", http.StatusConflict},
		{"invalid", &fakeGC{startErr: meta.ErrInvalid}, start, "{}", http.StatusBadRequest},
		{"start fails", &fakeGC{startErr: boom}, start, "{}", http.StatusInternalServerError},
		{"two objects", &fakeGC{}, start, "[1]", http.StatusBadRequest},
		{"list fails", &fakeGC{runsErr: boom}, list, "", http.StatusInternalServerError},
		{"get fails", &fakeGC{getErr: boom}, get, "", http.StatusInternalServerError},
		{"list", &fakeGC{}, list, "", http.StatusOK},
		{"get", &fakeGC{}, get, "", http.StatusOK},
		{"no gc start", nil, start, "{}", http.StatusNotFound},
		{"no gc list", nil, list, "", http.StatusNotFound},
		{"no gc get", nil, get, "", http.StatusNotFound},
	} {
		h := &Handler{log: slog.New(slog.DiscardHandler)}
		if tc.g != nil {
			h.SetGC(tc.g)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/gc/runs/1", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", "1")
		w := httptest.NewRecorder()
		tc.route(h)(w, req, adminID)
		if w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, w.Code, w.Body.String(), tc.want)
		}
		if tc.name == "start" && (tc.g.got.Mode != "delete" || tc.g.got.Force != 3 || tc.g.got.Principal != "alice" || tc.g.got.Trigger != gc.TriggerAPI) {
			t.Errorf("start passed %+v", tc.g.got)
		}
	}
	// A viewer may read but not start.
	viewer := session.Identity{Principal: "victor", Role: oidc.RoleViewer}
	h := &Handler{log: slog.New(slog.DiscardHandler), gc: &fakeGC{}}
	w := httptest.NewRecorder()
	h.startGCRun(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader("{}")), viewer)
	if w.Code != http.StatusForbidden {
		t.Errorf("viewer start = %d", w.Code)
	}
	for _, f := range []func(http.ResponseWriter, *http.Request, session.Identity){h.listGCRuns, h.getGCRun} {
		w := httptest.NewRecorder()
		f(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), session.Identity{})
		if w.Code != http.StatusForbidden {
			t.Errorf("unidentified read = %d", w.Code)
		}
	}
	if ActionGC.String() != "run garbage collection" {
		t.Errorf("ActionGC = %q", ActionGC)
	}
}

// TestReleaseGCPinsHandler checks DELETE gc/pins answers 400 without an
// owner or for one GC refuses, 500 for a store failure, 404 without GC
// and 403 for a viewer.
func TestReleaseGCPinsHandler(t *testing.T) {
	adminID := session.Identity{Principal: "alice", Role: oidc.RoleAdmin}
	for _, tc := range []struct {
		name  string
		g     *fakeGC
		query string
		id    session.Identity
		want  int
	}{
		{"release", &fakeGC{}, "?owner=import:b", adminID, http.StatusOK},
		{"no owner", &fakeGC{}, "", adminID, http.StatusBadRequest},
		{"long owner", &fakeGC{}, "?owner=" + strings.Repeat("x", meta.MaxPinOwner+1), adminID, http.StatusBadRequest},
		{"refused", &fakeGC{releaseErr: meta.ErrInvalid}, "?owner=x", adminID, http.StatusBadRequest},
		{"fails", &fakeGC{releaseErr: errors.New("db down")}, "?owner=x", adminID, http.StatusInternalServerError},
		{"viewer", &fakeGC{}, "?owner=x", session.Identity{Principal: "victor", Role: oidc.RoleViewer}, http.StatusForbidden},
		{"no gc", nil, "?owner=x", adminID, http.StatusNotFound},
	} {
		h := &Handler{log: slog.New(slog.DiscardHandler)}
		if tc.g != nil {
			h.SetGC(tc.g)
		}
		w := httptest.NewRecorder()
		h.releaseGCPins(w, httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/api/v1/gc/pins"+tc.query, nil), tc.id)
		if w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
}
