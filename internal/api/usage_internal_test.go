package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// fakeUsage is a Usage whose results the test sets.
type fakeUsage struct{ listErr, namespacesErr, reconcileErr error }

func (f *fakeUsage) Namespaces(context.Context, string) ([]usage.NamespaceEntry, error) {
	return []usage.NamespaceEntry{{Namespace: "@acme", Bytes: 3, Files: 1, LimitBytes: 4}, {Namespace: "@free", Bytes: 2, Files: 1}}, f.namespacesErr
}

func (f *fakeUsage) List(context.Context) ([]usage.Entry, error) {
	return []usage.Entry{{Repo: "r", Bytes: 5, LimitBytes: 10, LimitKind: usage.KindQuota,
		Namespaces: []usage.NamespaceEntry{{Namespace: "@acme", Bytes: 3, Files: 1, LimitBytes: 4}}}}, f.listErr
}

func (f *fakeUsage) Reconcile(context.Context) (usage.Report, error) {
	return usage.Report{Repos: 1, Corrections: []usage.Correction{}}, f.reconcileErr
}

func TestUsageHandlers(t *testing.T) {
	adminID := session.Identity{Principal: "alice", Role: oidc.RoleAdmin}
	viewer := session.Identity{Principal: "victor", Role: oidc.RoleViewer}
	boom := errors.New("db down")
	list := func(h *Handler) handlerFunc { return h.listUsage }
	get := func(h *Handler) handlerFunc { return h.getUsage }
	reconcile := func(h *Handler) handlerFunc { return h.reconcileUsage }
	for _, tc := range []struct {
		name  string
		f     *fakeUsage
		route func(h *Handler) handlerFunc
		repo  string
		id    session.Identity
		want  int
	}{
		{"list", &fakeUsage{}, list, "", viewer, http.StatusOK},
		{"list fails", &fakeUsage{listErr: boom}, list, "", viewer, http.StatusInternalServerError},
		{"anonymous list", &fakeUsage{}, list, "", session.Identity{}, http.StatusForbidden},
		{"get", &fakeUsage{}, get, "r", viewer, http.StatusOK},
		{"get unknown", &fakeUsage{}, get, "other", viewer, http.StatusNotFound},
		{"get fails", &fakeUsage{listErr: boom}, get, "r", viewer, http.StatusInternalServerError},
		{"get namespaces fail", &fakeUsage{namespacesErr: boom}, get, "r", viewer, http.StatusInternalServerError},
		{"anonymous get", &fakeUsage{}, get, "r", session.Identity{}, http.StatusForbidden},
		{"reconcile", &fakeUsage{}, reconcile, "", adminID, http.StatusOK},
		{"reconcile busy", &fakeUsage{reconcileErr: usage.ErrBusy}, reconcile, "", adminID, http.StatusConflict},
		{"reconcile fails", &fakeUsage{reconcileErr: boom}, reconcile, "", adminID, http.StatusInternalServerError},
		{"viewer reconcile", &fakeUsage{}, reconcile, "", viewer, http.StatusForbidden},
		{"none list", nil, list, "", adminID, http.StatusNotFound},
		{"none get", nil, get, "r", adminID, http.StatusNotFound},
		{"none reconcile", nil, reconcile, "", adminID, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{log: slog.New(slog.DiscardHandler)}
			if tc.f != nil {
				h.SetUsage(tc.f)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/usage", nil)
			req.SetPathValue("name", tc.repo)
			w := httptest.NewRecorder()
			tc.route(h)(w, req, tc.id)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestReconcileUsageActionName(t *testing.T) {
	if ActionReconcileUsage.String() != "reconcile storage usage" {
		t.Errorf("String() = %q", ActionReconcileUsage.String())
	}
}
