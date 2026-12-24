package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/session"
)

// fakeRetention is a Retention whose results the test sets.
type fakeRetention struct {
	startErr, runsErr, getErr, itemsErr error
	got                                 retention.Request
	gotFilter                           meta.RetentionItemFilter
	items                               int
}

func (f *fakeRetention) StartBackground(req retention.Request) (int64, error) {
	f.got = req
	return 9, f.startErr
}

func (f *fakeRetention) run() meta.RetentionRun {
	return meta.RetentionRun{ID: 1, Mode: meta.RetentionModeDelete, State: meta.RetentionFailed, StartedAt: time.Unix(10, 0),
		FinishedAt: time.Unix(20, 0), Error: "pq: secret detail",
		Summary: meta.RetentionSummary{Repos: []meta.RetentionRepoSummary{{Repo: "r", Error: "pq: repo detail"}}}}
}

func (f *fakeRetention) Runs(context.Context, int) ([]meta.RetentionRun, error) {
	return []meta.RetentionRun{f.run(), {ID: 2}}, f.runsErr
}

func (f *fakeRetention) RunByID(context.Context, int64) (meta.RetentionRun, error) {
	return f.run(), f.getErr
}

func (f *fakeRetention) Items(_ context.Context, flt meta.RetentionItemFilter) (meta.RetentionItemPage, error) {
	f.gotFilter = flt
	var p meta.RetentionItemPage
	for i := range f.items {
		p.Items = append(p.Items, meta.RetentionItem{Repo: "r", Name: "n", Action: meta.RetentionDeleted, Age: time.Unix(5, 0)})
		p.Seqs = append(p.Seqs, int64(i+1))
	}
	return p, f.itemsErr
}

type handlerFunc = func(http.ResponseWriter, *http.Request, session.Identity)

func serveRetention(t *testing.T, f handlerFunc, method, target, body string, id session.Identity) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if i := strings.Index(target, "/runs/"); i >= 0 {
		rest := target[i+len("/runs/"):]
		rest, _, _ = strings.Cut(rest, "/")
		rest, _, _ = strings.Cut(rest, "?")
		req.SetPathValue("id", rest)
	}
	w := httptest.NewRecorder()
	f(w, req, id)
	return w
}

func TestRetentionRunsHandler(t *testing.T) {
	adminID := session.Identity{Principal: "alice", Role: oidc.RoleAdmin}
	viewer := session.Identity{Principal: "victor", Role: oidc.RoleViewer}
	boom := errors.New("db down")
	type route func(h *Handler) handlerFunc
	start := func(h *Handler) handlerFunc { return h.startRetentionRun }
	list := func(h *Handler) handlerFunc { return h.listRetentionRuns }
	get := func(h *Handler) handlerFunc { return h.getRetentionRun }
	items := func(h *Handler) handlerFunc { return h.listRetentionItems }
	for _, tc := range []struct {
		name   string
		f      *fakeRetention
		route  route
		target string
		body   string
		id     session.Identity
		want   int
	}{
		{"start dry run", &fakeRetention{}, start, "/runs", "{}", adminID, http.StatusAccepted},
		{"start delete", &fakeRetention{}, start, "/runs", `{"dry_run":false,"force":true,"repo":"r"}`, adminID, http.StatusAccepted},
		{"busy", &fakeRetention{startErr: retention.ErrBusy}, start, "/runs", "{}", adminID, http.StatusConflict},
		{"unknown repo", &fakeRetention{startErr: retention.ErrUnknownRepo}, start, "/runs", "{}", adminID, http.StatusBadRequest},
		{"invalid", &fakeRetention{startErr: meta.ErrInvalid}, start, "/runs", "{}", adminID, http.StatusBadRequest},
		{"start fails", &fakeRetention{startErr: boom}, start, "/runs", "{}", adminID, http.StatusInternalServerError},
		{"unknown field", &fakeRetention{}, start, "/runs", `{"mode":"delete"}`, adminID, http.StatusBadRequest},
		{"viewer start", &fakeRetention{}, start, "/runs", "{}", viewer, http.StatusForbidden},
		{"list", &fakeRetention{}, list, "/runs?limit=5", "", viewer, http.StatusOK},
		{"bad limit", &fakeRetention{}, list, "/runs?limit=101", "", viewer, http.StatusBadRequest},
		{"list fails", &fakeRetention{runsErr: boom}, list, "/runs", "", viewer, http.StatusInternalServerError},
		{"anonymous list", &fakeRetention{}, list, "/runs", "", session.Identity{}, http.StatusForbidden},
		{"get", &fakeRetention{}, get, "/runs/1", "", viewer, http.StatusOK},
		{"get bad id", &fakeRetention{}, get, "/runs/x", "", viewer, http.StatusNotFound},
		{"get missing", &fakeRetention{getErr: meta.ErrNotFound}, get, "/runs/1", "", viewer, http.StatusNotFound},
		{"get fails", &fakeRetention{getErr: boom}, get, "/runs/1", "", viewer, http.StatusInternalServerError},
		{"anonymous get", &fakeRetention{}, get, "/runs/1", "", session.Identity{}, http.StatusForbidden},
		{"items", &fakeRetention{items: 2}, items, "/runs/1/items?limit=2&after=3&repo=r&action=deleted", "", viewer, http.StatusOK},
		{"items bad id", &fakeRetention{}, items, "/runs/0/items", "", viewer, http.StatusNotFound},
		{"items missing", &fakeRetention{getErr: meta.ErrNotFound}, items, "/runs/1/items", "", viewer, http.StatusNotFound},
		{"items run fails", &fakeRetention{getErr: boom}, items, "/runs/1/items", "", viewer, http.StatusInternalServerError},
		{"items fail", &fakeRetention{itemsErr: boom}, items, "/runs/1/items", "", viewer, http.StatusInternalServerError},
		{"items bad limit", &fakeRetention{}, items, "/runs/1/items?limit=1001", "", viewer, http.StatusBadRequest},
		{"items bad after", &fakeRetention{}, items, "/runs/1/items?after=-1", "", viewer, http.StatusBadRequest},
		{"anonymous items", &fakeRetention{}, items, "/runs/1/items", "", session.Identity{}, http.StatusForbidden},
		{"none start", nil, start, "/runs", "{}", adminID, http.StatusNotFound},
		{"none list", nil, list, "/runs", "", adminID, http.StatusNotFound},
		{"none get", nil, get, "/runs/1", "", adminID, http.StatusNotFound},
		{"none items", nil, items, "/runs/1/items", "", adminID, http.StatusNotFound},
	} {
		h := &Handler{log: slog.New(slog.DiscardHandler)}
		if tc.f != nil {
			h.SetRetention(tc.f)
		}
		method := http.MethodGet
		if tc.body != "" {
			method = http.MethodPost
		}
		w := serveRetention(t, tc.route(h), method, "/api/v1/retention"+tc.target, tc.body, tc.id)
		if w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, w.Code, w.Body.String(), tc.want)
			continue
		}
		switch tc.name {
		case "start dry run":
			if tc.f.got.Mode != meta.RetentionModeDryRun || tc.f.got.Principal != "alice" || tc.f.got.Trigger != retention.TriggerAPI ||
				w.Header().Get("Location") != "/api/v1/retention/runs/9" {
				t.Errorf("start passed %+v, Location %q", tc.f.got, w.Header().Get("Location"))
			}
		case "start delete":
			if tc.f.got.Mode != meta.RetentionModeDelete || !tc.f.got.Force || tc.f.got.Repo != "r" {
				t.Errorf("start passed %+v", tc.f.got)
			}
		case "items":
			var out struct {
				Items []struct {
					Seq      int64
					LastUsed *time.Time `json:"last_used"`
					Age      *time.Time
				}
				Next int64
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Items) != 2 || out.Next != 2 ||
				out.Items[0].LastUsed != nil || out.Items[0].Age == nil {
				t.Errorf("items = %s, %v", w.Body.String(), err)
			}
			if f := tc.f.gotFilter; f.RunID != 1 || f.Limit != 2 || f.After != 3 || f.Repo != "r" || f.Action != meta.RetentionDeleted {
				t.Errorf("filter = %+v", f)
			}
		}
	}
}

// TestRetentionErrorHiddenFromViewers checks a failed run's error texts,
// which can hold database details, reach admins only.
func TestRetentionErrorHiddenFromViewers(t *testing.T) {
	h := &Handler{log: slog.New(slog.DiscardHandler)}
	h.SetRetention(&fakeRetention{})
	for _, tc := range []struct {
		role oidc.Role
		want string
	}{{oidc.RoleAdmin, "secret detail"}, {oidc.RoleViewer, gcErrorHidden}} {
		id := session.Identity{Principal: "p", Role: tc.role}
		for name, f := range map[string]handlerFunc{"get": h.getRetentionRun, "list": h.listRetentionRuns} {
			w := serveRetention(t, f, http.MethodGet, "/api/v1/retention/runs/1", "", id)
			body := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(body, tc.want) {
				t.Errorf("%s as %s: %d %s", name, tc.role, w.Code, body)
			}
			if tc.role == oidc.RoleViewer && (strings.Contains(body, "detail")) {
				t.Errorf("%s as viewer leaked an error: %s", name, body)
			}
		}
	}
	if ActionRetention.String() != "run retention" {
		t.Errorf("ActionRetention = %q", ActionRetention)
	}
}
