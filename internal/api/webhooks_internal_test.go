package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// fakeWebhooks answers with one webhook and one dead delivery, or err.
type fakeWebhooks struct {
	err    error
	filter meta.WebhookFilter
	by     string
}

func fakeDelivery() meta.WebhookDelivery {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return meta.WebhookDelivery{ID: 7, Webhook: "ci", EventID: "evt_1", Event: meta.EventPublished, State: meta.WebhookDead, Attempts: 12,
		CreatedAt: at, NextAttemptAt: at, AttemptedAt: at, FinishedAt: at, Error: "dial tcp 10.1.2.3:443: connection refused"}
}

func (f *fakeWebhooks) Webhooks(context.Context) ([]webhook.Info, error) {
	return []webhook.Info{{Name: "ci", Target: "https://ci.example", Events: []string{meta.EventPublished}, MinSeverity: "high",
		WebhookStats: meta.WebhookStats{Pending: 2, Dead: 1}}}, f.err
}

func (f *fakeWebhooks) Deliveries(_ context.Context, fl meta.WebhookFilter) ([]meta.WebhookDelivery, error) {
	f.filter = fl
	return []meta.WebhookDelivery{fakeDelivery()}, f.err
}

func (f *fakeWebhooks) Delivery(_ context.Context, id int64) (meta.WebhookDelivery, error) {
	d := fakeDelivery()
	d.Body = []byte(`{"id":"evt_1"}`)
	if id != 7 {
		return d, fmt.Errorf("fake: %w", meta.ErrNotFound)
	}
	return d, f.err
}

func (f *fakeWebhooks) Redeliver(ctx context.Context, principal string, id int64) (meta.WebhookDelivery, error) {
	f.by = principal
	d, err := f.Delivery(ctx, id)
	d.State, d.FinishedAt = meta.WebhookPending, time.Time{}
	return d, err
}

func (f *fakeWebhooks) Test(_ context.Context, principal, _ string) (string, error) {
	f.by = principal
	return "evt_2", f.err
}

// webhookCall sends one request through the route table's handlers and
// checks the answer against openapi.yaml.
func webhookCall(t *testing.T, f *fakeWebhooks, role oidc.Role, key, id, query string) *httptest.ResponseRecorder {
	t.Helper()
	h := &Handler{log: slog.New(slog.DiscardHandler)}
	if f != nil {
		h.SetWebhooks(f)
	}
	fn := map[string]func(http.ResponseWriter, *http.Request, session.Identity){
		"GET /api/v1/webhooks":                           h.webhookRoute(ActionAudit, h.listWebhooks),
		"POST /api/v1/webhooks/{name}/test":              h.webhookRoute(ActionWebhooks, h.testWebhook),
		"GET /api/v1/webhook-deliveries":                 h.webhookRoute(ActionAudit, h.listWebhookDeliveries),
		"GET /api/v1/webhook-deliveries/{id}":            h.webhookRoute(ActionAudit, h.getWebhookDelivery),
		"POST /api/v1/webhook-deliveries/{id}/redeliver": h.webhookRoute(ActionWebhooks, h.redeliverWebhook),
	}[key]
	method, _, _ := strings.Cut(key, " ")
	r := httptest.NewRequestWithContext(t.Context(), method, "/"+query, nil)
	r.SetPathValue("id", id)
	r.SetPathValue("name", "ci")
	w := httptest.NewRecorder()
	fn(w, r, session.Identity{Principal: "alice", Role: role})
	spec, err := LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.CheckResponse(key, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
		t.Errorf("contract: %s: %v", key, err)
	}
	return w
}

func TestWebhookRoutes(t *testing.T) {
	const (
		list      = "GET /api/v1/webhooks"
		test      = "POST /api/v1/webhooks/{name}/test"
		dlist     = "GET /api/v1/webhook-deliveries"
		get       = "GET /api/v1/webhook-deliveries/{id}"
		redeliver = "POST /api/v1/webhook-deliveries/{id}/redeliver"
	)
	boom := errors.New("db down")
	for _, tc := range []struct {
		name      string
		f         *fakeWebhooks
		role      oidc.Role
		key       string
		id, query string
		code      int
		want      string
	}{
		{"list", &fakeWebhooks{}, oidc.RoleViewer, list, "", "", 200, `"target":"https://ci.example"`},
		{"list fails", &fakeWebhooks{err: boom}, oidc.RoleAdmin, list, "", "", 500, ""},
		{"list, no role", &fakeWebhooks{}, oidc.RoleNone, list, "", "", 403, ""},
		{"not available", nil, oidc.RoleAdmin, list, "", "", 404, "not available"},
		{"test", &fakeWebhooks{}, oidc.RoleAdmin, test, "", "", 202, `"event_id":"evt_2"`},
		{"test as viewer", &fakeWebhooks{}, oidc.RoleViewer, test, "", "", 403, ""},
		{"test unknown", &fakeWebhooks{err: webhook.ErrUnknown}, oidc.RoleAdmin, test, "", "", 404, "no webhook"},
		{"test full", &fakeWebhooks{err: webhook.ErrFull}, oidc.RoleAdmin, test, "", "", 409, "max_pending"},
		{"deliveries, admin", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "", 200, "10.1.2.3"},
		{"deliveries, viewer", &fakeWebhooks{}, oidc.RoleViewer, dlist, "", "?limit=5&before=9", 200, WebhookErrorHidden},
		{"bad state", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?state=x", 400, `"field":"state"`},
		{"bad limit", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?limit=101", 400, `"field":"limit"`},
		{"bad before", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?before=x", 400, `"field":"before"`},
		{"bad after", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?sort=created&after=x", 400, `"field":"after"`},
		{"bad sort", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?sort=state", 400, `"field":"sort"`},
		{"before of the other order", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?sort=created&before=9", 400, `"field":"before"`},
		{"after without its order", &fakeWebhooks{}, oidc.RoleAdmin, dlist, "", "?after=9", 400, `"field":"after"`},
		{"get", &fakeWebhooks{}, oidc.RoleViewer, get, "7", "", 200, `"payload":{"id":"evt_1"}`},
		{"get missing", &fakeWebhooks{}, oidc.RoleAdmin, get, "8", "", 404, "no such delivery"},
		{"get no number", &fakeWebhooks{}, oidc.RoleAdmin, get, "x", "", 404, "no such delivery"},
		{"redeliver", &fakeWebhooks{}, oidc.RoleAdmin, redeliver, "7", "", 202, `"state":"pending"`},
		{"redeliver as viewer", &fakeWebhooks{}, oidc.RoleViewer, redeliver, "7", "", 403, ""},
		{"redeliver pending", &fakeWebhooks{err: meta.ErrConflict}, oidc.RoleAdmin, redeliver, "7", "", 409, "still pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := webhookCall(t, tc.f, tc.role, tc.key, tc.id, tc.query)
			body := w.Body.String()
			if w.Code != tc.code || !strings.Contains(body, tc.want) {
				t.Errorf("%d %s; want %d with %q", w.Code, body, tc.code, tc.want)
			}
			if tc.role == oidc.RoleViewer && strings.Contains(body, "10.1.2.3") {
				t.Errorf("a viewer sees the error: %s", body)
			}
			if tc.code == http.StatusForbidden && tc.f.by != "" {
				t.Error("the refused call was made")
			}
		})
	}
	f := &fakeWebhooks{}
	webhookCall(t, f, oidc.RoleAdmin, dlist, "", "?webhook=ci&state=dead&event=package.published&before=9&limit=5")
	if want := (meta.WebhookFilter{Webhook: "ci", State: "dead", Event: "package.published", BeforeID: 9, Limit: 5}); f.filter != want {
		t.Errorf("filter = %+v, want %+v", f.filter, want)
	}
	webhookCall(t, f, oidc.RoleAdmin, dlist, "", "?sort=created&after=9&limit=5")
	if want := (meta.WebhookFilter{Oldest: true, AfterID: 9, Limit: 5}); f.filter != want {
		t.Errorf("oldest first: filter = %+v, want %+v", f.filter, want)
	}
	webhookCall(t, f, oidc.RoleAdmin, redeliver, "7", "")
	if f.by != "alice" {
		t.Errorf("redelivered by %q", f.by)
	}
}
