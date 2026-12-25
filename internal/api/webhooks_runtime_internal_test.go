package api

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// runtimeWebhookFake makes webhooks unless off, and answers err.
type runtimeWebhookFake struct {
	fakeWebhooks
	off bool
	err error

	def     webhook.Definition
	secret  string
	version int64
	rotate  bool
	deleted string
}

// runtimeWebhookMade is put together here: a whole one in a file looks like a
// real secret to scanners.
var runtimeWebhookMade = "whsec" + "_" + base64.StdEncoding.EncodeToString([]byte("made-by-the-server-for-the-test"))

func (f *runtimeWebhookFake) RuntimeEnabled() bool { return !f.off }

func (f *runtimeWebhookFake) info(d webhook.Definition) webhook.Info {
	return webhook.Info{Name: d.Name, Target: "https://hooks.example", Events: d.Events, MinSeverity: "high", Source: webhook.SourceRuntime, Version: f.version + 1}
}

func (f *runtimeWebhookFake) Create(_ context.Context, by string, d webhook.Definition, secret string) (webhook.Info, string, error) {
	f.by, f.def, f.secret = by, d, secret
	made := ""
	if secret == "" {
		made = runtimeWebhookMade
	}
	return f.info(d), made, f.err
}

func (f *runtimeWebhookFake) Update(_ context.Context, by string, d webhook.Definition, version int64, rotate bool, secret string) (webhook.Info, string, error) {
	f.by, f.def, f.secret, f.version, f.rotate = by, d, secret, version, rotate
	made := ""
	if rotate && secret == "" {
		made = runtimeWebhookMade
	}
	return f.info(d), made, f.err
}

func (f *runtimeWebhookFake) Delete(_ context.Context, by, name string, version int64) error {
	f.by, f.deleted, f.version = by, name, version
	return f.err
}

func runtimeWebhookCall(t *testing.T, ws Webhooks, role oidc.Role, key, query, body string) *httptest.ResponseRecorder {
	t.Helper()
	h := &Handler{log: slog.New(slog.DiscardHandler)}
	if ws != nil {
		h.SetWebhooks(ws)
	}
	fn := map[string]func(http.ResponseWriter, *http.Request, session.Identity){
		"POST /api/v1/webhooks":          h.webhookRoute(ActionWebhooks, h.createWebhook),
		"PUT /api/v1/webhooks/{name}":    h.webhookRoute(ActionWebhooks, h.updateWebhook),
		"DELETE /api/v1/webhooks/{name}": h.webhookRoute(ActionWebhooks, h.deleteWebhook),
	}[key]
	method, _, _ := strings.Cut(key, " ")
	r := httptest.NewRequestWithContext(t.Context(), method, "/"+query, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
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

func TestRuntimeWebhookRoutes(t *testing.T) {
	const (
		create = "POST /api/v1/webhooks"
		update = "PUT /api/v1/webhooks/{name}"
		del    = "DELETE /api/v1/webhooks/{name}"
		// The path of a receiver is a credential: built here, never whole.
		url  = "https://hooks.example/in/" + "T0" + "/B0/" + "abcdef"
		body = `{"name":"ci","url":"` + url + `","events":["artifact.published"]}`
	)
	for _, tc := range []struct {
		name  string
		f     Webhooks
		role  oidc.Role
		key   string
		query string
		body  string
		code  int
		want  string
	}{
		{"create", &runtimeWebhookFake{}, oidc.RoleAdmin, create, "", body, 201, `"secret":"` + runtimeWebhookMade + `"`},
		{"create with a secret", &runtimeWebhookFake{}, oidc.RoleAdmin, create, "", strings.Replace(body, "}", `,"secret":"0123456789abcdef0123456789abcdef"}`, 1), 201, `"source":"runtime"`},
		{"create as viewer", &runtimeWebhookFake{}, oidc.RoleViewer, create, "", body, 403, ""},
		{"create without a role", &runtimeWebhookFake{}, oidc.RoleNone, create, "", body, 403, ""},
		{"create, runtime off", &runtimeWebhookFake{off: true}, oidc.RoleAdmin, create, "", body, 404, "webhooks.runtime"},
		{"create, a service that cannot", &fakeWebhooks{}, oidc.RoleAdmin, create, "", body, 404, ""},
		{"create, no webhooks", nil, oidc.RoleAdmin, create, "", body, 404, ""},
		{"create invalid", &runtimeWebhookFake{err: &webhook.InvalidError{Problems: []string{"url: must be an https URL"}}}, oidc.RoleAdmin, create, "", body, 400, `"field":"url"`},
		{"create taken", &runtimeWebhookFake{err: meta.ErrConflict}, oidc.RoleAdmin, create, "", body, 409, ""},
		{"create a file's name", &runtimeWebhookFake{err: webhook.ErrFileDefined}, oidc.RoleAdmin, create, "", body, 409, "configuration file"},
		{"create, unknown field", &runtimeWebhookFake{}, oidc.RoleAdmin, create, "", `{"name":"ci","secret_env":"X"}`, 400, ""},
		{"create, no JSON", &runtimeWebhookFake{}, oidc.RoleAdmin, create, "", `name=ci`, 400, ""},
		{"create fails", &runtimeWebhookFake{err: errors.New("db down")}, oidc.RoleAdmin, create, "", body, 500, ""},
		{"update", &runtimeWebhookFake{}, oidc.RoleAdmin, update, "", `{"events":["artifact.deleted"],"version":3}`, 200, `"version":4`},
		{"update rotates", &runtimeWebhookFake{}, oidc.RoleAdmin, update, "", `{"events":["artifact.deleted"],"version":3,"rotate_secret":true}`, 200, runtimeWebhookMade},
		{"update, secret without rotate", &runtimeWebhookFake{}, oidc.RoleAdmin, update, "", `{"version":3,"secret":"0123456789abcdef0123456789abcdef"}`, 400, `"field":"secret"`},
		{"update renames", &runtimeWebhookFake{}, oidc.RoleAdmin, update, "", `{"name":"other","version":3}`, 400, `"field":"name"`},
		{"update stale", &runtimeWebhookFake{err: meta.ErrConflict}, oidc.RoleAdmin, update, "", `{"version":2}`, 409, ""},
		{"update unknown", &runtimeWebhookFake{err: webhook.ErrUnknown}, oidc.RoleAdmin, update, "", `{"version":2}`, 404, ""},
		{"update as viewer", &runtimeWebhookFake{}, oidc.RoleViewer, update, "", `{"version":2}`, 403, ""},
		{"delete", &runtimeWebhookFake{}, oidc.RoleAdmin, del, "?version=4", "", 204, ""},
		{"delete without a version", &runtimeWebhookFake{}, oidc.RoleAdmin, del, "", "", 400, `"field":"version"`},
		{"delete as viewer", &runtimeWebhookFake{}, oidc.RoleViewer, del, "?version=4", "", 403, ""},
		{"delete a file's", &runtimeWebhookFake{err: webhook.ErrFileDefined}, oidc.RoleAdmin, del, "?version=4", "", 409, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := runtimeWebhookCall(t, tc.f, tc.role, tc.key, tc.query, tc.body)
			got := w.Body.String()
			if w.Code != tc.code || !strings.Contains(got, tc.want) {
				t.Fatalf("%d %s, want %d with %q", w.Code, got, tc.code, tc.want)
			}
			// Whatever happened, the answer never has the URL, nor a secret
			// the caller sent.
			if strings.Contains(got, "/in/") || strings.Contains(got, "0123456789abcdef0123456789abcdef") {
				t.Errorf("the answer repeats the URL or the caller's secret: %s", got)
			}
			if f, ok := tc.f.(*runtimeWebhookFake); ok && tc.code < 300 {
				if f.by != "alice" {
					t.Errorf("principal = %q", f.by)
				}
				if tc.key != del && w.Header().Get("Cache-Control") != "no-store" {
					t.Error("an answer that may hold a secret can be cached")
				}
			}
			if f, ok := tc.f.(*runtimeWebhookFake); ok && tc.code == 403 && f.by != "" {
				t.Error("a caller without the role reached the service")
			}
		})
	}
}

// TestAuditChainRoute checks who may walk the chain and that the route is
// off without audit.chain.
func TestAuditChainRoute(t *testing.T) {
	const key = "GET /api/v1/audit/chain"
	report := map[string]any{"ok": false, "active": true, "anchor_seq": 0, "head_seq": 9, "head_hash": strings.Repeat("ab", 32),
		"verified": 3, "checkpoints": 1, "waiting": 0, "unchained": 0,
		"break": map[string]any{"kind": "hash", "seq": 4, "audit_id": 17, "detail": "changed"}}
	for _, tc := range []struct {
		name string
		v    AuditChainVerifier
		role oidc.Role
		code int
		want string
	}{
		{"admin", func(context.Context) (any, error) { return report, nil }, oidc.RoleAdmin, 200, `"kind":"hash"`},
		{"viewer", func(context.Context) (any, error) { return report, nil }, oidc.RoleViewer, 200, `"seq":4`},
		{"no role", func(context.Context) (any, error) { return report, nil }, oidc.RoleNone, 403, ""},
		{"off", nil, oidc.RoleAdmin, 404, "audit.chain"},
		{"fails", func(context.Context) (any, error) { return nil, errors.New("db down") }, oidc.RoleAdmin, 500, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{log: slog.New(slog.DiscardHandler)}
			if tc.v != nil {
				h.SetAuditChain(tc.v)
			}
			w := httptest.NewRecorder()
			h.verifyAuditChain(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), session.Identity{Principal: "alice", Role: tc.role})
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("%d %s, want %d with %q", w.Code, w.Body, tc.code, tc.want)
			}
			spec, err := LoadSpec()
			if err != nil {
				t.Fatal(err)
			}
			if err := spec.CheckResponse(key, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
				t.Errorf("contract: %v", err)
			}
		})
	}
}
