package api_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	adminsvc "github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

type tokenResp struct {
	Token        string    `json:"token"`
	Name         string    `json:"name"`
	Repositories []string  `json:"repositories"`
	Scopes       []string  `json:"scopes"`
	Paths        []string  `json:"paths"`
	ExpiresAt    time.Time `json:"expires_at"`
	CreatedBy    string    `json:"created_by"`
	RevokedAt    time.Time `json:"revoked_at"`
	Active       bool      `json:"active"`

	RotatedAt               time.Time `json:"rotated_at"`
	PreviousSecretExpiresAt time.Time `json:"previous_secret_expires_at"`
	ExceedsMaxLifetime      bool      `json:"exceeds_max_lifetime"`
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

// auditEvents returns the audit rows in the store once the rows queued so
// far are written.
func (e *env) auditEvents(t *testing.T) []meta.AuditEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := e.srv.Audit().Flush(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := e.store.ListAudit(t.Context(), meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// TestTokenLifecycle creates a robot token with the admin token, uses it
// against the admin API, lists it, revokes it and checks it stops working
// on this replica at once.
func TestTokenLifecycle(t *testing.T) {
	e := newEnv(t, true)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{
		"name": "deployer", "repositories": []string{"*"}, "scopes": []string{"read", "admin"}, "expires_in": "30d",
	})
	expect(t, "create", r, http.StatusCreated, "")
	var created tokenResp
	if err := decode(t, r, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, auth.TokenPrefix) || created.Name != "deployer" || created.CreatedBy != "automation" ||
		!created.Active || created.Paths == nil || created.ExpiresAt.Sub(time.Now().Add(30*24*time.Hour)).Abs() > time.Minute {
		t.Errorf("created = %+v", created)
	}
	if loc := r.Header.Get("Location"); loc != "/api/v1/tokens/deployer" {
		t.Errorf("Location %q", loc)
	}
	if strings.Contains(body(r), auth.Hash(created.Token)) {
		t.Error("the response carries the digest")
	}

	// The new token works at once on this replica.
	expect(t, "robot admin token", e.do(t, http.MethodGet, "/api/v1/me", bearer(created.Token), nil), http.StatusOK, "")

	for _, path := range []string{"/api/v1/tokens", "/api/v1/tokens/deployer"} {
		r := e.do(t, http.MethodGet, path, admin(), nil)
		expect(t, "GET "+path, r, http.StatusOK, "")
		if strings.Contains(body(r), created.Token) || strings.Contains(body(r), auth.Hash(created.Token)) || strings.Contains(body(r), `"token"`) {
			t.Errorf("GET %s shows the secret or digest: %s", path, body(r))
		}
	}
	var list struct {
		Tokens []tokenResp `json:"tokens"`
	}
	if err := decode(t, e.do(t, http.MethodGet, "/api/v1/tokens", admin(), nil), &list); err != nil || len(list.Tokens) != 1 {
		t.Errorf("list = %+v, %v", list, err)
	}

	r = e.do(t, http.MethodDelete, "/api/v1/tokens/deployer", admin(), nil)
	expect(t, "revoke", r, http.StatusOK, "")
	var revoked tokenResp
	if err := decode(t, r, &revoked); err != nil || revoked.RevokedAt.IsZero() || revoked.Active {
		t.Errorf("revoked = %+v, %v", revoked, err)
	}
	expect(t, "revoked token", e.do(t, http.MethodGet, "/api/v1/me", bearer(created.Token), nil), http.StatusUnauthorized, "")
	r = e.do(t, http.MethodDelete, "/api/v1/tokens/deployer", admin(), nil)
	expect(t, "revoke again", r, http.StatusOK, "")
	var again tokenResp
	if err := decode(t, r, &again); err != nil || !again.RevokedAt.Equal(revoked.RevokedAt) {
		t.Errorf("second revoke changed the record: %+v", again)
	}
	expect(t, "revoke unknown", e.do(t, http.MethodDelete, "/api/v1/tokens/nope", admin(), nil), http.StatusNotFound, "")
	expect(t, "get unknown", e.do(t, http.MethodGet, "/api/v1/tokens/nope", admin(), nil), http.StatusNotFound, "")
	expect(t, "reuse a revoked name", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{
		"name": "deployer", "repositories": []string{"*"}, "scopes": []string{"read"},
	}), http.StatusConflict, "name")

	// Both writes are in the audit log, by the admin, without the secret.
	var actions []string
	for _, ev := range e.auditEvents(t) {
		if ev.Coordinates.Ecosystem == meta.AuditEcosystemToken {
			actions = append(actions, ev.Action+"/"+ev.Principal+"/"+ev.Coordinates.Name)
			if strings.Contains(ev.Reason, created.Token) || strings.Contains(ev.Reason, auth.Hash(created.Token)) {
				t.Errorf("audit reason has the secret or digest: %q", ev.Reason)
			}
		}
	}
	if strings.Join(actions, " ") != "token_create/automation/deployer token_revoke/automation/deployer" {
		t.Errorf("audited %v", actions)
	}
}

// TestTokenExpiresAt creates a token with an absolute expiry and a
// read-only one, which the admin API refuses.
func TestTokenExpiresAt(t *testing.T) {
	e := newEnv(t, true)
	at := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{
		"name": "reader-bot", "repositories": []string{"npm"}, "scopes": []string{"read"}, "paths": []string{"@acme/*"},
		"expires_at": at.Format(time.RFC3339),
	})
	expect(t, "create", r, http.StatusCreated, "")
	var created tokenResp
	if err := decode(t, r, &created); err != nil || !created.ExpiresAt.Equal(at) || len(created.Paths) != 1 {
		t.Errorf("created = %+v, %v", created, err)
	}
	expect(t, "robot token without admin", e.do(t, http.MethodGet, "/api/v1/me", bearer(created.Token), nil), http.StatusForbidden, "")
}

// TestTokenDefaults: the documented default of each field left out. null is
// a field left out, as in the configuration file; an empty list of scopes
// is refused there and here, while an empty list of paths is every path.
func TestTokenDefaults(t *testing.T) {
	e := newEnv(t, true)
	for i, extra := range []string{
		``,
		`, "scopes": null, "paths": null, "expires_at": null, "expires_in": null`,
		`, "scopes": ["read"], "paths": []`,
	} {
		name := "ci-" + strconv.Itoa(i)
		r := e.do(t, http.MethodPost, "/api/v1/tokens", admin(), `{"name": "`+name+`", "repositories": ["npm"]`+extra+`}`)
		expect(t, "create with "+extra, r, http.StatusCreated, "")
		var got tokenResp
		if err := decode(t, r, &got); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Scopes, []string{"read"}) || got.Paths == nil || len(got.Paths) != 0 || !got.ExpiresAt.IsZero() || !got.Active {
			t.Errorf("created with %q = %+v, want scopes [read], every path, no expiry", extra, got)
		}
		stored, err := e.store.GetRobotToken(t.Context(), name)
		if err != nil || !slices.Equal(stored.Scopes, []string{"read"}) {
			t.Errorf("stored with %q = %+v, %v", extra, stored, err)
		}
	}
	expect(t, "empty scopes", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), `{"name": "ci", "repositories": ["npm"], "scopes": []}`),
		http.StatusBadRequest, "scopes")
	expect(t, "no repositories", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), `{"name": "ci"}`), http.StatusBadRequest, "repositories")
}

func TestTokenCreateRefusals(t *testing.T) {
	e := newEnv(t, true)
	good := map[string]any{"name": "ci", "repositories": []string{"npm"}, "scopes": []string{"read"}}
	for _, tc := range []struct {
		name   string
		hdr    map[string]string
		body   any
		status int
		field  string
	}{
		{"no credentials", nil, good, http.StatusUnauthorized, ""},
		{"read token", bearer(tokenRead), good, http.StatusForbidden, ""},
		{"not JSON", with(admin(), "Content-Type", "text/plain"), `{}`, http.StatusUnsupportedMediaType, ""},
		{"too large", admin(), `{"name":"` + strings.Repeat("a", 70<<10) + `"}`, http.StatusRequestEntityTooLarge, ""},
		{"broken JSON", admin(), `{"name":`, http.StatusBadRequest, ""},
		{"two objects", admin(), `{"name":"a"} {}`, http.StatusBadRequest, ""},
		{"unknown field", admin(), `{"name":"ci","sha256":"x"}`, http.StatusBadRequest, "sha256"},
		{"wrong type", admin(), `{"name":"ci","scopes":"read"}`, http.StatusBadRequest, "scopes"},
		{"both expiries", admin(), with2(good, "expires_at", "2030-01-01T00:00:00Z", "expires_in", "1h"), http.StatusBadRequest, "expires_in"},
		{"bad expires_at", admin(), with2(good, "expires_at", "tomorrow"), http.StatusBadRequest, "expires_at"},
		{"past expires_at", admin(), with2(good, "expires_at", "2020-01-01T00:00:00Z"), http.StatusBadRequest, "expires_at"},
		{"bad expires_in", admin(), with2(good, "expires_in", "-1h"), http.StatusBadRequest, "expires_in"},
		{"zero expires_in", admin(), with2(good, "expires_in", "0"), http.StatusBadRequest, "expires_in"},
		{"no range", admin(), with2(good, "allowed_cidrs", []string{}), http.StatusBadRequest, "allowed_cidrs"},
		{"range with host bits", admin(), with2(good, "allowed_cidrs", []string{"10.0.0.0/8", "10.1.2.3/8"}), http.StatusBadRequest, "allowed_cidrs[1]"},
		{"invalid scope", admin(), with2(good, "scopes", []string{"own"}), http.StatusBadRequest, "scopes[0]"},
		{"file token's name", admin(), with2(good, "name", "reader"), http.StatusBadRequest, "name"},
		{"admin not on every repository", admin(), with2(good, "scopes", []string{"admin"}), http.StatusBadRequest, "scopes[0]"},
	} {
		expect(t, tc.name, e.do(t, http.MethodPost, "/api/v1/tokens", tc.hdr, tc.body), tc.status, tc.field)
	}
	expect(t, "first create", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), good), http.StatusCreated, "")
	expect(t, "duplicate", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), good), http.StatusConflict, "name")
}

// with2 returns a copy of m with the key-value pairs kv set.
func with2(m map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1] //nolint:forcetypeassert // Test helper: keys are strings.
	}
	return out
}

// TestTokenViewer checks a viewer session lists and reads tokens but
// creates and revokes none.
func TestTokenViewer(t *testing.T) {
	e := newEnv(t, true)
	expect(t, "create", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{
		"name": "ci", "repositories": []string{"*"}, "scopes": []string{"read"},
	}), http.StatusCreated, "")
	viewer, csrf := e.signIn(t, "victor", "viewers")
	h := map[string]string{"Origin": e.url, session.CSRFHeader: csrf}
	expect(t, "viewer lists", e.do(t, http.MethodGet, "/api/v1/tokens", nil, nil, viewer), http.StatusOK, "")
	expect(t, "viewer gets", e.do(t, http.MethodGet, "/api/v1/tokens/ci", nil, nil, viewer), http.StatusOK, "")
	expect(t, "viewer creates", e.do(t, http.MethodPost, "/api/v1/tokens", h, map[string]any{"name": "x"}, viewer), http.StatusForbidden, "")
	expect(t, "viewer revokes", e.do(t, http.MethodDelete, "/api/v1/tokens/ci", h, nil, viewer), http.StatusForbidden, "")
	expect(t, "anonymous lists", e.do(t, http.MethodGet, "/api/v1/tokens", nil, nil), http.StatusUnauthorized, "")

	adminCookie, adminCSRF := e.signIn(t, "alice", "admins")
	r := e.do(t, http.MethodDelete, "/api/v1/tokens/ci", map[string]string{"Origin": e.url, session.CSRFHeader: adminCSRF}, nil, adminCookie)
	expect(t, "admin session revokes", r, http.StatusOK, "")
}

// TestTokenServiceAuthorizes calls the service as the UI does, with an
// identity that has no role: every operation is refused.
func TestTokenServiceAuthorizes(t *testing.T) {
	e := newEnv(t, true)
	svc, ctx, nobody := e.srv.API(), t.Context(), session.Identity{Principal: "mallory"}
	if _, err := svc.ListTokens(ctx, nobody); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("list: %v", err)
	}
	if _, err := svc.GetToken(ctx, nobody, "x"); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("get: %v", err)
	}
	if _, err := svc.CreateToken(ctx, nobody, adminsvc.TokenSpec{}); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("create: %v", err)
	}
	if _, err := svc.RevokeToken(ctx, nobody, "x"); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("revoke: %v", err)
	}
	if _, err := svc.RotateToken(ctx, nobody, "x", adminsvc.TokenRotation{}); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("rotate: %v", err)
	}
	if got := api.ActionTokens.String(); got != "create or revoke tokens" {
		t.Errorf("ActionTokens = %q", got)
	}
}

// TestTokenAllowedCIDRs: a token's ranges are shown and audited, stay when it
// is rotated, and hold from the first request on.
func TestTokenAllowedCIDRs(t *testing.T) {
	e := newEnv(t, true)
	type ranged struct {
		tokenResp
		AllowedCIDRs []string `json:"allowed_cidrs"`
	}
	r := e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{
		"name": "bound", "repositories": []string{"*"}, "scopes": []string{"admin"}, "allowed_cidrs": []string{"203.0.113.0/24"}})
	expect(t, "create", r, http.StatusCreated, "")
	var created, rotated ranged
	if err := decode(t, r, &created); err != nil {
		t.Fatal(err)
	}
	r = e.do(t, http.MethodPost, "/api/v1/tokens/bound/rotate", admin(), nil)
	expect(t, "rotate", r, http.StatusOK, "")
	if err := decode(t, r, &rotated); err != nil {
		t.Fatal(err)
	}
	for what, got := range map[string]ranged{"create": created, "rotate": rotated} {
		if strings.Join(got.AllowedCIDRs, " ") != "203.0.113.0/24" {
			t.Errorf("%s answers ranges %q", what, got.AllowedCIDRs)
		}
		expect(t, "the secret of the "+what+" from here", e.do(t, http.MethodGet, "/api/v1/me", bearer(got.Token), nil), http.StatusUnauthorized, "")
	}
	r = e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{"name": "free", "repositories": []string{"npm"}, "allowed_cidrs": nil})
	expect(t, "null", r, http.StatusCreated, "")
	if strings.Contains(body(r), "allowed_cidrs") {
		t.Errorf("a token without ranges shows some: %s", body(r))
	}
	told := 0
	for _, ev := range e.auditEvents(t) {
		if ev.Coordinates.Name == "bound" && strings.Contains(ev.Reason, "allowed_cidrs=203.0.113.0/24") {
			told++
		}
	}
	if told != 3 { // create, rotate and the refused use
		t.Errorf("%d audit events name the ranges, want 3", told)
	}
}
