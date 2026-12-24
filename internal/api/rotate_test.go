package api_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const day = 24 * time.Hour

func near(got time.Time, in time.Duration) bool { return time.Until(got.Add(-in)).Abs() < time.Minute }

func (e *env) works(t *testing.T, what, token string, want int) {
	t.Helper()
	if r := e.do(t, http.MethodGet, "/api/v1/me", bearer(token), nil); r.StatusCode != want {
		t.Errorf("%s: %d, want %d", what, r.StatusCode, want)
	}
}

func decodeToken(t *testing.T, what string, r *reply, status int) tokenResp {
	t.Helper()
	expect(t, what, r, status, "")
	var tok tokenResp
	if err := decode(t, r, &tok); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return tok
}

func TestRotateToken(t *testing.T) {
	e := newEnv(t, true)
	mint := func(name string, more map[string]any) tokenResp {
		b := map[string]any{"name": name, "repositories": []string{"*"}, "scopes": []string{"read", "admin"}}
		for k, v := range more {
			b[k] = v
		}
		return decodeToken(t, "create "+name, e.do(t, http.MethodPost, "/api/v1/tokens", admin(), b), http.StatusCreated)
	}
	const path = "/api/v1/tokens/deployer/rotate"
	first := mint("deployer", map[string]any{"expires_in": "30d"})

	// No body: the default overlap.
	second := decodeToken(t, "rotate", e.do(t, http.MethodPost, path, admin(), nil), http.StatusOK)
	if !strings.HasPrefix(second.Token, auth.TokenPrefix) || second.Token == first.Token || !near(second.PreviousSecretExpiresAt, day) ||
		!near(second.ExpiresAt, 30*day) || !near(second.RotatedAt, 0) || !slices.Equal(second.Scopes, first.Scopes) {
		t.Errorf("rotated = %+v", second)
	}
	e.works(t, "replaced secret in the overlap", first.Token, http.StatusOK)
	e.works(t, "new secret", second.Token, http.StatusOK)
	for _, p := range []string{"/api/v1/tokens", "/api/v1/tokens/deployer"} {
		b := body(e.do(t, http.MethodGet, p, admin(), nil))
		if !strings.Contains(b, `"previous_secret_expires_at"`) || strings.Contains(b, second.Token) || strings.Contains(b, auth.Hash(second.Token)) || strings.Contains(b, auth.Hash(first.Token)) {
			t.Errorf("GET %s = %s", p, b)
		}
	}

	expectCode(t, "again in the overlap", e.do(t, http.MethodPost, path, admin(), map[string]any{"overlap": "1h"}), http.StatusConflict, "busy")
	third := decodeToken(t, "overlap 0", e.do(t, http.MethodPost, path, admin(), map[string]any{"overlap": "0"}), http.StatusOK)
	if !third.PreviousSecretExpiresAt.IsZero() {
		t.Errorf("overlap 0 = %+v", third)
	}
	e.works(t, "first secret after overlap 0", first.Token, http.StatusUnauthorized)
	e.works(t, "second secret after overlap 0", second.Token, http.StatusUnauthorized)
	// The token rotates itself: an admin's may create any token anyway.
	fourth := decodeToken(t, "by itself", e.do(t, http.MethodPost, path, bearer(third.Token), map[string]any{"overlap": "2d", "expires_in": "7d"}), http.StatusOK)
	if !near(fourth.PreviousSecretExpiresAt, 2*day) || !near(fourth.ExpiresAt, 7*day) {
		t.Errorf("rotated with values = %+v", fourth)
	}

	for what, tt := range map[string]struct {
		body  map[string]any
		field string
	}{
		"an overlap that is none":   {map[string]any{"overlap": "soon"}, "overlap"},
		"a negative overlap":        {map[string]any{"overlap": "-1h"}, "overlap"},
		"an overlap over the limit": {map[string]any{"overlap": "8d"}, "overlap"},
		"both expiries":             {map[string]any{"overlap": "0", "expires_in": "1d", "expires_at": "2030-01-01T00:00:00Z"}, "expires_in"},
		"an expiry in the past":     {map[string]any{"overlap": "0", "expires_at": "2020-01-01T00:00:00Z"}, "expires_at"},
		"other scopes":              {map[string]any{"overlap": "0", "scopes": []string{"delete"}}, "scopes"},
	} {
		expect(t, what, e.do(t, http.MethodPost, path, admin(), tt.body), http.StatusBadRequest, tt.field)
	}
	expect(t, "a missing token", e.do(t, http.MethodPost, "/api/v1/tokens/nope/rotate", admin(), nil), http.StatusNotFound, "")
	expect(t, "a viewer token", e.do(t, http.MethodPost, path, viewerToken(), nil), http.StatusForbidden, "")

	// A revoke ends both secrets at once, and is final.
	expect(t, "revoke", e.do(t, http.MethodDelete, "/api/v1/tokens/deployer", admin(), nil), http.StatusOK, "")
	e.works(t, "replaced secret after the revoke", third.Token, http.StatusUnauthorized)
	e.works(t, "new secret after the revoke", fourth.Token, http.StatusUnauthorized)
	expectCode(t, "a revoked token", e.do(t, http.MethodPost, path, admin(), nil), http.StatusConflict, "conflict")

	n := 0
	for _, ev := range e.auditEvents(t) {
		if ev.Action == meta.ActionTokenRotate {
			n++
		}
		for _, tok := range []tokenResp{first, second, third, fourth} {
			if strings.Contains(ev.Reason, tok.Token) || strings.Contains(ev.Reason, auth.Hash(tok.Token)) {
				t.Errorf("audit reason has a secret or digest: %q", ev.Reason)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d rotations audited, want 3", n)
	}
}

// TestRotateTokenOwnership: a personal token is rotated by its owner's
// session alone, a service token by admins, and one a caller may not see is
// missing.
func TestRotateTokenOwnership(t *testing.T) {
	e := newRolesEnv(t)
	ada := e.member(t, "ada", meta.UserRoleAdmin)
	vic := e.member(t, "vic", meta.UserRoleViewer)
	bob := e.member(t, "bob", meta.UserRoleNone, "npm publisher")
	secrets := map[string]string{"svc": decodeToken(t, "svc", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{"name": "svc", "repositories": []string{"*"}}), http.StatusCreated).Token}
	for name, c := range map[string]caller{"ada-ci": ada, "vic-ci": vic, "bob-ci": bob} {
		scopes := []string{"read"}
		repos := []string{"npm"}
		if name == "ada-ci" {
			scopes, repos = []string{"admin"}, []string{"*"}
		}
		secrets[name] = decodeToken(t, name, e.as(t, c, http.MethodPost, "/api/v1/tokens", map[string]any{"name": name, "repositories": repos, "scopes": scopes}), http.StatusCreated).Token
	}
	rotate := func(c caller, name string) *reply {
		return e.as(t, c, http.MethodPost, "/api/v1/tokens/"+name+"/rotate", map[string]any{"overlap": "0"})
	}
	const no, gone, ok = http.StatusForbidden, http.StatusNotFound, http.StatusOK
	for who, tt := range map[string]struct {
		c    caller
		want map[string]int
	}{
		"ada": {ada, map[string]int{"svc": ok, "ada-ci": ok, "vic-ci": no, "bob-ci": no}},
		"vic": {vic, map[string]int{"svc": gone, "ada-ci": gone, "vic-ci": ok, "bob-ci": gone}},
		"bob": {bob, map[string]int{"svc": gone, "ada-ci": gone, "vic-ci": gone, "bob-ci": ok}},
	} {
		for name, want := range tt.want {
			r := rotate(tt.c, name)
			expect(t, who+" rotates "+name, r, want, "")
			if want == gone {
				if missing := rotate(tt.c, "no-such"); body(r) != body(missing) {
					t.Errorf("%s: another's token answers %s, a missing one %s", who, body(r), body(missing))
				}
			}
			if want == ok {
				secrets[name] = decodeToken(t, name, r, ok).Token
			}
		}
	}
	// No token rotates a personal one, its own least of all; a personal
	// admin's token rotates what it may create, a service token.
	for name := range secrets {
		want := no
		if name == "svc" {
			want = ok
		}
		expect(t, "ada's token rotates "+name, e.do(t, http.MethodPost, "/api/v1/tokens/"+name+"/rotate", bearer(secrets["ada-ci"]), map[string]any{"overlap": "0"}), want, "")
	}
	expect(t, "bob's token rotates itself", e.do(t, http.MethodPost, "/api/v1/tokens/bob-ci/rotate", bearer(secrets["bob-ci"]), nil), no, "")
	expect(t, "without CSRF", e.do(t, http.MethodPost, "/api/v1/tokens/bob-ci/rotate", map[string]string{"Origin": e.url}, nil, bob.cookie), no, "")
}

func TestTokenLifetimeLimits(t *testing.T) {
	e := newEnvEdit(t, true, func(c string) string {
		return strings.Replace(c, "\nauth:\n", "\nauth:\n  max_token_lifetime: 90d\n  default_token_lifetime: 30d\n", 1)
	})
	create := func(name string, more map[string]any) *reply {
		b := map[string]any{"name": name, "repositories": []string{"*"}, "scopes": []string{"admin"}}
		for k, v := range more {
			b[k] = v
		}
		return e.do(t, http.MethodPost, "/api/v1/tokens", admin(), b)
	}
	if tok := decodeToken(t, "default", create("a", nil), http.StatusCreated); !near(tok.ExpiresAt, 30*day) || tok.ExceedsMaxLifetime {
		t.Errorf("default = %+v", tok)
	}
	if tok := decodeToken(t, "asked", create("b", map[string]any{"expires_in": "60d"}), http.StatusCreated); !near(tok.ExpiresAt, 60*day) {
		t.Errorf("asked = %+v", tok)
	}
	expect(t, "longer", create("c", map[string]any{"expires_in": "91d"}), http.StatusBadRequest, "expires_at")
	expect(t, "never", create("c", map[string]any{"expires_in": "never"}), http.StatusBadRequest, "expires_at")

	// One from before the limit works on, marked, until it is rotated.
	if _, err := e.store.CreateRobotToken(t.Context(), meta.RobotToken{Name: "old", SHA256: auth.Hash("stw_old"), Repositories: []string{"*"},
		Scopes: []string{"admin"}, CreatedAt: time.Now(), CreatedBy: "x"}); err != nil {
		t.Fatal(err)
	}
	if tok := decodeToken(t, "old", e.do(t, http.MethodGet, "/api/v1/tokens/old", admin(), nil), http.StatusOK); !tok.ExceedsMaxLifetime || !tok.Active {
		t.Errorf("old = %+v", tok)
	}
	expect(t, "rotate for longer", e.do(t, http.MethodPost, "/api/v1/tokens/old/rotate", admin(), map[string]any{"expires_in": "never"}), http.StatusBadRequest, "expires_at")
	if tok := decodeToken(t, "rotate", e.do(t, http.MethodPost, "/api/v1/tokens/old/rotate", admin(), nil), http.StatusOK); !near(tok.ExpiresAt, 90*day) || tok.ExceedsMaxLifetime {
		t.Errorf("rotated = %+v", tok)
	}
}
