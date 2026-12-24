package api_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// meExpires is a session end that the golden bodies can spell out.
var meExpires = time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)

// fixedSession stores a session with every field fixed, so /me answers a
// golden body, and returns its cookie.
func (e *env) fixedSession(t *testing.T, subject, role string, userID int64) *http.Cookie {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	now := time.Now()
	if err := e.store.CreateSession(t.Context(), meta.Session{IDHash: hex.EncodeToString(sum[:]), Subject: subject, Name: "Ada L",
		Email: "ada@example.com", Role: role, CSRFToken: "csrf-golden", CreatedAt: now, LastSeen: now, ExpiresAt: meExpires, UserID: userID}); err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: session.InsecureCookieName, Value: base64.RawURLEncoding.EncodeToString(raw)} //nolint:gosec // a request cookie in a test, not a Set-Cookie.
}

// TestMeGolden pins GET /api/v1/me for each kind of caller (ADR 0062
// verification): a session of a user gains user_id, and every other body
// is exactly what it was before users existed: a session without a user,
// a configuration token, a personal robot token (the token is the
// principal; its owner is not the caller) and a federated workload.
func TestMeGolden(t *testing.T) {
	wl := testutil.NewOIDCProvider(t, "unused", false)
	e := newEnvEdit(t, true, func(c string) string {
		return strings.Replace(c, "auth:\n  anonymous_read: false\n", `auth:
  anonymous_read: false
  federation:
    - name: dash
      issuer: "`+wl.URL+`"
      audience: stowhouse
      claims: {sub: [dashboards]}
      repositories: ["*"]
      scopes: [viewer]
`, 1)
	})
	ada := e.addUser(t, "ada", meta.UserRoleAdmin)
	// A personal admin token of ada's.
	sc, csrf := e.userSession(t, ada)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(csrf), map[string]any{"name": "ada-laptop",
		"repositories": []string{"*"}, "scopes": []string{"read", "admin"}}, sc)
	expect(t, "personal token", r, http.StatusCreated, "")
	var personal ownedToken
	if err := decode(t, r, &personal); err != nil || personal.OwnerUserID != ada.ID {
		t.Fatalf("personal = %+v, %v", personal, err)
	}

	for _, tc := range []struct {
		name    string
		hdr     map[string]string
		cookies []*http.Cookie
		golden  string
	}{
		{"session of a user", nil, []*http.Cookie{e.fixedSession(t, "local:ada", "admin", ada.ID)},
			`{"principal":"local:ada","name":"Ada L","email":"ada@example.com","role":"admin","auth":"session","can_write":true,"expires_at":"2099-01-02T03:04:05Z","csrf_token":"csrf-golden","user_id":1}`},
		{"session without a user", nil, []*http.Cookie{e.fixedSession(t, "idp-sub-42", "viewer", 0)},
			`{"principal":"idp-sub-42","name":"Ada L","email":"ada@example.com","role":"viewer","auth":"session","can_write":false,"expires_at":"2099-01-02T03:04:05Z","csrf_token":"csrf-golden"}`},
		{"configuration token", admin(), nil,
			`{"principal":"automation","role":"admin","auth":"token","can_write":true}`},
		{"viewer token", viewerToken(), nil,
			`{"principal":"dashboards","role":"viewer","auth":"token","can_write":false}`},
		{"personal robot token", bearer(personal.Token), nil,
			`{"principal":"ada-laptop","role":"admin","auth":"token","can_write":true}`},
		{"federated workload", bearer(wl.MintWorkloadToken("stowhouse", map[string]any{"sub": "dashboards"})), nil,
			`{"principal":"oidc:dash:dashboards","role":"viewer","auth":"token","can_write":false}`},
	} {
		r := e.do(t, http.MethodGet, "/api/v1/me", tc.hdr, nil, tc.cookies...)
		if got := strings.TrimSpace(body(r)); r.StatusCode != http.StatusOK || got != tc.golden {
			t.Errorf("%s: %d\n got %s\nwant %s", tc.name, r.StatusCode, got, tc.golden)
		}
	}

	// The fields /me had before users are all still there, unchanged in
	// name: user_id is the only addition.
	var m map[string]any
	if err := json.Unmarshal(e.do(t, http.MethodGet, "/api/v1/me", nil, nil, e.fixedSession(t, "local:ada", "admin", ada.ID)).Body, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"auth", "can_write", "csrf_token", "email", "expires_at", "name", "principal", "role", "user_id"}; !slices.Equal(keys, want) {
		t.Errorf("/me keys %v, want %v", keys, want)
	}
}
