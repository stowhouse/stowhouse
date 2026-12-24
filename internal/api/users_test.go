package api_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// addUser stores a local user of role and returns it.
func (e *env) addUser(t *testing.T, name, role string) meta.User {
	t.Helper()
	u, err := e.store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: name, //nolint:gosec // a test fixture, not a credential.
		PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA", Role: role, CreatedAt: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// userSession stores a session of user u with the session role admin, as
// a sign-in would, and returns its cookie and CSRF token. The session role
// may differ from u.Role: the role that counts is the one on the row.
func (e *env) userSession(t *testing.T, u meta.User) (*http.Cookie, string) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	now := time.Now()
	csrf := "csrf-" + u.Username
	if err := e.store.CreateSession(t.Context(), meta.Session{IDHash: hex.EncodeToString(sum[:]), Subject: "local:" + u.Username,
		Role: "admin", CSRFToken: csrf, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(time.Hour), UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: session.InsecureCookieName, Value: base64.RawURLEncoding.EncodeToString(raw)}, csrf //nolint:gosec // a request cookie in a test, not a Set-Cookie.
}

// writeHeaders are the headers a same-site write with the session cookie
// carries.
func (e *env) writeHeaders(csrf string) map[string]string {
	return map[string]string{"Origin": e.url, session.CSRFHeader: csrf}
}

type ownedToken struct {
	Token       string `json:"token"`
	Name        string `json:"name"`
	CreatedBy   string `json:"created_by"`
	OwnerUserID int64  `json:"owner_user_id"`
}

// TestTokenOwnership: a user's session mints a token the user owns,
// the role being the user row's, not the session's; a token caller
// and a session without a user mint service tokens; the listing shows the
// owner beside the fields it always had.
func TestTokenOwnership(t *testing.T) {
	e := newEnv(t, true)
	ada := e.addUser(t, "ada", meta.UserRoleAdmin)
	sc, csrf := e.userSession(t, ada)

	r := e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(csrf), map[string]any{
		"name": "ada-laptop", "repositories": []string{"*"}, "scopes": []string{"read", "admin"}}, sc)
	expect(t, "personal token", r, http.StatusCreated, "")
	var personal ownedToken
	if err := decode(t, r, &personal); err != nil || personal.OwnerUserID != ada.ID || personal.CreatedBy != "local:ada" {
		t.Errorf("personal = %+v, %v", personal, err)
	}
	r = e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{"name": "ci", "repositories": []string{"*"}, "scopes": []string{"read"}})
	expect(t, "service token", r, http.StatusCreated, "")
	if strings.Contains(body(r), "owner_user_id") {
		t.Errorf("a service token shows an owner: %s", body(r))
	}

	// The robot admin token minted by ada's session is itself a token
	// caller: what it mints is a service token.
	r = e.do(t, http.MethodPost, "/api/v1/tokens", bearer(personal.Token), map[string]any{"name": "from-robot", "repositories": []string{"*"}, "scopes": []string{"read"}})
	expect(t, "token minted by a personal token", r, http.StatusCreated, "")
	if strings.Contains(body(r), "owner_user_id") {
		t.Errorf("a token caller minted a personal token: %s", body(r))
	}

	for _, path := range []string{"/api/v1/tokens/ada-laptop", "/api/v1/tokens"} {
		r := e.do(t, http.MethodGet, path, admin(), nil)
		expect(t, path, r, http.StatusOK, "")
		if !strings.Contains(body(r), `"owner_user_id":`+strconv.FormatInt(ada.ID, 10)) || !strings.Contains(body(r), `"created_by":"local:ada"`) {
			t.Errorf("GET %s: %s", path, body(r))
		}
	}

	// Demoted in the user row, a session that signed in as admin is a
	// viewer's from the next request on (ADR 0063 section 7): it may mint
	// nothing. The cap at minting is tested in internal/admin.
	vic := e.addUser(t, "vic", meta.UserRoleViewer)
	vsc, vcsrf := e.userSession(t, vic)
	expect(t, "stale admin session of a viewer, write scope", e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(vcsrf),
		map[string]any{"name": "vic-w", "repositories": []string{"*"}, "scopes": []string{"read", "write"}}, vsc), http.StatusForbidden, "")
	expect(t, "stale admin session of a viewer, read scope", e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(vcsrf),
		map[string]any{"name": "vic-r", "repositories": []string{"*"}, "scopes": []string{"read"}}, vsc), http.StatusForbidden, "")
	expect(t, "stale admin session of a viewer, reading", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, vsc), http.StatusOK, "")
}

// TestAuditOwner: the audit log shows the owner beside the name of a token
// a user owns; an event without an owner is the object it always was, byte
// for byte (threat model row 12).
func TestAuditOwner(t *testing.T) {
	e := newEnv(t, true)
	ada := e.addUser(t, "ada", meta.UserRoleAdmin)
	sc, csrf := e.userSession(t, ada)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(csrf), map[string]any{
		"name": "ada-laptop", "repositories": []string{"*"}, "scopes": []string{"read", "admin"}}, sc)
	expect(t, "personal token", r, http.StatusCreated, "")
	var personal ownedToken
	if err := decode(t, r, &personal); err != nil {
		t.Fatal(err)
	}
	expect(t, "a write with the personal token", e.do(t, http.MethodPost, "/api/v1/tokens", bearer(personal.Token),
		map[string]any{"name": "svc", "repositories": []string{"*"}, "scopes": []string{"read"}}), http.StatusCreated, "")
	e.auditEvents(t) // Flushes the queued rows.
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), Repo: "npm",
		Action: meta.ActionServe, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "left", Version: "1.0.0"},
		ClientIP: "10.0.0.1", Principal: "ci"}); err != nil {
		t.Fatal(err)
	}

	r = e.do(t, http.MethodGet, "/api/v1/audit", admin(), nil)
	expect(t, "audit", r, http.StatusOK, "")
	var page struct{ Events []json.RawMessage }
	if err := decode(t, r, &page); err != nil || len(page.Events) != 3 {
		t.Fatalf("audit = %s, %v; want 3 events", body(r), err)
	}
	if got, want := string(page.Events[0]), `{"id":3,"time":"2026-11-01T00:00:00Z","repo":"npm","action":"serve","ecosystem":"npm",`+
		`"package":"left","version":"1.0.0","client_ip":"10.0.0.1","principal":"ci"}`; got != want {
		t.Errorf("an event without an owner:\n%s\nwant\n%s", got, want)
	}
	if want := `"principal":"ada-laptop","owner":` + strconv.FormatInt(ada.ID, 10) + `}`; !strings.HasSuffix(string(page.Events[1]), want) {
		t.Errorf("the personal token's event = %s, want it to end %s", page.Events[1], want)
	}
	if got := string(page.Events[2]); !strings.HasSuffix(got, `"principal":"local:ada"}`) {
		t.Errorf("the session's event = %s, want no owner", got)
	}
}

type userResp struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Disabled bool   `json:"disabled"`
}

// TestUsersAPI: listing, reading and disabling users is for admins only,
// shows no password hash or lockout state, and a disable revokes the
// user's tokens unless told to keep them; a session write needs CSRF.
func TestUsersAPI(t *testing.T) {
	e := newEnv(t, true)
	ada, bob := e.addUser(t, "ada", meta.UserRoleAdmin), e.addUser(t, "bob", meta.UserRoleViewer)
	sc, csrf := e.userSession(t, ada)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(csrf), map[string]any{"name": "ada-ci", "repositories": []string{"*"},
		"scopes": []string{"read", "admin"}}, sc)
	expect(t, "ada's token", r, http.StatusCreated, "")
	var adaTok ownedToken
	if err := decode(t, r, &adaTok); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/api/v1/users", "/api/v1/users/1"} {
		expectCode(t, "viewer token "+path, e.do(t, http.MethodGet, path, viewerToken(), nil), http.StatusForbidden, api.CodeForbidden)
	}
	expectCode(t, "viewer token disable", e.do(t, http.MethodPost, "/api/v1/users/1/disable", viewerToken(), nil), http.StatusForbidden, api.CodeForbidden)

	r = e.do(t, http.MethodGet, "/api/v1/users?limit=1", admin(), nil)
	expect(t, "list", r, http.StatusOK, "")
	var page struct {
		Users     []userResp `json:"users"`
		NextAfter int64      `json:"next_after"`
	}
	if err := decode(t, r, &page); err != nil || len(page.Users) != 1 || page.Users[0].Username != "ada" || page.NextAfter != ada.ID {
		t.Errorf("page 1 = %+v, %v", page, err)
	}
	for _, leak := range []string{"argon2id", "password_hash", "failed_attempts", "locked_until"} {
		if strings.Contains(body(r), leak) {
			t.Errorf("the user list shows %s: %s", leak, body(r))
		}
	}
	page.NextAfter = 0
	if err := decode(t, e.do(t, http.MethodGet, "/api/v1/users?after=1", admin(), nil), &page); err != nil || len(page.Users) != 1 ||
		page.Users[0].Username != "bob" || page.NextAfter != 0 {
		t.Errorf("page 2 = %+v, %v", page, err)
	}
	expect(t, "bad limit", e.do(t, http.MethodGet, "/api/v1/users?limit=0", admin(), nil), http.StatusBadRequest, "limit")
	expect(t, "big limit", e.do(t, http.MethodGet, "/api/v1/users?limit=501", admin(), nil), http.StatusBadRequest, "limit")
	r = e.do(t, http.MethodGet, "/api/v1/users/2", admin(), nil)
	var got userResp
	if expect(t, "get", r, http.StatusOK, ""); decode(t, r, &got) != nil || got.Username != "bob" || got.Role != "viewer" || got.Kind != "local" || got.Disabled {
		t.Errorf("get 2 = %+v", got)
	}
	expect(t, "get missing", e.do(t, http.MethodGet, "/api/v1/users/9", admin(), nil), http.StatusNotFound, "")
	expect(t, "get bad id", e.do(t, http.MethodGet, "/api/v1/users/x", admin(), nil), http.StatusBadRequest, "id")

	// A session write without its CSRF token is refused before anything.
	expectCode(t, "disable without CSRF", e.do(t, http.MethodPost, "/api/v1/users/2/disable", map[string]string{"Origin": e.url}, nil, sc),
		http.StatusForbidden, api.CodeCSRF)

	// bob, keeping his tokens (he has none): disabled.
	r = e.do(t, http.MethodPost, "/api/v1/users/2/disable", e.writeHeaders(csrf), map[string]any{"revoke_tokens": false}, sc)
	expect(t, "disable bob", r, http.StatusOK, "")
	var d struct {
		User          userResp     `json:"user"`
		RevokedTokens []ownedToken `json:"revoked_tokens"`
	}
	if err := decode(t, r, &d); err != nil || !d.User.Disabled || d.RevokedTokens == nil || len(d.RevokedTokens) != 0 {
		t.Errorf("disable bob = %+v, %v (%s)", d, err, body(r))
	}
	expect(t, "unknown field", e.do(t, http.MethodPost, "/api/v1/users/2/disable", admin(), map[string]any{"keep": true}), http.StatusBadRequest, "revoke_tokens")

	// ada, by the admin token, with no body: her tokens are revoked and
	// stop at once; the service tokens stay.
	expect(t, "ada's token before", e.do(t, http.MethodGet, "/api/v1/me", bearer(adaTok.Token), nil), http.StatusOK, "")
	r = e.do(t, http.MethodPost, "/api/v1/users/1/disable", admin(), nil)
	expect(t, "disable ada", r, http.StatusOK, "")
	if err := decode(t, r, &d); err != nil || !d.User.Disabled || len(d.RevokedTokens) != 1 || d.RevokedTokens[0].Name != "ada-ci" {
		t.Errorf("disable ada = %+v, %v", d, err)
	}
	expect(t, "ada's token after", e.do(t, http.MethodGet, "/api/v1/me", bearer(adaTok.Token), nil), http.StatusUnauthorized, "")
	expect(t, "ada's session after", e.do(t, http.MethodGet, "/api/v1/me", nil, nil, sc), http.StatusUnauthorized, "")
	expect(t, "the admin token after", e.do(t, http.MethodGet, "/api/v1/me", admin(), nil), http.StatusOK, "")
	expect(t, "disable missing", e.do(t, http.MethodPost, "/api/v1/users/9/disable", admin(), nil), http.StatusNotFound, "")

	// Enabled again, twice: she may sign in, but her old session and her
	// revoked token stay dead.
	expectCode(t, "viewer token enable", e.do(t, http.MethodPost, "/api/v1/users/1/enable", viewerToken(), nil), http.StatusForbidden, api.CodeForbidden)
	expect(t, "enable without credentials", e.do(t, http.MethodPost, "/api/v1/users/1/enable", nil, nil), http.StatusUnauthorized, "")
	for range 2 {
		r = e.do(t, http.MethodPost, "/api/v1/users/1/enable", admin(), nil)
		var u userResp
		if expect(t, "enable ada", r, http.StatusOK, ""); decode(t, r, &u) != nil || u.Username != "ada" || u.Disabled {
			t.Errorf("enable ada = %+v (%s)", u, body(r))
		}
	}
	expect(t, "ada's token after the enable", e.do(t, http.MethodGet, "/api/v1/me", bearer(adaTok.Token), nil), http.StatusUnauthorized, "")
	expect(t, "ada's session after the enable", e.do(t, http.MethodGet, "/api/v1/me", nil, nil, sc), http.StatusUnauthorized, "")
	expect(t, "enable missing", e.do(t, http.MethodPost, "/api/v1/users/9/enable", admin(), nil), http.StatusNotFound, "")
	expect(t, "enable bad id", e.do(t, http.MethodPost, "/api/v1/users/x/enable", admin(), nil), http.StatusBadRequest, "id")
	// By a session: the CSRF token is needed.
	sc, csrf = e.userSession(t, ada)
	expectCode(t, "enable without CSRF", e.do(t, http.MethodPost, "/api/v1/users/2/enable", map[string]string{"Origin": e.url}, nil, sc),
		http.StatusForbidden, api.CodeCSRF)
	if u, err := e.store.GetUser(t.Context(), bob.ID); err != nil || !u.Disabled() {
		t.Errorf("a refused enable enabled bob: %+v, %v", u, err)
	}
	expect(t, "enable bob", e.do(t, http.MethodPost, "/api/v1/users/2/enable", e.writeHeaders(csrf), nil, sc), http.StatusOK, "")

	var audited []string
	for _, ev := range e.auditEvents(t) {
		if ev.Action == "user_disable" || ev.Action == "user_enable" || ev.Action == meta.ActionTokenRevoke {
			audited = append(audited, ev.Action+"/"+ev.Principal+"/"+ev.Coordinates.Name)
		}
	}
	if want := "user_disable/local:ada/2 user_disable/automation/1 token_revoke/automation/ada-ci user_enable/automation/1 user_enable/local:ada/2"; strings.Join(audited, " ") != want {
		t.Errorf("audited %v, want %s", audited, want)
	}
}

// TestPersonalTokenAudit: an admin write made with a personal token is
// audited under the token's name with the owner beside it; the same write
// by a session of the user (principal passed through as the session's)
// or by a configuration token has no owner.
func TestPersonalTokenAudit(t *testing.T) {
	e := newEnv(t, true)
	ada := e.addUser(t, "ada", meta.UserRoleAdmin)
	sc, csrf := e.userSession(t, ada)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", e.writeHeaders(csrf), map[string]any{"name": "ada-laptop",
		"repositories": []string{"*"}, "scopes": []string{"read", "admin"}}, sc)
	expect(t, "by session", r, http.StatusCreated, "")
	var personal ownedToken
	if err := decode(t, r, &personal); err != nil {
		t.Fatal(err)
	}
	expect(t, "by personal token", e.do(t, http.MethodPost, "/api/v1/tokens", bearer(personal.Token),
		map[string]any{"name": "minted-by-laptop", "repositories": []string{"*"}, "scopes": []string{"read"}}), http.StatusCreated, "")
	expect(t, "by config token", e.do(t, http.MethodPost, "/api/v1/tokens", admin(),
		map[string]any{"name": "minted-by-automation", "repositories": []string{"*"}, "scopes": []string{"read"}}), http.StatusCreated, "")

	want := map[string]string{
		"ada-laptop":           `"principal":"local:ada","repositories"`,
		"minted-by-laptop":     `"principal":"ada-laptop","owner":1,"repositories"`,
		"minted-by-automation": `"principal":"automation","repositories"`,
	}
	seen := 0
	for _, line := range strings.Split(e.auditLog.String(), "\n") {
		var ev struct{ Action, Name string }
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Action != meta.ActionTokenCreate {
			continue
		}
		seen++
		if w, ok := want[ev.Name]; !ok || !strings.Contains(line, w) {
			t.Errorf("token_create of %s: %s, want %s", ev.Name, line, w)
		}
	}
	if seen != len(want) {
		t.Errorf("%d token_create lines, want %d:\n%s", seen, len(want), e.auditLog.String())
	}
	// The store rows keep the token's name as the principal.
	var principals []string
	for _, ev := range e.auditEvents(t) {
		if ev.Action == meta.ActionTokenCreate {
			principals = append(principals, ev.Principal)
		}
	}
	if strings.Join(principals, " ") != "local:ada ada-laptop automation" {
		t.Errorf("row principals %v", principals)
	}
}

type userReply struct {
	ID                 int64     `json:"id"`
	Username           string    `json:"username"`
	Role               string    `json:"role"`
	MustChangePassword bool      `json:"must_change_password"`
	Disabled           bool      `json:"disabled"`
	DeletedAt          time.Time `json:"deleted_at"`
}

// localUsersOn turns local users on in the test configuration.
func localUsersOn(c string) string {
	return strings.Replace(c, "\nui:\n", "\nui:\n  local_users: {enabled: true}\n", 1)
}

const oneTimePassword = "one time passphrase"

// wantReply checks an answer's status and that its body has contains.
func wantReply(t *testing.T, what string, r *reply, code int, contains string) {
	t.Helper()
	if r.StatusCode != code || !strings.Contains(body(r), contains) {
		t.Errorf("%s = %d %s, want %d with %q", what, r.StatusCode, body(r), code, contains)
	}
}

// TestUserManagement creates, changes, resets, unlocks and deletes a local
// user with an admin token. Every answer is held to the OpenAPI document,
// and the password is in none, nor in the audit log.
func TestUserManagement(t *testing.T) {
	e := newEnvEdit(t, true, localUsersOn)
	root := e.addUser(t, "root", meta.UserRoleAdmin)
	var seen strings.Builder
	call := func(what string, code int, contains, method, path string, in any) userReply {
		t.Helper()
		r := e.do(t, method, "/api/v1/users"+path, admin(), in)
		wantReply(t, what, r, code, contains)
		seen.WriteString(body(r))
		var u userReply
		if code < 300 {
			var wrapped struct{ User *userReply }
			if err := json.Unmarshal([]byte(body(r)), &wrapped); err != nil {
				t.Fatal(err)
			}
			if wrapped.User != nil {
				return *wrapped.User
			}
			if err := json.Unmarshal([]byte(body(r)), &u); err != nil {
				t.Fatal(err)
			}
		}
		return u
	}
	create := map[string]any{"username": "lee", "role": "viewer", "password": oneTimePassword, "display_name": "Lee", "email": "lee@example.com"}
	lee := call("create", http.StatusCreated, `"username":"lee"`, http.MethodPost, "", create)
	if lee.Role != "viewer" || !lee.MustChangePassword || lee.Disabled {
		t.Errorf("created = %+v", lee)
	}
	at := "/" + strconv.FormatInt(lee.ID, 10)
	call("create again", http.StatusConflict, `"code":"exists"`, http.MethodPost, "", create)
	for what, in := range map[string]any{
		`"field":"username"`: map[string]any{"username": "l:e", "role": "viewer", "password": oneTimePassword},
		`"field":"role"`:     map[string]any{"username": "eve", "role": "none", "password": oneTimePassword},
		`"field":"password"`: map[string]any{"username": "eve", "role": "viewer", "password": "short"},
		"must be a JSON":     map[string]any{"username": "eve", "role": "viewer", "password": 987654321987},
		"unknown field":      map[string]any{"username": "eve", "role": "viewer", "password": oneTimePassword, "admin": true},
	} {
		call("create, "+what, http.StatusBadRequest, what, http.MethodPost, "", in)
	}

	tok := meta.RobotToken{Name: "lee-ci", SHA256: strings.Repeat("ab", 32), Repositories: []string{"*"}, Scopes: []string{"read"}, CreatedAt: time.Now(), CreatedBy: "x", OwnerUserID: lee.ID}
	if _, err := e.store.CreateRobotToken(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	if u := call("role", http.StatusOK, "", http.MethodPut, at+"/role", map[string]any{"role": "admin"}); u.Role != "admin" {
		t.Errorf("role = %+v", u)
	}
	call("bad role", http.StatusBadRequest, `"field":"role"`, http.MethodPut, at+"/role", map[string]any{"role": "root"})
	call("reset", http.StatusOK, `"revoked_tokens":[]`, http.MethodPut, at+"/password", map[string]any{"password": oneTimePassword + "2"})
	call("reset, tokens too", http.StatusOK, `"name":"lee-ci"`, http.MethodPut, at+"/password", map[string]any{"password": oneTimePassword + "3", "revoke_tokens": true})
	call("weak reset", http.StatusBadRequest, `"field":"password"`, http.MethodPut, at+"/password", map[string]any{"password": "short"})
	call("unlock", http.StatusOK, `"username":"lee"`, http.MethodPost, at+"/unlock", nil)
	testutil.EnrolMFA(t, e.store, lee.ID)
	call("get", http.StatusOK, `"mfa_enrolled_at"`, http.MethodGet, at, nil)
	for range 2 { // The second finds nothing to remove and is not audited.
		if r := e.do(t, http.MethodDelete, "/api/v1/users"+at+"/mfa", admin(), nil); r.StatusCode != http.StatusOK || strings.Contains(body(r), "mfa_enrolled_at") {
			t.Errorf("reset of the second factor = %d %s", r.StatusCode, body(r))
		}
	}
	if u := call("delete", http.StatusOK, `"revoked_tokens":[]`, http.MethodDelete, at, nil); u.DeletedAt.IsZero() || !u.Disabled || u.Role != "none" {
		t.Errorf("deleted = %+v", u)
	}
	call("delete again", http.StatusOK, "", http.MethodDelete, at, nil)
	call("enable the deleted", http.StatusConflict, `"code":"conflict"`, http.MethodPost, at+"/enable", nil)
	call("reuse the name", http.StatusConflict, `"field":"username"`, http.MethodPost, "", create)
	if r := e.do(t, http.MethodGet, "/api/v1/users", admin(), nil); strings.Contains(body(r), `"lee"`) {
		t.Errorf("the list has the deleted user: %s", body(r))
	}
	wantReply(t, "list with deleted", e.do(t, http.MethodGet, "/api/v1/users?deleted=true", admin(), nil), http.StatusOK, `"lee"`)
	wantReply(t, "bad deleted", e.do(t, http.MethodGet, "/api/v1/users?deleted=1", admin(), nil), http.StatusBadRequest, `"field":"deleted"`)
	wantReply(t, "get deleted", e.do(t, http.MethodGet, "/api/v1/users"+at, admin(), nil), http.StatusOK, `"deleted_at"`)

	rootAt := "/" + strconv.FormatInt(root.ID, 10)
	call("demote the last admin", http.StatusConflict, `"code":"last_admin"`, http.MethodPut, rootAt+"/role", map[string]any{"role": "viewer"})
	call("disable the last admin", http.StatusConflict, `"code":"last_admin"`, http.MethodPost, rootAt+"/disable", nil)
	call("delete the last admin", http.StatusConflict, `"code":"last_admin"`, http.MethodDelete, rootAt, nil)
	for method, path := range map[string]string{http.MethodDelete: "/9999", http.MethodPost: "/9999/unlock"} {
		call(method+" missing", http.StatusNotFound, "", method, path, nil)
	}

	var got []string
	for _, ev := range e.auditEvents(t) {
		got = append(got, ev.Action)
		seen.WriteString(ev.Reason)
	}
	if want := "user_create user_role_change user_password_reset user_password_reset token_revoke user_unlock user_mfa_reset user_delete"; strings.Join(got, " ") != want {
		t.Errorf("audited %v, want %s", got, want)
	}
	for _, secret := range []string{oneTimePassword, "987654321987", "argon2id"} {
		if strings.Contains(seen.String(), secret) || strings.Contains(e.auditLog.String(), secret) {
			t.Errorf("%q is in an answer or the audit log", secret)
		}
	}
}

// TestUserManagementRefused: nobody but an admin, not oneself for a reset,
// no SSO user, and no password while local users are off.
func TestUserManagementRefused(t *testing.T) {
	e := newEnvEdit(t, true, localUsersOn)
	ada, vic := e.addUser(t, "ada", meta.UserRoleAdmin), e.addUser(t, "vic", meta.UserRoleViewer)
	sso, err := e.store.UpsertSSOUser(t.Context(), meta.User{Issuer: e.idp.URL, Subject: "sue", Role: meta.UserRoleViewer}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := func(u meta.User, rest string) string { return "/api/v1/users/" + strconv.FormatInt(u.ID, 10) + rest }
	reset := map[string]any{"password": oneTimePassword}
	vsc, vcsrf := e.userSession(t, vic)
	for _, c := range []struct {
		method, path string
		in           any
	}{
		{http.MethodPost, "/api/v1/users", map[string]any{"username": "eve", "role": "admin", "password": oneTimePassword}},
		{http.MethodPut, path(vic, "/role"), map[string]any{"role": "admin"}},
		{http.MethodPut, path(vic, "/password"), reset},
		{http.MethodPost, path(vic, "/unlock"), nil},
		{http.MethodDelete, path(vic, "/mfa"), nil},
		{http.MethodDelete, path(vic, ""), nil},
	} {
		wantReply(t, c.method+" "+c.path+" as a viewer", e.do(t, c.method, c.path, e.writeHeaders(vcsrf), c.in, vsc), http.StatusForbidden, "")
		wantReply(t, c.method+" "+c.path+" with a read token", e.do(t, c.method, c.path, bearer(tokenRead), c.in), http.StatusForbidden, "")
		wantReply(t, c.method+" "+c.path+" anonymously", e.do(t, c.method, c.path, nil, c.in), http.StatusUnauthorized, "")
	}
	sc, csrf := e.userSession(t, ada)
	wantReply(t, "own password", e.do(t, http.MethodPut, path(ada, "/password"), e.writeHeaders(csrf), reset, sc), http.StatusConflict, "/ui/auth/password")
	wantReply(t, "own second factor", e.do(t, http.MethodDelete, path(ada, "/mfa"), e.writeHeaders(csrf), nil, sc), http.StatusConflict, "/ui/auth/mfa")
	wantReply(t, "another's", e.do(t, http.MethodPut, path(vic, "/password"), e.writeHeaders(csrf), reset, sc), http.StatusOK, "")
	wantReply(t, "without CSRF", e.do(t, http.MethodDelete, path(vic, ""), map[string]string{"Origin": e.url}, nil, sc), http.StatusForbidden, "")
	wantReply(t, "SSO role", e.do(t, http.MethodPut, path(sso, "/role"), admin(), map[string]any{"role": "admin"}), http.StatusConflict, `"code":"unsupported"`)
	wantReply(t, "SSO password", e.do(t, http.MethodPut, path(sso, "/password"), admin(), reset), http.StatusConflict, `"code":"unsupported"`)
	wantReply(t, "SSO second factor", e.do(t, http.MethodDelete, path(sso, "/mfa"), admin(), nil), http.StatusConflict, `"code":"unsupported"`)
	wantReply(t, "SSO unlock", e.do(t, http.MethodPost, path(sso, "/unlock"), admin(), nil), http.StatusConflict, `"code":"unsupported"`)

	off := newEnv(t, true)
	u := off.addUser(t, "lee", meta.UserRoleViewer)
	wantReply(t, "create, local users off", off.do(t, http.MethodPost, "/api/v1/users", admin(),
		map[string]any{"username": "eve", "role": "viewer", "password": oneTimePassword}), http.StatusConflict, `"code":"disabled"`)
	wantReply(t, "reset, local users off", off.do(t, http.MethodPut, path(u, "/password"), admin(), reset), http.StatusConflict, `"code":"disabled"`)
}
