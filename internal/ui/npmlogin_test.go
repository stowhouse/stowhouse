package ui_test

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/npmlogin"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// npmStart starts an npm login on repo as npm does, with a stale token, and
// returns the approval page's path and the URL npm polls.
func (e *env) npmStart(t *testing.T, repo string) (page, done string) {
	t.Helper()
	r := e.send(t, http.MethodPost, "/repository/"+repo+"/-/v1/login", nil,
		map[string]string{"Authorization": "Bearer stw_expired", "User-Agent": "npm/10.9.9 <b>\u202e"})
	var a struct{ LoginURL, DoneURL string }
	if err := json.Unmarshal([]byte(r.body), &a); err != nil || r.code != http.StatusOK {
		t.Fatalf("login start = %d %s", r.code, r.body)
	}
	if !strings.HasPrefix(a.LoginURL, e.url+"/ui/npm-login?id=") || !strings.HasPrefix(a.DoneURL, e.url+"/repository/"+repo+"/-/v1/done?id=") {
		t.Fatalf("login start = %s", r.body)
	}
	return strings.TrimPrefix(a.LoginURL, e.url), a.DoneURL
}

// npmPoll polls once: the token, or "" with the status.
func (e *env) npmPoll(t *testing.T, done string) (string, reply) {
	t.Helper()
	r := e.send(t, http.MethodGet, done, nil, map[string]string{"Authorization": "Bearer stw_expired"})
	if r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("poll is cacheable: %v", r.header)
	}
	var a struct{ Token string }
	if err := json.Unmarshal([]byte(r.body), &a); err != nil {
		t.Fatalf("poll = %d %s", r.code, r.body)
	}
	return a.Token, r
}

func loginID(page string) string {
	_, id, _ := strings.Cut(page, "id=")
	return id
}

func (e *env) whoami(t *testing.T, repo, token string) reply {
	t.Helper()
	return e.send(t, http.MethodGet, "/repository/"+repo+"/-/whoami", nil, map[string]string{"Authorization": "Bearer " + token})
}

// wantOver checks that a poll ended without a token in the way npm does not
// answer by asking for a password.
func (e *env) wantOver(t *testing.T, what, done string) {
	t.Helper()
	if tok, r := e.npmPoll(t, done); tok != "" || r.code != http.StatusOK || r.header.Get("npm-notice") == "" {
		t.Errorf("%s: poll = %d %s %v", what, r.code, r.body, r.header)
	}
}

func hostedRepos(t *testing.T) func(*config.Config) {
	set := rolesConfig(t)
	return func(c *config.Config) {
		set(c)
		c.Auth.RepositoryRoles.Enabled = false
		c.Repositories = append(c.Repositories, config.Repository{Name: "team", Format: config.FormatNPM, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{"lib", "npm"}, WritableMember: "lib"}})
	}
}

// TestNPMLogin: the whole of a login, by an admin.
func TestNPMLogin(t *testing.T) {
	e := newEnvConfig(t, true, nil, hostedRepos(t))
	page, done := e.npmStart(t, "team")
	if tok, r := e.npmPoll(t, done); tok != "" || r.code != http.StatusAccepted || r.header.Get("Retry-After") == "" {
		t.Fatalf("poll before approval = %d %s", r.code, r.body)
	}

	// Signed out, the page asks to sign in and comes back.
	r := e.get(t, page, nil)
	if loc, _ := url.QueryUnescape(r.header.Get("Location")); r.code != http.StatusSeeOther || !strings.HasSuffix(loc, page) {
		t.Errorf("signed out = %d to %q", r.code, loc)
	}
	c, csrf := e.signIn(t, "alice", "admins")
	r = e.get(t, page, c)
	expect(t, "page", r, http.StatusOK, "<code>team</code>", "<code>127.0.0.1</code>, the address you have too", "npm/10.9.9 &lt;b&gt;</code>",
		"Approve only if you started it yourself", "may also publish to <code>lib</code>", "<bdi>alice</bdi>")
	if strings.Contains(r.body, " checked") || strings.Contains(r.body, `name="elsewhere"`) {
		t.Errorf("the page preselects or warns: %s", r.body)
	}
	// Opening the page approves nothing.
	if tok, r := e.npmPoll(t, done); tok != "" || r.code != http.StatusAccepted {
		t.Fatalf("poll after a look = %d %s", r.code, r.body)
	}

	form := url.Values{"csrf": {csrf}, "id": {loginID(page)}, "decision": {"approve"}, "publish": {"true"}}
	forged := url.Values{"id": form["id"], "decision": {"approve"}}
	if r := e.post(t, "/ui/npm-login", forged, c); r.code != http.StatusForbidden {
		t.Errorf("without a CSRF token = %d", r.code)
	}
	if r := e.send(t, http.MethodPost, "/ui/npm-login", form, map[string]string{"Origin": "https://evil.example"}, c); r.code != http.StatusForbidden {
		t.Errorf("from another origin = %d", r.code)
	}
	expect(t, "no decision", e.post(t, "/ui/npm-login", url.Values{"csrf": {csrf}, "id": form["id"]}, c), http.StatusBadRequest)
	expect(t, "approve", e.post(t, "/ui/npm-login", form, c), http.StatusOK, "Login approved")
	expect(t, "approve again", e.post(t, "/ui/npm-login", form, c), http.StatusNotFound, "No such login")

	// The approval URL's value does not collect the token.
	doneURL, _, _ := strings.Cut(done, "id=")
	e.wantOver(t, "the login id", doneURL+"id="+loginID(page))
	e.wantOver(t, "through another repository", strings.Replace(done, "/team/", "/lib/", 1))
	tok, r := e.npmPoll(t, done)
	if tok == "" || r.code != http.StatusOK {
		t.Fatalf("poll after approval = %d %s", r.code, r.body)
	}
	e.wantOver(t, "a second collection", done)

	ts, _, err := e.store.ListRobotTokens(t.Context())
	if err != nil || len(ts) != 1 {
		t.Fatalf("tokens %+v, %v", ts, err)
	}
	got := ts[0]
	if !strings.HasPrefix(got.Name, "npm-login-") || got.OwnerUserID != e.ssoID(t, "alice") || got.CreatedBy != "alice" ||
		!reflect.DeepEqual(got.Repositories, []string{"team", "lib"}) || !reflect.DeepEqual(got.Scopes, []string{"read", "write"}) {
		t.Errorf("token %+v", got)
	}
	if d := time.Until(got.ExpiresAt); d > npmlogin.TokenTTL || d < npmlogin.TokenTTL-time.Hour {
		t.Errorf("token works for %v", d)
	}
	for _, repo := range []string{"team", "lib"} {
		if r := e.whoami(t, repo, tok); r.code != http.StatusOK || !strings.Contains(r.body, got.Name) {
			t.Errorf("whoami on %s = %d %s", repo, r.code, r.body)
		}
	}
	if r := e.whoami(t, "npm", tok); r.code != http.StatusForbidden {
		t.Errorf("whoami on a repository not asked for = %d", r.code)
	}

	// npm logout.
	logout := func(repo, with, named string) reply {
		return e.send(t, http.MethodDelete, "/repository/"+repo+"/-/user/token/"+url.PathEscape(named), nil, map[string]string{"Authorization": "Bearer " + with})
	}
	if r := logout("team", tok, tok+"x"); r.code != http.StatusForbidden {
		t.Errorf("revoking another token = %d", r.code)
	}
	if r := logout("team", tokenAdmin, tokenAdmin); r.code != http.StatusForbidden || !strings.Contains(r.body, "not issued to a person") {
		t.Errorf("logout with a configuration token = %d %s", r.code, r.body)
	}
	if r := logout("team", tok, tok); r.code != http.StatusOK {
		t.Errorf("logout = %d %s", r.code, r.body)
	}
	if r := e.whoami(t, "team", tok); r.code != http.StatusUnauthorized {
		t.Errorf("whoami after logout = %d", r.code)
	}
	if r := logout("team", tok, tok); r.code != http.StatusUnauthorized {
		t.Errorf("second logout = %d", r.code)
	}

	all := e.logs.String() + e.audit.String()
	for what, secret := range map[string]string{"token": tok, "login id": loginID(page), "poll id": loginID(done)} {
		if strings.Contains(all, secret) {
			t.Errorf("the %s is in a log", what)
		}
	}
	for _, a := range []string{meta.ActionTokenCreate, meta.ActionTokenRevoke} {
		if !strings.Contains(e.audit.String(), a) {
			t.Errorf("no %s in the audit log", a)
		}
	}
}

// TestNPMLoginRefusals: denied, unavailable and password logins, none of
// which may make npm ask for a password.
func TestNPMLoginRefusals(t *testing.T) {
	e := newEnvConfig(t, true, nil, hostedRepos(t))
	c, csrf := e.signIn(t, "alice", "admins")
	page, done := e.npmStart(t, "npm")
	r := e.get(t, page, c)
	expect(t, "page of a proxy", r, http.StatusOK)
	if strings.Contains(r.body, `name="publish"`) {
		t.Error("a proxy's login offers to publish")
	}
	form := url.Values{"csrf": {csrf}, "id": {loginID(page)}, "decision": {"approve"}, "publish": {"true"}}
	expect(t, "publish to a proxy", e.post(t, "/ui/npm-login", form, c), http.StatusBadRequest, "may not publish")
	form.Set("decision", "deny")
	expect(t, "deny", e.post(t, "/ui/npm-login", form, c), http.StatusOK, "Login denied")
	e.wantOver(t, "denied", done)
	expect(t, "page once denied", e.get(t, page, c), http.StatusNotFound, "No such login")

	// Without per-repository roles only admins have tokens.
	v, vcsrf := e.signIn(t, "vic", "viewers")
	page, done = e.npmStart(t, "npm")
	expect(t, "viewer's page", e.get(t, page, v), http.StatusForbidden)
	form = url.Values{"csrf": {vcsrf}, "id": {loginID(page)}, "decision": {"approve"}}
	expect(t, "viewer approves", e.post(t, "/ui/npm-login", form, v), http.StatusForbidden)
	if _, r := e.npmPoll(t, done); r.code != http.StatusAccepted {
		t.Errorf("poll after a refused approval = %d", r.code)
	}
	// Nor does a bearer token approve: a login needs a person.
	r = e.send(t, http.MethodGet, page, nil, map[string]string{"Authorization": "Bearer " + tokenAdmin})
	if r.code != http.StatusForbidden && r.code != http.StatusSeeOther {
		t.Errorf("page with a token = %d", r.code)
	}

	// An approver demoted before npm collects gets nothing.
	expect(t, "alice approves", e.post(t, "/ui/npm-login", url.Values{"csrf": {csrf}, "id": {loginID(page)}, "decision": {"approve"}}, c), http.StatusOK)
	e.callback(t, "alice", "viewers")
	e.wantOver(t, "demoted", done)

	const password = "hunter2-hunter2"
	r = e.send(t, http.MethodPut, "/repository/npm/-/user/org.couchdb.user:bobby", url.Values{"password": {password}}, nil)
	if r.code != http.StatusForbidden || !strings.Contains(r.body, "--auth-type=web") {
		t.Errorf("password login = %d %s", r.code, r.body)
	}
	if s := e.logs.String() + e.audit.String(); strings.Contains(s, password) || strings.Contains(s, "bobby") {
		t.Error("a password login's name or password is logged")
	}

	limited := 0
	for range 30 {
		switch r := e.send(t, http.MethodPost, "/repository/npm/-/v1/login", nil, nil); r.code {
		case http.StatusOK:
		case http.StatusServiceUnavailable:
			limited++
		default:
			t.Fatalf("start = %d", r.code)
		}
	}
	if limited == 0 {
		t.Error("starts are not limited")
	}
}

// TestNPMLoginOff: without the web UI nobody could approve.
func TestNPMLoginOff(t *testing.T) {
	e := newEnv(t, false)
	if r := e.send(t, http.MethodPost, "/repository/npm/-/v1/login", nil, nil); r.code != http.StatusNotImplemented || !strings.Contains(r.body, `"error"`) {
		t.Errorf("start = %d %s", r.code, r.body)
	}
	e.wantOver(t, "ui off", e.url+"/repository/npm/-/v1/done?id=x")
}

// TestNPMLoginElsewhere: a login started from another address needs a
// second confirmation.
func TestNPMLoginElsewhere(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.Server.TrustedProxies = []string{"127.0.0.0/8"} })
	c, csrf := e.signIn(t, "alice", "admins")
	page, done := e.npmStart(t, "npm")
	browser := map[string]string{"X-Forwarded-For": "203.0.113.9"}
	r := e.send(t, http.MethodGet, page, nil, browser, c)
	expect(t, "page", r, http.StatusOK, "you are at <code>203.0.113.9</code>", `name="elsewhere"`)
	form := url.Values{"csrf": {csrf}, "id": {html.UnescapeString(loginID(page))}, "decision": {"approve"}}
	expect(t, "unconfirmed", e.send(t, http.MethodPost, "/ui/npm-login", form, browser, c), http.StatusBadRequest, "started from another address")
	if _, r := e.npmPoll(t, done); r.code != http.StatusAccepted {
		t.Errorf("poll = %d", r.code)
	}
	form.Set("elsewhere", "true")
	expect(t, "confirmed", e.send(t, http.MethodPost, "/ui/npm-login", form, browser, c), http.StatusOK, "Login approved")
	if tok, _ := e.npmPoll(t, done); tok == "" {
		t.Error("no token")
	}
}

// TestNPMLoginOwnRoles: with auth.repository_roles on, people log in with
// what they hold.
func TestNPMLoginOwnRoles(t *testing.T) {
	e := rolesEnv(t)
	e.bindGroup(t, "team", "lib", meta.RepositoryPublisher)
	c, csrf := e.signIn(t, "bob", "team")
	login := func(repo string, publish bool) (reply, string) {
		t.Helper()
		page, done := e.npmStart(t, repo)
		f := url.Values{"csrf": {csrf}, "id": {loginID(page)}, "decision": {"approve"}}
		if publish {
			f.Set("publish", "true")
		}
		return e.post(t, "/ui/npm-login", f, c), done
	}
	r, done := login("lib", true)
	expect(t, "approve", r, http.StatusOK)
	tok, _ := e.npmPoll(t, done)
	if tok == "" {
		t.Fatal("no token")
	}
	id := e.ssoID(t, "bob")
	own := func() (out []meta.RobotToken) {
		ts, _, err := e.store.ListRobotTokens(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ts {
			if x.OwnerUserID == id {
				out = append(out, x)
			}
		}
		return out
	}
	if o := own(); len(o) != 1 || !reflect.DeepEqual(o[0].Grants, []meta.RobotGrant{{Repositories: []string{"lib"}, Scopes: []string{"read", "write"}}}) {
		t.Errorf("bob's tokens %+v", o)
	}
	// Of a repository they have no role on they get none.
	r, done = login(testutil.RolesUnbound, false)
	if r.code != http.StatusBadRequest && r.code != http.StatusUnprocessableEntity {
		t.Errorf("a repository without a role = %d", r.code)
	}
	if _, r := e.npmPoll(t, done); r.code != http.StatusAccepted {
		t.Errorf("poll = %d", r.code)
	}
	// Disabled between approval and collection.
	r, done = login("lib", false)
	expect(t, "approve", r, http.StatusOK)
	if _, err := e.store.DisableUser(t.Context(), id, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.wantOver(t, "disabled", done)
	if o := own(); len(o) != 1 {
		t.Errorf("a disabled user has %d tokens", len(o))
	}
}
