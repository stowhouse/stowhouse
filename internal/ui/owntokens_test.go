package ui_test

import (
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

var grantBox = regexp.MustCompile(`name="grant" value="([^"]+)"( checked)?`)

// boxes returns the grant boxes of a form, a checked one with "!".
func boxes(r reply) string {
	var out []string
	for _, m := range grantBox.FindAllStringSubmatch(r.body, -1) {
		if m[2] != "" {
			m[1] += "!"
		}
		out = append(out, m[1])
	}
	return strings.Join(out, " ")
}

// TestOwnTokenPages: with auth.repository_roles on, someone who is not an
// admin has the token pages for their own tokens, with a form that offers
// what they hold and nothing else.
func TestOwnTokenPages(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.Auth.RepositoryRoles.Enabled = true })
	for group, role := range map[string]meta.RepositoryRole{"team": meta.RepositoryPublisher, "viewers": meta.RepositoryMaintainer} {
		if _, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.ClaimSubject(e.idp.URL, group),
			Source: meta.RepositoryInFile, Repository: "npm", Role: role, CreatedAt: time.Now(), CreatedBy: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	signIn := func(subject, group string) (*http.Cookie, string) {
		cb := e.callback(t, subject, group)
		sc := cookieNamed(cb.cookies, session.InsecureCookieName)
		if sc == nil {
			t.Fatalf("callback = %d: %s", cb.code, cb.body)
		}
		m := regexp.MustCompile(`"csrf_token":"([^"]+)"`).FindStringSubmatch(e.get(t, "/api/v1/me", sc).body)
		if m == nil {
			t.Fatal("no CSRF token")
		}
		return sc, m[1]
	}
	alice, _ := signIn("alice", "admins")
	vic, _ := signIn("vic", "viewers")
	bob, csrf := signIn("bob", "team")
	e.addToken(t, "svc", 0)
	e.addToken(t, "alices", e.ssoID(t, "alice"))

	r := e.get(t, "/ui/tokens", bob)
	expect(t, "bob's list", r, http.StatusOK, "These are the tokens you own.", `No robot tokens yet. <a href="/ui/robots/new">Create one</a>`)
	r = e.get(t, "/ui/robots/new", bob)
	expect(t, "bob's form", r, http.StatusOK)
	if got := boxes(r); got != "npm:read npm:write" || strings.Contains(r.body, `name="repositories"`) || strings.Contains(r.body, `name="scopes"`) {
		t.Errorf("bob's form offers %q\n%s", got, r.body)
	}
	r = e.get(t, "/ui/robots/new", vic)
	expect(t, "vic's form", r, http.StatusOK)
	if got := boxes(r); !strings.HasPrefix(got, "*:read *:viewer ") || !strings.Contains(got, "npm:read npm:write npm:delete") ||
		strings.Count(got, ":write") != 1 || strings.Contains(got, "admin") {
		t.Errorf("vic's form offers %q", got)
	}
	if r := e.get(t, "/ui/robots/new", alice); boxes(r) != "" || !strings.Contains(r.body, `name="repositories"`) {
		t.Errorf("an admin's form changed: %s", r.body)
	}

	form := func(name string, grants ...string) url.Values {
		return url.Values{"csrf": {csrf}, "name": {name}, "grant": grants, "expires": {"30d"}}
	}
	r = e.post(t, "/ui/robots/new", form("bob-ci"), bob)
	expect(t, "nothing chosen", r, http.StatusBadRequest, `id="grants-error">choose at least one`, `value="bob-ci"`)
	r = e.post(t, "/ui/robots/new", form("bob-ci", "npm:read", "npm:delete", "*:admin"), bob)
	expect(t, "a forged box", r, http.StatusBadRequest, `id="grants-error"`, "is more than your role allows on")
	if got := boxes(r); got != "npm:read! npm:write" {
		t.Errorf("the refused form has %q", got)
	}
	// The admin form's fields do nothing here.
	f := form("bob-ci", "npm:read", "npm:write")
	f.Set("repositories", "*")
	f.Set("scopes", "admin")
	r = e.post(t, "/ui/robots/new", f, bob)
	expect(t, "create", r, http.StatusCreated, "Copy the token now.", "<dt>May do</dt><dd><code>npm</code>: read, write</dd>")
	tok, err := e.store.GetRobotToken(t.Context(), "bob-ci")
	if want := []meta.RobotGrant{{Repositories: []string{"npm"}, Scopes: []string{"read", "write"}}}; err != nil || !reflect.DeepEqual(tok.Grants, want) || tok.OwnerUserID != e.ssoID(t, "bob") {
		t.Fatalf("stored %+v, %v", tok, err)
	}

	r = e.get(t, "/ui/tokens", bob)
	expect(t, "bob's list", r, http.StatusOK, `href="/ui/tokens/bob-ci"`, "<td>you</td>", `<td colspan="2"><code>npm</code>: read, write</td>`)
	// By their links: the page's random CSRF token can have "svc" in it.
	if strings.Contains(r.body, "/ui/tokens/svc") || strings.Contains(r.body, "/ui/tokens/alices") {
		t.Errorf("bob sees others' tokens: %s", r.body)
	}
	r = e.get(t, "/ui/tokens/bob-ci", bob)
	expect(t, "bob's token", r, http.StatusOK, "Revoke token", "recorded in the audit log.")
	for _, path := range []string{"/ui/tokens/svc", "/ui/tokens/alices", "/ui/tokens/alices/revoke", "/ui/tokens/no-such"} {
		expect(t, path, e.get(t, path, bob), http.StatusNotFound)
	}
	expect(t, "bob revokes alice's", e.post(t, "/ui/tokens/alices/revoke", url.Values{"csrf": {csrf}}, bob), http.StatusNotFound)
	expect(t, "vic opens bob's", e.get(t, "/ui/tokens/bob-ci", vic), http.StatusNotFound)
	expect(t, "alice's list", e.get(t, "/ui/tokens", alice), http.StatusOK, "bob-ci", "svc", "alices", `<td colspan="2"><code>npm</code>: read, write</td>`)
	if r := e.post(t, "/ui/tokens/bob-ci/revoke", url.Values{"csrf": {csrf}}, bob); r.code != http.StatusSeeOther {
		t.Errorf("bob revokes his = %d", r.code)
	}
	if tok, err := e.store.GetRobotToken(t.Context(), "alices"); err != nil || !tok.RevokedAt.IsZero() {
		t.Errorf("alice's token = %+v, %v", tok, err)
	}
}
