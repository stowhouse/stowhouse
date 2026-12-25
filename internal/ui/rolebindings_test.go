package ui_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/saml/samltest"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/ui"
)

func rolesOn(c *config.Config) { c.Auth.RepositoryRoles.Enabled = true }

func bindingPath(n int64) string { return ui.RoleBindingsPath + "/" + id(n) }

// bind stores a role binding on a repository of the file.
func (e *env) bind(t *testing.T, s meta.RoleSubject, repo string, role meta.RepositoryRole) meta.RoleBinding {
	t.Helper()
	b, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: s, Source: meta.RepositoryInFile, Repository: repo, Role: role,
		CreatedAt: time.Now().Add(-time.Hour), CreatedBy: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRoleBindingPages creates, filters, changes and deletes a binding
// through the pages, and sees it on the repository's and the user's page.
func TestRoleBindingPages(t *testing.T) {
	e := newEnvConfig(t, true, nil, rolesOn)
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	vic := e.addLocal(t, meta.User{Username: "vic", Role: meta.UserRoleNone})

	r := e.get(t, ui.RoleBindingsPath, sc)
	wantHeaders(t, "empty list", r)
	wantIn(t, "empty list", mainContent(t, r.body), "No role bindings yet", ui.NewRoleBindingPath)
	wantIn(t, "navigation", r.body, `<a href="/ui/role-bindings" aria-current="page">`)
	wantNotIn(t, "empty list", mainContent(t, r.body), "Anonymous reads are on")

	r = e.get(t, ui.NewRoleBindingPath+"?repository=npm2&user_id="+id(vic.ID), sc)
	wantHeaders(t, "form", r)
	wantIn(t, "form", r.body, `<option value="npm2" selected>npm2 (npm proxy)</option>`, `<option value="`+id(vic.ID)+`" selected>vic (local, none)`,
		"Whoever controls the group's name in the identity provider controls this access", "object ID", "<code>groups</code>")

	form := func(more url.Values) url.Values {
		v := url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"publisher"}}
		for k, x := range more {
			v[k] = x
		}
		return v
	}
	r = e.post(t, ui.NewRoleBindingPath, form(url.Values{"repository": {"gone"}, "claim_value": {hostile}, "user_id": {id(vic.ID)}}), sc)
	if r.code != http.StatusBadRequest {
		t.Errorf("bad form = %d", r.code)
	}
	wantIn(t, "bad form", r.body, `id="repository-error"`, `id="claim_value-error"`, "not both", `<option value="publisher" selected>`)
	wantNotIn(t, "bad form", r.body, "<script>alert")

	r = e.post(t, ui.NewRoleBindingPath, form(url.Values{"claim_value": {"team"}}), sc)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != bindingPath(1)+"?done=created" {
		t.Fatalf("create = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	r = e.get(t, r.header.Get("Location"), sc)
	wantHeaders(t, "binding", r)
	wantIn(t, "binding", r.body, "Role binding created", "from their next sign-in", "publisher on npm2", e.idp.URL, "in effect", `popovertarget="confirm-delete"`)
	if r := e.post(t, ui.NewRoleBindingPath, form(url.Values{"claim_value": {"team"}}), sc); r.code != http.StatusConflict || !strings.Contains(r.body, "already has a role binding") {
		t.Errorf("second binding = %d\n%s", r.code, r.body)
	}
	if r := e.post(t, ui.NewRoleBindingPath, form(url.Values{"user_id": {id(vic.ID)}}), sc); r.code != http.StatusSeeOther {
		t.Fatalf("create on a user = %d\n%s", r.code, r.body)
	}

	for query, want := range map[string][2]bool{"": {true, true}, "?claim_value=team": {true, false}, "?repository=npm2": {true, true},
		"?repository=npm": {false, false}, "?user_id=" + id(vic.ID): {false, true}} {
		body := mainContent(t, e.get(t, ui.RoleBindingsPath+query, sc).body)
		if got := [2]bool{strings.Contains(body, `href="`+bindingPath(1)+`"`), strings.Contains(body, `href="`+bindingPath(2)+`"`)}; got != want {
			t.Errorf("list %q shows bindings 1, 2: %v, want %v", query, got, want)
		}
	}

	r = e.get(t, "/ui/repositories/npm2", sc)
	wantIn(t, "repository page", between(r.body, `id="bindings-h"`, "</section>"), "<code>team</code>", ">vic<", "publisher", "/ui/role-bindings/new?repository=npm2")
	wantIn(t, "delete popover", r.body, "2 role bindings go with it")
	wantIn(t, "delete page", e.get(t, "/ui/repositories/npm2/delete", sc).body, "2 role bindings go with it")
	r = e.get(t, "/ui/users/"+id(vic.ID), sc)
	wantIn(t, "user page", between(r.body, `id="access-h"`, "</section>"), "<strong>none</strong>", "npm2", "publisher", "a binding on this user", "in effect")

	r = e.post(t, bindingPath(2), url.Values{"csrf": {csrf}, "role": {"maintainer"}}, sc)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != bindingPath(2)+"?done=changed" {
		t.Errorf("change = %d to %q", r.code, r.header.Get("Location"))
	}
	wantIn(t, "changed", e.get(t, r.header.Get("Location"), sc).body, "Role changed", "maintainer on npm2")
	if r := e.post(t, bindingPath(2), url.Values{"csrf": {csrf}, "role": {"owner"}}, sc); r.code != http.StatusBadRequest || !strings.Contains(r.body, "Not changed") {
		t.Errorf("change to an unknown role = %d", r.code)
	}

	for _, p := range []string{ui.NewRoleBindingPath, bindingPath(1), bindingPath(1) + "/delete"} {
		if r := e.post(t, p, form(url.Values{"csrf": {"wrong"}, "claim_value": {"x"}}), sc); r.code != http.StatusForbidden {
			t.Errorf("POST %s with a wrong CSRF token = %d", p, r.code)
		}
		if r := e.send(t, http.MethodPost, p, form(url.Values{"claim_value": {"x"}}), map[string]string{"Origin": "https://evil.example"}, sc); r.code != http.StatusForbidden {
			t.Errorf("POST %s from another origin = %d", p, r.code)
		}
	}
	r = e.get(t, bindingPath(1)+"/delete", sc)
	wantHeaders(t, "delete binding", r)
	wantIn(t, "delete binding", r.body, "<code>team</code>", "The role ends at the next request")
	if r := e.post(t, bindingPath(1)+"/delete", url.Values{"csrf": {csrf}}, sc); r.code != http.StatusSeeOther || r.header.Get("Location") != ui.RoleBindingsPath+"?done=deleted" {
		t.Errorf("delete = %d to %q", r.code, r.header.Get("Location"))
	}
	if r := e.get(t, bindingPath(1), sc); r.code != http.StatusNotFound || !strings.Contains(r.body, "no such role binding") {
		t.Errorf("deleted binding = %d", r.code)
	}

	// Viewers see neither the pages nor the parts of others.
	vc, vcsrf := e.signIn(t, "vera", "viewers")
	for _, p := range []string{ui.RoleBindingsPath, ui.NewRoleBindingPath, bindingPath(2), bindingPath(2) + "/delete"} {
		if r := e.get(t, p, vc); r.code != http.StatusForbidden {
			t.Errorf("viewer GET %s = %d", p, r.code)
		}
	}
	if r := e.post(t, bindingPath(2)+"/delete", url.Values{"csrf": {vcsrf}}, vc); r.code != http.StatusForbidden {
		t.Errorf("viewer delete = %d", r.code)
	}
	r = e.get(t, "/ui/repositories/npm2", vc)
	wantNotIn(t, "repository page for a viewer", r.body, "Role bindings", "/ui/role-bindings", ">vic<")
}

// TestRoleBindingWhy: the pages say why a binding grants or adds nothing,
// and what a user's roles come from.
func TestRoleBindingWhy(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { rolesOn(c); c.Auth.AnonymousRead = true })
	sc, _ := e.signIn(t, "alice", "admins")
	e.bind(t, meta.ClaimSubject(e.idp.URL, "viewers"), "npm", meta.RepositoryPublisher)
	e.signIn(t, "vera", "viewers")
	vera := e.ssoID(t, "vera")
	own := e.bind(t, meta.UserSubject(vera), "npm", meta.RepositoryReader)
	gone := e.bind(t, meta.UserSubject(vera), "old", meta.RepositoryMaintainer)
	other := e.bind(t, meta.ClaimSubject("https://old.example", "team"), "npm", meta.RepositoryReader)

	row := func(body string, n int64) string {
		t.Helper()
		for _, tr := range strings.Split(mainContent(t, body), "<tr>") {
			if strings.Contains(tr, `href="`+bindingPath(n)+`"`) {
				return tr
			}
		}
		t.Fatalf("no row of binding %d", n)
		return ""
	}
	r := e.get(t, ui.RoleBindingsPath, sc)
	wantIn(t, "list", r.body, "Anonymous reads are on", "limits only what the API and this UI show")
	wantIn(t, "in effect", row(r.body, 1), "in effect")
	wantIn(t, "below the global role", row(r.body, own.ID), "adds nothing", "global role")
	wantIn(t, "repository gone", row(r.body, gone.ID), "grants nothing", "no longer declares")
	wantNotIn(t, "repository gone", row(r.body, gone.ID), `href="/ui/repositories/old"`)
	wantIn(t, "other issuer", row(r.body, other.ID), "no new sign-in", "https://old.example", "keep this access")
	wantIn(t, "gone binding", e.get(t, bindingPath(gone.ID), sc).body, "cannot change")

	r = e.get(t, "/ui/users/"+id(vera), sc)
	wantIn(t, "user page", between(r.body, `id="access-h"`, "</section>"), "<strong>viewer</strong>", "comes from their groups")
	wantIn(t, "from the group", row(r.body, 1), "<code>viewers</code>", "last sign-in", "in effect")
	wantIn(t, "gone, user page", row(r.body, gone.ID), "grants nothing")
}

// TestRoleBindingsOff: with the key off the list and a delete work, and the
// pages say so instead of offering a create or a change.
func TestRoleBindingsOff(t *testing.T) {
	e := newEnv(t, true)
	sc, csrf := e.signIn(t, "alice", "admins")
	b := e.bind(t, meta.ClaimSubject(e.idp.URL, "team"), "npm", meta.RepositoryReader)
	r := e.get(t, ui.RoleBindingsPath, sc)
	wantIn(t, "list", r.body, "auth.repository_roles.enabled", "grants nothing")
	wantNotIn(t, "list", mainContent(t, r.body), ui.NewRoleBindingPath)
	for what, r := range map[string]reply{
		"form":   e.get(t, ui.NewRoleBindingPath, sc),
		"create": e.post(t, ui.NewRoleBindingPath, url.Values{"csrf": {csrf}, "repository": {"npm"}, "claim_value": {"x"}, "role": {"reader"}}, sc),
		"change": e.post(t, bindingPath(b.ID), url.Values{"csrf": {csrf}, "role": {"publisher"}}, sc),
	} {
		if r.code != http.StatusConflict || !strings.Contains(r.body, "auth.repository_roles.enabled") {
			t.Errorf("%s = %d\n%s", what, r.code, r.body)
		}
	}
	if r := e.post(t, bindingPath(b.ID)+"/delete", url.Values{"csrf": {csrf}}, sc); r.code != http.StatusSeeOther {
		t.Errorf("delete = %d", r.code)
	}
}

// goingStore deletes the runtime repository npm2 just before a binding on
// it is stored, as another admin might.
type goingStore struct{ *testutil.Store }

func (s goingStore) CreateRoleBinding(ctx context.Context, b meta.RoleBinding) (meta.RoleBinding, error) {
	r, err := s.GetRuntimeRepository(ctx, b.Repository)
	if err != nil {
		return meta.RoleBinding{}, err
	}
	if err := s.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: r.Name, Version: r.Version, Actor: "bob", Time: time.Now()}); err != nil {
		return meta.RoleBinding{}, err
	}
	return s.Store.CreateRoleBinding(ctx, b)
}

// TestRoleBindingRepositoryGoing: a repository deleted while a binding on it
// is made is a field error in the form and the API, not a 500.
func TestRoleBindingRepositoryGoing(t *testing.T) {
	e := newEnvConfig(t, true, func(s *testutil.Store) meta.Store { return goingStore{s} }, rolesOn)
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	r := e.post(t, ui.NewRoleBindingPath, url.Values{"csrf": {csrf}, "repository": {"npm2"}, "claim_value": {"team"}, "role": {"reader"}}, sc)
	if r.code != http.StatusBadRequest || !strings.Contains(r.body, `id="repository-error"`) {
		t.Errorf("create = %d\n%s", r.code, r.body)
	}
}

// TestGroupFormSaysWidens: both editors of a group say that a member
// widens every reader's access.
func TestGroupFormSaysWidens(t *testing.T) {
	e := newEnv(t, true)
	sc, _ := e.signIn(t, "alice", "admins")
	for _, p := range []string{ui.NewGroupPath + "?format=npm", ui.NewRemoteJSONPath + "?type=group&format=npm"} {
		wantIn(t, p, e.get(t, p, sc).body, "adding a member widens the access of every reader of the group")
	}
	wantNotIn(t, "remote editor", e.get(t, ui.NewRemoteJSONPath, sc).body, "widens the access")
}

// corpDirectory is the ui.ldap block of a directory nobody signs in to.
func corpDirectory(t *testing.T) *config.LDAP {
	t.Helper()
	f := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(f, []byte("service-pass"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &config.LDAP{Name: "corp", URLs: []string{"ldaps://127.0.0.1:1"}, BindDN: "cn=svc", BindPasswordFile: f, UserBaseDN: "dc=example", Timeout: config.Duration(time.Second),
		UserFilter: "(uid={username})", IDAttribute: "entryUUID", UsernameAttribute: "uid", NameAttribute: "cn", EmailAttribute: "mail", GroupAttribute: "memberOf",
		MaxFailures: 3, FailureWindow: config.Duration(time.Minute), AdminGroups: []string{"cn=admins,dc=example"}}
}

// TestRoleBindingProviders: with several identity providers the form asks
// whose value it is and names each one's claim.
func TestRoleBindingProviders(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		rolesOn(c)
		t.Setenv("PARTNER_SECRET", "x")
		c.UI.OIDC.DisplayName = "Staff"
		c.UI.OIDCProviders = []config.OIDCProvider{{Name: "partner", OIDC: config.OIDC{Issuer: "https://partner.example", ClientID: "s",
			ClientSecretEnv: "PARTNER_SECRET", Scopes: []string{"openid"}, GroupsClaim: "roles", ViewerGroups: []string{"v"}}}}
	})
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	wantIn(t, "form", e.get(t, ui.NewRoleBindingPath, sc).body, `<option value="">Staff</option>`,
		`<option value="https://partner.example">partner</option>`, "<code>groups</code> (Staff), <code>roles</code> (partner)")
	r := e.post(t, ui.NewRoleBindingPath, url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"},
		"issuer": {"https://partner.example"}, "claim_value": {"team"}}, sc)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	wantIn(t, "binding", e.get(t, r.header.Get("Location"), sc).body, "team", "https://partner.example")
	wantNotIn(t, "form", e.get(t, ui.NewRoleBindingPath, sc).body, "Choose one, for a group")
}

// TestRoleBindingNoDefaultProvider: without ui.oidc nothing is chosen for the
// person who fills the form in, so that one user can still be bound.
func TestRoleBindingNoDefaultProvider(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		rolesOn(c)
		c.UI.OIDCProviders, c.UI.OIDC = []config.OIDCProvider{{Name: "staff", OIDC: *c.UI.OIDC}}, nil
		c.UI.LDAP = corpDirectory(t)
	})
	e.provider = "staff"
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	wantIn(t, "form", e.get(t, ui.NewRoleBindingPath, sc).body, `<option value="">Choose one, for a group</option>`,
		`<option value="`+e.idp.URL+`">Identity provider (single sign-on)</option>`, `<option value="ldap:corp">`)
	form := url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"}, "issuer": {""}, "user_id": {"1"}}
	if r := e.post(t, ui.NewRoleBindingPath, form, sc); r.code != http.StatusSeeOther {
		t.Errorf("create on a user = %d\n%s", r.code, r.body)
	}
	form = url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"}, "issuer": {""}, "claim_value": {"team"}}
	r := e.post(t, ui.NewRoleBindingPath, form, sc)
	wantIn(t, "a group of nobody's", r.body, `id="issuer-error"`)
}

// TestProviderChooserPage: the choice of an identity provider in the UI's own
// layout.
func TestProviderChooserPage(t *testing.T) {
	rec := httptest.NewRecorder()
	ui.PageWriter(&config.Config{})(rec, http.StatusOK, session.Page{Title: "Sign in", Message: "Choose.",
		Choices: []session.Link{{Href: "/ui/auth/login?provider=a&return=%2Fui%2F", Text: "Sign in with A <b>"}}})
	wantIn(t, "chooser", rec.Body.String(), `<a class="button" href="/ui/auth/login?provider=a&amp;return=%2Fui%2F">Sign in with A &lt;b&gt;</a>`)
}

// TestRoleBindingDirectory: where there are an identity provider and a
// directory the form asks whose group it is, and the pages say which users
// are the directory's.
func TestRoleBindingDirectory(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { rolesOn(c); c.UI.LDAP = corpDirectory(t) })
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	wantIn(t, "form", e.get(t, ui.NewRoleBindingPath, sc).body, `<option value="ldap:corp">Directory (ldap:corp)</option>`, "DN of a group")
	form := url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"}, "issuer": {"ldap:corp"}, "claim_value": {"team"}}
	r := e.post(t, ui.NewRoleBindingPath, form, sc)
	if r.code != http.StatusBadRequest {
		t.Errorf("a name for a DN = %d", r.code)
	}
	wantIn(t, "a name for a DN", r.body, `id="claim_value-error"`, `<option value="ldap:corp" selected>`)
	form.Set("claim_value", "CN=Team,DC=example")
	if r = e.post(t, ui.NewRoleBindingPath, form, sc); r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	wantIn(t, "binding", e.get(t, r.header.Get("Location"), sc).body, "cn=team,dc=example", "ldap:corp")
	u, err := e.store.UpsertSSOUser(t.Context(), meta.User{Issuer: "ldap:corp", Subject: "uuid-1", Role: meta.UserRoleViewer, DisplayName: "Ada L"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	form = url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"}, "issuer": {""}, "user_id": {id(u.ID)}}
	if r = e.post(t, ui.NewRoleBindingPath, form, sc); r.code != http.StatusSeeOther {
		t.Errorf("create on a user = %d\n%s", r.code, r.body)
	}
	wantIn(t, "users", e.get(t, "/ui/users", sc).body, `<span class="badge muted">LDAP</span>`, `<span class="badge muted">SSO</span>`)
	wantIn(t, "disable page", e.get(t, "/ui/users/"+id(u.ID)+"/disable", sc).body, "Directory user with subject")
}

// TestRoleBindingProxyForm: beside an identity provider the form offers the
// reverse proxy's groups, and the users page says who is the proxy's.
func TestRoleBindingProxyForm(t *testing.T) {
	t.Setenv("STOWHOUSE_TEST_PROXY_SECRET", "6f1c0a9be27d43588a0e5bd1f2c37496")
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		rolesOn(c)
		//nolint:gosec // No credentials.
		c.UI.ProxySignIn = &config.ProxySignIn{Name: "front", DisplayName: "Acme login", AllowedPeers: []string{"192.0.2.1/32"}, SecretEnv: "STOWHOUSE_TEST_PROXY_SECRET",
			SecretHeader: "X-Stowhouse-Proxy-Secret", UserHeader: "X-Remote-User", GroupsHeader: "X-Remote-Groups", GroupsSeparator: ",", AdminGroups: []string{"admins"}}
	})
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	wantIn(t, "form", e.get(t, ui.NewRoleBindingPath, sc).body, `<option value="proxy:front">Acme login</option>`, "<code>X-Remote-Groups</code> (Acme login)")
	form := url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"}, "issuer": {"proxy:front"}, "claim_value": {"team"}}
	r := e.post(t, ui.NewRoleBindingPath, form, sc)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	wantIn(t, "binding", e.get(t, r.header.Get("Location"), sc).body, "team", "proxy:front")
	u, err := e.store.UpsertSSOUser(t.Context(), meta.User{Issuer: "proxy:front", Subject: "ada", Role: meta.UserRoleViewer}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, "users", e.get(t, "/ui/users", sc).body, `<span class="badge muted">Proxy</span>`)
	wantIn(t, "disable page", e.get(t, "/ui/users/"+id(u.ID)+"/disable", sc).body, "Reverse proxy user with subject")
}

// TestRoleBindingSAMLForm: beside an identity provider the form offers a
// SAML provider's groups, and the users page says who is the provider's.
func TestRoleBindingSAMLForm(t *testing.T) {
	md := filepath.Join(t.TempDir(), "idp.xml")
	if err := os.WriteFile(md, samltest.NewIDP("https://idp.example.com/saml", "https://idp.example.com/sso").Metadata(), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		rolesOn(c)
		c.UI.SAMLProviders = []config.SAMLProvider{{Name: "corp", DisplayName: "Corp SAML", IDPEntityID: "https://idp.example.com/saml",
			IDPMetadataFile: md, GroupsAttribute: "memberOf", AdminGroups: []string{"admins"}, ClockSkew: config.Duration(time.Minute)}}
	})
	sc, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, sc, csrf)
	wantIn(t, "form", e.get(t, ui.NewRoleBindingPath, sc).body, `<option value="saml:corp">Corp SAML</option>`, "<code>memberOf</code> (Corp SAML)")
	form := url.Values{"csrf": {csrf}, "repository": {"npm2"}, "role": {"reader"}, "issuer": {"saml:corp"}, "claim_value": {"team"}}
	r := e.post(t, ui.NewRoleBindingPath, form, sc)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	wantIn(t, "binding", e.get(t, r.header.Get("Location"), sc).body, "team", "saml:corp")
	u, err := e.store.UpsertSSOUser(t.Context(), meta.User{Issuer: "saml:corp", Subject: "ada@example.com", Role: meta.UserRoleViewer}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, "users", e.get(t, "/ui/users", sc).body, `<span class="badge muted">SAML</span>`)
	wantIn(t, "disable page", e.get(t, "/ui/users/"+id(u.ID)+"/disable", sc).body, "Single sign-on user with subject")
}
