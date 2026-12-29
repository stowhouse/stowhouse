package admin

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const bindingConfig = tokenBase + `
  repository_roles: {enabled: true}
server: {base_url: "https://stowhouse.example"}
runtime_repositories: {enabled: false}
ui:
  enabled: true
  oidc: {issuer: "https://idp.example", client_id: stowhouse, admin_groups: [admins]}
`

// newBindingEnv is newUserEnv with bindingConfig. The repositories are the file's: npm alone.
func newBindingEnv(t *testing.T) *tokenEnv {
	t.Helper()
	e := newTokenEnv(t)
	e.edit(t, nil)
	return e
}

// edit restarts the service with bindingConfig edited by edit.
func (e *tokenEnv) edit(t *testing.T, edit func(*config.Config)) {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(bindingConfig))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(cfg)
	}
	e.svc, err = New(Options{Config: cfg, Tokens: e.store, TokenAuthority: e.auth, Audit: e.audit, Users: e.store.Store, RoleBindings: e.store.Store,
		Now: func() time.Time { return tokenNow }})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRoleBindingWrites: each write is stored, applied to the tokens and
// audited once with admin, subject, repository and role; one that changes
// nothing or is refused is not audited.
func TestRoleBindingWrites(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	vic := e.addUser(t, "vic", meta.UserRoleNone)

	b, err := e.svc.CreateRoleBinding(ctx, "local:ada", RoleBindingSpec{Repository: "npm", ClaimValue: "team-a", Role: meta.RepositoryReader})
	if err != nil || b.Source != meta.RepositoryInFile || b.Subject != meta.ClaimSubject("https://idp.example", "team-a") ||
		b.Problem != "" || b.CreatedBy != "local:ada" || !b.CreatedAt.Equal(tokenNow) {
		t.Fatalf("create = %+v, %v", b, err)
	}
	u, err := e.svc.CreateRoleBinding(ctx, "local:ada", RoleBindingSpec{Repository: "npm", UserID: vic, Role: meta.RepositoryPublisher})
	if err != nil || u.User == nil || u.User.Username != "vic" {
		t.Fatalf("create on a user = %+v, %v", u, err)
	}
	if _, err := e.svc.CreateRoleBinding(ctx, "local:ada", RoleBindingSpec{Repository: "npm", UserID: vic, Role: meta.RepositoryReader}); !errors.Is(err, ErrRoleBindingConflict) || !errors.Is(err, ErrConflict) {
		t.Errorf("second binding: %v", err)
	}
	for range 2 {
		if b, err = e.svc.SetRoleBindingRole(ctx, "local:bob", b.ID, meta.RepositoryMaintainer); err != nil || b.Role != meta.RepositoryMaintainer {
			t.Fatalf("change = %+v, %v", b, err)
		}
	}
	if err := e.svc.DeleteRoleBinding(ctx, "local:bob", u.ID); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"get":    func() error { _, err := e.svc.GetRoleBinding(ctx, u.ID); return err }(),
		"change": func() error { _, err := e.svc.SetRoleBindingRole(ctx, "x", u.ID, meta.RepositoryReader); return err }(),
		"delete": e.svc.DeleteRoleBinding(ctx, "x", u.ID),
	} {
		if !errors.Is(err, ErrRoleBindingNotFound) || !errors.Is(err, ErrNotFound) {
			t.Errorf("%s of a deleted binding: %v", what, err)
		}
	}

	var got []string
	for i, ev := range e.audit.events {
		got = append(got, strings.Join([]string{ev.Action, e.audit.actors[i], ev.Coordinates.Ecosystem, ev.Coordinates.Name, ev.Reason}, "|"))
	}
	want := []string{
		`role_binding_create|local:ada|rolebinding|npm|binding=1 role=reader claim_value="team-a" issuer=https://idp.example`,
		`role_binding_create|local:ada|rolebinding|npm|binding=2 role=publisher user_id=1`,
		`role_binding_update|local:bob|rolebinding|npm|binding=1 role=maintainer was=reader claim_value="team-a" issuer=https://idp.example`,
		`role_binding_delete|local:bob|rolebinding|npm|binding=2 role=publisher user_id=1`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("audit:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if e.auth.applied != 4 {
		t.Errorf("tokens applied %d times, want once per write", e.auth.applied)
	}
}

// TestRoleBindingRefused: a bad request names each field at fault and
// stores nothing.
func TestRoleBindingRefused(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	vic := e.addUser(t, "vic", meta.UserRoleNone)
	for name, c := range map[string]struct {
		spec RoleBindingSpec
		want []string
	}{
		"nothing":            {RoleBindingSpec{}, []string{"repository", "role", "claim_value"}},
		"unknown repository": {RoleBindingSpec{Repository: "nope", UserID: vic, Role: "reader"}, []string{"repository"}},
		"repository bytes":   {RoleBindingSpec{Repository: "n\xff", UserID: vic, Role: "reader"}, []string{"repository"}},
		"repository length":  {RoleBindingSpec{Repository: strings.Repeat("n", 1000), UserID: vic, Role: "reader"}, []string{"repository"}},
		"unknown role":       {RoleBindingSpec{Repository: "npm", UserID: vic, Role: "admin"}, []string{"role"}},
		"unknown user":       {RoleBindingSpec{Repository: "npm", UserID: 99, Role: "reader"}, []string{"user_id"}},
		"negative user":      {RoleBindingSpec{Repository: "npm", UserID: -1, Role: "reader"}, []string{"user_id"}},
		"both subjects":      {RoleBindingSpec{Repository: "npm", UserID: vic, ClaimValue: "a", Role: "reader"}, []string{"claim_value"}},
		"blank value":        {RoleBindingSpec{Repository: "npm", ClaimValue: "  ", Role: "reader"}, []string{"claim_value"}},
		"padded value":       {RoleBindingSpec{Repository: "npm", ClaimValue: "team ", Role: "reader"}, []string{"claim_value"}},
		"NUL in value":       {RoleBindingSpec{Repository: "npm", ClaimValue: "te\x00am", Role: "reader"}, []string{"claim_value"}},
		"value bytes":        {RoleBindingSpec{Repository: "npm", ClaimValue: "te\xffam", Role: "reader"}, []string{"claim_value"}},
		"long value":         {RoleBindingSpec{Repository: "npm", ClaimValue: strings.Repeat("a", meta.MaxBindingClaimValue+1), Role: "reader"}, []string{"claim_value"}},
	} {
		_, err := e.svc.CreateRoleBinding(ctx, "ada", c.spec)
		var paths []string
		for _, x := range unwrapAll(err) {
			if fe, ok := errors.AsType[*config.FieldError](x); ok {
				paths = append(paths, fe.Path)
			}
		}
		if !errors.Is(err, config.ErrInvalid) || !slices.Equal(paths, c.want) {
			t.Errorf("%s: %v (fields %v), want fields %v", name, err, paths, c.want)
		}
	}
	if bs, err := e.svc.ListRoleBindings(ctx, RoleBindingQuery{}, 0, 10); err != nil || len(bs) != 0 {
		t.Errorf("stored %+v, %v", bs, err)
	}
	if _, err := e.svc.ListRoleBindings(ctx, RoleBindingQuery{UserID: vic, ClaimValue: "a"}, 0, 10); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("filter by user and claim value: %v", err)
	}
	if len(e.audit.events) != 0 {
		t.Errorf("audited %+v", e.audit.events)
	}

	e.edit(t, func(c *config.Config) { c.UI.OIDC = nil })
	var fe *config.FieldError
	if _, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "a", Role: "reader"}); !errors.As(err, &fe) ||
		fe.Path != "claim_value" || !strings.Contains(fe.Msg, "ui.oidc") {
		t.Errorf("claim value without ui.oidc: %v", err)
	}
}

// TestRoleBindingProblems: a binding that grants nothing says why, the
// role of one whose repository is gone cannot change, and with the key
// off only a delete works.
func TestRoleBindingProblems(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	vic := e.addUser(t, "vic", meta.UserRoleNone)
	user, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", UserID: vic, Role: "reader"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "team", Role: "reader"})
	if err != nil {
		t.Fatal(err)
	}
	problem := func(what string, id int64, want string) {
		t.Helper()
		b, err := e.svc.GetRoleBinding(ctx, id)
		if err != nil || (b.Problem == "") != (want == "") || !strings.Contains(b.Problem, want) {
			t.Errorf("%s: problem = %q, %v; want %q", what, b.Problem, err, want)
		}
	}
	// Such a binding still grants, to those who have it: a note, no problem.
	note := func(what string, id int64, want string) {
		t.Helper()
		b, err := e.svc.GetRoleBinding(ctx, id)
		if err != nil || b.Problem != "" || (b.Note == "") != (want == "") || !strings.Contains(b.Note, want) {
			t.Errorf("%s: problem %q, note %q, %v; want note %q", what, b.Problem, b.Note, err, want)
		}
	}
	note("in effect", claim.ID, "")
	e.edit(t, func(c *config.Config) { c.UI.OIDC.Issuer = "https://other.example" })
	note("another issuer", claim.ID, "https://idp.example")
	note("another issuer, on a user", user.ID, "")
	e.edit(t, func(c *config.Config) { c.UI.OIDC = nil })
	note("no SSO", claim.ID, "ui.oidc")

	e.edit(t, func(c *config.Config) { c.Repositories[0].Name = "npm-new" })
	problem("not in the file", claim.ID, "no longer declares")
	if _, err := e.svc.SetRoleBindingRole(ctx, "ada", claim.ID, "maintainer"); !errors.Is(err, ErrRoleBindingRepository) || !errors.Is(err, ErrConflict) {
		t.Errorf("change without the repository: %v", err)
	}

	e.edit(t, nil)
	if _, err := e.store.DisableUser(ctx, vic, tokenNow); err != nil {
		t.Fatal(err)
	}
	note("disabled user", user.ID, "disabled")

	e.edit(t, func(c *config.Config) { c.Auth.RepositoryRoles.Enabled = false })
	problem("key off", claim.ID, "auth.repository_roles.enabled")
	_, cerr := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "b", Role: "reader"})
	_, serr := e.svc.SetRoleBindingRole(ctx, "ada", claim.ID, "maintainer")
	for what, err := range map[string]error{"create": cerr, "change": serr} {
		if !errors.Is(err, ErrRepositoryRolesDisabled) || !errors.Is(err, ErrDisabled) || !strings.Contains(err.Error(), "auth.repository_roles.enabled") {
			t.Errorf("%s with the key off: %v", what, err)
		}
	}
	if err := e.svc.DeleteRoleBinding(ctx, "ada", claim.ID); err != nil {
		t.Errorf("delete with the key off: %v", err)
	}
	if bs, err := e.svc.ListRoleBindings(ctx, RoleBindingQuery{Repository: "npm"}, 0, 10); err != nil || len(bs) != 1 || bs[0].ID != user.ID {
		t.Errorf("list = %+v, %v", bs, err)
	}
}

// TestRoleBindingUsers: the users of a page are found among many others.
func TestRoleBindingUsers(t *testing.T) {
	e := newBindingEnv(t)
	for i := range 40 {
		id := e.addUser(t, "u"+strings.Repeat("x", i), meta.UserRoleNone)
		if i%7 != 3 {
			continue
		}
		if _, err := e.svc.CreateRoleBinding(t.Context(), "ada", RoleBindingSpec{Repository: "npm", UserID: id, Role: "reader"}); err != nil {
			t.Fatal(err)
		}
	}
	bs, err := e.svc.ListRoleBindings(t.Context(), RoleBindingQuery{}, 0, 100)
	if err != nil || len(bs) != 6 {
		t.Fatalf("list = %d bindings, %v", len(bs), err)
	}
	for _, b := range bs {
		if b.User == nil || b.User.ID != b.Subject.UserID {
			t.Errorf("binding %d on user %d shows %+v", b.ID, b.Subject.UserID, b.User)
		}
	}
}

// TestRoleBindingProviders: a value is one provider's, and which has to be
// said where ui.oidc is not there to be meant.
func TestRoleBindingProviders(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	const partner, third = "https://partner.example", "https://third.example"
	add := func(issuers ...string) func(c *config.Config) {
		return func(c *config.Config) {
			for _, iss := range issuers {
				c.UI.OIDCProviders = append(c.UI.OIDCProviders, config.OIDCProvider{Name: "p", OIDC: config.OIDC{Issuer: iss}})
			}
		}
	}
	create := func(value, issuer string) (RoleBinding, error) {
		return e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: value, Issuer: issuer, Role: meta.RepositoryReader})
	}
	refused := func(what, issuer string) {
		t.Helper()
		var fe *config.FieldError
		if _, err := create("team", issuer); !errors.As(err, &fe) || fe.Path != "issuer" {
			t.Errorf("%s: %v, want a problem at issuer", what, err)
		}
	}
	refused("not configured", partner)
	e.edit(t, add(partner))
	b, err := create("team", partner)
	if err != nil || b.Subject != meta.ClaimSubject(partner, "team") || b.Note != "" {
		t.Fatalf("create = %+v, %v", b, err)
	}
	if o, err := create("team", ""); err != nil || o.Subject != meta.ClaimSubject("https://idp.example", "team") {
		t.Errorf("without an issuer = %+v, %v; want ui.oidc's", o, err)
	}
	refused("unknown", third)
	e.edit(t, func(c *config.Config) { c.UI.OIDC = nil; add(partner)(c) })
	if o, err := create("only", ""); err != nil || o.Subject.Issuer != partner {
		t.Errorf("without an issuer, one provider = %+v, %v", o, err)
	}
	e.edit(t, func(c *config.Config) { c.UI.OIDC = nil; add(partner, third)(c) })
	refused("no issuer among several", "")
	e.edit(t, add(third))
	if b, err = e.svc.GetRoleBinding(ctx, b.ID); err != nil || !strings.Contains(b.Note, partner) || !strings.Contains(b.Note, "ui.oidc_providers") {
		t.Errorf("a provider that is gone: note %q, %v", b.Note, err)
	}
}

// TestRoleBindingProxy: a group can be the reverse proxy's, and its admins
// count for the rule that the last admin stays, while it is configured.
func TestRoleBindingProxy(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	e.edit(t, func(c *config.Config) { c.UI.ProxySignIn = &config.ProxySignIn{Name: "front"} })
	b, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "team", Issuer: "proxy:front", Role: meta.RepositoryReader})
	if err != nil || b.Subject != meta.ClaimSubject("proxy:front", "team") || b.Note != "" {
		t.Fatalf("create = %+v, %v", b, err)
	}
	person := meta.User{Issuer: "proxy:front", Subject: "ada", Role: meta.UserRoleAdmin}
	guard := func() meta.AdminGuard { e.svc.cfg.UI.Enabled = true; return e.svc.adminGuard() }
	if !guard().Counts(person) {
		t.Error("the proxy's admin does not count")
	}
	e.edit(t, nil)
	if guard().Counts(person) {
		t.Error("an admin who cannot sign in counts")
	}
	if b, err = e.svc.GetRoleBinding(ctx, b.ID); err != nil || !strings.Contains(b.Note, "ui.proxy_sign_in") {
		t.Errorf("without the proxy: note %q, %v", b.Note, err)
	}
}

// TestRoleBindingSAML: a group can be a SAML provider's, which is the one
// meant when it is the only provider, and its admins count for the rule that
// the last admin stays, while it is configured.
func TestRoleBindingSAML(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	corp := func(c *config.Config) {
		c.UI.SAMLProviders = []config.SAMLProvider{{Name: "corp", GroupsAttribute: "groups"}}
	}
	e.edit(t, corp)
	b, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "team", Issuer: "saml:corp", Role: meta.RepositoryReader})
	if err != nil || b.Subject != meta.ClaimSubject("saml:corp", "team") || b.Note != "" {
		t.Fatalf("create = %+v, %v", b, err)
	}
	if _, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "team", Issuer: "saml:other", Role: meta.RepositoryReader}); err == nil {
		t.Error("a group of a provider that is not configured was bound")
	}
	e.edit(t, func(c *config.Config) { c.UI.OIDC = nil; corp(c) })
	if b2, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: "ops", Role: meta.RepositoryReader}); err != nil || b2.Subject.Issuer != "saml:corp" {
		t.Errorf("without an issuer, with one provider = %+v, %v", b2, err)
	}
	person := meta.User{Issuer: "saml:corp", Subject: "ada", Role: meta.UserRoleAdmin}
	guard := func() meta.AdminGuard { e.svc.cfg.UI.Enabled = true; return e.svc.adminGuard() }
	if !guard().Counts(person) {
		t.Error("the provider's admin does not count")
	}
	e.edit(t, nil)
	if guard().Counts(person) {
		t.Error("an admin who cannot sign in counts")
	}
	if b, err = e.svc.GetRoleBinding(ctx, b.ID); err != nil || !strings.Contains(b.Note, "ui.saml_providers") {
		t.Errorf("without the provider: note %q, %v", b.Note, err)
	}
}

// TestRoleBindingDirectory: with ui.ldap a claim value can be the DN of a
// group in the directory, which is stored as sign-ins have it.
func TestRoleBindingDirectory(t *testing.T) {
	e := newBindingEnv(t)
	ctx := t.Context()
	both := func(c *config.Config) { c.UI.LDAP = &config.LDAP{Name: "corp"} }
	alone := func(c *config.Config) { both(c); c.UI.OIDC = nil }
	const dn = "CN=Team, OU=Groups,DC=example"
	want := meta.ClaimSubject("ldap:corp", "cn=team,ou=groups,dc=example")
	refused := func(what string, spec RoleBindingSpec, path string) {
		t.Helper()
		spec.Repository, spec.Role = "npm", meta.RepositoryReader
		var fe *config.FieldError
		if _, err := e.svc.CreateRoleBinding(ctx, "ada", spec); !errors.As(err, &fe) || fe.Path != path {
			t.Errorf("%s: %v, want a problem at %s", what, err, path)
		}
	}

	refused("no directory", RoleBindingSpec{ClaimValue: dn, Issuer: "ldap:corp"}, "issuer")
	e.edit(t, both)
	refused("another directory", RoleBindingSpec{ClaimValue: dn, Issuer: "ldap:other"}, "issuer")
	refused("not a DN", RoleBindingSpec{ClaimValue: "team", Issuer: "ldap:corp"}, "claim_value")
	refused("with a user", RoleBindingSpec{UserID: e.addUser(t, "vic", meta.UserRoleNone), Issuer: "ldap:corp"}, "issuer")
	b, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: dn, Issuer: "ldap:corp", Role: meta.RepositoryReader})
	if err != nil || b.Subject != want || b.Note != "" {
		t.Fatalf("create = %+v, %v; want subject %+v", b, err, want)
	}
	// Without an issuer it is the identity provider's, as before.
	o, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: dn, Role: meta.RepositoryReader})
	if err != nil || o.Subject != meta.ClaimSubject("https://idp.example", dn) {
		t.Errorf("create without an issuer = %+v, %v", o, err)
	}
	// Or the directory's, if there is only that.
	e.edit(t, alone)
	if _, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "npm", ClaimValue: dn, Role: meta.RepositoryReader}); !errors.Is(err, ErrRoleBindingConflict) {
		t.Errorf("the same group again: %v", err)
	}
	e.edit(t, nil)
	if b, err = e.svc.GetRoleBinding(ctx, b.ID); err != nil || !strings.Contains(b.Note, "ui.ldap") {
		t.Errorf("without the directory: note %q, %v", b.Note, err)
	}
}
