package admin

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// newUserEnv is newTokenEnv with the store's users.
func newUserEnv(t *testing.T) *tokenEnv {
	t.Helper()
	e := newTokenEnv(t)
	cfg, err := config.Parse(strings.NewReader(tokenBase))
	if err != nil {
		t.Fatal(err)
	}
	e.svc, err = New(Options{Config: cfg, Tokens: e.store, TokenAuthority: e.auth, Audit: e.audit, Users: e.store.Store,
		Now: func() time.Time { return tokenNow }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// addUser stores a local user of role and returns its ID.
func (e *tokenEnv) addUser(t *testing.T, name, role string) int64 {
	t.Helper()
	u, err := e.store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: name, //nolint:gosec // a test fixture, not a credential.
		PasswordHash: "$argon2id$not-interpreted", Role: role, CreatedAt: tokenNow.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// TestPersonalTokenScopeCap: a personal token records its owner, and its
// scopes are capped by the owner's role in the user row: a viewer gets
// read and viewer only, each refused scope located; an admin anything an
// admin token may carry; a disabled or missing owner nothing.
func TestPersonalTokenScopeCap(t *testing.T) {
	e := newUserEnv(t)
	ctx := t.Context()
	admin, viewer := e.addUser(t, "ada", meta.UserRoleAdmin), e.addUser(t, "vic", meta.UserRoleViewer)

	ct, err := e.svc.CreateToken(ctx, "local:ada", TokenSpec{Name: "ada-ci", Repositories: []string{"*"},
		Scopes: []string{"read", "write", "delete", "admin"}, OwnerUserID: admin})
	if err != nil || ct.Token.OwnerUserID != admin || ct.Token.CreatedBy != "local:ada" {
		t.Fatalf("admin's personal token = %+v, %v", ct.Token, err)
	}
	if got, err := e.store.GetRobotToken(ctx, "ada-ci"); err != nil || got.OwnerUserID != admin {
		t.Errorf("stored owner = %d, %v", got.OwnerUserID, err)
	}
	if last := e.audit.events[len(e.audit.events)-1]; !strings.Contains(last.Reason, "owner_user_id=1") {
		t.Errorf("create of a personal token audited as %q", last.Reason)
	}

	if _, err := e.svc.CreateToken(ctx, "local:vic", TokenSpec{Name: "vic-read", Repositories: []string{"*"},
		Scopes: []string{"read", "viewer"}, OwnerUserID: viewer}); err != nil {
		t.Errorf("viewer's read token: %v", err)
	}
	_, err = e.svc.CreateToken(ctx, "local:vic", TokenSpec{Name: "vic-write", Repositories: []string{"*"},
		Scopes: []string{"read", "write", "delete", "admin", "replicate"}, OwnerUserID: viewer})
	var paths []string
	for _, x := range unwrapAll(err) {
		if fe, ok := errors.AsType[*config.FieldError](x); ok {
			paths = append(paths, fe.Path)
		}
	}
	if !errors.Is(err, config.ErrInvalid) || !slices.Equal(paths, []string{"scopes[1]", "scopes[2]", "scopes[3]", "scopes[4]"}) {
		t.Errorf("viewer minting write: %v (fields %v)", err, paths)
	}
	if _, err := e.store.GetRobotToken(ctx, "vic-write"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the refused token was stored: %v", err)
	}

	if _, err := e.store.DisableUser(ctx, admin, tokenNow); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateToken(ctx, "local:ada", TokenSpec{Name: "late", Repositories: []string{"*"}, Scopes: []string{"read"}, OwnerUserID: admin}); !errors.Is(err, ErrOwnerDisabled) {
		t.Errorf("disabled owner: %v", err)
	}
	if _, err := e.svc.CreateToken(ctx, "x", TokenSpec{Name: "ghost", Repositories: []string{"*"}, Scopes: []string{"read"}, OwnerUserID: 99}); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("missing owner: %v", err)
	}
	// A service token needs no user store and no owner.
	if ct, err := newTokenEnv(t).svc.CreateToken(ctx, "ops", TokenSpec{Name: "svc", Repositories: []string{"*"}, Scopes: []string{"read"}}); err != nil || ct.Token.OwnerUserID != 0 {
		t.Errorf("service token = %+v, %v", ct.Token, err)
	}
}

// TestRoleNoneMintsNothing: a user with role none may mint no personal
// token, not even to read and whatever their bindings, until minting knows
// of bindings (ADR 0063 section 5); nor may a token in use carry a scope
// for one.
func TestRoleNoneMintsNothing(t *testing.T) {
	e := newUserEnv(t)
	ctx := t.Context()
	id := e.addUser(t, "nobody", meta.UserRoleNone)
	if _, err := e.store.CreateRoleBinding(ctx, meta.RoleBinding{Subject: meta.UserSubject(id), Source: meta.RepositoryInFile,
		Repository: "npm", Role: meta.RepositoryMaintainer, CreatedAt: tokenNow, CreatedBy: "ada"}); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete, config.ScopeAdmin, config.ScopeViewer, config.ScopeReplicate} {
		if _, err := e.svc.CreateToken(ctx, "local:nobody", TokenSpec{Name: "t-" + scope, Repositories: []string{"*"}, Scopes: []string{scope}, OwnerUserID: id}); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("minting %s: %v, want it refused", scope, err)
		}
		if auth.PersonalTokenScope(meta.UserRoleNone, scope) {
			t.Errorf("a token of a user with role none may carry %s", scope)
		}
	}
	if ts, _, err := e.store.ListRobotTokens(ctx); err != nil || len(ts) != 0 {
		t.Errorf("tokens = %+v, %v; want none", ts, err)
	}
}

// unwrapAll flattens a joined error.
func unwrapAll(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // Walking the join itself.
		var out []error
		for _, x := range j.Unwrap() {
			out = append(out, unwrapAll(x)...)
		}
		return out
	}
	if err == nil {
		return nil
	}
	return []error{err}
}

// TestDisableUser: a disable ends the user's sessions and revokes only
// the tokens it owns, unless the admin keeps them; each write is audited
// and the authenticator told; a second disable audits no disable again.
func TestDisableUser(t *testing.T) {
	e := newUserEnv(t)
	ctx := t.Context()
	ada, bob := e.addUser(t, "ada", meta.UserRoleAdmin), e.addUser(t, "bob", meta.UserRoleAdmin)
	for _, s := range []struct {
		name  string
		owner int64
	}{{"ada-1", ada}, {"ada-2", ada}, {"bob-1", bob}, {"service", 0}} {
		if _, err := e.svc.CreateToken(ctx, "ops", TokenSpec{Name: s.name, Repositories: []string{"*"}, Scopes: []string{"read"}, OwnerUserID: s.owner}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.CreateSession(ctx, meta.Session{IDHash: strings.Repeat("a", 64), Subject: "local:ada", Role: "admin",
		CSRFToken: "c", CreatedAt: tokenNow, LastSeen: tokenNow, ExpiresAt: tokenNow.Add(time.Hour), UserID: ada}); err != nil {
		t.Fatal(err)
	}
	e.audit.events, e.audit.actors, e.auth.forgotten = nil, nil, nil

	d, err := e.svc.DisableUser(ctx, "local:root", ada, true)
	if err != nil {
		t.Fatal(err)
	}
	var revoked []string
	for _, tk := range d.Revoked {
		revoked = append(revoked, tk.Name)
	}
	if !d.User.Disabled() || !slices.Equal(revoked, []string{"ada-1", "ada-2"}) || len(e.auth.forgotten) != 2 {
		t.Errorf("disable = %+v, revoked %v, forgotten %v", d.User, revoked, e.auth.forgotten)
	}
	if _, err := e.store.GetSession(ctx, strings.Repeat("a", 64)); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the disabled user's session survived: %v", err)
	}
	for _, name := range []string{"bob-1", "service"} {
		if tk, err := e.store.GetRobotToken(ctx, name); err != nil || !tk.RevokedAt.IsZero() {
			t.Errorf("%s revoked by ada's disable: %+v, %v", name, tk, err)
		}
	}
	var got []string
	for i, ev := range e.audit.events {
		got = append(got, ev.Action+"/"+e.audit.actors[i]+"/"+ev.Coordinates.Name)
	}
	if want := "user_disable/local:root/1 token_revoke/local:root/ada-1 token_revoke/local:root/ada-2"; strings.Join(got, " ") != want {
		t.Errorf("audited %v, want %s", got, want)
	}

	// Again: no second disable event, nothing left to revoke.
	e.audit.events, e.audit.actors = nil, nil
	if d, err := e.svc.DisableUser(ctx, "local:root", ada, true); err != nil || len(d.Revoked) != 0 || len(e.audit.events) != 0 {
		t.Errorf("second disable = %+v, %v, audited %v", d, err, e.audit.events)
	}

	// Keeping the tokens: bob is disabled, his token works on.
	d, err = e.svc.DisableUser(ctx, "local:root", bob, false)
	if err != nil || !d.User.Disabled() || d.Revoked == nil || len(d.Revoked) != 0 {
		t.Errorf("disable keeping tokens = %+v, %v", d, err)
	}
	if tk, err := e.store.GetRobotToken(ctx, "bob-1"); err != nil || !tk.RevokedAt.IsZero() {
		t.Errorf("bob-1 revoked though kept: %+v, %v", tk, err)
	}
	if last := e.audit.events[len(e.audit.events)-1]; last.Action != meta.ActionUserDisable || !strings.Contains(last.Reason, "revoke_tokens=false") {
		t.Errorf("keep-tokens disable audited as %+v", last)
	}

	// Enabling ada: audited once, her revoked tokens stay revoked.
	e.audit.events, e.audit.actors = nil, nil
	for range 2 {
		if u, err := e.svc.EnableUser(ctx, "local:root", ada); err != nil || u.ID != ada || u.Disabled() {
			t.Errorf("enable = %+v, %v", u, err)
		}
	}
	if len(e.audit.events) != 1 || e.audit.events[0].Action != meta.ActionUserEnable || e.audit.events[0].Coordinates.Name != "1" ||
		e.audit.actors[0] != "local:root" {
		t.Errorf("two enables audited as %+v by %v", e.audit.events, e.audit.actors)
	}
	if tk, err := e.store.GetRobotToken(ctx, "ada-1"); err != nil || tk.RevokedAt.IsZero() {
		t.Errorf("the enable brought back ada-1: %+v, %v", tk, err)
	}
	if _, err := e.svc.EnableUser(ctx, "local:root", 99); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("enable of an unknown user: %v", err)
	}
	if _, err := e.svc.EnableUser(ctx, "", ada); err == nil {
		t.Error("an enable without an actor")
	}
	if _, err := newTokenEnv(t).svc.EnableUser(ctx, "x", 1); !errors.Is(err, errNoUsers) {
		t.Errorf("enable with no user store: %v", err)
	}

	if _, err := e.svc.DisableUser(ctx, "local:root", 99, true); !errors.Is(err, ErrUserNotFound) || !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if _, err := e.svc.DisableUser(ctx, "", ada, true); err == nil {
		t.Error("a disable without an actor")
	}
	if _, err := newTokenEnv(t).svc.DisableUser(ctx, "x", 1, true); !errors.Is(err, errNoUsers) {
		t.Errorf("no user store: %v", err)
	}
}

func TestListAndGetUsers(t *testing.T) {
	e := newUserEnv(t)
	ctx := t.Context()
	for _, n := range []string{"a", "b", "c"} {
		e.addUser(t, n, meta.UserRoleViewer)
	}
	us, err := e.svc.ListUsers(ctx, 1, 10, false)
	if err != nil || len(us) != 2 || us[0].Username != "b" {
		t.Errorf("list after 1 = %+v, %v", us, err)
	}
	if u, err := e.svc.GetUser(ctx, 3); err != nil || u.Username != "c" {
		t.Errorf("get 3 = %+v, %v", u, err)
	}
	if _, err := e.svc.GetUser(ctx, 4); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("get 4: %v", err)
	}
}
