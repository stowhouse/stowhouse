package auth

import (
	"crypto/sha256"
	"net/http"
	"os"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// The tests in this file are those of ADR 0139 for package clients and
// personal tokens: a custom role, a role on a pattern of repository names,
// a role limited to paths and a role held through a group of users all
// reach the checks here through NewOwnerAccess and nothing else.

func wholeGrant(repos []string, actions ...string) meta.Grant {
	return meta.Grant{Repositories: repos, Actions: meta.NewRoleActions(actions...)}
}

// allowed reports what a signed-in person with rights o may do on repo at
// path, by the check every format's handler makes.
func allowed(t *testing.T, a *Authenticator, o OwnerRights, repo, path string) string {
	t.Helper()
	r := bearerRequest(t, http.MethodGet, "")
	r.Header.Del("Authorization")
	r = r.WithContext(WithUser(t.Context(), "alice", o))
	got := ""
	for _, x := range []struct {
		action Action
		letter string
	}{{ActionRead, "r"}, {ActionWrite, "w"}, {ActionDelete, "d"}} {
		if a.AuthorizeRequest(r, repo, x.action, path) == nil {
			got += x.letter
		}
	}
	return got
}

// TestAccessBuiltInParity: a built-in role given as a grant of its actions
// allows exactly what the role itself does, action by action, and each
// role allows what it did before custom roles existed.
func TestAccessBuiltInParity(t *testing.T) {
	a, err := New(Options{Config: &config.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	before := map[meta.RepositoryRole]string{meta.RepositoryReader: "r", meta.RepositoryPublisher: "rw", meta.RepositoryMaintainer: "rwd"}
	for _, global := range []string{meta.UserRoleNone, meta.UserRoleViewer, meta.UserRoleAdmin, "owner"} {
		for _, role := range meta.BuiltInRoles() {
			ladder := NewOwnerRights(global, map[string]meta.RepositoryRole{"mine": role})
			viaAccess := NewOwnerAccess(global, meta.Access{Roles: map[string]meta.RepositoryRole{"mine": role}})
			viaGrant := NewOwnerAccess(global, meta.Access{Grants: []meta.Grant{{Repositories: []string{"mine"}, Actions: role.Actions()}}})
			for _, repo := range []string{"mine", "other"} {
				for _, path := range []string{"", "pkg", "@acme/x"} {
					want := allowed(t, a, ladder, repo, path)
					// Without a path only a read is asked for, as before.
					if repo == "mine" && global == meta.UserRoleNone && path != "" && want != before[role] {
						t.Errorf("%s on %s %q = %q, want %q as before ADR 0139", role, repo, path, want, before[role])
					}
					for how, o := range map[string]OwnerRights{"Access.Roles": viaAccess, "a grant of its actions": viaGrant} {
						if got := allowed(t, a, o, repo, path); got != want {
							t.Errorf("global %q, %s through %s, %s %q = %q, want %q", global, role, how, repo, path, got, want)
						}
					}
				}
			}
			for _, scope := range allScopes {
				for _, repo := range []string{"mine", "other", config.WildcardRepositories} {
					if got, want := viaGrant.Holds(repo, scope), ladder.Holds(repo, scope); got != want {
						t.Errorf("global %q, %s as a grant holds %s on %s = %t, want %t", global, role, scope, repo, got, want)
					}
				}
			}
		}
	}
}

// TestAccessGrants is the table of what grants allow a person without a
// global role: nothing without a grant, the actions of a custom role and
// no others, patterns of names, and paths with exclusions.
func TestAccessGrants(t *testing.T) {
	a, err := New(Options{Config: &config.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	scoped := func(repos, paths, exclude []string, actions ...string) meta.Grant {
		return meta.Grant{Repositories: repos, Paths: paths, ExcludePaths: exclude, Actions: meta.NewRoleActions(actions...)}
	}
	for _, tt := range []struct {
		name   string
		role   string
		grants []meta.Grant
		repo   string
		path   string
		want   string
	}{
		{"no grant denies", meta.UserRoleNone, nil, "npm-a", "pkg", ""},
		{"a grant with no action denies", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-a"})}, "npm-a", "pkg", ""},
		{"a grant on no repository denies", meta.UserRoleNone, []meta.Grant{wholeGrant(nil, "read", "write")}, "npm-a", "pkg", ""},
		{"an unknown global role denies", "owner", []meta.Grant{wholeGrant([]string{"*"}, "read", "write", "delete")}, "npm-a", "pkg", ""},
		{"read only", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-a"}, "read")}, "npm-a", "pkg", "r"},
		{"read and delete, no write", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-a"}, "read", "delete")}, "npm-a", "pkg", "rd"},
		{"annotate, promote and audit are no scope", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-a"}, "read", "annotate", "promote", "audit")}, "npm-a", "pkg", "r"},
		{"another repository", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-a"}, "read", "write", "annotate", "promote")}, "npm-b", "pkg", ""},
		{"a pattern of names", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-*"}, "read")}, "npm-b", "pkg", "r"},
		{"a pattern that does not match", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-*"}, "read")}, "pypi", "pkg", ""},
		{"a pattern does not match a prefix of it", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-*"}, "read")}, "npm", "pkg", ""},
		{"every repository", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"*"}, "read")}, "anything", "pkg", "r"},
		{"grants add up", meta.UserRoleNone, []meta.Grant{wholeGrant([]string{"npm-*"}, "read"), wholeGrant([]string{"npm-a"}, "read", "delete")}, "npm-a", "pkg", "rd"},
		{"inside the paths", meta.UserRoleNone, []meta.Grant{scoped([]string{"npm-a"}, []string{"@acme/*"}, nil, "read", "write", "annotate", "promote")}, "npm-a", "@acme/x", "rw"},
		{"outside the paths", meta.UserRoleNone, []meta.Grant{scoped([]string{"npm-a"}, []string{"@acme/*"}, nil, "read", "write", "annotate", "promote")}, "npm-a", "lodash", ""},
		{"excluded", meta.UserRoleNone, []meta.Grant{scoped([]string{"npm-a"}, []string{"@acme/*"}, []string{"@acme/secret"}, "read", "write", "annotate", "promote")}, "npm-a", "@acme/secret", ""},
		{"only an exclusion: the rest", meta.UserRoleNone, []meta.Grant{scoped([]string{"npm-a"}, nil, []string{"@acme/*"}, "read")}, "npm-a", "lodash", "r"},
		{"only an exclusion: the excluded", meta.UserRoleNone, []meta.Grant{scoped([]string{"npm-a"}, nil, []string{"@acme/*"}, "read")}, "npm-a", "@acme/x", ""},
		{"an exclusion in one grant does not take from another", meta.UserRoleNone,
			[]meta.Grant{scoped([]string{"npm-a"}, nil, []string{"@acme/*"}, "read", "delete"), wholeGrant([]string{"npm-*"}, "read")}, "npm-a", "@acme/x", "r"},
		{"paths on a pattern of names", meta.UserRoleNone, []meta.Grant{scoped([]string{"*"}, []string{"team/**"}, nil, "read")}, "raw", "team/a/b", "r"},
		{"paths on a pattern of names, outside", meta.UserRoleNone, []meta.Grant{scoped([]string{"*"}, []string{"team/**"}, nil, "read")}, "raw", "other/a", ""},
		{"a write limited to paths gives no write without a path", meta.UserRoleNone,
			[]meta.Grant{scoped([]string{"npm-a"}, []string{"@acme/*"}, nil, "read", "write", "annotate", "promote")}, "npm-a", "", "r"},
		{"a viewer keeps reading, and gains only the grant", meta.UserRoleViewer, []meta.Grant{wholeGrant([]string{"npm-a"}, "read", "delete")}, "npm-a", "pkg", "rd"},
		{"a viewer elsewhere", meta.UserRoleViewer, []meta.Grant{wholeGrant([]string{"npm-a"}, "read", "delete")}, "npm-b", "pkg", "r"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := NewOwnerAccess(tt.role, meta.Access{Grants: tt.grants})
			if got := allowed(t, a, o, tt.repo, tt.path); got != tt.want {
				t.Errorf("%s %q = %q, want %q", tt.repo, tt.path, got, tt.want)
			}
			for _, scope := range []string{config.ScopeAdmin, config.ScopeViewer, config.ScopeReplicate} {
				if tt.role == meta.UserRoleNone && o.Holds(tt.repo, scope) {
					t.Errorf("a grant gives %s", scope)
				}
			}
		})
	}
}

// accessStore is what the tests of tokens under ADR 0139 need of a store.
type accessStore interface {
	rolesStore
	meta.CustomRoles
	meta.UserGroups
}

func bindScoped(t *testing.T, s meta.RoleBindings, subject meta.RoleSubject, role meta.RepositoryRole, scope meta.RoleScope) int64 {
	t.Helper()
	b, err := s.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: subject, Source: meta.RepositoryPatterns, Role: role,
		Scope: &scope, CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return b.ID
}

func addRole(t *testing.T, s meta.CustomRoles, name string, actions ...string) {
	t.Helper()
	if _, err := s.CreateCustomRole(t.Context(), meta.CustomRole{Name: name, Actions: meta.NewRoleActions(actions...), CreatedAt: t0, CreatedBy: "ada"}); err != nil {
		t.Fatal(err)
	}
}

func addGroup(t *testing.T, s meta.UserGroups, name string, members ...int64) int64 {
	t.Helper()
	g, err := s.CreateUserGroup(t.Context(), meta.UserGroup{Name: name, CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if _, err := s.AddUserGroupMember(t.Context(), meta.GroupMember{GroupID: g.ID, UserID: m, AddedAt: t0, AddedBy: "ada"}); err != nil {
			t.Fatal(err)
		}
	}
	return g.ID
}

// tokenMay is what the token secret may do on repo at path, as allowed.
func tokenMay(t *testing.T, a *Authenticator, secret, repo, path string) string {
	t.Helper()
	e := a.robots.lookup(sha256.Sum256([]byte(secret)))
	if e == nil {
		return "unknown"
	}
	id := Identity{e: e}
	got := ""
	for _, x := range []struct {
		action Action
		letter string
	}{{ActionRead, "r"}, {ActionWrite, "w"}, {ActionDelete, "d"}} {
		if a.Authorize(id, repo, x.action, path) == nil {
			got += x.letter
		}
	}
	return got
}

// testTokenFollowsOwner: a personal token never does more than its owner
// may now. It asks for everything on npm and pypi; what it does is what
// the owner's bindings give at the last poll, through a group, a custom
// role, a pattern and a path, and each way of losing a right takes it
// from the token with no token written.
func testTokenFollowsOwner(t *testing.T, store accessStore) {
	bob := addLocal(t, store, "bob", meta.UserRoleNone)
	eve := addLocal(t, store, "eve", meta.UserRoleNone)
	addRole(t, store, "janitor", "read", "delete")
	addRole(t, store, "deployer", "read", "write", "annotate", "promote")
	team := addGroup(t, store, "team", bob)
	createGrants(t, store, "bob-ci", tokAda, bob, nil, mrg("npm pypi", "read write delete"))
	createGrants(t, store, "eve-ci", tokRobot, eve, nil, mrg("npm pypi", "read write delete"))
	e := newRolesEnv(t, store, true, 0)
	check := func(what, npm, npmAcme, pypi string) {
		t.Helper()
		e.poll(t)
		for _, c := range []struct{ repo, path, want string }{{"npm", "lodash", npm}, {"npm", "@acme/x", npmAcme}, {"pypi", "requests", pypi}} {
			if got := tokenMay(t, e.a, tokAda, c.repo, c.path); got != c.want {
				t.Errorf("%s: bob's token on %s %s = %q, want %q", what, c.repo, c.path, got, c.want)
			}
			// Eve is in no group and has no binding: her token, which asks
			// for the same, never does anything.
			if got := tokenMay(t, e.a, tokRobot, c.repo, c.path); got != "" {
				t.Errorf("%s: eve's token on %s %s = %q, want nothing", what, c.repo, c.path, got)
			}
		}
	}
	check("no binding", "", "", "")

	// Through the group, a custom role on a pattern of names.
	onGroup := bindScoped(t, store, meta.GroupSubject(team), "janitor", meta.RoleScope{Repositories: []string{"np*"}})
	check("janitor through the group", "rd", "rd", "")

	// On bob himself, a custom role limited to paths with an exclusion.
	onBob := bindScoped(t, store, meta.UserSubject(bob), "deployer", meta.RoleScope{Repositories: []string{"npm", "pypi"},
		Paths: []string{"@acme/*", "requests"}, ExcludePaths: []string{"@acme/secret"}})
	check("deployer on paths", "rd", "rwd", "rw")
	if got := tokenMay(t, e.a, tokAda, "pypi", "flask"); got != "" {
		t.Errorf("bob's token outside the paths on pypi = %q", got)
	}
	e.poll(t)
	if got := tokenMay(t, e.a, tokAda, "npm", "@acme/secret"); got != "rd" {
		t.Errorf("bob's token on the excluded path = %q, want only the janitor's rd", got)
	}

	// The custom role loses an action: so do the tokens of everyone bound.
	if _, _, err := store.UpdateCustomRole(t.Context(), "janitor", "", meta.NewRoleActions("read"), t0); err != nil {
		t.Fatal(err)
	}
	check("janitor without delete", "r", "rw", "rw")

	// Bob leaves the group.
	if removed, err := store.RemoveUserGroupMember(t.Context(), team, bob); err != nil || !removed {
		t.Fatalf("remove member = %t, %v", removed, err)
	}
	check("out of the group", "", "rw", "rw")

	// Back in, then the group's binding goes.
	if _, err := store.AddUserGroupMember(t.Context(), meta.GroupMember{GroupID: team, UserID: bob, AddedAt: t0, AddedBy: "ada"}); err != nil {
		t.Fatal(err)
	}
	check("in the group again", "r", "rw", "rw")
	if _, err := store.DeleteRoleBinding(t.Context(), onGroup); err != nil {
		t.Fatal(err)
	}
	check("the group's binding deleted", "", "rw", "rw")

	// The group itself goes, with a binding on it.
	bindScoped(t, store, meta.GroupSubject(team), meta.RepositoryMaintainer, meta.RoleScope{Repositories: []string{"*"}})
	check("maintainer everywhere through the group", "rwd", "rwd", "rwd")
	if _, _, err := store.DeleteUserGroup(t.Context(), team); err != nil {
		t.Fatal(err)
	}
	check("the group deleted", "", "rw", "rw")

	if _, err := store.DeleteRoleBinding(t.Context(), onBob); err != nil {
		t.Fatal(err)
	}
	check("nothing left", "", "", "")
	if tok, err := store.GetRobotToken(t.Context(), "bob-ci"); err != nil || !tok.RevokedAt.IsZero() || len(tok.Grants) != 1 {
		t.Errorf("the cap changed the stored token: %+v, %v", tok, err)
	}
}

func TestTokenFollowsOwner(t *testing.T) { testTokenFollowsOwner(t, testutil.NewStore()) }

func TestTokenFollowsOwnerPostgres(t *testing.T) {
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	testTokenFollowsOwner(t, openPostgres(t, dsn))
}

// TestTokenFollowsOwnerKeyOff: with auth.repository_roles off no binding
// of any kind gives a token anything.
func TestTokenFollowsOwnerKeyOff(t *testing.T) {
	store := testutil.NewStore()
	bob := addLocal(t, store, "bob", meta.UserRoleNone)
	addRole(t, store, "deployer", "read", "write", "annotate", "promote")
	team := addGroup(t, store, "team", bob)
	bindScoped(t, store, meta.GroupSubject(team), "deployer", meta.RoleScope{Repositories: []string{"*"}})
	bindScoped(t, store, meta.UserSubject(bob), meta.RepositoryMaintainer, meta.RoleScope{Repositories: []string{"npm"}})
	createGrants(t, store, "bob-ci", tokAda, bob, nil, mrg("npm pypi", "read write delete"))
	for _, on := range []bool{false, true} {
		e := newRolesEnv(t, store, on, 0)
		want := map[bool]string{false: "", true: "rwd"}[on]
		if got := tokenMay(t, e.a, tokAda, "npm", "pkg"); got != want {
			t.Errorf("auth.repository_roles.enabled=%t: token = %q, want %q", on, got, want)
		}
	}
}

// TestTokenNarrowerThanOwner: the cap only takes away. A token that asks
// for less than its owner has, in scopes or in paths, does no more than it
// asks, whatever the owner gains.
func TestTokenNarrowerThanOwner(t *testing.T) {
	store := testutil.NewStore()
	bob := addLocal(t, store, "bob", meta.UserRoleNone)
	bindScoped(t, store, meta.UserSubject(bob), meta.RepositoryMaintainer, meta.RoleScope{Repositories: []string{"*"}})
	createGrants(t, store, "read", tokAda, bob, nil, mrg("npm", "read"))
	createGrants(t, store, "paths", tokRobot, bob, []string{"@acme/*"}, mrg("npm", "read write"))
	e := newRolesEnv(t, store, true, 0)
	for _, tt := range []struct{ secret, repo, path, want string }{
		{tokAda, "npm", "pkg", "r"}, {tokAda, "pypi", "pkg", ""},
		{tokRobot, "npm", "@acme/x", "rw"}, {tokRobot, "npm", "lodash", ""}, {tokRobot, "pypi", "@acme/x", ""},
	} {
		if got := tokenMay(t, e.a, tt.secret, tt.repo, tt.path); got != tt.want {
			t.Errorf("%.8s on %s %s = %q, want %q", tt.secret, tt.repo, tt.path, got, tt.want)
		}
	}
}

// TestTokenAndOwnerBothLimitedToPaths: a token with path patterns of an
// owner whose role is limited to paths does only what both allow: each
// limit is checked at every use.
func TestTokenAndOwnerBothLimitedToPaths(t *testing.T) {
	store := testutil.NewStore()
	bob := addLocal(t, store, "bob", meta.UserRoleNone)
	bindScoped(t, store, meta.UserSubject(bob), meta.RepositoryPublisher, meta.RoleScope{Repositories: []string{"npm"},
		Paths: []string{"@acme/a*"}, ExcludePaths: []string{"@acme/admin"}})
	createGrants(t, store, "both", tokAda, bob, []string{"@acme/*b", "lodash"}, mrg("npm", "read write"))
	createGrants(t, store, "whole", tokRobot, bob, nil, mrg("npm", "read write"))
	e := newRolesEnv(t, store, true, 0)
	for _, tt := range []struct{ secret, path, want string }{
		{tokAda, "@acme/ab", "rw"},  // in both
		{tokAda, "@acme/ac", ""},    // the owner's only
		{tokAda, "@acme/b", ""},     // the token's only
		{tokAda, "lodash", ""},      // the token's only
		{tokAda, "@acme/admin", ""}, // excluded for the owner
		{tokRobot, "@acme/ab", "rw"},
		{tokRobot, "@acme/admin", ""},
		{tokRobot, "lodash", ""},
	} {
		if got := tokenMay(t, e.a, tt.secret, "npm", tt.path); got != tt.want {
			t.Errorf("%.8s on %s = %q, want %q", tt.secret, tt.path, got, tt.want)
		}
	}
}

// TestRunFollowsOwnerGrants: the token of an agent run, made from a
// personal token, does no more than the token's owner may now: a role
// limited to paths holds the run to them, and leaving the group ends what
// the run does with no run or token written.
func TestRunFollowsOwnerGrants(t *testing.T) {
	e := newRunEnv(t, func(o *Options) { o.Config.Auth.RepositoryRoles.Enabled = true })
	bob := addLocal(t, e.store, "bob", meta.UserRoleNone)
	team := addGroup(t, e.store, "team", bob)
	bindScoped(t, e.store, meta.GroupSubject(team), meta.RepositoryPublisher, meta.RoleScope{Repositories: []string{"np*"}, Paths: []string{"@acme/*"}})
	createGrants(t, e.store, "bob-laptop", tokOwned, bob, nil, mrg("npm pypi", "read write delete"))
	poll := func() {
		t.Helper()
		if err := e.a.ApplyRobotTokens(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	tok, _ := e.mint(t, tokOwned, meta.AgentRun{Scopes: RunScopes})
	want := func(what, rights string) {
		t.Helper()
		id, err := whoIs(t, e.a, tok, "")
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := may(e.a, id); got != rights {
			t.Errorf("%s: may %q, want %q", what, got, rights)
		}
		if e.a.Authorize(id, "npm", ActionRead, "lodash") == nil {
			t.Errorf("%s: the run reads outside its owner's paths", what)
		}
	}
	want("a member", "npm:read npm:write")
	if _, err := e.store.RemoveUserGroupMember(t.Context(), team, bob); err != nil {
		t.Fatal(err)
	}
	poll()
	want("out of the group", "")
}
