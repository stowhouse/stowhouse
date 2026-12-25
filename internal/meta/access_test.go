package meta

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// AccessConformance exposes the tests of custom roles, groups of users and
// bindings with a scope (ADR 0139) the way RoleBindingConformance does.
var AccessConformance = map[string]func(t *testing.T, s Store){
	"CustomRoles":       testCustomRoles,
	"UserGroups":        testUserGroups,
	"GroupBindings":     testGroupBindings,
	"ScopedBindings":    testScopedBindings,
	"GroupSignIn":       testGroupSignIn,
	"AccessValidation":  testAccessValidation,
	"GroupTokenOwners":  testGroupTokenOwners,
	"DeletedUserGroups": testDeletedUserGroups,
}

func mkRole(t *testing.T, s Store, name string, actions ...string) CustomRole {
	t.Helper()
	r, err := s.CreateCustomRole(context.Background(), CustomRole{Name: name, Actions: NewRoleActions(actions...), CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatalf("create role %s: %v", name, err)
	}
	return r
}

func mkGroup(t *testing.T, s Store, name string, mappings ...GroupMapping) UserGroup {
	t.Helper()
	g, err := s.CreateUserGroup(context.Background(), UserGroup{Name: name, Mappings: NormalizeGroupMappings(mappings), CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatalf("create group %s: %v", name, err)
	}
	return g
}

func addMember(t *testing.T, s Store, group, user int64) {
	t.Helper()
	if added, err := s.AddUserGroupMember(context.Background(), GroupMember{GroupID: group, UserID: user, AddedAt: t0, AddedBy: "ada"}); err != nil || !added {
		t.Fatalf("add %d to %d = %v, %v", user, group, added, err)
	}
}

func bindScope(t *testing.T, s Store, sub RoleSubject, role RepositoryRole, scope RoleScope) RoleBinding {
	t.Helper()
	b, err := s.CreateRoleBinding(context.Background(), RoleBinding{Subject: sub, Source: RepositoryPatterns, Role: role, Scope: &scope,
		CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatalf("bind %+v on %+v: %v", sub, scope, err)
	}
	return b
}

func accessOf(t *testing.T, s Store, user int64, files ...string) Access {
	t.Helper()
	_, b, err := s.GetUserRoles(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	if bs, err := s.ListUserRoleBindings(context.Background(), user); err != nil || !NewBoundRoles(bs).Equal(b) {
		t.Errorf("bindings of %d = %+v, %v; the roles are %+v", user, bs, err, b)
	}
	return b.Access(fileNames(files...))
}

func testCustomRoles(t *testing.T, s Store) {
	ctx := context.Background()
	in := CustomRole{ID: 9, Name: "qa", Description: "sets properties", Actions: NewRoleActions("read", "annotate"), CreatedAt: t0, CreatedBy: "local:ada"}
	qa, err := s.CreateCustomRole(ctx, in)
	want := in
	want.ID, want.CreatedAt, want.UpdatedAt = qa.ID, us(t0), us(t0)
	if err != nil || qa.ID < 1 || qa != want {
		t.Fatalf("create = %+v, %v; want %+v", qa, err, want)
	}
	if _, err := s.CreateCustomRole(ctx, in); !errors.Is(err, ErrConflict) {
		t.Errorf("second create: %v, want ErrConflict", err)
	}
	if got, err := s.GetCustomRole(ctx, "qa"); err != nil || got != qa {
		t.Errorf("get = %+v, %v", got, err)
	}
	for _, name := range []string{"nope", "", "\x00"} {
		if _, err := s.GetCustomRole(ctx, name); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q: %v, want ErrNotFound", name, err)
		}
	}
	mkRole(t, s, "auditor", "read", "audit")
	if list, err := s.ListCustomRoles(ctx); err != nil || len(list) != 2 || list[0].Name != "auditor" || list[1] != qa {
		t.Errorf("list = %+v, %v", list, err)
	}

	// A binding reads the role's actions as they are now.
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	b, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: UserSubject(ann.ID), Source: RepositoryInFile, Repository: "npm", Role: "qa", CreatedAt: t0, CreatedBy: "ada"})
	if err != nil || b.Actions != qa.Actions || b.Allows() != qa.Actions {
		t.Fatalf("bind qa = %+v, %v", b, err)
	}
	if a := accessOf(t, s, ann.ID, "npm"); len(a.Roles) != 0 || a.Actions("npm") != qa.Actions || a.Actions("pypi") != 0 {
		t.Errorf("access = %+v", a)
	}
	// Not while the file does not declare the repository, as a built-in role.
	if a := accessOf(t, s, ann.ID); !a.Empty() {
		t.Errorf("access without the file's repository = %+v, want none", a)
	}
	later := t0.Add(time.Hour)
	up, was, err := s.UpdateCustomRole(ctx, "qa", "more", NewRoleActions("read", "annotate", "promote"), later)
	if err != nil || was != qa.Actions || up.Description != "more" || !up.UpdatedAt.Equal(us(later)) || !up.CreatedAt.Equal(us(t0)) || up.ID != qa.ID {
		t.Fatalf("update = %+v, %v, %v", up, was, err)
	}
	if a := accessOf(t, s, ann.ID, "npm"); !a.Actions("npm").Has(RolePromote) {
		t.Errorf("after the update the binding allows %v", a.Actions("npm"))
	}
	if _, _, err := s.UpdateCustomRole(ctx, "nope", "", NewRoleActions("read"), later); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing role: %v", err)
	}
	if _, _, err := s.UpdateCustomRole(ctx, "qa", "", NewRoleActions("write"), later); !errors.Is(err, ErrInvalid) {
		t.Errorf("update to write alone: %v, want ErrInvalid", err)
	}

	// In use, it stays; a binding's role changes to and from it.
	if _, err := s.DeleteCustomRole(ctx, "qa"); !errors.Is(err, ErrConflict) {
		t.Errorf("delete of a role in use: %v, want ErrConflict", err)
	}
	if got, was, err := s.SetRoleBindingRole(ctx, b.ID, RepositoryReader); err != nil || was != "qa" || got.Role != RepositoryReader || got.Actions != 0 {
		t.Errorf("to reader = %+v, %v, %v", got, was, err)
	}
	if a := accessOf(t, s, ann.ID, "npm"); a.Roles["npm"] != RepositoryReader || len(a.Grants) != 0 {
		t.Errorf("access as reader = %+v", a)
	}
	if got, was, err := s.SetRoleBindingRole(ctx, b.ID, "auditor"); err != nil || was != RepositoryReader || !got.Actions.Has(RoleAudit) {
		t.Errorf("to auditor = %+v, %v, %v", got, was, err)
	}
	for _, role := range []RepositoryRole{"nope", "admin", "", "Bad Name"} {
		if _, _, err := s.SetRoleBindingRole(ctx, b.ID, role); !errors.Is(err, ErrInvalid) {
			t.Errorf("set role %q: %v, want ErrInvalid", role, err)
		}
		if _, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: UserSubject(ann.ID), Source: RepositoryInFile, Repository: "x", Role: role, CreatedAt: t0, CreatedBy: "ada"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("bind role %q: %v, want ErrInvalid", role, err)
		}
	}
	if list, err := s.ListRoleBindings(ctx, RoleBindingFilter{Role: "auditor", Limit: 10}); err != nil || len(list) != 1 || list[0].ID != b.ID {
		t.Errorf("list by role = %+v, %v", list, err)
	}
	if got, err := s.DeleteCustomRole(ctx, "qa"); err != nil || got.Name != "qa" {
		t.Errorf("delete = %+v, %v", got, err)
	}
	if _, err := s.DeleteCustomRole(ctx, "qa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func testUserGroups(t *testing.T, s Store) {
	ctx := context.Background()
	in := UserGroup{ID: 5, Name: "Release Managers", Description: "d", ExternalID: "ext-1", Members: 7,
		Mappings: []GroupMapping{{testIssuer, "rel"}, {"ldap:corp", "cn=rel,dc=example"}}, CreatedAt: t0, CreatedBy: "local:ada"}
	in.Mappings = NormalizeGroupMappings(in.Mappings)
	g, err := s.CreateUserGroup(ctx, in)
	want := in
	want.ID, want.CreatedAt, want.UpdatedAt, want.Members = g.ID, us(t0), us(t0), 0
	if err != nil || g.ID < 1 || !reflect.DeepEqual(g, want) {
		t.Fatalf("create = %+v, %v; want %+v", g, err, want)
	}
	for name, edit := range map[string]func(*UserGroup){
		"same name":        func(g *UserGroup) { g.ExternalID = "" },
		"same external ID": func(g *UserGroup) { g.Name = "other" },
	} {
		dup := in
		edit(&dup)
		if _, err := s.CreateUserGroup(ctx, dup); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v, want ErrConflict", name, err)
		}
	}
	// No external ID is not a taken one.
	a, b := mkGroup(t, s, "a"), mkGroup(t, s, "b")
	if got, err := s.GetUserGroup(ctx, g.ID); err != nil || !reflect.DeepEqual(got, g) {
		t.Errorf("get = %+v, %v", got, err)
	}
	if _, err := s.GetUserGroup(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("get of a missing group: %v", err)
	}
	ids := func(f UserGroupFilter) []int64 {
		t.Helper()
		list, err := s.ListUserGroups(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, g := range list {
			out = append(out, g.ID)
		}
		return out
	}
	for name, c := range map[string]struct {
		f    UserGroupFilter
		want []int64
	}{
		"all":         {UserGroupFilter{Limit: 10}, []int64{g.ID, a.ID, b.ID}},
		"page":        {UserGroupFilter{Limit: 1, After: g.ID}, []int64{a.ID}},
		"name":        {UserGroupFilter{Limit: 10, Name: "b"}, []int64{b.ID}},
		"external ID": {UserGroupFilter{Limit: 10, ExternalID: "ext-1"}, []int64{g.ID}},
		"neither":     {UserGroupFilter{Limit: 10, Name: "a", ExternalID: "ext-1"}, nil},
	} {
		if got := ids(c.f); !slices.Equal(got, c.want) {
			t.Errorf("list %s = %v, want %v", name, got, c.want)
		}
	}

	ann, bob := mustUser(t, s, localUser("ann", UserRoleNone)), mustUser(t, s, localUser("bob", UserRoleViewer))
	addMember(t, s, g.ID, ann.ID)
	addMember(t, s, g.ID, bob.ID)
	if added, err := s.AddUserGroupMember(ctx, GroupMember{GroupID: g.ID, UserID: ann.ID, AddedAt: t0, AddedBy: "ada"}); err != nil || added {
		t.Errorf("second add = %v, %v", added, err)
	}
	for name, m := range map[string]GroupMember{
		"no group": {GroupID: 9999, UserID: ann.ID, AddedAt: t0, AddedBy: "ada"},
		"no user":  {GroupID: g.ID, UserID: 9999, AddedAt: t0, AddedBy: "ada"},
	} {
		if _, err := s.AddUserGroupMember(ctx, m); !errors.Is(err, ErrNotFound) {
			t.Errorf("add with %s: %v, want ErrNotFound", name, err)
		}
	}
	if _, err := s.AddUserGroupMember(ctx, GroupMember{GroupID: g.ID, UserID: ann.ID}); !errors.Is(err, ErrInvalid) {
		t.Errorf("add without a time: %v", err)
	}
	ms, err := s.ListUserGroupMembers(ctx, g.ID, 0, 10)
	if err != nil || len(ms) != 2 || ms[0].UserID != ann.ID || ms[1].UserID != bob.ID || !ms[0].AddedAt.Equal(us(t0)) || ms[0].AddedBy != "ada" {
		t.Errorf("members = %+v, %v", ms, err)
	}
	if ms, err := s.ListUserGroupMembers(ctx, g.ID, ann.ID, 1); err != nil || len(ms) != 1 || ms[0].UserID != bob.ID {
		t.Errorf("second page = %+v, %v", ms, err)
	}
	if _, err := s.ListUserGroupMembers(ctx, 9999, 0, 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("members of a missing group: %v", err)
	}
	if _, err := s.ListUserGroupMembers(ctx, g.ID, 0, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("members with no limit: %v", err)
	}
	if got, _ := s.GetUserGroup(ctx, g.ID); got.Members != 2 {
		t.Errorf("members counted = %d", got.Members)
	}
	if of, err := s.ListGroupsOfUser(ctx, ann.ID); err != nil || len(of) != 1 || of[0].ID != g.ID {
		t.Errorf("groups of ann = %+v, %v", of, err)
	}

	// An update keeps the members and the ID.
	later := t0.Add(time.Hour)
	up := UserGroup{ID: g.ID, Name: "releasers", ExternalID: "ext-2", Mappings: []GroupMapping{{testIssuer, "x"}}}
	got, err := s.UpdateUserGroup(ctx, up, later)
	if err != nil || got.Name != "releasers" || got.Description != "" || got.ExternalID != "ext-2" || got.Members != 2 ||
		!slices.Equal(got.Mappings, up.Mappings) || !got.UpdatedAt.Equal(us(later)) || !got.CreatedAt.Equal(us(t0)) || got.CreatedBy != "local:ada" {
		t.Fatalf("update = %+v, %v", got, err)
	}
	up.Name = "a"
	if _, err := s.UpdateUserGroup(ctx, up, later); !errors.Is(err, ErrConflict) {
		t.Errorf("update to a taken name: %v", err)
	}
	if _, err := s.UpdateUserGroup(ctx, UserGroup{ID: 9999, Name: "z"}, later); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing group: %v", err)
	}

	if removed, err := s.RemoveUserGroupMember(ctx, g.ID, bob.ID); err != nil || !removed {
		t.Errorf("remove = %v, %v", removed, err)
	}
	if removed, err := s.RemoveUserGroupMember(ctx, g.ID, bob.ID); err != nil || removed {
		t.Errorf("second remove = %v, %v", removed, err)
	}
	if _, err := s.RemoveUserGroupMember(ctx, 9999, bob.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove from a missing group: %v", err)
	}

	// A delete takes the members, the mappings and the bindings.
	bind(t, s, GroupSubject(g.ID), RepositoryInFile, "npm", RepositoryReader)
	bindScope(t, s, GroupSubject(g.ID), RepositoryReader, RoleScope{Repositories: []string{"*"}})
	keep := bind(t, s, GroupSubject(a.ID), RepositoryInFile, "npm", RepositoryReader)
	was, n, err := s.DeleteUserGroup(ctx, g.ID)
	if err != nil || n != 2 || was.Name != "releasers" || was.Members != 1 {
		t.Fatalf("delete = %+v, %d, %v", was, n, err)
	}
	if _, _, err := s.DeleteUserGroup(ctx, g.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if list, err := s.ListRoleBindings(ctx, RoleBindingFilter{Limit: 10}); err != nil || len(list) != 1 || list[0].ID != keep.ID {
		t.Errorf("bindings left = %+v, %v", list, err)
	}
	if of, err := s.ListGroupsOfUser(ctx, ann.ID); err != nil || len(of) != 0 {
		t.Errorf("groups of ann after the delete = %+v, %v", of, err)
	}
	// The name and the external ID are free again; the ID is not reused.
	if again := mkGroup(t, s, "releasers"); again.ID <= b.ID {
		t.Errorf("a new group got ID %d", again.ID)
	}
}

// testGroupBindings: a binding on a group counts for the users added to it
// and for those a mapping covers, and stops when the membership does.
func testGroupBindings(t *testing.T, s Store) {
	ctx := context.Background()
	rt := mkRuntimeRepo(t, s, "rt", 0)
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	bob, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "bob", Role: UserRoleNone, ClaimValues: []string{"dev"}}, t0)
	if err != nil {
		t.Fatal(err)
	}
	devs := mkGroup(t, s, "devs", GroupMapping{testIssuer, "dev"}, GroupMapping{"https://other", "dev2"})
	if _, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: GroupSubject(9999), Source: RepositoryAtRuntime, Repository: "rt", Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("bind a missing group: %v, want ErrNotFound", err)
	}
	b := bind(t, s, GroupSubject(devs.ID), RepositoryAtRuntime, "rt", RepositoryPublisher)
	if b.Subject != GroupSubject(devs.ID) {
		t.Errorf("subject = %+v", b.Subject)
	}
	if _, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: GroupSubject(devs.ID), Source: RepositoryInFile, Repository: "rt", Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"}); !errors.Is(err, ErrConflict) {
		t.Errorf("second binding of the group on the name: %v, want ErrConflict", err)
	}
	if list, err := s.ListRoleBindings(ctx, RoleBindingFilter{Subject: GroupSubject(devs.ID), Limit: 10}); err != nil || len(list) != 1 || list[0] != b {
		t.Errorf("list by group = %+v, %v", list, err)
	}
	role := func(who string, id int64, want RepositoryRole) {
		t.Helper()
		if got := accessOf(t, s, id).Roles["rt"]; got != want {
			t.Errorf("%s: role on rt = %q, want %q", who, got, want)
		}
	}
	role("ann, in no group", ann.ID, "")
	role("bob, by a mapping", bob.ID, RepositoryPublisher)
	addMember(t, s, devs.ID, ann.ID)
	role("ann, added", ann.ID, RepositoryPublisher)
	// Her own binding and the group's: the higher one.
	bind(t, s, UserSubject(ann.ID), RepositoryAtRuntime, "rt", RepositoryMaintainer)
	role("ann, with her own binding", ann.ID, RepositoryMaintainer)
	if bs, _ := s.ListUserRoleBindings(ctx, ann.ID); len(bs) != 2 {
		t.Errorf("ann's bindings = %+v", bs)
	}
	if _, err := s.RemoveUserGroupMember(ctx, devs.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	if bs, _ := s.ListUserRoleBindings(ctx, ann.ID); len(bs) != 1 || bs[0].Subject.UserID != ann.ID {
		t.Errorf("ann's bindings after she left = %+v", bs)
	}

	// A mapping counts while the claim values are those of the last
	// sign-in, as a binding on a claim value does.
	if of, err := s.ListGroupsOfUser(ctx, bob.ID); err != nil || len(of) != 1 || of[0].ID != devs.ID {
		t.Errorf("groups of bob = %+v, %v", of, err)
	}
	if _, err := s.RecordSignInSuccess(ctx, bob.ID, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	role("bob, after a sign-in that stored no values", bob.ID, "")
	if of, err := s.ListGroupsOfUser(ctx, bob.ID); err != nil || len(of) != 0 {
		t.Errorf("groups of bob then = %+v, %v", of, err)
	}
	if _, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "bob", Role: UserRoleNone, ClaimValues: []string{"dev"}}, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	role("bob, signed in again", bob.ID, RepositoryPublisher)
	// The mapping removed: no member.
	if _, err := s.UpdateUserGroup(ctx, UserGroup{ID: devs.ID, Name: "devs"}, t0); err != nil {
		t.Fatal(err)
	}
	role("bob, the mapping gone", bob.ID, "")
	// The same value of another issuer is another value.
	if _, err := s.UpdateUserGroup(ctx, UserGroup{ID: devs.ID, Name: "devs", Mappings: []GroupMapping{{"https://other", "dev"}}}, t0); err != nil {
		t.Fatal(err)
	}
	role("bob, a mapping of another issuer", bob.ID, "")
	// The repository's delete takes the group's binding with it.
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "rt", Version: rt.Version, Actor: "ada", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListRoleBindings(ctx, RoleBindingFilter{Limit: 10}); err != nil || len(list) != 0 {
		t.Errorf("bindings after the repository's delete = %+v, %v", list, err)
	}
}

func testScopedBindings(t *testing.T, s Store) {
	ctx := context.Background()
	rt := mkRuntimeRepo(t, s, "npm-a", 0)
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	mkRole(t, s, "qa", "read", "annotate")
	scope := RoleScope{Repositories: []string{"npm-*", "pypi"}, Paths: []string{"@acme/**"}, ExcludePaths: []string{"@acme/secret"}}
	in := RoleBinding{Subject: UserSubject(ann.ID), Source: RepositoryPatterns, Role: RepositoryPublisher, Scope: &scope, CreatedAt: t0, CreatedBy: "ada"}
	b, err := s.CreateRoleBinding(ctx, in)
	if err != nil || b.Repository != "" || b.Source != RepositoryPatterns || !b.Scope.Equal(&scope) || b.Scope == &scope {
		t.Fatalf("create = %+v (%+v), %v", b, b.Scope, err)
	}
	if got, err := s.GetRoleBinding(ctx, b.ID); err != nil || !got.Scope.Equal(&scope) || got.Role != RepositoryPublisher {
		t.Errorf("get = %+v, %v", got, err)
	}
	// Any number per subject, also with the same patterns.
	whole := bindScope(t, s, UserSubject(ann.ID), "qa", RoleScope{Repositories: []string{"npm-*", "pypi"}})
	if whole.Scope.Paths != nil || whole.Scope.ExcludePaths != nil || whole.Actions != NewRoleActions("read", "annotate") {
		t.Errorf("a scope without paths = %+v, actions %v", whole.Scope, whole.Actions)
	}
	a := accessOf(t, s, ann.ID, "pypi")
	if len(a.Roles) != 0 || len(a.Grants) != 2 {
		t.Fatalf("access = %+v", a)
	}
	for repo, want := range map[string]RoleActions{"npm-a": whole.Actions, "npm-later": whole.Actions, "pypi": whole.Actions, "npm": 0, "pypi-x": 0} {
		if got := a.Actions(repo); got != want {
			t.Errorf("actions on the whole of %s = %v, want %v", repo, got, want)
		}
	}
	g := a.Grants[0]
	if !g.OnRepository("npm-a") || g.OnRepository("maven") || g.Whole() || g.Actions != RepositoryPublisher.Actions() ||
		!g.OnPath("@acme/tool") || g.OnPath("@acme/secret") || g.OnPath("left-pad") {
		t.Errorf("the grant with paths = %+v", g)
	}
	// It is on names: the file's, a runtime repository's, and after the
	// runtime repository is deleted.
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm-a", Version: rt.Version, Actor: "ada", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if got := accessOf(t, s, ann.ID); len(got.Grants) != 2 {
		t.Errorf("after the repository's delete: %+v", got)
	}
	// Listing by repository finds bindings on one repository only.
	plain := bind(t, s, UserSubject(ann.ID), RepositoryInFile, "npm-*", RepositoryReader)
	if list, err := s.ListRoleBindings(ctx, RoleBindingFilter{Repository: "npm-*", Limit: 10}); err != nil || len(list) != 1 || list[0].ID != plain.ID {
		t.Errorf("list by repository = %+v, %v", list, err)
	}
	if list, err := s.ListRoleBindings(ctx, RoleBindingFilter{Source: RepositoryPatterns, Limit: 10}); err != nil || len(list) != 2 || list[0].ID != b.ID {
		t.Errorf("list by source = %+v, %v", list, err)
	}
	countBindings(t, s, RepositoryInFile, "npm-*", 1)
	// Its role changes as any binding's; its scope does not change.
	if got, was, err := s.SetRoleBindingRole(ctx, b.ID, "qa"); err != nil || was != RepositoryPublisher || !got.Scope.Equal(&scope) || got.Actions == 0 {
		t.Errorf("set role = %+v, %v, %v", got, was, err)
	}
	if got, err := s.DeleteRoleBinding(ctx, b.ID); err != nil || !got.Scope.Equal(&scope) {
		t.Errorf("delete = %+v, %v", got, err)
	}
}

// testGroupSignIn: what a sign-in is told before anything is stored.
func testGroupSignIn(t *testing.T, s Store) {
	ctx := context.Background()
	devs := mkGroup(t, s, "devs", GroupMapping{testIssuer, "dev"})
	mkGroup(t, s, "empty", GroupMapping{testIssuer, "idle"}, GroupMapping{"https://other", "elsewhere"})
	ops := mkGroup(t, s, "ops")
	bind(t, s, GroupSubject(devs.ID), RepositoryInFile, "npm", RepositoryPublisher)
	bindScope(t, s, GroupSubject(ops.ID), RepositoryReader, RoleScope{Repositories: []string{"*"}})
	check := func(subject string, values, wantValues []string, wantRole RepositoryRole, wantGrants int) {
		t.Helper()
		got, err := s.SignInRoles(ctx, testIssuer, subject, values)
		if err != nil {
			t.Fatal(err)
		}
		a := got.Bound.Access(fileNames("npm"))
		if !slices.Equal(got.ClaimValues, wantValues) || a.Roles["npm"] != wantRole || len(a.Grants) != wantGrants {
			t.Errorf("%s with %q = values %q, %+v; want %q, %q and %d grants", subject, values, got.ClaimValues, a, wantValues, wantRole, wantGrants)
		}
	}
	check("new", []string{"other"}, nil, "", 0)
	check("new", []string{"dev", "other"}, []string{"dev"}, RepositoryPublisher, 0)
	// A mapped value is stored although its group has no binding yet, so
	// that one made later counts without another sign-in.
	check("new", []string{"idle", "elsewhere"}, []string{"idle"}, "", 0)
	// A user added to a group has its bindings at the sign-in too.
	bob, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "bob", Role: UserRoleNone}, t0)
	if err != nil {
		t.Fatal(err)
	}
	addMember(t, s, ops.ID, bob.ID)
	check("bob", nil, nil, "", 1)
	check("bob", []string{"dev"}, []string{"dev"}, RepositoryPublisher, 1)
	check("new", nil, nil, "", 0)
}

func testAccessValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for name, r := range map[string]CustomRole{
		"no name":       {Actions: NewRoleActions("read")},
		"built-in name": {Name: "reader", Actions: NewRoleActions("read")},
		"global name":   {Name: "admin", Actions: NewRoleActions("read")},
		"capitals":      {Name: "QA", Actions: NewRoleActions("read")},
		"long name":     {Name: strings.Repeat("a", MaxRoleName+1), Actions: NewRoleActions("read")},
		"no actions":    {Name: "x"},
		"no read":       {Name: "x", Actions: NewRoleActions("delete")},
		"write alone":   {Name: "x", Actions: NewRoleActions("read", "write")},
		"unknown bit":   {Name: "x", Actions: 1 << 7},
		"bad text":      {Name: "x", Actions: NewRoleActions("read"), Description: "\xff"},
	} {
		r.CreatedAt, r.CreatedBy = t0, "ada"
		if _, err := s.CreateCustomRole(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("role with %s: %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.CreateCustomRole(ctx, CustomRole{Name: "x", Actions: NewRoleActions("read")}); !errors.Is(err, ErrInvalid) {
		t.Errorf("role without a creator: %v", err)
	}
	for name, g := range map[string]UserGroup{
		"no name":          {},
		"space":            {Name: " a"},
		"control":          {Name: "a\nb"},
		"long name":        {Name: strings.Repeat("a", MaxGroupName+1)},
		"bad external ID":  {Name: "a", ExternalID: "\x00"},
		"mapping no value": {Name: "a", Mappings: []GroupMapping{{testIssuer, ""}}},
		"mapping twice":    {Name: "a", Mappings: []GroupMapping{{testIssuer, "v"}, {testIssuer, "v"}}},
		"mapping unsorted": {Name: "a", Mappings: []GroupMapping{{testIssuer, "w"}, {testIssuer, "v"}}},
		"too many": {Name: "a", Mappings: func() (ms []GroupMapping) {
			for i := range MaxGroupMappings + 1 {
				ms = append(ms, GroupMapping{testIssuer, strings.Repeat("v", i+1)})
			}
			return ms
		}()},
	} {
		g.CreatedAt, g.CreatedBy = t0, "ada"
		if _, err := s.CreateUserGroup(ctx, g); !errors.Is(err, ErrInvalid) {
			t.Errorf("group with %s: %v, want ErrInvalid", name, err)
		}
	}
	for _, f := range []UserGroupFilter{{}, {Limit: MaxUserGroupList + 1}, {Limit: 1, After: -1}, {Limit: 1, Name: "\x00"}} {
		if _, err := s.ListUserGroups(ctx, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("list %+v: %v, want ErrInvalid", f, err)
		}
	}
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	many := make([]string, MaxScopePaths+1)
	for i := range many {
		many[i] = "p"
	}
	for name, edit := range map[string]func(*RoleBinding){
		"no scope":              func(b *RoleBinding) { b.Scope = nil },
		"a repository as well":  func(b *RoleBinding) { b.Repository = "npm" },
		"no patterns":           func(b *RoleBinding) { b.Scope = &RoleScope{} },
		"a path as repository":  func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{"a/b"}} },
		"** inside a segment":   func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{"a**"}} },
		"bad class":             func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{"[a"}} },
		"empty repository":      func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{""}} },
		"bad path":              func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{"*"}, Paths: []string{"/lead"}} },
		"bad exclusion":         func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{"*"}, ExcludePaths: []string{"a b"}} },
		"too many paths":        func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: []string{"*"}, Paths: many} },
		"too many repositories": func(b *RoleBinding) { b.Scope = &RoleScope{Repositories: many} },
		"two subjects":          func(b *RoleBinding) { b.Subject.GroupID = 1 },
		"negative group":        func(b *RoleBinding) { b.Subject = GroupSubject(-1) },
		"group and claim":       func(b *RoleBinding) { b.Subject = RoleSubject{GroupID: 1, Issuer: testIssuer, ClaimValue: "v"} },
	} {
		b := RoleBinding{Subject: UserSubject(ann.ID), Source: RepositoryPatterns, Role: RepositoryReader, Scope: &RoleScope{Repositories: []string{"*"}}, CreatedAt: t0, CreatedBy: "ada"}
		edit(&b)
		if _, err := s.CreateRoleBinding(ctx, b); !errors.Is(err, ErrInvalid) {
			t.Errorf("binding with %s: %v, want ErrInvalid", name, err)
		}
	}
	// A scope on a binding of one repository is refused, not ignored: a
	// release that does not know scopes would read the binding as whole.
	if _, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: UserSubject(ann.ID), Source: RepositoryInFile, Repository: "npm", Role: RepositoryReader,
		Scope: &RoleScope{Repositories: []string{"npm"}, Paths: []string{"a"}}, CreatedAt: t0, CreatedBy: "ada"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a scope on a file binding: %v, want ErrInvalid", err)
	}
}

// testGroupTokenOwners: what a replica polls for the owners of personal
// tokens changes with a group's members, its bindings and a custom role's
// actions, so that their tokens are rebuilt.
func testGroupTokenOwners(t *testing.T, s Store) {
	ctx := context.Background()
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "t", SHA256: hashOf("t"), Repositories: []string{"*"}, Scopes: []string{"read"},
		CreatedAt: t0, CreatedBy: "ann", OwnerUserID: ann.ID}); err != nil {
		t.Fatal(err)
	}
	bound := func() BoundRoles {
		t.Helper()
		owners, err := s.ListRobotTokenOwners(ctx)
		if err != nil || len(owners) != 1 || owners[0].UserID != ann.ID {
			t.Fatalf("owners = %+v, %v", owners, err)
		}
		return owners[0].Bound
	}
	last := bound()
	changed := func(what string, want bool) {
		t.Helper()
		now := bound()
		if now.Equal(last) == want {
			t.Errorf("after %s: changed = %v, want %v", what, !now.Equal(last), want)
		}
		last = now
	}
	g := mkGroup(t, s, "g")
	mkRole(t, s, "qa", "read", "annotate")
	b := bindScope(t, s, GroupSubject(g.ID), "qa", RoleScope{Repositories: []string{"npm"}, Paths: []string{"a/**"}})
	changed("a binding on a group she is not in", false)
	addMember(t, s, g.ID, ann.ID)
	changed("joining the group", true)
	if len(last.Access(fileNames()).Grants) != 1 {
		t.Errorf("grants = %+v", last.Access(fileNames()))
	}
	if _, _, err := s.UpdateCustomRole(ctx, "qa", "", NewRoleActions("read", "annotate", "delete"), t0); err != nil {
		t.Fatal(err)
	}
	changed("the role's actions", true)
	if _, _, err := s.UpdateCustomRole(ctx, "qa", "text only", NewRoleActions("read", "annotate", "delete"), t0); err != nil {
		t.Fatal(err)
	}
	changed("the role's description", false)
	if _, _, err := s.SetRoleBindingRole(ctx, b.ID, RepositoryReader); err != nil {
		t.Fatal(err)
	}
	changed("the binding's role", true)
	if _, err := s.RemoveUserGroupMember(ctx, g.ID, ann.ID); err != nil {
		t.Fatal(err)
	}
	changed("leaving the group", true)
	if !last.Empty() {
		t.Errorf("bound after leaving = %+v", last)
	}
}

// testDeletedUserGroups: deleting a user takes them out of their groups,
// and a deleted user cannot be added to one.
func testDeletedUserGroups(t *testing.T, s Store) {
	ctx := context.Background()
	mustUser(t, s, localUser("root", UserRoleAdmin))
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	g := mkGroup(t, s, "g")
	addMember(t, s, g.ID, ann.ID)
	bind(t, s, GroupSubject(g.ID), RepositoryInFile, "npm", RepositoryReader)
	if _, _, err := s.DeleteUser(ctx, ann.ID, t0, AdminGuard{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUserGroup(ctx, g.ID); got.Members != 0 {
		t.Errorf("members after the user's delete = %d", got.Members)
	}
	if a := accessOf(t, s, ann.ID, "npm"); !a.Empty() {
		t.Errorf("a deleted user's access = %+v", a)
	}
	if _, err := s.AddUserGroupMember(ctx, GroupMember{GroupID: g.ID, UserID: ann.ID, AddedAt: t0, AddedBy: "ada"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("add a deleted user: %v, want ErrNotFound", err)
	}
}

func TestAccessPostgres(t *testing.T) {
	testDSN(t)
	for name, fn := range AccessConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

// TestRoleActions: the built-in roles are the sets ADR 0063 gave them, each
// containing the one before, and a set says what it holds.
func TestRoleActions(t *testing.T) {
	want := map[RepositoryRole][]string{
		RepositoryReader:     {"read"},
		RepositoryPublisher:  {"read", "write", "annotate", "promote"},
		RepositoryMaintainer: {"read", "write", "annotate", "promote", "delete", "audit"},
		"custom":             {},
		"":                   {},
	}
	for role, names := range want {
		if got := role.Actions().Names(); !slices.Equal(got, names) {
			t.Errorf("%q allows %v, want %v", role, got, names)
		}
		if role.Valid() {
			if err := role.Actions().Validate(); err != nil {
				t.Errorf("%q: %v", role, err)
			}
		}
	}
	all := NewRoleActions("read", "write", "annotate", "promote", "delete", "audit", "manage", "")
	if len(all.Names()) != len(AllRoleActions()) || all.Has("manage") || !all.Has(RoleAudit) || RoleActions(0).Has(RoleRead) {
		t.Errorf("all = %v", all)
	}
	if _, err := ParseRoleActions([]string{"read", "manage"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("parse of an unknown action: %v", err)
	}
	if got, err := ParseRoleActions([]string{"audit", "read"}); err != nil || got.String() != "read, audit" {
		t.Errorf("parse = %v, %v", got, err)
	}
}

// TestAccess: the rule of the API and UI counts grants on whole
// repositories only, and built-in roles as before.
func TestAccess(t *testing.T) {
	a := Access{
		Roles: map[string]RepositoryRole{"npm": RepositoryPublisher},
		Grants: []Grant{
			{Repositories: []string{"npm", "pypi-*"}, Actions: NewRoleActions("read", "audit")},
			{Repositories: []string{"*"}, Actions: NewRoleActions("read", "delete"), Paths: []string{"team/**"}},
			{Repositories: []string{"maven"}, Actions: NewRoleActions("read", "delete"), ExcludePaths: []string{"com/secret/**"}},
		},
	}
	for repo, want := range map[string]string{
		"npm":       "read, write, annotate, promote, audit",
		"pypi-prod": "read, audit",
		"pypi":      "",
		"maven":     "",
		"":          "",
	} {
		if got := a.Actions(repo).String(); got != want {
			t.Errorf("actions on %q = %q, want %q", repo, got, want)
		}
	}
	if got := a.WholeActions([]string{"npm", "maven", "pypi-a"}); !maps.Equal(got, map[string]RoleActions{"npm": a.Actions("npm"), "pypi-a": a.Actions("pypi-a")}) {
		t.Errorf("whole actions = %v", got)
	}
	if got := a.ExactRepositories(); !slices.Equal(got, []string{"maven", "npm"}) {
		t.Errorf("exact repositories = %v", got)
	}
	if a.Empty() || !(Access{}).Empty() || (Access{}).Actions("npm") != 0 {
		t.Error("Empty or the zero Access is wrong")
	}
	// An unknown source, a scope where none belongs and a custom role with
	// no actions read give nothing.
	b := NewBoundRoles([]RoleBinding{
		{Source: "terraform", Repository: "npm", Role: RepositoryMaintainer},
		{Source: RepositoryInFile, Repository: "npm", Role: RepositoryMaintainer, Scope: &RoleScope{Repositories: []string{"npm"}}},
		{Source: RepositoryPatterns, Role: RepositoryMaintainer},
		{Source: RepositoryInFile, Repository: "npm", Role: "qa"},
		{Source: RepositoryPatterns, Role: "qa", Scope: &RoleScope{Repositories: []string{"*"}}},
	})
	if !b.Empty() || !b.Access(fileNames("npm")).Empty() {
		t.Errorf("bindings that give nothing give %+v", b)
	}
}
