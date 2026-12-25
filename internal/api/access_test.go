package api_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	rolesPath  = "/api/v1/roles"
	groupsPath = "/api/v1/user-groups"
)

func groupPath(id int64) string { return fmt.Sprintf("%s/%d", groupsPath, id) }

func memberPath(group, user int64) string {
	return fmt.Sprintf("%s/%d/members/%d", groupsPath, group, user)
}

type roleResp struct {
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
	BuiltIn bool     `json:"built_in"`
}

type groupResp struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Members  int    `json:"members"`
	Mappings []struct {
		Issuer     string `json:"issuer"`
		ClaimValue string `json:"claim_value"`
	} `json:"mappings"`
}

// TestCustomRolesAPI walks the routes of custom roles: the built-in roles
// are listed and fixed, a custom role is created, changed and deleted, and
// what cannot be enforced is refused.
func TestCustomRolesAPI(t *testing.T) {
	e := newEnvEdit(t, true, rolesOn)
	var list struct{ Roles []roleResp }
	r := e.do(t, http.MethodGet, rolesPath, admin(), nil)
	if expect(t, "list", r, http.StatusOK, ""); decode(t, r, &list) != nil || len(list.Roles) != 3 {
		t.Fatalf("roles = %s", body(r))
	}
	for i, want := range []string{"reader read", "publisher read write annotate promote", "maintainer read write annotate promote delete audit"} {
		if got := list.Roles[i].Name + " " + strings.Join(list.Roles[i].Actions, " "); got != want || !list.Roles[i].BuiltIn {
			t.Errorf("built-in role %d = %q, want %q", i, got, want)
		}
	}

	for _, c := range []struct {
		what  string
		body  map[string]any
		field string
	}{
		{"a built-in name", map[string]any{"name": "reader", "actions": []string{"read"}}, "name"},
		{"a global role's name", map[string]any{"name": "admin", "actions": []string{"read"}}, "name"},
		{"an upper-case name", map[string]any{"name": "Janitor", "actions": []string{"read"}}, "name"},
		{"no name", map[string]any{"actions": []string{"read"}}, "name"},
		{"no action", map[string]any{"name": "janitor", "actions": []string{}}, "actions"},
		{"an unknown action", map[string]any{"name": "janitor", "actions": []string{"read", "manage"}}, "actions"},
		{"an action without read", map[string]any{"name": "janitor", "actions": []string{"delete"}}, "actions"},
		{"write without annotate and promote", map[string]any{"name": "janitor", "actions": []string{"read", "write"}}, "actions"},
	} {
		expect(t, c.what, e.do(t, http.MethodPost, rolesPath, admin(), c.body), http.StatusBadRequest, c.field)
	}
	r = e.do(t, http.MethodPost, rolesPath, admin(), map[string]any{"name": "janitor", "description": "Cleans up.", "actions": []string{"delete", "read"}})
	expect(t, "create", r, http.StatusCreated, "")
	if got := r.Header.Get("Location"); got != rolesPath+"/janitor" {
		t.Errorf("Location = %q", got)
	}
	expectCode(t, "create again", e.do(t, http.MethodPost, rolesPath, admin(), map[string]any{"name": "janitor", "actions": []string{"read"}}), http.StatusConflict, api.CodeExists)

	var role roleResp
	r = e.do(t, http.MethodPut, rolesPath+"/janitor", admin(), map[string]any{"actions": []string{"read", "delete", "audit"}})
	if expect(t, "change", r, http.StatusOK, ""); decode(t, r, &role) != nil || strings.Join(role.Actions, " ") != "read delete audit" || role.BuiltIn {
		t.Errorf("changed role = %s", body(r))
	}
	expect(t, "rename", e.do(t, http.MethodPut, rolesPath+"/janitor", admin(), map[string]any{"name": "other", "actions": []string{"read"}}), http.StatusBadRequest, "name")
	expect(t, "change a built-in role", e.do(t, http.MethodPut, rolesPath+"/reader", admin(), map[string]any{"actions": []string{"read", "delete"}}), http.StatusBadRequest, "name")
	expect(t, "delete a built-in role", e.do(t, http.MethodDelete, rolesPath+"/maintainer", admin(), nil), http.StatusBadRequest, "name")
	expectCode(t, "change a missing role", e.do(t, http.MethodPut, rolesPath+"/nobody", admin(), map[string]any{"actions": []string{"read"}}), http.StatusNotFound, api.CodeNotFound)
	expect(t, "get a built-in role", e.do(t, http.MethodGet, rolesPath+"/publisher", admin(), nil), http.StatusOK, "")

	// A role that a binding names stays.
	vic := e.addUser(t, "vic", meta.UserRoleNone)
	r = e.do(t, http.MethodPost, bindingsPath, admin(), map[string]any{"repository": "npm", "role": "janitor", "user_id": vic.ID})
	var b bindingResp
	if expect(t, "bind", r, http.StatusCreated, ""); decode(t, r, &b) != nil || b.Role != "janitor" || !b.Grants {
		t.Fatalf("binding = %s", body(r))
	}
	expectCode(t, "delete in use", e.do(t, http.MethodDelete, rolesPath+"/janitor", admin(), nil), http.StatusConflict, api.CodeInUse)
	expect(t, "bind a role that does not exist", e.do(t, http.MethodPost, bindingsPath, admin(),
		map[string]any{"repository": "npm", "role": "nobody", "user_id": vic.ID}), http.StatusBadRequest, "role")
	expect(t, "change to a role that does not exist", e.do(t, http.MethodPut, bindingPath(b.ID), admin(), map[string]any{"role": "nobody"}), http.StatusBadRequest, "role")
	expect(t, "unbind", e.do(t, http.MethodDelete, bindingPath(b.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "delete", e.do(t, http.MethodDelete, rolesPath+"/janitor", admin(), nil), http.StatusNoContent, "")
	expectCode(t, "delete again", e.do(t, http.MethodDelete, rolesPath+"/janitor", admin(), nil), http.StatusNotFound, api.CodeNotFound)

	var actions []string
	for _, ev := range e.auditEvents(t) {
		if strings.HasPrefix(ev.Action, "custom_role_") {
			actions = append(actions, ev.Action+" "+ev.Coordinates.Name)
		}
	}
	slices.Sort(actions)
	if got := strings.Join(actions, ", "); got != "custom_role_create janitor, custom_role_delete janitor, custom_role_update janitor" {
		t.Errorf("audit rows = %s", got)
	}
}

// TestUserGroupsAPI walks the routes of groups of users: create with a
// mapping, change, members, a binding on the group, and delete, which
// takes the group's bindings.
func TestUserGroupsAPI(t *testing.T) {
	e := newEnvEdit(t, true, rolesOn)
	vic := e.addUser(t, "vic", meta.UserRoleNone)

	for _, c := range []struct {
		what  string
		body  map[string]any
		field string
	}{
		{"no name", map[string]any{}, "name"},
		{"a name with a line break", map[string]any{"name": "a\nb"}, "name"},
		{"a mapping without a value", map[string]any{"name": "team", "mappings": []map[string]any{{"issuer": e.idp.URL}}}, "mappings[0].claim_value"},
		{"a mapping of an issuer that is not configured", map[string]any{"name": "team", "mappings": []map[string]any{{"issuer": "https://other.example", "claim_value": "x"}}}, "mappings[0].issuer"},
	} {
		expect(t, c.what, e.do(t, http.MethodPost, groupsPath, admin(), c.body), http.StatusBadRequest, c.field)
	}
	var g groupResp
	r := e.do(t, http.MethodPost, groupsPath, admin(), map[string]any{"name": "team", "external_id": "ext-1",
		"mappings": []map[string]any{{"claim_value": "engineers"}}})
	if expect(t, "create", r, http.StatusCreated, ""); decode(t, r, &g) != nil || g.ID == 0 || len(g.Mappings) != 1 || g.Mappings[0].Issuer != e.idp.URL {
		t.Fatalf("group = %s", body(r))
	}
	if got := r.Header.Get("Location"); got != groupPath(g.ID) {
		t.Errorf("Location = %q", got)
	}
	expectCode(t, "a second of the name", e.do(t, http.MethodPost, groupsPath, admin(), map[string]any{"name": "team"}), http.StatusConflict, api.CodeExists)
	expectCode(t, "a second of the external id", e.do(t, http.MethodPost, groupsPath, admin(), map[string]any{"name": "other", "external_id": "ext-1"}), http.StatusConflict, api.CodeExists)

	r = e.do(t, http.MethodPut, groupPath(g.ID), admin(), map[string]any{"name": "platform", "external_id": "ext-1"})
	if expect(t, "change", r, http.StatusOK, ""); decode(t, r, &g) != nil || g.Name != "platform" || len(g.Mappings) != 0 {
		t.Errorf("changed group = %s", body(r))
	}
	expectCode(t, "change a missing group", e.do(t, http.MethodPut, groupPath(g.ID+9), admin(), map[string]any{"name": "x"}), http.StatusNotFound, api.CodeNotFound)

	expect(t, "add a member", e.do(t, http.MethodPut, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "add again", e.do(t, http.MethodPut, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "add a user that does not exist", e.do(t, http.MethodPut, memberPath(g.ID, vic.ID+99), admin(), nil), http.StatusBadRequest, "user_id")
	expectCode(t, "add to a missing group", e.do(t, http.MethodPut, memberPath(g.ID+9, vic.ID), admin(), nil), http.StatusNotFound, api.CodeNotFound)
	var members struct {
		Members []struct {
			UserID int64  `json:"user_id"`
			Name   string `json:"name"`
		}
	}
	r = e.do(t, http.MethodGet, groupPath(g.ID)+"/members", admin(), nil)
	if expect(t, "members", r, http.StatusOK, ""); decode(t, r, &members) != nil || len(members.Members) != 1 || members.Members[0].Name != "vic" {
		t.Errorf("members = %s", body(r))
	}
	var page struct {
		UserGroups []groupResp `json:"user_groups"`
	}
	r = e.do(t, http.MethodGet, groupsPath+"?external_id=ext-1", admin(), nil)
	if expect(t, "find by external id", r, http.StatusOK, ""); decode(t, r, &page) != nil || len(page.UserGroups) != 1 || page.UserGroups[0].Members != 1 {
		t.Errorf("groups = %s", body(r))
	}

	// A binding on the group, on one repository and with a scope.
	r = e.do(t, http.MethodPost, bindingsPath, admin(), map[string]any{"repository": "npm", "role": "reader", "group_id": g.ID})
	expect(t, "bind the group", r, http.StatusCreated, "")
	r = e.do(t, http.MethodPost, bindingsPath, admin(), map[string]any{"repositories": []string{"py*"}, "paths": []string{"team/**"},
		"exclude_paths": []string{"team/secret/**"}, "role": "publisher", "group_id": g.ID})
	var scoped struct {
		bindingResp
		GroupID      int64    `json:"group_id"`
		Group        string   `json:"group"`
		Repositories []string `json:"repositories"`
		Paths        []string `json:"paths"`
		ExcludePaths []string `json:"exclude_paths"`
		Note         string   `json:"note"`
	}
	if expect(t, "bind the group with a scope", r, http.StatusCreated, ""); decode(t, r, &scoped) != nil || scoped.Source != "pattern" ||
		scoped.Repository != "" || scoped.GroupID != g.ID || scoped.Group != "platform" || !scoped.Grants ||
		strings.Join(scoped.Repositories, " ") != "py*" || strings.Join(scoped.Paths, " ") != "team/**" ||
		strings.Join(scoped.ExcludePaths, " ") != "team/secret/**" || !strings.Contains(scoped.Note, "limited to paths") {
		t.Errorf("scoped binding = %s", body(r))
	}
	for _, c := range []struct {
		what  string
		body  map[string]any
		field string
	}{
		{"a group that does not exist", map[string]any{"repository": "npm", "role": "reader", "group_id": g.ID + 9}, "group_id"},
		{"a group and a user", map[string]any{"repository": "npm", "role": "reader", "group_id": g.ID, "user_id": vic.ID}, "group_id"},
		{"a repository and a scope", map[string]any{"repository": "npm", "repositories": []string{"npm"}, "role": "reader", "user_id": vic.ID}, "repository"},
		{"paths without repositories", map[string]any{"paths": []string{"a/*"}, "role": "reader", "user_id": vic.ID}, "repositories"},
		{"a repository pattern with a slash", map[string]any{"repositories": []string{"a/b"}, "role": "reader", "user_id": vic.ID}, "repositories[0]"},
		{"a path pattern that is not one", map[string]any{"repositories": []string{"npm"}, "paths": []string{"a//b"}, "role": "reader", "user_id": vic.ID}, "paths[0]"},
		{"an exclusion that is not one", map[string]any{"repositories": []string{"npm"}, "exclude_paths": []string{""}, "role": "reader", "user_id": vic.ID}, "exclude_paths[0]"},
		{"a scope with a role that does not exist", map[string]any{"repositories": []string{"npm"}, "role": "nobody", "user_id": vic.ID}, "role"},
	} {
		expect(t, c.what, e.do(t, http.MethodPost, bindingsPath, admin(), c.body), http.StatusBadRequest, c.field)
	}
	var bindings struct {
		RoleBindings []bindingResp `json:"role_bindings"`
	}
	r = e.do(t, http.MethodGet, fmt.Sprintf("%s?group_id=%d", bindingsPath, g.ID), admin(), nil)
	if expect(t, "bindings of the group", r, http.StatusOK, ""); decode(t, r, &bindings) != nil || len(bindings.RoleBindings) != 2 {
		t.Errorf("bindings of the group = %s", body(r))
	}
	r = e.do(t, http.MethodGet, bindingsPath+"?scoped=true", admin(), nil)
	if expect(t, "scoped bindings", r, http.StatusOK, ""); decode(t, r, &bindings) != nil || len(bindings.RoleBindings) != 1 || bindings.RoleBindings[0].ID != scoped.ID {
		t.Errorf("scoped bindings = %s", body(r))
	}

	expect(t, "remove the member", e.do(t, http.MethodDelete, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "remove again", e.do(t, http.MethodDelete, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "delete", e.do(t, http.MethodDelete, groupPath(g.ID), admin(), nil), http.StatusNoContent, "")
	expectCode(t, "delete again", e.do(t, http.MethodDelete, groupPath(g.ID), admin(), nil), http.StatusNotFound, api.CodeNotFound)
	r = e.do(t, http.MethodGet, bindingsPath, admin(), nil)
	if expect(t, "bindings after", r, http.StatusOK, ""); decode(t, r, &bindings) != nil || len(bindings.RoleBindings) != 0 {
		t.Errorf("the group's bindings outlive it: %s", body(r))
	}

	var actions []string
	for _, ev := range e.auditEvents(t) {
		if strings.HasPrefix(ev.Action, "user_group_") {
			actions = append(actions, ev.Action+" "+ev.Coordinates.Name)
		}
	}
	slices.Sort(actions)
	want := "user_group_create team, user_group_delete platform, user_group_member_add platform, user_group_member_remove platform, user_group_update platform"
	if got := strings.Join(actions, ", "); got != want {
		t.Errorf("audit rows = %s", got)
	}
}

// TestAccessAPIForAdminsOnly: nobody but an admin reads or writes groups
// and custom roles, and with auth.repository_roles.enabled off writes
// that give something are refused while reads and deletes work.
func TestAccessAPIForAdminsOnly(t *testing.T) {
	e := rolesEnv(t)
	routes := []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, rolesPath, nil},
		{http.MethodPost, rolesPath, map[string]any{"name": "x", "actions": []string{"read"}}},
		{http.MethodGet, rolesPath + "/reader", nil},
		{http.MethodPut, rolesPath + "/x", map[string]any{"actions": []string{"read"}}},
		{http.MethodDelete, rolesPath + "/x", nil},
		{http.MethodGet, groupsPath, nil},
		{http.MethodPost, groupsPath, map[string]any{"name": "x"}},
		{http.MethodGet, groupPath(1), nil},
		{http.MethodPut, groupPath(1), map[string]any{"name": "x"}},
		{http.MethodDelete, groupPath(1), nil},
		{http.MethodGet, groupPath(1) + "/members", nil},
		{http.MethodPut, memberPath(1, 1), nil},
		{http.MethodDelete, memberPath(1, 1), nil},
		{http.MethodPost, bindingsPath, map[string]any{"repositories": []string{"*"}, "role": "maintainer", "user_id": 1}},
	}
	for _, who := range []struct {
		name, global string
		roles        map[string]meta.RepositoryRole
	}{
		{"viewer", meta.UserRoleViewer, nil},
		{"maintainer", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesBound: meta.RepositoryMaintainer}},
	} {
		c := e.bound(t, who.name, who.global, who.roles)
		for _, rt := range routes {
			if r := e.asLimited(t, c, rt.method, rt.path, rt.body); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s: %s %s = %d, want 403: %s", who.name, rt.method, rt.path, r.StatusCode, body(r))
			}
		}
	}
	if r := e.do(t, http.MethodGet, groupsPath, nil, nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous list = %d", r.StatusCode)
	}

	off := newEnv(t, true)
	g, err := off.store.CreateUserGroup(t.Context(), meta.UserGroup{Name: "team", CreatedAt: time.Now(), CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.store.CreateCustomRole(t.Context(), meta.CustomRole{Name: "janitor", Actions: meta.NewRoleActions("read", "delete"), CreatedAt: time.Now(), CreatedBy: "ada"}); err != nil {
		t.Fatal(err)
	}
	vic := off.addUser(t, "vic", meta.UserRoleNone)
	if _, err := off.store.AddUserGroupMember(t.Context(), meta.GroupMember{GroupID: g.ID, UserID: vic.ID, AddedAt: time.Now(), AddedBy: "ada"}); err != nil {
		t.Fatal(err)
	}
	for _, rt := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, rolesPath, map[string]any{"name": "x", "actions": []string{"read"}}},
		{http.MethodPut, rolesPath + "/janitor", map[string]any{"actions": []string{"read"}}},
		{http.MethodPost, groupsPath, map[string]any{"name": "x"}},
		{http.MethodPut, groupPath(g.ID), map[string]any{"name": "x"}},
		{http.MethodPut, memberPath(g.ID, vic.ID), nil},
		{http.MethodPost, bindingsPath, map[string]any{"repositories": []string{"*"}, "role": "janitor", "group_id": g.ID}},
	} {
		r := off.do(t, rt.method, rt.path, admin(), rt.body)
		expectCode(t, rt.method+" "+rt.path, r, http.StatusConflict, api.CodeDisabled)
	}
	expect(t, "list roles", off.do(t, http.MethodGet, rolesPath, admin(), nil), http.StatusOK, "")
	expect(t, "get the group", off.do(t, http.MethodGet, groupPath(g.ID), admin(), nil), http.StatusOK, "")
	expect(t, "remove the member", off.do(t, http.MethodDelete, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "delete the group", off.do(t, http.MethodDelete, groupPath(g.ID), admin(), nil), http.StatusNoContent, "")
	expect(t, "delete the role", off.do(t, http.MethodDelete, rolesPath+"/janitor", admin(), nil), http.StatusNoContent, "")
}

// TestGroupGrantsInTheAPI: what a group and a custom role give reaches a
// signed-in person's very next request, and leaves with it: on removal
// from the group, on a change of the role and on deletion of the binding.
func TestGroupGrantsInTheAPI(t *testing.T) {
	e := rolesEnv(t)
	vic := e.addUser(t, "vic", meta.UserRoleNone)
	var c limitedUser
	// A person whose last right is gone is signed out, so each step that
	// follows one signs in again.
	signIn := func() {
		sc, csrf := e.userSession(t, vic)
		c = limitedUser{sc, csrf}
	}
	signIn()
	status := func(method, path string) int {
		t.Helper()
		return e.asLimited(t, c, method, path, nil).StatusCode
	}
	lib, other := "/api/v1/repositories/"+testutil.RolesBound, "/api/v1/repositories/"+testutil.RolesUnbound
	audit := "/api/v1/audit?repo=" + testutil.RolesBound
	check := func(what string, libCode, otherCode, auditCode int) {
		t.Helper()
		if got := status(http.MethodGet, lib); got != libCode {
			t.Errorf("%s: read %s = %d, want %d", what, testutil.RolesBound, got, libCode)
		}
		if got := status(http.MethodGet, other); got != otherCode {
			t.Errorf("%s: read %s = %d, want %d", what, testutil.RolesUnbound, got, otherCode)
		}
		if got := status(http.MethodGet, audit); got != auditCode {
			t.Errorf("%s: audit log of %s = %d, want %d", what, testutil.RolesBound, got, auditCode)
		}
	}
	// With nothing granted the person's session ends at its next request.
	const out = http.StatusUnauthorized
	check("no binding", out, out, out)

	post := func(what, path string, b map[string]any, v any) {
		t.Helper()
		r := e.do(t, http.MethodPost, path, admin(), b)
		if expect(t, what, r, http.StatusCreated, ""); v != nil && decode(t, r, v) != nil {
			t.Fatalf("%s: %s", what, body(r))
		}
	}
	var g groupResp
	var b bindingResp
	post("role", rolesPath, map[string]any{"name": "auditor", "actions": []string{"read", "audit"}}, nil)
	post("group", groupsPath, map[string]any{"name": "team"}, &g)
	post("binding", bindingsPath, map[string]any{"repositories": []string{"li?"}, "role": "auditor", "group_id": g.ID}, &b)
	signIn()
	check("not a member yet", out, out, out)

	expect(t, "add", e.do(t, http.MethodPut, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	signIn()
	check("a member", http.StatusOK, http.StatusNotFound, http.StatusOK)
	var me struct {
		Role   string `json:"role"`
		Grants []struct {
			Repositories []string `json:"repositories"`
			Actions      []string `json:"actions"`
		} `json:"grants"`
	}
	r := e.asLimited(t, c, http.MethodGet, "/api/v1/me", nil)
	if expect(t, "me", r, http.StatusOK, ""); decode(t, r, &me) != nil || me.Role != "none" || len(me.Grants) != 1 ||
		strings.Join(me.Grants[0].Repositories, " ") != "li?" || strings.Join(me.Grants[0].Actions, " ") != "read audit" {
		t.Errorf("me = %s", body(r))
	}
	// The role gives no more than its actions, and nothing registry-wide.
	if got := e.asLimited(t, c, http.MethodPost, "/api/v1/promotions", promotion(testutil.RolesBound, testutil.RolesBound, false)).StatusCode; got != http.StatusForbidden {
		t.Errorf("an auditor promotes: %d", got)
	}
	for _, path := range []string{"/api/v1/users", rolesPath, groupsPath, bindingsPath, "/api/v1/audit"} {
		if got := status(http.MethodGet, path); got != http.StatusForbidden {
			t.Errorf("an auditor of one repository reads %s: %d", path, got)
		}
	}

	expect(t, "narrow the role", e.do(t, http.MethodPut, rolesPath+"/auditor", admin(), map[string]any{"actions": []string{"read"}}), http.StatusOK, "")
	check("the role without audit", http.StatusOK, http.StatusNotFound, http.StatusForbidden)

	expect(t, "remove", e.do(t, http.MethodDelete, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	// The session that was open while they were a member, with no new
	// sign-in: the removal reaches its next request.
	check("removed from the group", out, out, out)

	expect(t, "add again", e.do(t, http.MethodPut, memberPath(g.ID, vic.ID), admin(), nil), http.StatusNoContent, "")
	signIn()
	check("a member again", http.StatusOK, http.StatusNotFound, http.StatusForbidden)
	expect(t, "delete the binding", e.do(t, http.MethodDelete, bindingPath(b.ID), admin(), nil), http.StatusNoContent, "")
	check("the binding deleted", out, out, out)

	// A binding limited to paths lets the person in and shows them nothing
	// here: the API shows a repository as a whole.
	post("paths", bindingsPath, map[string]any{"repositories": []string{testutil.RolesBound}, "paths": []string{"@acme/*"}, "role": "maintainer", "user_id": vic.ID}, nil)
	signIn()
	check("limited to paths", http.StatusNotFound, http.StatusNotFound, http.StatusForbidden)
}
