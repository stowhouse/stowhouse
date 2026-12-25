package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/ui"
)

// TestCustomRoleAndUserGroupPages creates a custom role and a group of
// users through the pages, adds a member, binds the role to the group on a
// pattern of names with paths, sees all of it on the user's page, and
// takes it apart again; a viewer sees none of the pages.
func TestCustomRoleAndUserGroupPages(t *testing.T) {
	e := newEnvConfig(t, true, nil, rolesOn)
	sc, csrf := e.signIn(t, "alice", "admins")
	vic := e.addLocal(t, meta.User{Username: "vic", Role: meta.UserRoleNone})
	post := func(path string, v url.Values) reply {
		t.Helper()
		v.Set("csrf", csrf)
		return e.post(t, path, v, sc)
	}

	r := e.get(t, ui.RolesPath, sc)
	wantHeaders(t, "roles", r)
	wantIn(t, "roles", mainContent(t, r.body), "reader", "publisher", "maintainer", "built in", "read, write, annotate, promote, delete, audit", ui.NewRolePath)
	wantIn(t, "navigation", r.body, `<a href="/ui/roles" aria-current="page">`, `<a href="/ui/user-groups">`)

	wantIn(t, "new role", e.get(t, ui.NewRolePath, sc).body, `id="action-read" name="actions" value="read" checked`, `id="action-audit"`)
	r = post(ui.NewRolePath, url.Values{"name": {"Janitor " + hostile}, "actions": {"write"}})
	if r.code != http.StatusBadRequest {
		t.Errorf("bad role = %d", r.code)
	}
	wantIn(t, "bad role", r.body, `id="name-error"`, `id="actions-error"`, `value="write" checked`)
	wantNotIn(t, "bad role", r.body, "<script>alert")
	r = post(ui.NewRolePath, url.Values{"name": {"janitor"}, "description": {"Cleans up"}, "actions": {"read", "delete"}})
	if r.code != http.StatusSeeOther || r.header.Get("Location") != ui.RolesPath+"/janitor?done=created" {
		t.Fatalf("create role = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	wantIn(t, "role", e.get(t, r.header.Get("Location"), sc).body, "Custom role created", `value="delete" checked`, "Cleans up")
	if r := post(ui.NewRolePath, url.Values{"name": {"janitor"}, "actions": {"read"}}); r.code != http.StatusConflict {
		t.Errorf("second role of the name = %d", r.code)
	}
	if r := post(ui.RolesPath+"/janitor", url.Values{"actions": {"read", "delete", "audit"}}); r.code != http.StatusSeeOther {
		t.Errorf("change role = %d\n%s", r.code, r.body)
	}
	wantIn(t, "roles with a custom one", mainContent(t, e.get(t, ui.RolesPath, sc).body), "janitor", "custom", "read, delete, audit")
	if r := post(ui.RolesPath+"/reader", url.Values{"actions": {"read", "delete"}}); r.code != http.StatusBadRequest {
		t.Errorf("change a built-in role = %d", r.code)
	}

	r = e.get(t, ui.UserGroupsPath, sc)
	wantHeaders(t, "groups", r)
	wantIn(t, "groups", mainContent(t, r.body), "No user groups yet", ui.NewUserGroupPath)
	r = post(ui.NewUserGroupPath, url.Values{"name": {""}, "mappings": {"https://other.example | x\n"}})
	if r.code != http.StatusBadRequest {
		t.Errorf("bad group = %d", r.code)
	}
	wantIn(t, "bad group", r.body, `id="name-error"`, `id="mappings-error"`)
	r = post(ui.NewUserGroupPath, url.Values{"name": {"platform " + hostile}, "mappings": {"engineers\n"}})
	if r.code != http.StatusSeeOther || r.header.Get("Location") != ui.UserGroupsPath+"/1?done=created" {
		t.Fatalf("create group = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	group := ui.UserGroupsPath + "/1"
	r = e.get(t, r.header.Get("Location"), sc)
	wantHeaders(t, "group", r)
	wantIn(t, "group", r.body, "User group created", e.idp.URL+" | engineers", "No members added here", `<option value="`+id(vic.ID)+`">vic (local, none)`)
	wantNotIn(t, "group", r.body, "<script>alert")

	if r := post(group+"/members", url.Values{"user_id": {""}}); r.code != http.StatusBadRequest || !strings.Contains(r.body, "Not added") {
		t.Errorf("add nobody = %d", r.code)
	}
	if r := post(group+"/members", url.Values{"user_id": {id(vic.ID)}}); r.code != http.StatusSeeOther || r.header.Get("Location") != group+"?done=added" {
		t.Fatalf("add member = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	wantIn(t, "members", between(e.get(t, group, sc).body, `id="members-h"`, "</section>"), ">vic<", group+"/members/"+id(vic.ID)+"/remove")

	// The binding form offers the group and the custom role, and takes a
	// scope.
	r = e.get(t, ui.NewRoleBindingPath+"?group_id=1", sc)
	wantIn(t, "binding form", r.body, `<option value="1" selected>`, `<option value="janitor">janitor: custom: read, delete, audit</option>`, `name="repositories"`, `name="exclude_paths"`)
	r = post(ui.NewRoleBindingPath, url.Values{"group_id": {"1"}, "role": {"janitor"}, "repositories": {"np*, pypi"}, "paths": {"@acme/* a//b"}})
	if r.code != http.StatusBadRequest {
		t.Errorf("bad scope = %d", r.code)
	}
	wantIn(t, "bad scope", r.body, `id="paths-error"`, `<details open>`, `value="np*, pypi"`)
	r = post(ui.NewRoleBindingPath, url.Values{"group_id": {"1"}, "role": {"janitor"}, "repositories": {"np*, pypi"}, "paths": {"@acme/*"}, "exclude_paths": {"@acme/secret"}})
	if r.code != http.StatusSeeOther || r.header.Get("Location") != bindingPath(1)+"?done=created" {
		t.Fatalf("create binding = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	r = e.get(t, bindingPath(1), sc)
	wantHeaders(t, "binding", r)
	wantIn(t, "binding", r.body, "janitor on np*, pypi", `href="/ui/user-groups/1"`, "user group", "<code>np*</code>", "only paths", "<code>@acme/*</code>",
		"not paths", "<code>@acme/secret</code>", "read, delete, audit", "by name", "limited to paths", `<option value="maintainer">`)
	if r := post(bindingPath(1), url.Values{"role": {"reader"}}); r.code != http.StatusSeeOther {
		t.Errorf("change a scoped binding's role = %d\n%s", r.code, r.body)
	}
	if r := post(bindingPath(1), url.Values{"role": {"janitor"}}); r.code != http.StatusSeeOther {
		t.Errorf("change it back = %d\n%s", r.code, r.body)
	}
	wantIn(t, "bindings of the role", mainContent(t, e.get(t, ui.RoleBindingsPath+"?role=janitor", sc).body), `href="`+bindingPath(1)+`"`, "Only bindings of the role")
	wantNotIn(t, "bindings of another role", mainContent(t, e.get(t, ui.RoleBindingsPath+"?role=reader", sc).body), `href="`+bindingPath(1)+`"`)
	wantIn(t, "group with a binding", between(e.get(t, group, sc).body, `id="bindings-h"`, "</section>"), "janitor", `href="`+bindingPath(1)+`"`)
	wantIn(t, "user page", between(e.get(t, "/ui/users/"+id(vic.ID), sc).body, `id="access-h"`, "</section>"), "janitor", "the user group", `href="/ui/user-groups/1"`, "<code>np*</code>")

	// A role in use stays.
	if r := post(ui.RolesPath+"/janitor/delete", url.Values{}); r.code != http.StatusConflict || !strings.Contains(r.body, "a role binding names the custom role") {
		t.Errorf("delete a role in use = %d\n%s", r.code, r.body)
	}

	for _, p := range []string{ui.NewRolePath, ui.RolesPath + "/janitor", ui.RolesPath + "/janitor/delete", ui.NewUserGroupPath, group, group + "/delete",
		group + "/members", group + "/members/" + id(vic.ID) + "/remove"} {
		if r := e.post(t, p, url.Values{"csrf": {"wrong"}, "name": {"x"}}, sc); r.code != http.StatusForbidden {
			t.Errorf("POST %s with a wrong CSRF token = %d", p, r.code)
		}
		if r := e.send(t, http.MethodPost, p, url.Values{"name": {"x"}}, map[string]string{"Origin": "https://evil.example"}, sc); r.code != http.StatusForbidden {
			t.Errorf("POST %s from another origin = %d", p, r.code)
		}
	}
	vc, vcsrf := e.signIn(t, "vera", "viewers")
	for _, p := range []string{ui.RolesPath, ui.NewRolePath, ui.RolesPath + "/janitor", ui.UserGroupsPath, ui.NewUserGroupPath, group} {
		if r := e.get(t, p, vc); r.code != http.StatusForbidden {
			t.Errorf("viewer GET %s = %d", p, r.code)
		}
	}
	for _, p := range []string{ui.RolesPath + "/janitor/delete", group + "/delete", group + "/members/" + id(vic.ID) + "/remove"} {
		if r := e.post(t, p, url.Values{"csrf": {vcsrf}}, vc); r.code != http.StatusForbidden {
			t.Errorf("viewer POST %s = %d", p, r.code)
		}
	}
	wantNotIn(t, "a viewer's navigation", e.get(t, "/ui/", vc).body, `href="/ui/user-groups"`, `href="/ui/roles"`)

	if r := post(group+"/members/"+id(vic.ID)+"/remove", url.Values{}); r.code != http.StatusSeeOther || r.header.Get("Location") != group+"?done=removed" {
		t.Errorf("remove member = %d to %q", r.code, r.header.Get("Location"))
	}
	if r := post(group, url.Values{"name": {"platform"}, "mappings": {""}}); r.code != http.StatusSeeOther {
		t.Errorf("change group = %d\n%s", r.code, r.body)
	}
	if r := post(group+"/delete", url.Values{}); r.code != http.StatusSeeOther || r.header.Get("Location") != ui.UserGroupsPath+"?done=deleted" {
		t.Errorf("delete group = %d to %q", r.code, r.header.Get("Location"))
	}
	if r := e.get(t, group, sc); r.code != http.StatusNotFound {
		t.Errorf("deleted group = %d", r.code)
	}
	if r := e.get(t, bindingPath(1), sc); r.code != http.StatusNotFound {
		t.Errorf("the deleted group's binding = %d", r.code)
	}
	if r := post(ui.RolesPath+"/janitor/delete", url.Values{}); r.code != http.StatusSeeOther || r.header.Get("Location") != ui.RolesPath+"?done=deleted" {
		t.Errorf("delete role = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
}
