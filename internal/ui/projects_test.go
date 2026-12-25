package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/ui"
)

func projectsOn(c *config.Config) {
	c.Auth.RepositoryRoles.Enabled = true
	c.Projects.Enabled = true
	c.Projects.Repositories.Formats = []string{"npm"}
	c.Projects.Repositories.RequiredPolicy = []string{"cooldown"}
}

// TestProjectPages makes a project through the pages as an admin, gives an
// identity provider's group its administration through a user group, and
// then, signed in as someone of that group, creates a repository, shares
// it, adds a member, mints a token and sees the changes; the pages of the
// registry stay closed to them, and so does another project.
func TestProjectPages(t *testing.T) {
	e := newEnvConfig(t, true, nil, projectsOn)
	sc, csrf := e.signIn(t, "alice", "admins")
	post := func(c *http.Cookie, csrf, path string, v url.Values) reply {
		t.Helper()
		v.Set("csrf", csrf)
		return e.post(t, path, v, c)
	}
	moved := func(what string, r reply, to string) {
		t.Helper()
		if r.code != http.StatusSeeOther || r.header.Get("Location") != to {
			t.Fatalf("%s = %d to %q, want a redirect to %q\n%s", what, r.code, r.header.Get("Location"), to, mainContent(t, r.body))
		}
	}

	r := e.get(t, ui.ProjectsPath, sc)
	wantHeaders(t, "projects", r)
	wantIn(t, "projects", mainContent(t, r.body), "No projects yet", "New project")
	wantIn(t, "navigation", r.body, `<a href="/ui/projects" aria-current="page">`)
	r = post(sc, csrf, ui.ProjectsPath, url.Values{"key": {"Pay " + hostile}, "name": {""}, "quota_bytes": {"lots"}})
	if r.code != http.StatusBadRequest {
		t.Errorf("bad project = %d", r.code)
	}
	wantIn(t, "bad project", r.body, `id="quota_bytes-error"`)
	wantNotIn(t, "bad project", r.body, "<script>alert")
	if r := post(sc, csrf, ui.ProjectsPath, url.Values{"key": {"Pay"}, "name": {"x"}}); r.code != http.StatusBadRequest || !strings.Contains(r.body, `id="key-error"`) {
		t.Errorf("bad key = %d", r.code)
	}
	pay := ui.ProjectsPath + "/pay"
	moved("create", post(sc, csrf, ui.ProjectsPath, url.Values{"key": {"pay"}, "name": {"Payments " + hostile}, "quota_bytes": {"1048576"}, "max_repositories": {"3"}}), pay+"?done=created")
	moved("create another", post(sc, csrf, ui.ProjectsPath, url.Values{"key": {"ops"}, "name": {"Operations"}}), ui.ProjectsPath+"/ops?done=created")
	r = e.get(t, pay+"?done=created", sc)
	wantHeaders(t, "project", r)
	wantIn(t, "project", r.body, "Project created", "No repositories in this project yet", "No members yet", "Delete project", "Assign an existing repository", "1.0 MiB")
	wantNotIn(t, "project", r.body, "<script>alert")

	// An admin assigns a repository of the file, whatever its name.
	moved("assign", post(sc, csrf, pay+"/assignments", url.Values{"repository": {"npm"}}), pay+"?done=assigned")
	if r := post(sc, csrf, ui.ProjectsPath+"/ops/assignments", url.Values{"repository": {"npm"}}); r.code != http.StatusConflict || !strings.Contains(r.body, "Not done") {
		t.Errorf("assign twice = %d", r.code)
	}

	// A user group mapped from the identity provider's group administers.
	moved("group", post(sc, csrf, ui.NewUserGroupPath, url.Values{"name": {"pay-admins"}, "mappings": {"payments-leads\n"}}), ui.UserGroupsPath+"/1?done=created")
	wantIn(t, "member form", e.get(t, pay, sc).body, `<option value="1">pay-admins (mapped from the identity provider)</option>`)
	if r := post(sc, csrf, pay+"/members", url.Values{"group_id": {"1"}, "role": {"viewer"}}); r.code != http.StatusBadRequest || !strings.Contains(r.body, "Not done") {
		t.Errorf("a member with a global role = %d", r.code)
	}
	moved("member", post(sc, csrf, pay+"/members", url.Values{"group_id": {"1"}, "role": {"admin"}}), pay+"?done=member")
	wantIn(t, "members", between(e.get(t, pay, sc).body, `id="members-h"`, "</section>"), "pay-admins", "project administrator", "mapped")

	// Someone of that group signs in: no role on the registry, and the
	// project to administer.
	pc, pcsrf := e.signIn(t, "pat", "payments-leads")
	r = e.get(t, ui.ProjectsPath, pc)
	wantIn(t, "own projects", mainContent(t, r.body), `href="/ui/projects/pay"`, "you administer it")
	wantNotIn(t, "own projects", mainContent(t, r.body), "/ui/projects/ops", "New project")
	wantIn(t, "navigation", r.body, `<a href="/ui/projects" aria-current="page">`)
	wantNotIn(t, "navigation", r.body, `href="/ui/users"`, `href="/ui/role-bindings"`)
	r = e.get(t, pay, pc)
	wantHeaders(t, "own project", r)
	wantIn(t, "own project", r.body, "New repository", "The quota and the limit are set by the registry", "cooldown", `value="pay-"`)
	wantNotIn(t, "own project", r.body, "Delete project", "Assign an existing repository", "Take out", `name="quota_bytes"`)
	for _, path := range []string{ui.ProjectsPath + "/ops", ui.ProjectsPath + "/nope"} {
		if r := e.get(t, path, pc); r.code != http.StatusNotFound {
			t.Errorf("GET %s as pay's administrator = %d", path, r.code)
		}
	}
	for _, path := range []string{ui.UserGroupsPath, ui.RoleBindingsPath, ui.RolesPath, "/ui/users", "/ui/settings"} {
		if r := e.get(t, path, pc); r.code != http.StatusForbidden {
			t.Errorf("GET %s as pay's administrator = %d", path, r.code)
		}
	}
	for what, r := range map[string]reply{
		"create a project": post(pc, pcsrf, ui.ProjectsPath, url.Values{"key": {"mine"}, "name": {"Mine"}}),
		"delete":           post(pc, pcsrf, pay+"/delete", url.Values{}),
		"assign":           post(pc, pcsrf, pay+"/assignments", url.Values{"repository": {"npm"}}),
		"take out":         post(pc, pcsrf, pay+"/assignments/npm/remove", url.Values{}),
	} {
		if r.code != http.StatusForbidden {
			t.Errorf("%s as pay's administrator = %d", what, r.code)
		}
	}
	if r := post(pc, pcsrf, ui.ProjectsPath+"/ops/members", url.Values{"group_id": {"1"}, "role": {"admin"}}); r.code != http.StatusNotFound {
		t.Errorf("join another project = %d", r.code)
	}

	// A repository inside the limits; one outside is refused on the page.
	for what, v := range map[string]url.Values{
		"a foreign name":   {"name": {"other-npm"}, "format": {"npm"}, "type": {"hosted"}},
		"a foreign format": {"name": {"pay-py"}, "format": {"pypi"}, "type": {"hosted"}},
		"a proxy":          {"name": {"pay-proxy"}, "format": {"npm"}, "type": {"proxy"}, "upstream": {"https://registry.npmjs.org/"}},
	} {
		if r := post(pc, pcsrf, pay+"/repositories", v); r.code != http.StatusBadRequest || !strings.Contains(r.body, "Not done") {
			t.Errorf("%s = %d\n%s", what, r.code, mainContent(t, r.body))
		}
	}
	moved("repository", post(pc, pcsrf, pay+"/repositories", url.Values{"name": {"pay-npm"}, "format": {"npm"}, "type": {"hosted"}}), pay+"?done=repo")
	moved("group repository", post(pc, pcsrf, pay+"/repositories", url.Values{"name": {"pay-all"}, "format": {"npm"}, "type": {"group"}, "members": {"pay-npm, npm"}}), pay+"?done=repo")
	if r := post(pc, pcsrf, pay+"/repositories", url.Values{"name": {"pay-more"}, "format": {"npm"}, "type": {"hosted"}}); r.code != http.StatusConflict {
		t.Errorf("a repository past the project's limit = %d", r.code)
	}
	wantIn(t, "repositories", between(e.get(t, pay, pc).body, `id="repos-h"`, "</section>"), `href="/ui/repositories/pay-npm"`, "npm hosted", "made at runtime", "configuration file")
	moved("share", post(pc, pcsrf, pay+"/repositories/pay-npm/sharing", url.Values{"share": {"some"}, "projects": {"ops"}}), pay+"?done=shared")
	wantIn(t, "shared", between(e.get(t, pay, pc).body, `id="repos-h"`, "</section>"), "<code>ops</code>, to read")
	if r := post(pc, pcsrf, pay+"/repositories/pay-npm/sharing", url.Values{"share": {"some"}, "projects": {"nope"}}); r.code != http.StatusBadRequest {
		t.Errorf("share with a missing project = %d", r.code)
	}
	if r := e.get(t, ui.RepositoriesPath+"/pay-npm", pc); r.code != http.StatusOK {
		t.Errorf("the repository's page as the project's administrator = %d", r.code)
	}

	// A token of the project, shown once.
	if r := post(pc, pcsrf, pay+"/tokens", url.Values{"name": {"ci"}, "repositories": {"pay-npm"}, "scopes": {"read"}}); r.code != http.StatusBadRequest {
		t.Errorf("a token without the prefix = %d", r.code)
	}
	r = post(pc, pcsrf, pay+"/tokens", url.Values{"name": {"pay-ci"}, "repositories": {"pay-npm"}, "scopes": {"read", "write"}})
	m := regexp.MustCompile(`readonly[^>]*>([^<]+)</textarea>`).FindStringSubmatch(r.body)
	if r.code != http.StatusOK || m == nil || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("create token = %d, cache %q\n%s", r.code, r.header.Get("Cache-Control"), mainContent(t, r.body))
	}
	if r := e.send(t, http.MethodGet, "/repository/pay-npm/nothing", nil, map[string]string{"Authorization": "Bearer " + m[1]}); r.code != http.StatusNotFound {
		t.Errorf("the project's token in its repository = %d", r.code)
	}
	if r := e.send(t, http.MethodGet, "/repository/npm/nothing", nil, map[string]string{"Authorization": "Bearer " + m[1]}); r.code != http.StatusForbidden {
		t.Errorf("the project's token in a repository it does not name = %d", r.code)
	}
	wantNotIn(t, "tokens later", e.get(t, pay, pc).body, m[1])
	moved("revoke", post(pc, pcsrf, pay+"/tokens/pay-ci/revoke", url.Values{}), pay+"?done=revoked")
	if r := post(pc, pcsrf, pay+"/tokens/automation/revoke", url.Values{}); r.code != http.StatusNotFound {
		t.Errorf("revoke a token of the registry = %d", r.code)
	}

	// Settings: the name is theirs, the limits are not.
	moved("rename", post(pc, pcsrf, pay, url.Values{"name": {"Pay"}, "quota_bytes": {"0"}, "max_repositories": {"99"}}), pay+"?done=changed")
	r = e.get(t, pay, pc)
	wantIn(t, "settings", between(r.body, `id="settings-h"`, "</section>"), `value="Pay"`, "1.0 MiB", "<dd>3</dd>")
	wantIn(t, "changes", between(r.body, `id="audit-h"`, "</section>"), "project_create", "project_member_add", "project_repository_share", "project_update")
	wantIn(t, "usage", between(r.body, `id="usage-h"`, "</section>"), "of a quota of 1.0 MiB", "pay-npm")

	// The repository goes, the admin empties and deletes the project.
	moved("delete group", post(pc, pcsrf, pay+"/repositories/pay-all/delete", url.Values{}), pay+"?done=norepo")
	moved("delete repository", post(pc, pcsrf, pay+"/repositories/pay-npm/delete", url.Values{}), pay+"?done=norepo")
	if r := post(pc, pcsrf, pay+"/repositories/npm/delete", url.Values{}); r.code != http.StatusConflict {
		t.Errorf("delete a repository of the file = %d", r.code)
	}
	if r := post(sc, csrf, pay+"/delete", url.Values{}); r.code != http.StatusConflict {
		t.Errorf("delete a project with a repository = %d", r.code)
	}
	moved("take out", post(sc, csrf, pay+"/assignments/npm/remove", url.Values{}), pay+"?done=released")
	moved("delete project", post(sc, csrf, pay+"/delete", url.Values{}), ui.ProjectsPath+"?done=deleted")
	wantIn(t, "deleted", e.get(t, ui.ProjectsPath+"?done=deleted", sc).body, "Project deleted")
	for _, action := range []string{"project_create", "project_delete", "project_member_add", "project_repository_add", "project_repository_remove", "project_repository_share", "project_update"} {
		if !strings.Contains(e.audit.String(), action) {
			t.Errorf("no audit event %s", action)
		}
	}
}

// TestProjectPagesOff: without projects.enabled the navigation has no
// projects and their pages are not found.
func TestProjectPagesOff(t *testing.T) {
	e := newEnvConfig(t, true, nil, rolesOn)
	sc, csrf := e.signIn(t, "alice", "admins")
	r := e.get(t, ui.ProjectsPath, sc)
	if r.code != http.StatusNotFound {
		t.Errorf("the projects with projects off = %d", r.code)
	}
	wantIn(t, "projects off", mainContent(t, r.body), "Projects are off")
	wantNotIn(t, "projects off", r.body, `href="/ui/projects"`, "New project")
	if r := e.get(t, ui.ProjectsPath+"/pay", sc); r.code != http.StatusNotFound {
		t.Errorf("a project's page with projects off = %d", r.code)
	}
	if r := e.post(t, ui.ProjectsPath, url.Values{"csrf": {csrf}, "key": {"pay"}, "name": {"Pay"}}, sc); r.code != http.StatusNotFound {
		t.Errorf("create with projects off = %d", r.code)
	}
}

// The pages of projects are missing while projects are off, as in
// TestRolesWalk, which wants every route classified; TestProjectPages
// holds who opens them when on. They are classified here, not in the
// table of roles_test.go, to keep that table's lines as they are.
func init() {
	for _, p := range []string{
		"GET /ui/projects",
		"POST /ui/projects",
		"GET /ui/projects/{key}",
		"POST /ui/projects/{key}",
		"POST /ui/projects/{key}/delete",
		"POST /ui/projects/{key}/repositories",
		"POST /ui/projects/{key}/repositories/{name}/sharing",
		"POST /ui/projects/{key}/repositories/{name}/delete",
		"POST /ui/projects/{key}/assignments",
		"POST /ui/projects/{key}/assignments/{name}/remove",
		"POST /ui/projects/{key}/members",
		"POST /ui/projects/{key}/members/{id}",
		"POST /ui/projects/{key}/members/{id}/remove",
		"POST /ui/projects/{key}/role-bindings",
		"POST /ui/projects/{key}/role-bindings/{id}/delete",
		"POST /ui/projects/{key}/tokens",
		"POST /ui/projects/{key}/tokens/{name}/revoke",
	} {
		pages[p] = noPage
	}
}
