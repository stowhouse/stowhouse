package api_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// refused is must for a request that has to be refused with want and, for
// a 400, with a problem at field.
func (w *projectsWorld) refused(t *testing.T, what, who, method, path string, body any, want int, field string, hdr ...string) {
	t.Helper()
	r := w.as(t, who, method, path, body, hdr...)
	var p struct{ Field, Error string }
	_ = decode(t, r, &p)
	if r.StatusCode != want || field != "" && p.Field != field {
		t.Errorf("%s: %s %s as %s = %d at %q, want %d at %q: %s", what, method, path, who, r.StatusCode, p.Field, want, field, r.Body)
	}
}

// TestProjectsBoundaries is what a project's administrator cannot do
// (ADR 0156): give a role on the registry, bind outside the project,
// change what a custom role allows, or raise their own rights; and that
// what a membership gives ends with it. On both stores.
func TestProjectsBoundaries(t *testing.T) {
	projectsStores(t, projectsConfig, func(t *testing.T, w *projectsWorld) {
		w.seed(t)
		const pa = projectsOwnAdmin
		self := strconv.FormatInt(w.ids[pa], 10)
		other := w.projectsUser(t, "someone")
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/roles", map[string]any{"name": "qa", "actions": []string{"read", "annotate"}}, http.StatusCreated)

		// No role on the registry, for anyone.
		w.refused(t, "raise own role", pa, http.MethodPut, "/api/v1/users/"+self+"/role", map[string]any{"role": "admin"}, http.StatusForbidden, "")
		w.refused(t, "give a global role", pa, http.MethodPut, "/api/v1/users/"+strconv.FormatInt(other, 10)+"/role", map[string]any{"role": "viewer"}, http.StatusForbidden, "")
		for _, role := range []string{"viewer", "none", "Admin", "owner", ""} {
			w.refused(t, "a member with the role "+role, pa, http.MethodPost, "/api/v1/projects/pay/members", map[string]any{"user_id": other, "role": role}, http.StatusBadRequest, "role")
		}
		// The role admin of a member is the project's, not the registry's.
		m := w.must(t, pa, http.MethodPost, "/api/v1/projects/pay/members", map[string]any{"user_id": other, "role": "admin"}, http.StatusCreated)
		u, err := w.st.GetUser(t.Context(), other)
		if err != nil || u.Role != meta.UserRoleNone {
			t.Errorf("a project's admin has the global role %q, %v", u.Role, err)
		}
		w.must(t, pa, http.MethodDelete, "/api/v1/projects/pay/members/"+projectsID(t, m), nil, http.StatusNoContent)

		// No binding outside the project.
		bind := func(body map[string]any) map[string]any {
			body["user_id"], body["role"] = other, "reader"
			return body
		}
		w.refused(t, "bind on the registry's route", pa, http.MethodPost, "/api/v1/role-bindings", bind(map[string]any{"repository": "pay-npm"}), http.StatusForbidden, "")
		for what, body := range map[string]map[string]any{
			"another project's repository": {"repository": "ops-npm"},
			"a repository of no project":   {"repository": "outside"},
			"a repository that is missing": {"repository": "pay-nope"},
			"no repository":                {},
		} {
			w.refused(t, "bind on "+what, pa, http.MethodPost, "/api/v1/projects/pay/role-bindings", bind(body), http.StatusBadRequest, "repository")
		}
		for what, body := range map[string]map[string]any{
			"every repository":     {"repositories": []string{"*"}},
			"a pattern of its own": {"repositories": []string{"pay-*"}},
			"paths":                {"repository": "pay-npm", "paths": []string{"*"}},
			"excluded paths":       {"repository": "pay-npm", "exclude_paths": []string{"x"}},
		} {
			w.refused(t, "bind on "+what, pa, http.MethodPost, "/api/v1/projects/pay/role-bindings", bind(body), http.StatusBadRequest, "repositories")
		}
		w.refused(t, "bind through the other project", pa, http.MethodPost, "/api/v1/projects/ops/role-bindings", bind(map[string]any{"repository": "ops-npm"}), http.StatusNotFound, "")
		w.refused(t, "bind a role that is none", pa, http.MethodPost, "/api/v1/projects/pay/role-bindings", map[string]any{"repository": "pay-npm", "user_id": other, "role": "admin"}, http.StatusBadRequest, "role")
		// Bindings that are not the project's are missing, by either path.
		theirs := w.spareBinding(t, "ops-user", "ops-npm")
		pattern := projectsID(t, w.must(t, projectsAdmin, http.MethodPost, "/api/v1/role-bindings",
			map[string]any{"repositories": []string{"pay-*"}, "user_id": other, "role": "reader"}, http.StatusCreated))
		for what, id := range map[string]string{"another project's": theirs, "a pattern's": pattern} {
			w.refused(t, "change "+what+" binding", pa, http.MethodPut, "/api/v1/projects/pay/role-bindings/"+id, map[string]any{"role": "maintainer"}, http.StatusNotFound, "")
			w.refused(t, "delete "+what+" binding", pa, http.MethodDelete, "/api/v1/projects/pay/role-bindings/"+id, nil, http.StatusNotFound, "")
			w.refused(t, "delete "+what+" binding on the registry's route", pa, http.MethodDelete, "/api/v1/role-bindings/"+id, nil, http.StatusForbidden, "")
		}
		var list struct {
			RoleBindings []struct {
				ID         int64
				Repository string
			} `json:"role_bindings"`
		}
		own := w.must(t, pa, http.MethodPost, "/api/v1/projects/pay/role-bindings", map[string]any{"repository": "pay-npm", "user_id": other, "role": "qa"}, http.StatusCreated)
		if err := decode(t, w.must(t, pa, http.MethodGet, "/api/v1/projects/pay/role-bindings", nil, http.StatusOK), &list); err != nil {
			t.Fatal(err)
		}
		if len(list.RoleBindings) != 1 || strconv.FormatInt(list.RoleBindings[0].ID, 10) != projectsID(t, own) {
			t.Errorf("the project's bindings = %+v", list.RoleBindings)
		}

		// A custom role's definition is the registry's.
		w.refused(t, "change a custom role", pa, http.MethodPut, "/api/v1/roles/qa", map[string]any{"actions": []string{"read", "write", "delete"}}, http.StatusForbidden, "")
		w.refused(t, "make a custom role", pa, http.MethodPost, "/api/v1/roles", map[string]any{"name": "mine", "actions": []string{"read"}}, http.StatusForbidden, "")
		w.refused(t, "delete a custom role", pa, http.MethodDelete, "/api/v1/roles/qa", nil, http.StatusForbidden, "")

		// Nothing that raises their own rights.
		w.must(t, projectsAdmin, http.MethodPut, "/api/v1/projects/pay", map[string]any{"name": "Pay", "quota_bytes": 1000, "max_repositories": 50}, http.StatusOK)
		var p struct {
			Name            string
			QuotaBytes      int64 `json:"quota_bytes"`
			MaxRepositories int   `json:"max_repositories"`
		}
		if err := decode(t, w.must(t, pa, http.MethodPut, "/api/v1/projects/pay", map[string]any{"name": "Mine", "quota_bytes": 0, "max_repositories": 0}, http.StatusOK), &p); err != nil ||
			p.Name != "Mine" || p.QuotaBytes != 1000 || p.MaxRepositories != 50 {
			t.Errorf("a project's administrator changed its limits: %+v, %v", p, err)
		}
		w.refused(t, "change the key", pa, http.MethodPut, "/api/v1/projects/pay", map[string]any{"key": "ops", "name": "x"}, http.StatusBadRequest, "key")
		w.refused(t, "join the other project", pa, http.MethodPost, "/api/v1/projects/ops/members", map[string]any{"user_id": w.ids[pa], "role": "admin"}, http.StatusNotFound, "")
		w.refused(t, "take a repository", pa, http.MethodPut, "/api/v1/projects/pay/assignments/outside", nil, http.StatusForbidden, "")
		w.refused(t, "take another project's repository", pa, http.MethodPut, "/api/v1/projects/pay/assignments/ops-npm", nil, http.StatusForbidden, "")
		w.refused(t, "release a repository", pa, http.MethodDelete, "/api/v1/projects/pay/assignments/pay-npm", nil, http.StatusForbidden, "")
		w.refused(t, "create a repository of the registry", pa, http.MethodPost, "/api/v1/repositories", projectsHosted("pay-direct"), http.StatusForbidden, "")
		w.refused(t, "change a repository on the registry's route", pa, http.MethodPut, "/api/v1/repositories/pay-npm", projectsHosted("pay-npm"), http.StatusForbidden, "", "If-Match", w.version(t, "pay-npm"))
		w.refused(t, "delete a repository on the registry's route", pa, http.MethodDelete, "/api/v1/repositories/pay-npm", nil, http.StatusForbidden, "", "If-Match", w.version(t, "pay-npm"))
		w.refused(t, "make a rule", pa, http.MethodPost, "/api/v1/rules", map[string]any{"name": "lax", "type": "min-age", "min_age": "1s"}, http.StatusForbidden, "")
		w.refused(t, "mint a registry token", pa, http.MethodPost, "/api/v1/tokens", map[string]any{"name": "wide", "repositories": []string{"*"}, "scopes": []string{"read", "admin"}}, http.StatusBadRequest, "")
		// Another project's objects through the own project's routes.
		w.refused(t, "read another project's repository", pa, http.MethodGet, "/api/v1/projects/pay/repositories/ops-npm", nil, http.StatusNotFound, "")
		w.refused(t, "change another project's repository", pa, http.MethodPut, "/api/v1/projects/pay/repositories/ops-npm", projectsHosted("ops-npm"), http.StatusNotFound, "", "If-Match", w.version(t, "ops-npm"))
		w.refused(t, "delete another project's repository", pa, http.MethodDelete, "/api/v1/projects/pay/repositories/ops-npm", nil, http.StatusNotFound, "", "If-Match", w.version(t, "ops-npm"))
		w.refused(t, "share another project's repository", pa, http.MethodPut, "/api/v1/projects/pay/repositories/ops-npm/sharing", map[string]any{"all": true}, http.StatusNotFound, "")
		w.refused(t, "delete a repository of no project", pa, http.MethodDelete, "/api/v1/projects/pay/repositories/outside", nil, http.StatusNotFound, "", "If-Match", `"1"`)
		opsMember := w.must(t, projectsAdmin, http.MethodGet, "/api/v1/projects/ops/members", nil, http.StatusOK)
		var ms struct{ Members []struct{ ID int64 } }
		if err := decode(t, opsMember, &ms); err != nil || len(ms.Members) != 1 {
			t.Fatalf("members of ops = %s", opsMember.Body)
		}
		theirMember := strconv.FormatInt(ms.Members[0].ID, 10)
		w.refused(t, "change another project's member", pa, http.MethodPut, "/api/v1/projects/pay/members/"+theirMember, map[string]any{"role": "reader"}, http.StatusNotFound, "")
		w.refused(t, "remove another project's member", pa, http.MethodDelete, "/api/v1/projects/pay/members/"+theirMember, nil, http.StatusNotFound, "")
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects/ops/tokens", map[string]any{"name": "ops-ci", "repositories": []string{"ops-npm"}, "scopes": []string{"read"}}, http.StatusCreated)
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/tokens", map[string]any{"name": "pay-looks-like", "repositories": []string{"*"}, "scopes": []string{"read"}}, http.StatusCreated)
		for _, name := range []string{"ops-ci", "pay-looks-like", "automation"} {
			w.refused(t, "revoke the token "+name, pa, http.MethodDelete, "/api/v1/projects/pay/tokens/"+name, nil, http.StatusNotFound, "")
			w.refused(t, "rotate the token "+name, pa, http.MethodPost, "/api/v1/projects/pay/tokens/"+name+"/rotate", map[string]any{}, http.StatusNotFound, "")
		}

		// A project's token is the project's and nothing else's.
		for what, body := range map[string]map[string]any{
			"name":            {"name": "ci", "repositories": []string{"pay-npm"}, "scopes": []string{"read"}},
			"repositories[0]": {"name": "pay-a", "repositories": []string{"ops-npm"}, "scopes": []string{"read"}},
			"scopes[1]":       {"name": "pay-b", "repositories": []string{"pay-npm"}, "scopes": []string{"read", "admin"}},
			"grants":          {"name": "pay-c", "grants": []map[string]any{{"repositories": []string{"*"}, "scopes": []string{"read"}}}},
		} {
			w.refused(t, "a token with a foreign "+what, pa, http.MethodPost, "/api/v1/projects/pay/tokens", body, http.StatusBadRequest, what)
		}
		w.refused(t, "a token on every repository", pa, http.MethodPost, "/api/v1/projects/pay/tokens",
			map[string]any{"name": "pay-d", "repositories": []string{"*"}, "scopes": []string{"read"}}, http.StatusBadRequest, "repositories[0]")
		var tok struct{ Token, Project string }
		if err := decode(t, w.must(t, pa, http.MethodPost, "/api/v1/projects/pay/tokens",
			map[string]any{"name": "pay-ci", "repositories": []string{"pay-npm"}, "scopes": []string{"read", "write"}}, http.StatusCreated), &tok); err != nil || tok.Project != "pay" {
			t.Fatalf("project token = %+v, %v", tok, err)
		}
		bearer := map[string]string{"Authorization": "Bearer " + tok.Token}
		if r := w.do(t, http.MethodGet, "/api/v1/projects/pay", bearer, nil); r.StatusCode != http.StatusForbidden {
			t.Errorf("a project's token on the admin API = %d", r.StatusCode)
		}
		if r := w.do(t, http.MethodGet, "/repository/pay-npm/nothing", bearer, nil); r.StatusCode != http.StatusNotFound {
			t.Errorf("a project's token in its repository = %d %s", r.StatusCode, r.Body)
		}
		for _, repo := range []string{"ops-npm", "outside", "npm"} {
			if r := w.do(t, http.MethodGet, "/repository/"+repo+"/nothing", bearer, nil); r.StatusCode != http.StatusForbidden && r.StatusCode != http.StatusUnauthorized {
				t.Errorf("a project's token in %s = %d %s", repo, r.StatusCode, r.Body)
			}
		}

		// What a membership gives: the member reads, the administrator
		// maintains, and neither sees the other project.
		for who, want := range map[string]int{pa: 200, projectsMember: 200, projectsPeer: 404, projectsOutsider: 404} {
			w.refused(t, "read pay-npm", who, http.MethodGet, "/api/v1/repositories/pay-npm", nil, want, "")
		}
		w.refused(t, "read the audit log as its administrator", pa, http.MethodGet, "/api/v1/audit?repo=pay-npm", nil, http.StatusOK, "")
		if a, b := w.as(t, pa, http.MethodGet, "/api/v1/audit?repo=ops-npm", nil), w.as(t, pa, http.MethodGet, "/api/v1/audit?repo=ops-nil", nil); a.StatusCode == http.StatusOK ||
			a.StatusCode != b.StatusCode || strings.ReplaceAll(string(a.Body), "ops-npm", "ops-nil") != string(b.Body) {
			t.Errorf("the audit log of the other project's repository = %d %s, of a missing one %d %s", a.StatusCode, a.Body, b.StatusCode, b.Body)
		}
		w.refused(t, "read the usage of the other project's repository", pa, http.MethodGet, "/api/v1/repositories/ops-npm/usage", nil, http.StatusNotFound, "")
		var me struct {
			Projects []struct {
				Key          string
				Admin        bool
				Repositories []string
			}
			RepositoryRoles []struct{ Repository, Role string } `json:"repository_roles"`
		}
		if err := decode(t, w.must(t, pa, http.MethodGet, "/api/v1/me", nil, http.StatusOK), &me); err != nil || len(me.Projects) != 1 ||
			me.Projects[0].Key != "pay" || !me.Projects[0].Admin || len(me.RepositoryRoles) != 1 || me.RepositoryRoles[0].Role != "maintainer" {
			t.Errorf("me = %+v, %v", me, err)
		}
		// Sharing is reading, for the other project's members.
		w.must(t, pa, http.MethodPut, "/api/v1/projects/pay/repositories/pay-npm/sharing", map[string]any{"projects": []string{"ops"}}, http.StatusOK)
		w.refused(t, "read what is shared", projectsPeer, http.MethodGet, "/api/v1/repositories/pay-npm", nil, http.StatusOK, "")
		w.refused(t, "read what is shared, from outside", projectsOutsider, http.MethodGet, "/api/v1/repositories/pay-npm", nil, http.StatusNotFound, "")
		w.refused(t, "administer what is shared", projectsPeer, http.MethodGet, "/api/v1/projects/pay/repositories/pay-npm", nil, http.StatusNotFound, "")
		w.refused(t, "administer what is shared through the own project", projectsPeer, http.MethodDelete, "/api/v1/projects/ops/repositories/pay-npm", nil, http.StatusNotFound, "", "If-Match", w.version(t, "pay-npm"))
		w.refused(t, "bind on what is shared", projectsPeer, http.MethodPost, "/api/v1/projects/ops/role-bindings", bind(map[string]any{"repository": "pay-npm"}), http.StatusBadRequest, "repository")
		w.refused(t, "read the audit log of what is shared", projectsPeer, http.MethodGet, "/api/v1/audit?repo=pay-npm", nil, http.StatusForbidden, "")
		w.refused(t, "share with a project that is missing", pa, http.MethodPut, "/api/v1/projects/pay/repositories/pay-npm/sharing", map[string]any{"projects": []string{"nope"}}, http.StatusBadRequest, "projects")
		w.refused(t, "share with all and some", pa, http.MethodPut, "/api/v1/projects/pay/repositories/pay-npm/sharing", map[string]any{"all": true, "projects": []string{"ops"}}, http.StatusBadRequest, "projects")

		// A group of a project has only what the project may read.
		group := func(name string, members ...string) map[string]any {
			return map[string]any{"name": name, "format": "npm", "type": "group", "group": map[string]any{"members": members}}
		}
		w.refused(t, "a group over another project's repository", pa, http.MethodPost, "/api/v1/projects/pay/repositories", group("pay-all", "pay-npm", "ops-npm"), http.StatusBadRequest, "group.members[1]")
		w.refused(t, "a group over a repository of no project", pa, http.MethodPost, "/api/v1/projects/pay/repositories", group("pay-all", "outside"), http.StatusBadRequest, "group.members[0]")
		w.refused(t, "a group over what is not shared, as an admin", projectsAdmin, http.MethodPost, "/api/v1/projects/pay/repositories", group("pay-all", "ops-npm"), http.StatusBadRequest, "group.members[0]")
		w.must(t, projectsPeer, http.MethodPost, "/api/v1/projects/ops/repositories", group("ops-all", "ops-npm", "pay-npm"), http.StatusCreated)
		// While that group has it, the share stays and so does the
		// repository's place in its project.
		w.refused(t, "end a share a group needs", pa, http.MethodPut, "/api/v1/projects/pay/repositories/pay-npm/sharing", map[string]any{}, http.StatusConflict, "")
		w.refused(t, "release a repository a group needs", projectsAdmin, http.MethodDelete, "/api/v1/projects/pay/assignments/pay-npm", nil, http.StatusConflict, "")
		w.must(t, pa, http.MethodPut, "/api/v1/projects/pay/repositories/pay-npm/sharing", map[string]any{"all": true}, http.StatusOK)
		w.must(t, projectsPeer, http.MethodPut, "/api/v1/projects/ops/repositories/ops-all", group("ops-all", "ops-npm"), http.StatusOK, "If-Match", w.version(t, "ops-all"))
		w.must(t, pa, http.MethodPut, "/api/v1/projects/pay/repositories/pay-npm/sharing", map[string]any{}, http.StatusOK)
		w.refused(t, "put it back after the share ended", projectsPeer, http.MethodPut, "/api/v1/projects/ops/repositories/ops-all", group("ops-all", "ops-npm", "pay-npm"), http.StatusBadRequest, "group.members[1]", "If-Match", w.version(t, "ops-all"))
		w.refused(t, "read what was shared", projectsPeer, http.MethodGet, "/api/v1/repositories/pay-npm", nil, http.StatusNotFound, "")

		// What a membership gave ends with it, at the next request.
		var mine struct {
			Members []struct {
				ID     int64
				UserID int64 `json:"user_id"`
			}
		}
		if err := decode(t, w.must(t, projectsAdmin, http.MethodGet, "/api/v1/projects/pay/members", nil, http.StatusOK), &mine); err != nil {
			t.Fatal(err)
		}
		ended := false
		defer func() {
			if !ended {
				t.Error("the administrator's membership was not found")
			}
		}()
		for _, m := range mine.Members {
			if m.UserID == w.ids[pa] {
				ended = true
				w.must(t, projectsAdmin, http.MethodDelete, "/api/v1/projects/pay/members/"+strconv.FormatInt(m.ID, 10), nil, http.StatusNoContent)
			}
		}
		for _, path := range []string{"/api/v1/projects/pay", "/api/v1/projects/pay/members", "/api/v1/repositories/pay-npm"} {
			if r := w.as(t, pa, http.MethodGet, path, nil); r.StatusCode != http.StatusForbidden && r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusUnauthorized {
				t.Errorf("GET %s after the membership ended = %d", path, r.StatusCode)
			}
		}
		// Deleting the project needs it empty, and revokes its tokens.
		w.refused(t, "delete a project with repositories", projectsAdmin, http.MethodDelete, "/api/v1/projects/pay", nil, http.StatusConflict, "")
		// A project's token stops where the repository stops being the
		// project's, though the token still names it.
		w.must(t, projectsAdmin, http.MethodDelete, "/api/v1/projects/pay/assignments/pay-npm", nil, http.StatusNoContent)
		if r := w.do(t, http.MethodGet, "/repository/pay-npm/nothing", bearer, nil); r.StatusCode != http.StatusForbidden && r.StatusCode != http.StatusUnauthorized {
			t.Errorf("a project's token in a repository that left the project = %d %s", r.StatusCode, r.Body)
		}
		w.refused(t, "read a repository that left the project", projectsMember, http.MethodGet, "/api/v1/repositories/pay-npm", nil, http.StatusUnauthorized, "")
	})
}

// TestProjectsRepositoryLimits is what projects.repositories lets a
// project's administrator make of a repository, and that an admin is not
// held to it.
func TestProjectsRepositoryLimits(t *testing.T) {
	projectsStores(t, projectsConfig, func(t *testing.T, w *projectsWorld) {
		w.seed(t)
		const pa = projectsOwnAdmin
		create := func(who string, spec map[string]any, want int, field string) {
			t.Helper()
			w.refused(t, "create "+spec["name"].(string), who, http.MethodPost, "/api/v1/projects/pay/repositories", spec, want, field)
		}
		with := func(base map[string]any, kv ...any) map[string]any {
			out := map[string]any{}
			for k, v := range base {
				out[k] = v
			}
			for i := 0; i+1 < len(kv); i += 2 {
				out[kv[i].(string)] = kv[i+1]
			}
			return out
		}
		proxy := func(name, url string, more ...any) map[string]any {
			up := map[string]any{"url": url}
			for i := 0; i+1 < len(more); i += 2 {
				up[more[i].(string)] = more[i+1]
			}
			return map[string]any{"name": name, "format": "npm", "type": "proxy", "policy": []string{"week"}, "upstream": up}
		}
		// The name is the project's.
		for _, name := range []string{"npm3", "ops-npm2", "pay", "pay-", "payx-npm", "Pay-npm"} {
			create(pa, projectsHosted(name), http.StatusBadRequest, "name")
			create(projectsAdmin, projectsHosted(name), http.StatusBadRequest, "name")
		}
		// Formats, types and upstreams are the instance's to allow.
		create(pa, with(projectsHosted("pay-py"), "format", "pypi"), http.StatusBadRequest, "format")
		create(pa, proxy("pay-evil", "https://198.51.100.7/"), http.StatusBadRequest, "upstream.url")
		create(pa, proxy("pay-evil", publicUpstream+"sub/"), http.StatusBadRequest, "upstream.url")
		create(pa, proxy("pay-evil", "http://169.254.169.254/latest/"), http.StatusBadRequest, "upstream.url")
		create(pa, proxy("pay-proxy", publicUpstream), http.StatusCreated, "")
		// What reaches the instance's secrets, sends requests elsewhere or
		// takes the repository out of policy or authentication.
		for what, spec := range map[string]map[string]any{
			"other artifact hosts": proxy("pay-x", publicUpstream, "artifact_hosts", []string{"198.51.100.7"}),
			"an egress proxy":      proxy("pay-x", publicUpstream, "proxy_url", "http://198.51.100.9:3128"),
			"credentials":          proxy("pay-x", publicUpstream, "credentials", map[string]any{"type": "bearer", "token_env": "HOME"}),
			"a CA file":            proxy("pay-x", publicUpstream, "ca_file", "/etc/ssl/cert.pem"),
			"anonymous reads":      with(projectsHosted("pay-x"), "anonymous_read", true),
			"dry-run":              with(projectsHosted("pay-x"), "dry_run", true),
			"replication":          with(projectsHosted("pay-x"), "replication", map[string]any{"source": "https://other.example", "token_env": "HOME"}),
		} {
			r := w.as(t, pa, http.MethodPost, "/api/v1/projects/pay/repositories", spec)
			if r.StatusCode != http.StatusBadRequest {
				t.Errorf("a repository with %s = %d: %s", what, r.StatusCode, r.Body)
			}
		}
		w.refused(t, "nothing of them was made", pa, http.MethodGet, "/api/v1/projects/pay/repositories/pay-x", nil, http.StatusNotFound, "")
		// The required rules head the policy; more may follow.
		create(pa, with(projectsHosted("pay-lax"), "policy", []string{}), http.StatusBadRequest, "policy")
		create(pa, with(projectsHosted("pay-lax"), "policy", []string{"extra"}), http.StatusBadRequest, "policy")
		create(pa, with(projectsHosted("pay-lax"), "policy", []string{"extra", "week"}), http.StatusBadRequest, "policy")
		create(pa, with(projectsHosted("pay-strict"), "policy", []string{"week", "extra"}), http.StatusCreated, "")
		// An update adds rules and removes none.
		update := func(who, name string, spec map[string]any, want int, field string) {
			t.Helper()
			w.refused(t, "update "+name, who, http.MethodPut, "/api/v1/projects/pay/repositories/"+name, spec, want, field, "If-Match", w.version(t, name))
		}
		update(pa, "pay-strict", projectsHosted("pay-strict"), http.StatusBadRequest, "policy")
		update(pa, "pay-strict", with(projectsHosted("pay-strict"), "policy", []string{"week", "extra"}, "quota", map[string]any{"max_bytes": 1 << 20}), http.StatusOK, "")
		update(pa, "pay-strict", with(projectsHosted("pay-strict"), "policy", []string{"week", "extra"}, "anonymous_read", true), http.StatusBadRequest, "name")
		update(pa, "pay-strict", with(projectsHosted("pay-renamed"), "policy", []string{"week", "extra"}), http.StatusBadRequest, "name")
		update(pa, "pay-proxy", proxy("pay-proxy", "https://198.51.100.7/"), http.StatusBadRequest, "upstream.url")
		// An admin is held to none of it, and what an admin set stays
		// while the project's administrator changes the rest.
		create(projectsAdmin, with(projectsHosted("pay-open"), "policy", []string{}, "anonymous_read", true, "format", "pypi"), http.StatusCreated, "")
		update(pa, "pay-open", with(projectsHosted("pay-open"), "policy", []string{"week"}, "anonymous_read", true, "format", "pypi"), http.StatusOK, "")
		update(pa, "pay-open", with(projectsHosted("pay-open"), "policy", []string{"week"}, "anonymous_read", true, "dry_run", true, "format", "pypi"), http.StatusBadRequest, "name")
		var got struct {
			AnonymousRead bool `json:"anonymous_read"`
			Config        struct{ Policy []string }
		}
		if err := decode(t, w.must(t, pa, http.MethodGet, "/api/v1/projects/pay/repositories/pay-open", nil, http.StatusOK), &got); err != nil ||
			!got.AnonymousRead || strings.Join(got.Config.Policy, ",") != "week" {
			t.Errorf("pay-open = %+v, %v", got, err)
		}
		// What an admin opened, the administrator may close, and not
		// open again.
		update(pa, "pay-open", with(projectsHosted("pay-open"), "policy", []string{"week"}, "format", "pypi"), http.StatusOK, "")
		update(pa, "pay-open", with(projectsHosted("pay-open"), "policy", []string{"week"}, "anonymous_read", true, "format", "pypi"), http.StatusBadRequest, "name")
		// A repository of the file is read-only for both.
		w.must(t, projectsAdmin, http.MethodPut, "/api/v1/projects/pay/assignments/legacy", nil, http.StatusOK)
		w.refused(t, "change a repository of the file", pa, http.MethodPut, "/api/v1/projects/pay/repositories/legacy", projectsHosted("legacy"), http.StatusConflict, "", "If-Match", `"1"`)
		w.refused(t, "delete a repository of the file", pa, http.MethodDelete, "/api/v1/projects/pay/repositories/legacy", nil, http.StatusConflict, "", "If-Match", `"1"`)
		w.refused(t, "read an assigned repository as a member", projectsMember, http.MethodGet, "/api/v1/repositories/legacy", nil, http.StatusOK, "")
		w.refused(t, "assign a repository twice", projectsAdmin, http.MethodPut, "/api/v1/projects/ops/assignments/legacy", nil, http.StatusConflict, "")
		// The project's limit on repositories.
		var p struct{ Repositories int }
		if err := decode(t, w.must(t, projectsAdmin, http.MethodGet, "/api/v1/projects/pay", nil, http.StatusOK), &p); err != nil {
			t.Fatal(err)
		}
		w.must(t, projectsAdmin, http.MethodPut, "/api/v1/projects/pay", map[string]any{"name": "Pay", "max_repositories": p.Repositories}, http.StatusOK)
		create(pa, projectsHosted("pay-more"), http.StatusConflict, "")
		create(projectsAdmin, projectsHosted("pay-more"), http.StatusConflict, "")
		w.refused(t, "assign past the limit", projectsAdmin, http.MethodPut, "/api/v1/projects/pay/assignments/outside", nil, http.StatusConflict, "")
		w.refused(t, "nothing was left behind", projectsAdmin, http.MethodGet, "/api/v1/repositories/pay-more", nil, http.StatusNotFound, "")
		// Deleting a runtime repository frees its place, and the project
		// is deleted once it is empty; its tokens end with it.
		w.must(t, pa, http.MethodPost, "/api/v1/projects/pay/tokens", map[string]any{"name": "pay-last", "repositories": []string{"pay-npm"}, "scopes": []string{"read"}}, http.StatusCreated)
		var list struct {
			Repositories []struct{ Repository, Source string }
		}
		if err := decode(t, w.must(t, pa, http.MethodGet, "/api/v1/projects/pay/repositories", nil, http.StatusOK), &list); err != nil {
			t.Fatal(err)
		}
		for _, r := range list.Repositories {
			if r.Source == "runtime" {
				w.must(t, pa, http.MethodDelete, "/api/v1/projects/pay/repositories/"+r.Repository, nil, http.StatusNoContent, "If-Match", w.version(t, r.Repository))
			} else {
				w.must(t, projectsAdmin, http.MethodDelete, "/api/v1/projects/pay/assignments/"+r.Repository, nil, http.StatusNoContent)
			}
		}
		w.must(t, projectsAdmin, http.MethodDelete, "/api/v1/projects/pay", nil, http.StatusNoContent)
		var tok struct {
			Active  bool
			Project string
		}
		if err := decode(t, w.must(t, projectsAdmin, http.MethodGet, "/api/v1/tokens/pay-last", nil, http.StatusOK), &tok); err != nil || tok.Active || tok.Project != "pay" {
			t.Errorf("the token of a deleted project = %+v, %v", tok, err)
		}
		// Its administrator has nothing left, and with it no session.
		w.refused(t, "the project is gone", pa, http.MethodGet, "/api/v1/projects/pay", nil, http.StatusUnauthorized, "")
	})
}

// TestProjectsGuardedSettingsStay: a setting that is an admin's cannot be
// changed by leaving it out of an update, whatever the instance's own setting
// or the default is.
func TestProjectsGuardedSettingsStay(t *testing.T) {
	edit := func(c string) string {
		c = projectsConfig(c)
		for _, r := range [][2]string{
			{"anonymous_read: false", "anonymous_read: true"},
			{"policy:\n  rules:\n", "policy:\n  dry_run: true\n  rules:\n"},
			{"required_policy: [week]", "required_policy: []"},
			{"formats: [npm, generic]", "formats: [npm, generic, oci]"},
			{"upstreams: [", `upstreams: ["https://registry-1.docker.io", `},
			// Docker Hub's name is not resolved.
			{"runtime_repositories: {enabled: true, ", "runtime_repositories: {enabled: true, allow_private_upstreams: true, "},
		} {
			if !strings.Contains(c, r[0]) {
				t.Fatalf("the configuration has no %q", r[0])
			}
			c = strings.Replace(c, r[0], r[1], 1)
		}
		return c
	}
	projectsStores(t, edit, func(t *testing.T, w *projectsWorld) {
		w.seed(t)
		const pa = projectsOwnAdmin
		spec := func(name string, kv ...any) map[string]any {
			out := projectsHosted(name)
			for i := 0; i+1 < len(kv); i += 2 {
				out[kv[i].(string)] = kv[i+1]
			}
			return out
		}
		proxy := func(name, format, url string, kv ...any) map[string]any {
			out := map[string]any{"name": name, "format": format, "type": "proxy", "upstream": map[string]any{"url": url}}
			for i := 0; i+1 < len(kv); i += 2 {
				out[kv[i].(string)] = kv[i+1]
			}
			return out
		}
		create := func(who string, body map[string]any, want int) {
			t.Helper()
			w.refused(t, "create "+body["name"].(string), who, http.MethodPost, "/api/v1/projects/pay/repositories", body, want, "")
		}
		update := func(what string, body map[string]any, want int) {
			t.Helper()
			name, field := body["name"].(string), ""
			if want == http.StatusBadRequest {
				field = "name"
			}
			w.refused(t, what, pa, http.MethodPut, "/api/v1/projects/pay/repositories/"+name, body, want, field, "If-Match", w.version(t, name))
		}
		quota := map[string]any{"max_bytes": 1 << 20}

		// Both are on for the instance, and an admin turned them off here.
		create(projectsAdmin, spec("pay-closed", "anonymous_read", false, "dry_run", false), http.StatusCreated)
		update("leave out both", spec("pay-closed"), http.StatusBadRequest)
		update("leave out anonymous_read", spec("pay-closed", "dry_run", false), http.StatusBadRequest)
		update("leave out dry_run", spec("pay-closed", "anonymous_read", false), http.StatusBadRequest)
		update("null anonymous_read", spec("pay-closed", "anonymous_read", nil, "dry_run", false), http.StatusBadRequest)
		update("turn anonymous_read on", spec("pay-closed", "anonymous_read", true, "dry_run", false), http.StatusBadRequest)
		if r := w.do(t, http.MethodGet, "/repository/pay-closed/nothing", nil, nil); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("an anonymous read of pay-closed = %d %s", r.StatusCode, r.Body)
		}
		update("change the rest", spec("pay-closed", "anonymous_read", false, "dry_run", false, "quota", quota), http.StatusOK)
		var got struct {
			AnonymousRead bool `json:"anonymous_read"`
			DryRun        bool `json:"dry_run"`
		}
		if err := decode(t, w.must(t, pa, http.MethodGet, "/api/v1/projects/pay/repositories/pay-closed", nil, http.StatusOK), &got); err != nil || got.AnonymousRead || got.DryRun {
			t.Errorf("pay-closed = %+v, %v", got, err)
		}

		// What an admin turned on may be taken back, and not turned on again.
		create(projectsAdmin, spec("pay-opened", "anonymous_read", true, "dry_run", true), http.StatusCreated)
		update("take both back", spec("pay-opened", "anonymous_read", false, "dry_run", false), http.StatusOK)
		update("turn both on again", spec("pay-opened", "anonymous_read", true, "dry_run", true), http.StatusBadRequest)
		update("leave out both after", spec("pay-opened"), http.StatusBadRequest)

		// A repository that has neither set.
		create(pa, spec("pay-plain"), http.StatusCreated)
		update("change a plain repository", spec("pay-plain", "quota", quota), http.StatusOK)

		// A format's own block.
		pins := map[string]any{"checksums": map[string]string{"tool.tgz": strings.Repeat("a", 64)}}
		create(projectsAdmin, proxy("pay-files", "generic", publicUpstream, "generic", pins), http.StatusCreated)
		update("leave out the pins", proxy("pay-files", "generic", publicUpstream), http.StatusBadRequest)
		update("empty pins", proxy("pay-files", "generic", publicUpstream, "generic", map[string]any{}), http.StatusBadRequest)
		update("keep the pins", proxy("pay-files", "generic", publicUpstream, "generic", pins, "quota", nil), http.StatusOK)

		// A default that follows from the upstream's URL (artifact_hosts of
		// Docker Hub) is no setting of an admin's.
		create(pa, proxy("pay-images", "oci", "https://registry-1.docker.io"), http.StatusCreated)
		update("move an upstream", proxy("pay-images", "oci", publicUpstream), http.StatusOK)
		update("move it back", proxy("pay-images", "oci", "https://registry-1.docker.io"), http.StatusOK)
		create(projectsAdmin, spec("pay-tags", "format", "oci", "oci", map[string]any{"immutable_tags": []string{"v*"}}), http.StatusCreated)
		update("leave out immutable_tags", spec("pay-tags", "format", "oci"), http.StatusBadRequest)
	})
}

// TestProjectsOff: with projects.enabled off, memberships stored earlier
// give nothing, the routes answer 404, and everything else is as it was.
func TestProjectsOff(t *testing.T) {
	off := func(c string) string {
		return strings.Replace(projectsConfig(c), "projects:\n  enabled: true", "projects:\n  enabled: false", 1)
	}
	projectsStores(t, off, func(t *testing.T, w *projectsWorld) {
		ctx := t.Context()
		testTime := time.Now().Add(-time.Hour)
		for _, name := range projectsCallers[1:] {
			w.projectsUser(t, name)
		}
		// Rows as a time with projects on left them.
		if _, err := w.st.CreateProject(ctx, meta.Project{Key: "pay", Name: "Pay", CreatedAt: testTime, CreatedBy: "ada"}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.st.AddProjectRepository(ctx, meta.ProjectRepository{Project: "pay", Repository: "legacy", Source: meta.RepositoryInFile, AddedAt: testTime, AddedBy: "ada"}); err != nil {
			t.Fatal(err)
		}
		for who, role := range map[string]meta.RepositoryRole{projectsOwnAdmin: meta.ProjectAdminRole, projectsMember: meta.RepositoryReader} {
			if _, err := w.st.AddProjectMember(ctx, meta.ProjectMember{Project: "pay", Subject: meta.UserSubject(w.ids[who]), Role: role, CreatedAt: testTime, CreatedBy: "ada"}); err != nil {
				t.Fatal(err)
			}
		}
		for _, who := range []string{projectsOwnAdmin, projectsMember} {
			for _, path := range []string{"/api/v1/me", "/api/v1/repositories/legacy", "/api/v1/repositories", "/api/v1/projects", "/api/v1/projects/pay"} {
				if r := w.as(t, who, http.MethodGet, path, nil); r.StatusCode == http.StatusOK {
					t.Errorf("%s: GET %s = 200 with projects off: %s", who, path, r.Body)
				}
			}
		}
		for _, path := range []string{"/api/v1/projects", "/api/v1/projects/pay", "/api/v1/projects/pay/members"} {
			if r := w.as(t, projectsAdmin, http.MethodGet, path, nil); r.StatusCode != http.StatusNotFound || !strings.Contains(string(r.Body), "projects are off") {
				t.Errorf("admin: GET %s = %d %s", path, r.StatusCode, r.Body)
			}
		}
		w.refused(t, "create a project", projectsAdmin, http.MethodPost, "/api/v1/projects", map[string]any{"key": "new", "name": "New"}, http.StatusNotFound, "")
		// The registry's own routes are as they were.
		w.must(t, projectsAdmin, http.MethodGet, "/api/v1/repositories/legacy", nil, http.StatusOK)
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/role-bindings", map[string]any{"repository": "legacy", "role": "reader", "user_id": w.ids[projectsMember]}, http.StatusCreated)
		// The session of someone with nothing ended; they sign in again.
		w.projectsSignIn(t, projectsMember, w.ids[projectsMember])
		w.must(t, projectsMember, http.MethodGet, "/api/v1/repositories/legacy", nil, http.StatusOK)
		var me struct {
			Projects []any
		}
		if err := decode(t, w.must(t, projectsMember, http.MethodGet, "/api/v1/me", nil, http.StatusOK), &me); err != nil || me.Projects != nil {
			t.Errorf("me with projects off = %+v, %v", me, err)
		}
	})
}
