package api_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
)

type bindingResp struct {
	ID         int64  `json:"id"`
	Repository string `json:"repository"`
	Source     string `json:"source"`
	Role       string `json:"role"`
	UserID     int64  `json:"user_id"`
	Issuer     string `json:"issuer"`
	ClaimValue string `json:"claim_value"`
	Grants     bool   `json:"grants"`
	Problem    string `json:"problem"`
	CreatedBy  string `json:"created_by"`
}

const bindingsPath = "/api/v1/role-bindings"

func bindingPath(id int64) string { return bindingsPath + "/" + strconv.FormatInt(id, 10) }

func rolesOn(c string) string {
	return strings.Replace(c, "auth:\n", "auth:\n  repository_roles: {enabled: true}\n", 1)
}

// TestRoleBindingsAPI walks the role binding routes: create for a user and
// a claim value on a file and a runtime repository, get, filters, pages,
// role change, delete, the refusals and the audit rows.
func TestRoleBindingsAPI(t *testing.T) {
	e := newEnvEdit(t, true, rolesOn)
	vic := e.addUser(t, "vic", meta.UserRoleNone)
	hosted := map[string]any{"name": "files", "format": "npm", "type": "hosted"}
	expect(t, "create files", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), hosted), http.StatusCreated, "")
	group := map[string]any{"name": "all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"files", "npm"}}}
	expect(t, "create all", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), group), http.StatusCreated, "")

	create := func(what string, b map[string]any) bindingResp {
		t.Helper()
		r := e.do(t, http.MethodPost, bindingsPath, admin(), b)
		expect(t, what, r, http.StatusCreated, "")
		var out bindingResp
		if err := decode(t, r, &out); err != nil {
			t.Fatal(err)
		}
		if got := r.Header.Get("Location"); got != bindingPath(out.ID) {
			t.Errorf("%s: Location = %q", what, got)
		}
		return out
	}
	user := create("on a user", map[string]any{"repository": "npm", "role": "publisher", "user_id": vic.ID})
	if want := (bindingResp{ID: user.ID, Repository: "npm", Source: "file", Role: "publisher", UserID: vic.ID, Grants: true, CreatedBy: user.CreatedBy}); user != want || user.CreatedBy == "" {
		t.Errorf("binding on a user = %+v", user)
	}
	claim := create("on a claim value", map[string]any{"repository": "files", "role": "reader", "claim_value": "team", "issuer": e.idp.URL})
	if claim.Source != "runtime" || claim.Issuer != e.idp.URL || claim.ClaimValue != "team" || claim.UserID != 0 || !claim.Grants {
		t.Errorf("binding on a claim value = %+v", claim)
	}
	create("on a group", map[string]any{"repository": "all", "role": "reader", "claim_value": "team"})

	for _, c := range []struct {
		what   string
		body   any
		status int
		code   string
		field  string
	}{
		{"publisher on a group", map[string]any{"repository": "all", "role": "publisher", "user_id": vic.ID}, 400, api.CodeInvalid, "role"},
		{"no repository", map[string]any{"repository": "gone", "role": "reader", "user_id": vic.ID}, 400, api.CodeInvalid, "repository"},
		{"no user", map[string]any{"repository": "npm", "role": "reader", "user_id": 99}, 400, api.CodeInvalid, "user_id"},
		{"no subject", map[string]any{"repository": "npm", "role": "reader"}, 400, api.CodeInvalid, "claim_value"},
		{"an unknown issuer", map[string]any{"repository": "npm", "role": "reader", "claim_value": "x", "issuer": "ldap:other"}, 400, api.CodeInvalid, "issuer"},
		{"a source", map[string]any{"repository": "npm", "role": "reader", "claim_value": "x", "source": "runtime"}, 400, api.CodeInvalid, "source"},
		{"an issuer", map[string]any{"repository": "npm", "role": "reader", "claim_value": "x", "issuer": "https://evil.example"}, 400, api.CodeInvalid, "issuer"},
		{"a second one", map[string]any{"repository": "npm", "role": "reader", "user_id": vic.ID}, 409, api.CodeExists, ""},
		{"a string id", map[string]any{"repository": "npm", "role": "reader", "user_id": "1"}, 400, api.CodeInvalid, "user_id"},
		{"no JSON", "{", 400, "", ""},
		{"two values", `{"repository":"npm"} {}`, 400, "", ""},
	} {
		r := e.do(t, http.MethodPost, bindingsPath, admin(), c.body)
		expect(t, c.what, r, c.status, c.field)
		if c.code != "" {
			expectCode(t, c.what, r, c.status, c.code)
		}
	}

	list := func(query string) (ids []int64, next int64) {
		t.Helper()
		r := e.do(t, http.MethodGet, bindingsPath+query, admin(), nil)
		expect(t, "list "+query, r, http.StatusOK, "")
		var page struct {
			RoleBindings []bindingResp `json:"role_bindings"`
			NextAfter    int64         `json:"next_after"`
		}
		if err := decode(t, r, &page); err != nil {
			t.Fatal(err)
		}
		for _, b := range page.RoleBindings {
			ids = append(ids, b.ID)
		}
		return ids, page.NextAfter
	}
	for query, want := range map[string]int{"": 3, "?repository=npm": 1, "?user_id=1": 1, "?claim_value=team": 2, "?claim_value=team&repository=files": 1,
		"?repository=gone": 0, "?after=1": 2} {
		if ids, next := list(query); len(ids) != want || next != 0 {
			t.Errorf("list %q = %v, next %d; want %d", query, ids, next, want)
		}
	}
	if ids, next := list("?limit=2"); len(ids) != 2 || next != ids[1] {
		t.Errorf("page 1 = %v, next %d", ids, next)
	}
	for query, field := range map[string]string{"?limit=0": "limit", "?limit=501": "limit", "?after=-1": "after", "?user_id=x": "user_id", "?user_id=-1": "user_id",
		"?user_id=1&claim_value=team": "claim_value"} {
		expect(t, "list "+query, e.do(t, http.MethodGet, bindingsPath+query, admin(), nil), http.StatusBadRequest, field)
	}

	r := e.do(t, http.MethodPut, bindingPath(claim.ID), admin(), map[string]any{"role": "maintainer"})
	var got bindingResp
	if expect(t, "change", r, http.StatusOK, ""); decode(t, r, &got) != nil || got.Role != "maintainer" || got.ID != claim.ID {
		t.Errorf("changed = %+v", got)
	}
	expect(t, "change to no role", e.do(t, http.MethodPut, bindingPath(claim.ID), admin(), map[string]any{"role": "owner"}), http.StatusBadRequest, "role")
	expect(t, "change the repository", e.do(t, http.MethodPut, bindingPath(claim.ID), admin(), map[string]any{"role": "reader", "repository": "npm"}), http.StatusBadRequest, "repository")
	expectCode(t, "change a missing one", e.do(t, http.MethodPut, bindingPath(99), admin(), map[string]any{"role": "reader"}), http.StatusNotFound, api.CodeNotFound)
	expect(t, "get a bad id", e.do(t, http.MethodGet, bindingsPath+"/x", admin(), nil), http.StatusBadRequest, "id")

	for _, h := range []map[string]string{viewerToken(), bearer(tokenRead)} {
		for method, path := range map[string]string{http.MethodGet: bindingsPath, http.MethodDelete: bindingPath(claim.ID), http.MethodPut: bindingPath(claim.ID)} {
			if r := e.do(t, method, path, h, nil); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s as no admin = %d", method, path, r.StatusCode)
			}
		}
	}
	sc, _ := e.userSession(t, e.addUser(t, "ada", meta.UserRoleAdmin))
	if r := e.do(t, http.MethodDelete, bindingPath(claim.ID), map[string]string{"Origin": e.url}, nil, sc); r.StatusCode != http.StatusForbidden {
		t.Errorf("session delete without its CSRF token = %d", r.StatusCode)
	}

	// Deleting the repository takes its bindings; a stale id is a 404.
	expect(t, "delete", e.do(t, http.MethodDelete, bindingPath(user.ID), admin(), nil), http.StatusNoContent, "")
	expectCode(t, "delete again", e.do(t, http.MethodDelete, bindingPath(user.ID), admin(), nil), http.StatusNotFound, api.CodeNotFound)
	h := admin()
	h["If-Match"] = e.do(t, http.MethodGet, "/api/v1/repositories/all", admin(), nil).Header.Get("ETag")
	expect(t, "delete the group", e.do(t, http.MethodDelete, "/api/v1/repositories/all", h, nil), http.StatusNoContent, "")
	if ids, _ := list(""); len(ids) != 1 || ids[0] != claim.ID {
		t.Errorf("left after the deletes: %v", ids)
	}

	var actions []string
	for _, ev := range e.auditEvents(t) {
		if strings.HasPrefix(ev.Action, "role_binding_") {
			actions = append(actions, ev.Action+" "+ev.Coordinates.Name)
		}
	}
	if len(actions) != 5 {
		t.Errorf("audit rows = %v, want 3 creates, 1 update, 1 delete", actions)
	}
}

// TestRoleBindingsKeyOff: with auth.repository_roles.enabled false a create
// and a change are refused naming the key; reads and deletes work.
func TestRoleBindingsKeyOff(t *testing.T) {
	e := newEnv(t, true)
	b, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.ClaimSubject(e.idp.URL, "team"), Source: meta.RepositoryInFile,
		Repository: "npm", Role: meta.RepositoryReader, CreatedAt: time.Now(), CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	for method, c := range map[string]struct {
		path string
		body any
	}{
		http.MethodPost: {bindingsPath, map[string]any{"repository": "npm", "role": "reader", "claim_value": "x"}},
		http.MethodPut:  {bindingPath(b.ID), map[string]any{"role": "publisher"}},
	} {
		r := e.do(t, method, c.path, admin(), c.body)
		expectCode(t, method, r, http.StatusConflict, api.CodeDisabled)
		if !strings.Contains(body(r), "auth.repository_roles.enabled") {
			t.Errorf("%s does not name the key: %s", method, body(r))
		}
	}
	r := e.do(t, http.MethodGet, bindingPath(b.ID), admin(), nil)
	var got bindingResp
	if expect(t, "get", r, http.StatusOK, ""); decode(t, r, &got) != nil || got.Grants || !strings.Contains(got.Problem, "auth.repository_roles.enabled") {
		t.Errorf("binding = %+v", got)
	}
	expect(t, "delete", e.do(t, http.MethodDelete, bindingPath(b.ID), admin(), nil), http.StatusNoContent, "")
}
