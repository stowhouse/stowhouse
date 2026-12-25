package api_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// The callers of the projects tests (ADR 0156): an admin, the
// administrator of project pay, the administrator of project ops, a member
// of pay who reads, and someone in no project.
const (
	projectsAdmin    = "admin"
	projectsOwnAdmin = "padmin"
	projectsPeer     = "oadmin"
	projectsMember   = "member"
	projectsOutsider = "outsider"
)

// projectsCallers are the callers in the order the tables give their
// answers in.
var projectsCallers = []string{projectsAdmin, projectsOwnAdmin, projectsPeer, projectsMember, projectsOutsider}

// projectsWorld is a server with projects on, the projects pay and ops,
// each with an administrator and a runtime repository, and the callers.
type projectsWorld struct {
	*env
	st    meta.Store
	users map[string]limitedUser
	ids   map[string]int64
}

const projectsRepositories = `  - {name: legacy, format: npm, type: hosted, policy: [week]}
  - {name: outside, format: npm, type: hosted, policy: [week]}
`

// projectsConfig turns roles on repositories and projects on, with limits
// on what a project's administrator makes.
func projectsConfig(c string) string {
	c = strings.Replace(c, "\nauth:\n", "\nauth:\n  repository_roles: {enabled: true}\n", 1)
	c = strings.Replace(c, "policy:\n  rules:\n", "policy:\n  rules:\n    - {name: extra, type: min-age, min_age: 1d}\n", 1)
	c = strings.Replace(c, "\nrepositories:\n", `
projects:
  enabled: true
  repositories:
    formats: [npm, generic]
    types: [hosted, group, proxy]
    upstreams: ["`+strings.TrimSuffix(publicUpstream, "/")+`"]
    required_policy: [week]
repositories:
`+projectsRepositories, 1)
	return c
}

// projectsStores runs fn against the in-memory store and, when
// STOWHOUSE_TEST_POSTGRES_DSN is set, against Postgres.
func projectsStores(t *testing.T, edit func(string) string, fn func(t *testing.T, w *projectsWorld)) {
	t.Run("memory", func(t *testing.T) {
		e := newEnvEdit(t, true, edit)
		fn(t, &projectsWorld{env: e, st: e.store, users: map[string]limitedUser{}, ids: map[string]int64{}})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
		}
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		schema := "api_projects_" + hex.EncodeToString(b)
		t.Cleanup(func() {
			ctx := context.Background()
			conn, err := pgx.Connect(ctx, dsn)
			if err != nil {
				t.Errorf("drop schema: %v", err)
				return
			}
			defer conn.Close(ctx)
			if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
				t.Errorf("drop schema: %v", err)
			}
		})
		pg, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema})
		if err != nil {
			t.Fatal(err)
		}
		e := newEnvStore(t, true, edit, func(*testutil.Store) meta.Store { return pg })
		fn(t, &projectsWorld{env: e, st: pg, users: map[string]limitedUser{}, ids: map[string]int64{}})
	})
}

// projectsUser adds a local user with the global role none and signs them
// in.
func (w *projectsWorld) projectsUser(t *testing.T, name string) int64 {
	t.Helper()
	u, err := w.st.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: name, //nolint:gosec // a test fixture, not a credential.
		PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA", Role: meta.UserRoleNone, CreatedAt: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	w.projectsSignIn(t, name, u.ID)
	return u.ID
}

// projectsSignIn stores a session of the user id, as a sign-in would.
func (w *projectsWorld) projectsSignIn(t *testing.T, name string, id int64) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	now := time.Now()
	csrf := "csrf-" + name
	if err := w.st.CreateSession(t.Context(), meta.Session{IDHash: hex.EncodeToString(sum[:]), Subject: "local:" + name,
		Role: meta.UserRoleNone, CSRFToken: csrf, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(time.Hour), UserID: id}); err != nil {
		t.Fatal(err)
	}
	w.users[name] = limitedUser{&http.Cookie{Name: session.InsecureCookieName, Value: base64.RawURLEncoding.EncodeToString(raw)}, csrf} //nolint:gosec // a request cookie in a test.
	w.ids[name] = id
}

// as sends a request as the caller who.
func (w *projectsWorld) as(t *testing.T, who, method, path string, body any, hdr ...string) *reply {
	t.Helper()
	h := admin()
	var cookies []*http.Cookie
	if who != projectsAdmin {
		c, ok := w.users[who]
		if !ok {
			t.Fatalf("no caller %q", who)
		}
		h = map[string]string{"Origin": w.url, session.CSRFHeader: c.csrf}
		cookies = []*http.Cookie{c.cookie}
	}
	return w.do(t, method, path, with(h, hdr...), body, cookies...)
}

// must is as for a request that has to answer want.
func (w *projectsWorld) must(t *testing.T, who, method, path string, body any, want int, hdr ...string) *reply {
	t.Helper()
	r := w.as(t, who, method, path, body, hdr...)
	if r.StatusCode != want {
		t.Fatalf("%s: %s %s = %d, want %d: %s", who, method, path, r.StatusCode, want, r.Body)
	}
	return r
}

// id reads the id of the object a create answered with.
func projectsID(t *testing.T, r *reply) string {
	t.Helper()
	var v struct{ ID int64 }
	if err := decode(t, r, &v); err != nil || v.ID == 0 {
		t.Fatalf("no id in %s: %v", r.Body, err)
	}
	return strconv.FormatInt(v.ID, 10)
}

func projectsHosted(name string) map[string]any {
	return map[string]any{"name": name, "format": "npm", "type": "hosted", "policy": []string{"week"}}
}

// seed makes the projects, their administrators, the member and the
// outsider, and a runtime repository in each project.
func (w *projectsWorld) seed(t *testing.T) {
	t.Helper()
	for _, name := range projectsCallers[1:] {
		w.projectsUser(t, name)
	}
	for _, key := range []string{"pay", "ops"} {
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects", map[string]any{"key": key, "name": "Project " + key}, http.StatusCreated)
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects/"+key+"/repositories", projectsHosted(key+"-npm"), http.StatusCreated)
	}
	member := func(key, who, role string) {
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects/"+key+"/members", map[string]any{"user_id": w.ids[who], "role": role}, http.StatusCreated)
	}
	member("pay", projectsOwnAdmin, "admin")
	member("ops", projectsPeer, "admin")
	member("pay", projectsMember, "reader")
	// Someone with a session and nothing in any project.
	w.must(t, projectsAdmin, http.MethodPost, "/api/v1/role-bindings", map[string]any{"repository": "outside", "role": "reader", "user_id": w.ids[projectsOutsider]}, http.StatusCreated)
}

// version returns the ETag of a runtime repository.
func (w *projectsWorld) version(t *testing.T, name string) string {
	t.Helper()
	return w.must(t, projectsAdmin, http.MethodGet, "/api/v1/repositories/"+name, nil, http.StatusOK).Header.Get("ETag")
}

// projectsRequest is one call of an operation by one caller.
type projectsRequest struct {
	path string
	body any
	hdr  []string
}

// projectsWalk says, for every operation about a project, what the five
// callers are answered when they ask it of project pay: the admin, pay's
// administrator, the administrator of another project, a member of pay
// and an outsider. Where a call would spend what the next caller needs,
// req makes each caller their own object first, as the admin.
var projectsWalk = map[string]struct {
	want [5]int
	req  func(t *testing.T, w *projectsWorld, who string) projectsRequest
}{
	"GET /api/v1/projects": {[5]int{200, 200, 200, 200, 200}, nil},
	"POST /api/v1/projects": {[5]int{201, 403, 403, 403, 403}, func(_ *testing.T, _ *projectsWorld, who string) projectsRequest {
		return projectsRequest{body: map[string]any{"key": "n" + who, "name": "New"}}
	}},
	"GET /api/v1/projects/{key}": {[5]int{200, 200, 404, 200, 404}, nil},
	"PUT /api/v1/projects/{key}": {[5]int{200, 200, 404, 403, 404}, func(*testing.T, *projectsWorld, string) projectsRequest {
		return projectsRequest{body: map[string]any{"name": "Payments"}}
	}},
	"DELETE /api/v1/projects/{key}": {[5]int{204, 403, 403, 403, 403}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects", map[string]any{"key": "d" + who, "name": "Doomed"}, http.StatusCreated)
		return projectsRequest{path: "/api/v1/projects/d" + who}
	}},
	"GET /api/v1/projects/{key}/repositories": {[5]int{200, 200, 404, 200, 404}, nil},
	"POST /api/v1/projects/{key}/repositories": {[5]int{201, 201, 404, 403, 404}, func(_ *testing.T, _ *projectsWorld, who string) projectsRequest {
		return projectsRequest{body: projectsHosted("pay-new-" + who)}
	}},
	"GET /api/v1/projects/{key}/repositories/{name}": {[5]int{200, 200, 404, 403, 404}, nil},
	"PUT /api/v1/projects/{key}/repositories/{name}": {[5]int{200, 200, 404, 403, 404}, func(t *testing.T, w *projectsWorld, _ string) projectsRequest {
		return projectsRequest{body: projectsHosted("pay-npm"), hdr: []string{"If-Match", w.version(t, "pay-npm")}}
	}},
	"DELETE /api/v1/projects/{key}/repositories/{name}": {[5]int{204, 204, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		name := "pay-del-" + who
		w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects/pay/repositories", projectsHosted(name), http.StatusCreated)
		return projectsRequest{path: "/api/v1/projects/pay/repositories/" + name, hdr: []string{"If-Match", w.version(t, name)}}
	}},
	"PUT /api/v1/projects/{key}/repositories/{name}/sharing": {[5]int{200, 200, 404, 403, 404}, func(*testing.T, *projectsWorld, string) projectsRequest {
		return projectsRequest{body: map[string]any{"projects": []string{"ops"}}}
	}},
	"PUT /api/v1/projects/{key}/assignments/{name}": {[5]int{200, 403, 403, 403, 403}, func(*testing.T, *projectsWorld, string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/assignments/legacy"}
	}},
	"DELETE /api/v1/projects/{key}/assignments/{name}": {[5]int{204, 403, 403, 403, 403}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		if who == projectsAdmin {
			w.must(t, projectsAdmin, http.MethodPut, "/api/v1/projects/pay/assignments/legacy", nil, http.StatusOK)
		}
		return projectsRequest{path: "/api/v1/projects/pay/assignments/legacy"}
	}},
	"GET /api/v1/projects/{key}/members": {[5]int{200, 200, 404, 403, 404}, nil},
	"POST /api/v1/projects/{key}/members": {[5]int{201, 201, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{body: map[string]any{"user_id": w.projectsUser(t, "new-"+who), "role": "publisher"}}
	}},
	"PUT /api/v1/projects/{key}/members/{id}": {[5]int{200, 200, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/members/" + w.spareMember(t, "set-"+who), body: map[string]any{"role": "maintainer"}}
	}},
	"DELETE /api/v1/projects/{key}/members/{id}": {[5]int{204, 204, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/members/" + w.spareMember(t, "gone-"+who)}
	}},
	"GET /api/v1/projects/{key}/groups":        {[5]int{200, 200, 404, 403, 404}, nil},
	"GET /api/v1/projects/{key}/role-bindings": {[5]int{200, 200, 404, 403, 404}, nil},
	"POST /api/v1/projects/{key}/role-bindings": {[5]int{201, 201, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{body: map[string]any{"repository": "pay-npm", "role": "publisher", "user_id": w.projectsUser(t, "bound-"+who)}}
	}},
	"PUT /api/v1/projects/{key}/role-bindings/{id}": {[5]int{200, 200, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/role-bindings/" + w.spareBinding(t, "rebind-"+who, "pay-npm"), body: map[string]any{"role": "maintainer"}}
	}},
	"DELETE /api/v1/projects/{key}/role-bindings/{id}": {[5]int{204, 204, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/role-bindings/" + w.spareBinding(t, "unbind-"+who, "pay-npm")}
	}},
	"GET /api/v1/projects/{key}/tokens": {[5]int{200, 200, 404, 403, 404}, nil},
	"POST /api/v1/projects/{key}/tokens": {[5]int{201, 201, 404, 403, 404}, func(_ *testing.T, _ *projectsWorld, who string) projectsRequest {
		return projectsRequest{body: map[string]any{"name": "pay-ci-" + who, "repositories": []string{"pay-npm"}, "scopes": []string{"read"}}}
	}},
	"DELETE /api/v1/projects/{key}/tokens/{name}": {[5]int{200, 200, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/tokens/" + w.spareToken(t, "pay-rev-"+who)}
	}},
	"POST /api/v1/projects/{key}/tokens/{name}/rotate": {[5]int{200, 200, 404, 403, 404}, func(t *testing.T, w *projectsWorld, who string) projectsRequest {
		return projectsRequest{path: "/api/v1/projects/pay/tokens/" + w.spareToken(t, "pay-rot-"+who) + "/rotate", body: map[string]any{}}
	}},
	"GET /api/v1/projects/{key}/usage": {[5]int{200, 200, 404, 200, 404}, nil},
	"GET /api/v1/projects/{key}/audit": {[5]int{200, 200, 404, 403, 404}, nil},
}

func (w *projectsWorld) spareMember(t *testing.T, name string) string {
	t.Helper()
	return projectsID(t, w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects/pay/members",
		map[string]any{"user_id": w.projectsUser(t, name), "role": "reader"}, http.StatusCreated))
}

func (w *projectsWorld) spareBinding(t *testing.T, name, repo string) string {
	t.Helper()
	return projectsID(t, w.must(t, projectsAdmin, http.MethodPost, "/api/v1/role-bindings",
		map[string]any{"repository": repo, "user_id": w.projectsUser(t, name), "role": "reader"}, http.StatusCreated))
}

func (w *projectsWorld) spareToken(t *testing.T, name string) string {
	t.Helper()
	w.must(t, projectsAdmin, http.MethodPost, "/api/v1/projects/pay/tokens",
		map[string]any{"name": name, "repositories": []string{"pay-npm"}, "scopes": []string{"read"}}, http.StatusCreated)
	return name
}

// TestProjectsWalk asks every operation of the admin API as an admin, as
// the administrator of a project, as the administrator of another one, as
// a member and as an outsider, on both stores. An operation about a
// project answers as projectsWalk says. Every operation that is the
// registry's (registryWide) refuses all four who are no admin: a project
// gives its administrator nothing outside it. The operations of the other
// classes go by roles on repositories, which a membership gives as a
// binding does; TestRolesWalk holds them, and TestProjectsBoundaries what
// a membership makes of them.
func TestProjectsWalk(t *testing.T) {
	projectsStores(t, projectsConfig, func(t *testing.T, w *projectsWorld) {
		w.seed(t)
		spec, _ := contractSpec(t, w.env)
		ops := spec.Operations()
		slices.Sort(ops)
		for _, op := range ops {
			class := operationAccess[op]
			method, path, _ := strings.Cut(op, " ")
			switch class {
			case projectScoped:
				tt, ok := projectsWalk[op]
				if !ok {
					t.Errorf("%s is about a project and not in projectsWalk: who may use it?", op)
					continue
				}
				// Those who may not first, so that they find what the
				// others would change.
				for i := len(projectsCallers) - 1; i >= 0; i-- {
					who := projectsCallers[i]
					req := projectsRequest{}
					if tt.req != nil {
						req = tt.req(t, w, who)
					}
					if req.path == "" {
						req.path = strings.NewReplacer("{key}", "pay", "{name}", "pay-npm", "{id}", "1").Replace(path)
					}
					if r := w.as(t, who, method, req.path, req.body, req.hdr...); r.StatusCode != tt.want[i] {
						t.Errorf("%s as %s = %d, want %d: %s", op, who, r.StatusCode, tt.want[i], r.Body)
					}
				}
			case registryWide:
				target := operationPath(path, "pay-npm")
				var body any
				if method != http.MethodGet && method != http.MethodDelete {
					body = "{}"
				}
				for _, who := range projectsCallers[1:] {
					if r := w.as(t, who, method, target, body); r.StatusCode != http.StatusForbidden {
						t.Errorf("%s as %s = %d, want 403: %s", op, who, r.StatusCode, r.Body)
					}
				}
				if method == http.MethodGet {
					if r := w.as(t, projectsAdmin, method, target, nil); r.StatusCode == http.StatusForbidden || r.StatusCode == http.StatusUnauthorized {
						t.Errorf("%s as an admin = %d", op, r.StatusCode)
					}
				}
			}
		}
		for op := range projectsWalk {
			if operationAccess[op] != projectScoped {
				t.Errorf("%s is in projectsWalk and no operation about a project", op)
			}
		}
		// What the lists hold is the caller's.
		for who, want := range map[string]string{projectsAdmin: "pay ops", projectsOwnAdmin: "pay", projectsPeer: "ops", projectsMember: "pay", projectsOutsider: ""} {
			var list struct{ Projects []struct{ Key string } }
			if err := decode(t, w.must(t, who, http.MethodGet, "/api/v1/projects", nil, http.StatusOK), &list); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range list.Projects {
				if p.Key == "pay" || p.Key == "ops" {
					got = append(got, p.Key)
				}
			}
			slices.Sort(got)
			wantKeys := strings.Fields(want)
			slices.Sort(wantKeys)
			if !slices.Equal(got, wantKeys) && (who == projectsAdmin || len(list.Projects) != len(wantKeys)) {
				t.Errorf("%s lists %v, want %v", who, list.Projects, wantKeys)
			}
		}
		// Every change of a project and of its members is in the audit log.
		log := w.auditLog.String()
		for _, action := range []string{meta.ActionProjectCreate, meta.ActionProjectUpdate, meta.ActionProjectDelete, meta.ActionProjectRepositoryAdd,
			meta.ActionProjectRepositoryRemove, meta.ActionProjectRepositoryShare, meta.ActionProjectMemberAdd, meta.ActionProjectMemberUpdate,
			meta.ActionProjectMemberRemove} {
			if !strings.Contains(log, fmt.Sprintf("%q", action)) && !strings.Contains(log, "action="+action) {
				t.Errorf("no audit event %s", action)
			}
		}
	})
}
