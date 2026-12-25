package api_test

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// access is who an operation answers (ADR 0063, section 6).
type access int

const (
	// registryWide: only a global role; 403 whatever the bindings.
	registryWide access = iota + 1
	// ownIdentity answers every signed-in user about themself.
	ownIdentity
	// tokenOnly takes a repository token, never a session.
	tokenOnly
	// filtered lists across repositories: what the caller may read.
	filtered
	// maintainers is filtered, for the maintainer of the repository
	// `repo` names only.
	maintainers
	// findingsOf is about the findings of the repository `repo` names, which
	// it needs, for who may read it.
	findingsOf
	// refusalOf is about the audit event {id}, for who may read the audit
	// log of its repository; any other is missing.
	refusalOf
	// repoRead, repoPromote and repoDelete are about the repository in the
	// path (repoPromote: in the body), for its readers, publishers and
	// maintainers.
	repoRead
	repoPromote
	repoDelete
	// repoTrash is about a trash entry of the repository in the path, for
	// its maintainers: the walk's has none, so they are told 404.
	repoTrash
	// ownTokens is about the caller's own robot tokens; anyone else's is
	// missing.
	ownTokens
	// ownRuns is about the agent runs made with the caller's own tokens;
	// anyone else's is missing (ADR 0134).
	ownRuns
	// projectScoped is about a project (ADR 0156): 404 for everyone while
	// projects.enabled is off, as in this walk. With it on,
	// TestProjectsWalk says who each one answers.
	projectScoped
)

// operationAccess classifies every operation of openapi.yaml. A new one
// must be added here, and is registryWide unless ADR 0063's table lists it.
var operationAccess = map[string]access{
	"GET /api/v1/me": ownIdentity,

	"GET /api/v1/hosted/{repo}/packages/{name}/latest":                          tokenOnly,
	"GET /api/v1/hosted/{repo}/packages/{name}/latest/download":                 tokenOnly,
	"PUT /api/v1/hosted/{repo}/attestations/{name}/{version}":                   tokenOnly,
	"GET /api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties":   tokenOnly,
	"PATCH /api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties": tokenOnly,
	"GET /api/v1/hosted/{repo}/properties/{path}":                               tokenOnly,
	"PATCH /api/v1/hosted/{repo}/properties/{path}":                             tokenOnly,
	"PUT /api/v1/hosted/{repo}/sboms/{name}/{version}":                          tokenOnly,
	"PUT /api/v1/hosted/{repo}/vex/{name}/{version}":                            tokenOnly,
	"GET /api/v1/replication/{repo}/feed":                                       tokenOnly,
	"GET /api/v1/replication/config":                                            tokenOnly,
	"GET /api/v1/blobs/{digest}":                                                tokenOnly,
	"POST /api/v1/query":                                                        tokenOnly,
	"GET /api/v1/query/fields":                                                  tokenOnly,
	"POST /api/v1/query/properties":                                             tokenOnly,
	"GET /api/v1/builds":                                                        tokenOnly,
	"GET /api/v1/builds/{name}/{number}":                                        tokenOnly,
	"PUT /api/v1/builds/{name}/{number}":                                        tokenOnly,
	"DELETE /api/v1/builds/{name}/{number}":                                     tokenOnly,
	"GET /api/v1/builds/{name}/{number}/diff":                                   tokenOnly,
	"POST /api/v1/builds/{name}/{number}/promotions":                            tokenOnly,
	"GET /api/v1/releases":                                                      tokenOnly,
	"GET /api/v1/releases/{name}/{version}":                                     tokenOnly,
	"PUT /api/v1/releases/{name}/{version}":                                     tokenOnly,
	"GET /api/v1/releases/{name}/{version}/manifest":                            tokenOnly,
	"GET /api/v1/releases/{name}/{version}/signature":                           tokenOnly,
	"POST /api/v1/releases/{name}/{version}/promotions":                         tokenOnly,
	"POST /api/v1/agent-runs":                                                   tokenOnly,
	"POST /api/v1/policy/evaluate":                                              tokenOnly,
	"POST /api/v1/policy/nearest":                                               tokenOnly,
	"GET /api/v1/profiles/{name}/client-config":                                 tokenOnly,

	"GET /api/v1/agent-runs":         ownRuns,
	"GET /api/v1/agent-runs/{id}":    ownRuns,
	"DELETE /api/v1/agent-runs/{id}": ownRuns,

	"GET /api/v1/repositories":            filtered,
	"GET /api/v1/search":                  filtered,
	"GET /api/v1/search/assets":           filtered,
	"GET /api/v1/sboms":                   filtered,
	"GET /api/v1/sboms/coverage":          filtered,
	"GET /api/v1/vulnerabilities":         filtered,
	"GET /api/v1/vulnerabilities.sarif":   filtered,
	"GET /api/v1/vulnerabilities.vex":     findingsOf,
	"GET /api/v1/vulnerabilities/summary": filtered,
	"GET /api/v1/vulnerabilities/proxied": filtered,
	"GET /api/v1/licences":                filtered,
	"GET /api/v1/licences/components":     filtered,
	"GET /api/v1/promotions":              filtered,
	"GET /api/v1/audit":                   maintainers,
	"GET /api/v1/refused":                 maintainers,
	"GET /api/v1/trash":                   maintainers,
	"GET /api/v1/refused/{id}":            refusalOf,

	"GET /api/v1/repositories/{name}":                                 repoRead,
	"GET /api/v1/repositories/{name}/client-config":                   repoRead,
	"GET /api/v1/repositories/{name}/packages":                        repoRead,
	"GET /api/v1/repositories/{name}/versions":                        repoRead,
	"GET /api/v1/repositories/{name}/downloads":                       repoRead,
	"GET /api/v1/repositories/{name}/usage":                           repoRead,
	"GET /api/v1/hosted/{repo}/packages":                              repoRead,
	"GET /api/v1/hosted/{repo}/packages/{name}/versions":              repoRead,
	"GET /api/v1/hosted/{repo}/files":                                 repoRead,
	"GET /api/v1/hosted/{repo}/tree":                                  repoRead,
	"GET /api/v1/hosted/{repo}/claims":                                repoRead,
	"GET /api/v1/packages/{repo}/{name}/{version}/sbom":               repoRead,
	"GET /api/v1/packages/{repo}/{name}/{version}/vex":                repoRead,
	"POST /api/v1/promotions":                                         repoPromote,
	"POST /api/v1/promotions/files":                                   repoPromote,
	"DELETE /api/v1/hosted/{repo}/files/{path}":                       repoDelete,
	"DELETE /api/v1/hosted/{repo}/packages/{name}/versions/{version}": repoDelete,
	"DELETE /api/v1/trash/{repo}":                                     repoDelete,
	"GET /api/v1/trash/{repo}/{id}":                                   repoTrash,
	"DELETE /api/v1/trash/{repo}/{id}":                                repoTrash,
	"POST /api/v1/trash/{repo}/{id}/restore":                          repoTrash,

	"GET /api/v1/openapi.yaml":                              registryWide,
	"POST /api/v1/repositories":                             registryWide,
	"PUT /api/v1/repositories/{name}":                       registryWide,
	"DELETE /api/v1/repositories/{name}":                    registryWide,
	"DELETE /api/v1/repositories/{name}/cache":              registryWide,
	"GET /api/v1/export/repositories":                       registryWide,
	"GET /api/v1/repositories/{name}/history":               registryWide,
	"GET /api/v1/repositories/{name}/history/{id}":          registryWide,
	"POST /api/v1/repositories/{name}/history/{id}/restore": registryWide,
	"GET /api/v1/rules":                                     registryWide,
	"POST /api/v1/rules":                                    registryWide,
	"GET /api/v1/export/rules":                              registryWide,
	"GET /api/v1/rules/{name}":                              registryWide,
	"PUT /api/v1/rules/{name}":                              registryWide,
	"DELETE /api/v1/rules/{name}":                           registryWide,
	"GET /api/v1/rules/{name}/history":                      registryWide,
	"GET /api/v1/rules/{name}/history/{id}":                 registryWide,
	"POST /api/v1/rules/{name}/history/{id}/restore":        registryWide,
	"GET /api/v1/federation":                                registryWide,
	"POST /api/v1/federation":                               registryWide,
	"GET /api/v1/export/federation":                         registryWide,
	"GET /api/v1/federation/{name}":                         registryWide,
	"PUT /api/v1/federation/{name}":                         registryWide,
	"DELETE /api/v1/federation/{name}":                      registryWide,
	"GET /api/v1/federation/{name}/history":                 registryWide,
	"GET /api/v1/users":                                     registryWide,
	"GET /api/v1/users/{id}":                                registryWide,
	"POST /api/v1/users":                                    registryWide,
	"DELETE /api/v1/users/{id}":                             registryWide,
	"PUT /api/v1/users/{id}/role":                           registryWide,
	"PUT /api/v1/users/{id}/password":                       registryWide,
	"POST /api/v1/users/{id}/unlock":                        registryWide,
	"DELETE /api/v1/users/{id}/mfa":                         registryWide,
	"GET /api/v1/users/{id}/sessions":                       registryWide,
	"DELETE /api/v1/users/{id}/sessions":                    registryWide,
	"DELETE /api/v1/users/{id}/sessions/{session}":          registryWide,
	"POST /api/v1/users/{id}/disable":                       registryWide,
	"POST /api/v1/users/{id}/enable":                        registryWide,
	"GET /api/v1/role-bindings":                             registryWide,
	"POST /api/v1/role-bindings":                            registryWide,
	"GET /api/v1/role-bindings/{id}":                        registryWide,
	"PUT /api/v1/role-bindings/{id}":                        registryWide,
	"DELETE /api/v1/role-bindings/{id}":                     registryWide,
	"GET /api/v1/roles":                                     registryWide,
	"POST /api/v1/roles":                                    registryWide,
	"GET /api/v1/roles/{name}":                              registryWide,
	"PUT /api/v1/roles/{name}":                              registryWide,
	"DELETE /api/v1/roles/{name}":                           registryWide,
	"GET /api/v1/user-groups":                               registryWide,
	"POST /api/v1/user-groups":                              registryWide,
	"GET /api/v1/user-groups/{id}":                          registryWide,
	"PUT /api/v1/user-groups/{id}":                          registryWide,
	"DELETE /api/v1/user-groups/{id}":                       registryWide,
	"GET /api/v1/user-groups/{id}/members":                  registryWide,
	"PUT /api/v1/user-groups/{id}/members/{user_id}":        registryWide,
	"DELETE /api/v1/user-groups/{id}/members/{user_id}":     registryWide,
	"GET /api/v1/changes":                                   registryWide,
	"GET /api/v1/components":                                registryWide,
	"GET /api/v1/osv":                                       registryWide,
	"GET /api/v1/settings":                                  registryWide,
	"GET /api/v1/replication/config/status":                 registryWide,
	"GET /api/v1/replication/status":                        registryWide,
	"POST /api/v1/replication/push":                         registryWide,
	"GET /api/v1/upstream-credentials":                      registryWide,
	"GET /api/v1/signing-keys":                              registryWide,
	"DELETE /api/v1/hosted/{repo}/claims/{name}":            registryWide,
	"POST /api/v1/vulnerabilities/rescan":                   registryWide,
	"GET /api/v1/gc/runs":                                   registryWide,
	"POST /api/v1/gc/runs":                                  registryWide,
	"GET /api/v1/gc/runs/{id}":                              registryWide,
	"DELETE /api/v1/gc/pins":                                registryWide,
	"GET /api/v1/jobs":                                      registryWide,
	"GET /api/v1/jobs/{id}":                                 registryWide,
	"POST /api/v1/jobs/{id}/run":                            registryWide,
	"GET /api/v1/audit/chain":                               registryWide,
	"GET /api/v1/log-level":                                 registryWide,
	"PUT /api/v1/log-level":                                 registryWide,
	"DELETE /api/v1/log-level":                              registryWide,
	"GET /api/v1/webhooks":                                  registryWide,
	"POST /api/v1/webhooks/{name}/test":                     registryWide,
	"POST /api/v1/webhooks":                                 registryWide,
	"PUT /api/v1/webhooks/{name}":                           registryWide,
	"DELETE /api/v1/webhooks/{name}":                        registryWide,
	"GET /api/v1/inspections":                               registryWide,
	"GET /api/v1/webhook-deliveries":                        registryWide,
	"GET /api/v1/webhook-deliveries/{id}":                   registryWide,
	"POST /api/v1/webhook-deliveries/{id}/redeliver":        registryWide,
	"GET /api/v1/retention/runs":                            registryWide,
	"POST /api/v1/retention/runs":                           registryWide,
	"GET /api/v1/retention/runs/{id}":                       registryWide,
	"GET /api/v1/retention/runs/{id}/items":                 registryWide,
	"GET /api/v1/usage":                                     registryWide,
	"POST /api/v1/usage/reconcile":                          registryWide,
	"GET /api/v1/held-names":                                registryWide,
	"GET /api/v1/held-names/{id}":                           registryWide,
	"POST /api/v1/held-names/{id}/approve":                  registryWide,
	"POST /api/v1/held-names/{id}/refuse":                   registryWide,
	"GET /api/v1/approvals":                                 registryWide,
	"POST /api/v1/approvals":                                registryWide,
	"GET /api/v1/approvals/{id}":                            registryWide,
	"PUT /api/v1/approvals/{id}":                            registryWide,
	"POST /api/v1/approvals/{id}/revoke":                    registryWide,

	"GET /api/v1/tokens":           ownTokens,
	"POST /api/v1/tokens":          ownTokens,
	"GET /api/v1/tokens/{name}":    ownTokens,
	"DELETE /api/v1/tokens/{name}": ownTokens,

	"POST /api/v1/tokens/{name}/rotate": ownTokens,

	// Role bindings: none yet (ADR 0063, section 4).

	// Projects (ADR 0156).
	"GET /api/v1/projects":                                   projectScoped,
	"POST /api/v1/projects":                                  projectScoped,
	"GET /api/v1/projects/{key}":                             projectScoped,
	"PUT /api/v1/projects/{key}":                             projectScoped,
	"DELETE /api/v1/projects/{key}":                          projectScoped,
	"GET /api/v1/projects/{key}/repositories":                projectScoped,
	"POST /api/v1/projects/{key}/repositories":               projectScoped,
	"GET /api/v1/projects/{key}/repositories/{name}":         projectScoped,
	"PUT /api/v1/projects/{key}/repositories/{name}":         projectScoped,
	"DELETE /api/v1/projects/{key}/repositories/{name}":      projectScoped,
	"PUT /api/v1/projects/{key}/repositories/{name}/sharing": projectScoped,
	"PUT /api/v1/projects/{key}/assignments/{name}":          projectScoped,
	"DELETE /api/v1/projects/{key}/assignments/{name}":       projectScoped,
	"GET /api/v1/projects/{key}/members":                     projectScoped,
	"POST /api/v1/projects/{key}/members":                    projectScoped,
	"PUT /api/v1/projects/{key}/members/{id}":                projectScoped,
	"DELETE /api/v1/projects/{key}/members/{id}":             projectScoped,
	"GET /api/v1/projects/{key}/groups":                      projectScoped,
	"GET /api/v1/projects/{key}/role-bindings":               projectScoped,
	"POST /api/v1/projects/{key}/role-bindings":              projectScoped,
	"PUT /api/v1/projects/{key}/role-bindings/{id}":          projectScoped,
	"DELETE /api/v1/projects/{key}/role-bindings/{id}":       projectScoped,
	"GET /api/v1/projects/{key}/tokens":                      projectScoped,
	"POST /api/v1/projects/{key}/tokens":                     projectScoped,
	"DELETE /api/v1/projects/{key}/tokens/{name}":            projectScoped,
	"POST /api/v1/projects/{key}/tokens/{name}/rotate":       projectScoped,
	"GET /api/v1/projects/{key}/usage":                       projectScoped,
	"GET /api/v1/projects/{key}/audit":                       projectScoped,
}

// rolesEnv is an environment with per-repository roles and scanning on,
// holding what testutil.SeedRoles describes, and with further entries of
// repositories.
func rolesEnv(t *testing.T, repositories ...string) *env {
	t.Helper()
	e := newEnvEdit(t, true, func(c string) string {
		c = strings.Replace(c, "\nauth:\n", "\nauth:\n  repository_roles: {enabled: true}\n", 1)
		c = strings.Replace(c, "osv: {enabled: true,", "osv: {enabled: true, vulnerabilities: true,", 1)
		c = strings.Replace(c, "policy:\n  rules:\n", "policy:\n  rules:\n"+testutil.RolesRules, 1)
		return strings.Replace(c, "\nrepositories:\n", "\n"+scanConfig+"repositories:\n"+testutil.RolesRepositories+strings.Join(repositories, ""), 1)
	})
	testutil.SeedRoles(t, e.store)
	return e
}

// limitedUser is a signed-in user of rolesEnv.
type limitedUser struct {
	cookie *http.Cookie
	csrf   string
}

// bound adds a user with a global role and roles on repositories.
func (e *env) bound(t *testing.T, name, global string, roles map[string]meta.RepositoryRole) limitedUser {
	t.Helper()
	u := e.addUser(t, name, global)
	for repo, role := range roles {
		if _, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.UserSubject(u.ID), Source: meta.RepositoryInFile,
			Repository: repo, Role: role, CreatedAt: time.Now(), CreatedBy: "ada"}); err != nil {
			t.Fatal(err)
		}
	}
	sc, csrf := e.userSession(t, u)
	return limitedUser{sc, csrf}
}

func (e *env) asLimited(t *testing.T, c limitedUser, method, path string, body any) *reply {
	t.Helper()
	return e.do(t, method, path, map[string]string{"Origin": e.url, session.CSRFHeader: c.csrf, "Content-Type": "application/json"}, body, c.cookie)
}

// whole is everything a response says: status, headers and body.
func whole(r *reply) string {
	var b strings.Builder
	fmt.Fprintln(&b, r.StatusCode)
	for _, k := range slices.Sorted(maps.Keys(r.Header)) {
		if k != "Date" && k != "X-Request-Id" { // Both differ in every reply.
			fmt.Fprintln(&b, k, r.Header[k])
		}
	}
	b.Write(r.Body)
	return b.String()
}

// checkHidden fails when r names what a limited caller may not know of.
// asked is a name the request itself held.
func checkHidden(t *testing.T, what string, r *reply, maintainer bool, asked ...string) {
	t.Helper()
	s := whole(r)
	for _, a := range asked {
		s = strings.ReplaceAll(s, a, "")
	}
	hidden := []string{testutil.RolesHidden}
	if !maintainer {
		hidden = append(hidden, testutil.RolesPeer, testutil.RolesPeerIP)
	}
	for _, h := range hidden {
		if i := strings.Index(strings.ToLower(s), h); i >= 0 {
			t.Errorf("%s shows %q: …%s…", what, h, s[max(0, i-120):min(len(s), i+80)])
		}
	}
}

// operationPath fills an operation's path parameters.
func operationPath(path, repo string) string {
	name := "shown"
	if strings.HasPrefix(path, "/api/v1/repositories/") {
		name = repo
	}
	if repo == testutil.RolesGroup && strings.HasPrefix(path, "/api/v1/packages/") {
		name = "viagroup"
	}
	path = strings.NewReplacer("{repo}", repo, "{name}", name, "{digest}", "sha256:"+strings.Repeat("a", 64), "{id}", "1", "{session}", "1", "{key}", "pay",
		"{version}", "1.0.0", "{path}", "shown/-/shown-1.0.0.tgz").Replace(path)
	if (strings.HasSuffix(path, "/versions") || strings.HasSuffix(path, "/downloads")) && strings.HasPrefix(path, "/api/v1/repositories/") {
		path += "?package=shown"
	}
	if path == "/api/v1/search/assets" {
		// Packages a hidden repository has too.
		path += "?name=" + map[bool]string{false: "arrived", true: "viagroup"}[repo == testutil.RolesGroup]
	}
	return path
}

func promotion(from, to string, move bool) map[string]any {
	return map[string]any{"from": from, "to": to, "package": "shown", "version": "2.0.0", "move": move}
}

// TestRolesWalk calls every operation of the contract as someone with
// role none and one role on one repository: each must be classified in
// operationAccess and answer as its class says, never naming what the
// caller may not read, and a repository they may not read answers as one
// that is missing. An admin's answers name it, or the walk would prove
// nothing.
func TestRolesWalk(t *testing.T) {
	spec, _ := contractSpec(t, newEnv(t, true))
	ops := spec.Operations()
	for op := range operationAccess {
		if !slices.Contains(ops, op) {
			t.Errorf("%s is classified and no operation", op)
		}
	}
	for _, tt := range []struct {
		repo string
		role meta.RepositoryRole
	}{
		{testutil.RolesBound, meta.RepositoryReader},
		{testutil.RolesBound, meta.RepositoryPublisher},
		{testutil.RolesBound, meta.RepositoryMaintainer},
		{testutil.RolesGroup, meta.RepositoryReader},
	} {
		t.Run(tt.repo+" "+string(tt.role), func(t *testing.T) {
			e := rolesEnv(t)
			c := e.bound(t, "nobody", meta.UserRoleNone, map[string]meta.RepositoryRole{tt.repo: tt.role})
			maintainer := tt.role == meta.RepositoryMaintainer
			// Deletes last, for the others to find what they ask for.
			slices.SortStableFunc(ops, func(a, b string) int {
				return strings.Index(b, "DELETE ") - strings.Index(a, "DELETE ")
			})
			for _, op := range ops {
				class, ok := operationAccess[op]
				if !ok {
					t.Errorf("%s is not classified: may a caller with a role on one repository only use it?", op)
					continue
				}
				method, path, _ := strings.Cut(op, " ")
				var body any
				if method != http.MethodGet && method != http.MethodDelete {
					body = "{}"
				}
				do := func(path string, body any, want int, asked ...string) *reply {
					t.Helper()
					r := e.asLimited(t, c, method, path, body)
					if r.StatusCode != want {
						t.Errorf("%s %s = %d, want %d: %s", method, path, r.StatusCode, want, r.Body)
					}
					checkHidden(t, method+" "+path, r, maintainer, asked...)
					return r
				}
				// same asks for a repository the caller may not read and for
				// one that does not exist.
				same := func(f func(repo string) *reply) {
					t.Helper()
					a, b := whole(f(testutil.RolesUnbound)), whole(f(testutil.RolesMissing))
					if a = strings.ReplaceAll(a, testutil.RolesUnbound, testutil.RolesMissing); a != b {
						t.Errorf("%s tells an unreadable repository from a missing one:\n%s\n%s", op, a, b)
					}
				}
				mine := operationPath(path, tt.repo)
				switch class {
				case registryWide:
					do(mine, body, http.StatusForbidden)
					same(func(repo string) *reply { return do(operationPath(path, repo), body, http.StatusForbidden, repo) })
				case ownIdentity:
					r := do(mine, body, http.StatusOK)
					if !strings.Contains(string(r.Body), `"repository_roles":[{"repository":"`+tt.repo+`","role":"`+string(tt.role)+`"}]`) {
						t.Errorf("me = %s", r.Body)
					}
				case tokenOnly:
					r := e.asLimited(t, c, method, mine, body)
					if r.StatusCode != http.StatusUnauthorized && r.StatusCode != http.StatusNotFound {
						t.Errorf("%s with a session = %d", op, r.StatusCode)
					}
					checkHidden(t, op, r, false)
				case filtered:
					r := do(mine, body, http.StatusOK)
					// A promotion is between two repositories, a summary names
					// none, and the one proxy is hidden.
					names := path != "/api/v1/vulnerabilities/summary" && path != "/api/v1/promotions" && path != "/api/v1/vulnerabilities/proxied"
					if tt.repo == testutil.RolesBound && names && !strings.Contains(string(r.Body), tt.repo) {
						t.Errorf("%s does not show %s: %s", op, tt.repo, r.Body)
					}
					admin := e.do(t, method, mine, admin(), nil)
					if admin.StatusCode != http.StatusOK || string(admin.Body) == string(r.Body) ||
						path != "/api/v1/vulnerabilities/summary" && !strings.Contains(string(admin.Body), testutil.RolesHidden) {
						t.Errorf("%s as an admin shows nothing hidden, so proves nothing: %d %s", op, admin.StatusCode, admin.Body)
					}
					if path != "/api/v1/repositories" {
						same(func(repo string) *reply {
							sep := "?"
							if strings.Contains(mine, "?") {
								sep = "&"
							}
							r := e.asLimited(t, c, method, mine+sep+"repo="+repo, nil)
							checkHidden(t, op+" of "+repo, r, maintainer, repo)
							return r
						})
					}
				case findingsOf:
					waive(t, e, "walk", map[string]any{"package": "**", "advisory": "CVE-2024-0001"})
					waive(t, e, testutil.RolesHidden, map[string]any{"package": "**", "advisory": "ZZHID-ADVISORY"})
					do(mine, body, http.StatusBadRequest)
					if tt.repo == testutil.RolesGroup {
						do(mine+"?repo="+tt.repo, body, http.StatusBadRequest) // A group has none.
					} else if r := do(mine+"?repo="+tt.repo, body, http.StatusOK); !strings.Contains(string(r.Body), "CVE-2024-0001") {
						t.Errorf("%s = %s", op, r.Body)
					}
					if a := e.do(t, method, mine+"?repo="+testutil.RolesUnbound, admin(), nil); !strings.Contains(string(a.Body), "ZZHID-ADVISORY") {
						t.Errorf("%s as an admin shows nothing hidden, so proves nothing: %d %s", op, a.StatusCode, a.Body)
					}
					same(func(repo string) *reply { return do(mine+"?repo="+repo, body, http.StatusNotFound, repo) })
				case maintainers:
					do(mine, body, http.StatusForbidden)
					want := http.StatusForbidden
					if maintainer {
						want = http.StatusOK
					}
					do(mine+"?repo="+tt.repo, body, want)
					same(func(repo string) *reply { return do(mine+"?repo="+repo, body, http.StatusForbidden, repo) })
				case refusalOf:
					refuse := func(repo string) string {
						n, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now(), Repo: repo, Action: meta.ActionDecision,
							Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "shown", Version: "1.0.0"}, Decision: "deny", Rule: "r", Reason: "no",
							Principal: testutil.RolesPeer, ClientIP: testutil.RolesPeerIP})
						if err != nil {
							t.Fatal(err)
						}
						return "/api/v1/refused/" + strconv.FormatInt(n, 10)
					}
					want := http.StatusNotFound
					if maintainer {
						want = http.StatusOK
					}
					// The peer is no part of it, not even for a maintainer.
					checkHidden(t, op, do(refuse(tt.repo), nil, want), false)
					hidden := refuse(testutil.RolesUnbound)
					if a, b := whole(do(hidden, nil, http.StatusNotFound)), whole(do("/api/v1/refused/999999", nil, http.StatusNotFound)); a != b {
						t.Errorf("%s tells an unreadable refusal from a missing one:\n%s\n%s", op, a, b)
					}
					if a := e.do(t, method, hidden, admin(), nil); a.StatusCode != http.StatusOK {
						t.Errorf("%s as an admin = %d, so proves nothing", op, a.StatusCode)
					}
				case ownTokens:
					switch {
					case strings.Contains(path, "/{name}"):
						same(func(name string) *reply {
							return do(strings.Replace(path, "{name}", name, 1), nil, http.StatusNotFound, name)
						})
					case method == http.MethodPost:
						mint := func(repo string) map[string]any {
							return map[string]any{"name": "mine", "repositories": []string{repo}, "scopes": []string{"read"}}
						}
						same(func(repo string) *reply { return do(path, mint(repo), http.StatusBadRequest, repo) })
						do(path, mint(tt.repo), http.StatusCreated)
					default:
						do(path, nil, http.StatusOK)
						if a := e.do(t, method, path, admin(), nil); !strings.Contains(string(a.Body), testutil.RolesHidden) {
							t.Errorf("%s as an admin shows nothing hidden, so proves nothing: %d %s", op, a.StatusCode, a.Body)
						}
					}
				case projectScoped:
					r := do(mine, body, http.StatusNotFound)
					if !strings.Contains(string(r.Body), "projects are off") {
						t.Errorf("%s with projects off = %s", op, r.Body)
					}
				case ownRuns:
					run := func(owner int64, principal, repo string) string {
						now := time.Now()
						r, err := e.store.CreateAgentRun(t.Context(), meta.AgentRun{SHA256: auth.Hash(rand.Text()), ParentKey: strings.Repeat("a", 64),
							Principal: principal, OwnerUserID: owner, AgentName: "bot", RunID: principal, Repositories: []string{repo}, Scopes: []string{"read"},
							CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, meta.AgentRunLimits{Active: 1000, Created: 1000, Window: time.Hour})
						if err != nil {
							t.Fatal(err)
						}
						return strconv.FormatInt(r.ID, 10)
					}
					me, err := e.store.GetLocalUser(t.Context(), "nobody")
					if err != nil {
						t.Fatal(err)
					}
					own, peers := run(me.ID, "my-token", tt.repo), run(me.ID+1000, testutil.RolesPeer, testutil.RolesHidden)
					if !strings.Contains(path, "/{id}") {
						if r := do(path, nil, http.StatusOK); !strings.Contains(string(r.Body), "my-token") {
							t.Errorf("%s does not show their own: %s", op, r.Body)
						}
						if a := e.do(t, method, path, admin(), nil); !strings.Contains(string(a.Body), testutil.RolesHidden) {
							t.Errorf("%s as an admin shows nothing hidden, so proves nothing: %d %s", op, a.StatusCode, a.Body)
						}
						break
					}
					at := func(id string) string { return strings.Replace(path, "{id}", id, 1) }
					do(at(own), nil, http.StatusOK)
					if a, b := whole(do(at(peers), nil, http.StatusNotFound)), whole(do(at("999999"), nil, http.StatusNotFound)); a != b {
						t.Errorf("%s tells another's run from a missing one:\n%s\n%s", op, a, b)
					}
				case repoRead:
					want := http.StatusOK
					if tt.repo == testutil.RolesGroup {
						// A group holds nothing: what an admin is told.
						want = e.do(t, method, mine, admin(), nil).StatusCode
					}
					do(mine, body, want)
					same(func(repo string) *reply { return do(operationPath(path, repo), body, http.StatusNotFound, repo) })
				case repoPromote:
					promotion := promotion
					if strings.HasSuffix(path, "/files") {
						promotion = func(from, to string, move bool) map[string]any {
							return map[string]any{"from": from, "to": to, "path": "shown", "move": move}
						}
					}
					want := http.StatusForbidden
					if tt.role.AtLeast(meta.RepositoryPublisher) {
						// Allowed, and then a conflict: it promotes into itself.
						want = http.StatusBadRequest
					}
					do(mine, promotion(tt.repo, tt.repo, false), want)
					do(mine, promotion(tt.repo, testutil.RolesTarget, false), http.StatusForbidden)
					same(func(repo string) *reply { return do(mine, promotion(repo, tt.repo, false), http.StatusForbidden, repo) })
					same(func(repo string) *reply { return do(mine, promotion(tt.repo, repo, false), http.StatusForbidden, repo) })
				case repoDelete:
					want := http.StatusForbidden
					if maintainer && !strings.Contains(path, "/files/") {
						want = http.StatusOK
					} else if maintainer {
						want = http.StatusConflict // An npm tarball goes with its version.
					}
					do(mine, body, want)
					same(func(repo string) *reply { return do(operationPath(path, repo), body, http.StatusNotFound, repo) })
				case repoTrash:
					want := http.StatusForbidden
					if maintainer {
						want = http.StatusNotFound
					}
					do(mine, body, want)
					same(func(repo string) *reply { return do(operationPath(path, repo), body, http.StatusNotFound, repo) })
				}
			}
		})
	}
}

// TestLimitedCounts: counts, totals and cursors cover only what the caller
// may read, and what a group shows is the group's.
func TestLimitedCounts(t *testing.T) {
	e := rolesEnv(t)
	reader := e.bound(t, "reader", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesBound: meta.RepositoryReader})
	grouped := e.bound(t, "grouped", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesGroup: meta.RepositoryReader})
	nothing := e.bound(t, "nothing", meta.UserRoleNone, nil)

	// lib holds shown 1.0.0 and 2.0.0 and arrived 1.0.0, each with one
	// finding.
	for path, want := range map[string]string{
		"/api/v1/vulnerabilities/summary": `"findings":3,`,
		"/api/v1/sboms/coverage":          `"repository":"lib"`,
		// The three declare nothing, nor does the component in each's SBOM.
		"/api/v1/licences":         `{"licences":[{"repository":"lib","format":"npm","licence":"","status":"none","identifiers":[],"versions":3,"components":3}]}`,
		"/api/v1/repositories":     `{"repositories":[{"name":"lib","format":"npm","type":"hosted","url":"` + e.url + `/repository/lib/"}]}`,
		"/api/v1/repositories/lib": `{"name":"lib","format":"npm","type":"hosted","url":"` + e.url + `/repository/lib/"}`,
	} {
		if r := e.asLimited(t, reader, http.MethodGet, path, nil); r.StatusCode != http.StatusOK || !strings.Contains(string(r.Body), want) {
			t.Errorf("%s = %d %s, want %s", path, r.StatusCode, r.Body, want)
		}
		if r := e.asLimited(t, nothing, http.MethodGet, path, nil); strings.Contains(string(r.Body), "lib\"") || strings.Contains(string(r.Body), want) {
			t.Errorf("%s without a role = %d %s", path, r.StatusCode, r.Body)
		}
	}
	if r := e.asLimited(t, reader, http.MethodGet, "/api/v1/repositories/lib", nil); r.Header.Get("ETag") != "" {
		t.Errorf("a limited repository has ETag %s", r.Header.Get("ETag"))
	}
	// One page at a time: two results, then the end, whatever hidden
	// packages match between them.
	var found []string
	path, pages := "/api/v1/search?q=widget&limit=1", 0
	for offset := 0; pages < 10; pages++ {
		r := e.asLimited(t, reader, http.MethodGet, fmt.Sprintf("%s&offset=%d", path, offset), nil)
		var s searchReply
		if err := decode(t, r, &s); err != nil {
			t.Fatal(err)
		}
		found = append(found, s.found()...)
		if offset = s.NextOffset; offset == 0 {
			break
		}
		if len(s.Results) != 1 {
			t.Errorf("page %d has %d results and a next page", pages, len(s.Results))
		}
	}
	if slices.Sort(found); !slices.Equal(found, []string{"lib:shown"}) {
		// arrived was promoted in, which writes no search entry here.
		t.Errorf("found %v in %d pages", found, pages+1)
	}
	r := e.asLimited(t, grouped, http.MethodGet, "/api/v1/search?q=widget", nil)
	var s searchReply
	if err := decode(t, r, &s); err != nil || !slices.Equal(s.found(), []string{"grp:viagroup"}) {
		t.Fatalf("group search = %v %s", err, r.Body)
	}
	if d := s.Results[0].Decision; d == nil || d.Decision != "allow" || d.Rule != "" {
		t.Errorf("group decision = %+v, want the verdict alone", d)
	}
	if r := e.asLimited(t, grouped, http.MethodGet, "/api/v1/repositories/zzhid-member", nil); r.StatusCode != http.StatusNotFound {
		t.Errorf("a reader of the group reads its member: %d", r.StatusCode)
	}
	// A group's SBOMs and findings are its members': refused, not empty.
	for _, p := range []string{"sboms", "sboms/coverage", "vulnerabilities", "vulnerabilities/summary", "vulnerabilities.sarif", "vulnerabilities.vex", "vulnerabilities/proxied",
		"licences", "licences/components"} {
		if r := e.asLimited(t, grouped, http.MethodGet, "/api/v1/"+p+"?repo=grp", nil); r.StatusCode != http.StatusBadRequest || !strings.Contains(string(r.Body), `"field":"repo"`) {
			t.Errorf("%s of a group = %d %s", p, r.StatusCode, r.Body)
		}
	}
}

// TestMaintainerAudit: a maintainer reads who did what in the repository,
// and no other repository's name in it; others see no person or address
// beside a version.
func TestMaintainerAudit(t *testing.T) {
	e := rolesEnv(t)
	m := e.bound(t, "maria", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesBound: meta.RepositoryMaintainer})
	r := e.asLimited(t, m, http.MethodGet, "/api/v1/audit?repo=lib", nil)
	checkHidden(t, "audit", r, true)
	for _, want := range []string{testutil.RolesPeer, testutil.RolesPeerIP, "from a repository you cannot read", "to a repository you cannot read",
		"promotion refused: not found", "is claimed by a hosted repository:", "written by a bundle import or replication"} {
		if !strings.Contains(string(r.Body), want) {
			t.Errorf("a maintainer's audit log has no %q: %s", want, r.Body)
		}
	}
	// With a role on the other side too, the promotion names it.
	both := e.bound(t, "both", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesBound: meta.RepositoryMaintainer, testutil.RolesTarget: meta.RepositoryReader})
	if r := e.asLimited(t, both, http.MethodGet, "/api/v1/audit?repo=lib", nil); !strings.Contains(string(r.Body), "to live") {
		t.Errorf("audit = %s", r.Body)
	}
	if r := e.asLimited(t, both, http.MethodGet, "/api/v1/promotions", nil); strings.Count(string(r.Body), `"from"`) != 1 || !strings.Contains(string(r.Body), `"to":"live"`) {
		t.Errorf("promotions = %s, want the one between lib and live", r.Body)
	}
	for role, sees := range map[meta.RepositoryRole]bool{meta.RepositoryPublisher: false, meta.RepositoryMaintainer: true} {
		c := e.bound(t, "see-"+string(role), meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesBound: role})
		r := e.asLimited(t, c, http.MethodGet, "/api/v1/repositories/lib/versions?package=shown", nil)
		if !strings.Contains(string(r.Body), `"decision":"allow"`) || strings.Contains(string(r.Body), testutil.RolesPeer) != sees {
			t.Errorf("%s sees the decision's principal: want %v: %s", role, sees, r.Body)
		}
	}
}

// TestViewerWithRole: a viewer keeps reading everything, and gains what a
// role adds on its repository only.
func TestViewerWithRole(t *testing.T) {
	e := rolesEnv(t)
	plain := e.bound(t, "plain", meta.UserRoleViewer, nil)
	pub := e.bound(t, "pub", meta.UserRoleViewer, map[string]meta.RepositoryRole{testutil.RolesTarget: meta.RepositoryPublisher})
	main := e.bound(t, "main", meta.UserRoleViewer, map[string]meta.RepositoryRole{testutil.RolesBound: meta.RepositoryMaintainer, testutil.RolesTarget: meta.RepositoryPublisher})
	for _, path := range []string{"/api/v1/repositories", "/api/v1/audit", "/api/v1/promotions", "/api/v1/rules", "/api/v1/repositories/zzhid-int", "/api/v1/search"} {
		want := e.asLimited(t, plain, http.MethodGet, path, nil)
		for _, c := range []limitedUser{pub, main} {
			if r := e.asLimited(t, c, http.MethodGet, path, nil); r.StatusCode != http.StatusOK || string(r.Body) != string(want.Body) {
				t.Errorf("a viewer with a role reads %s otherwise: %d %s", path, r.StatusCode, r.Body)
			}
		}
	}
	del := "/api/v1/hosted/lib/packages/shown/versions/1.0.0"
	for _, step := range []struct {
		what         string
		c            limitedUser
		method, path string
		body         any
		want         int
	}{
		{"viewer promotes", plain, http.MethodPost, "/api/v1/promotions", promotion("lib", "live", false), http.StatusForbidden},
		{"publisher moves", pub, http.MethodPost, "/api/v1/promotions", promotion("lib", "live", true), http.StatusForbidden},
		{"publisher promotes elsewhere", pub, http.MethodPost, "/api/v1/promotions", promotion("lib", "zzhid-int", false), http.StatusForbidden},
		{"publisher promotes", pub, http.MethodPost, "/api/v1/promotions", promotion("lib", "live", false), http.StatusCreated},
		{"publisher deletes", pub, http.MethodDelete, "/api/v1/hosted/live/packages/shown/versions/1.0.0", nil, http.StatusForbidden},
		{"viewer deletes", plain, http.MethodDelete, del, nil, http.StatusForbidden},
		{"maintainer deletes elsewhere", main, http.MethodDelete, "/api/v1/hosted/zzhid-int/packages/shown/versions/1.0.0", nil, http.StatusForbidden},
		{"maintainer releases a claim", main, http.MethodDelete, "/api/v1/hosted/lib/claims/shown", nil, http.StatusForbidden},
		{"maintainer changes settings", main, http.MethodPut, "/api/v1/repositories/lib", map[string]any{}, http.StatusForbidden},
		{"maintainer deletes", main, http.MethodDelete, del, nil, http.StatusOK},
		{"maintainer moves into what is held", main, http.MethodPost, "/api/v1/promotions", promotion("lib", "live", true), http.StatusConflict},
	} {
		if r := e.asLimited(t, step.c, step.method, step.path, step.body); r.StatusCode != step.want {
			t.Errorf("%s = %d, want %d: %s", step.what, r.StatusCode, step.want, r.Body)
		}
	}
}

// TestRepositoryRolesOff: with the key off, a binding in the database gives
// no one with role none a session.
func TestRepositoryRolesOff(t *testing.T) {
	e := newEnv(t, true)
	c := e.bound(t, "nobody", meta.UserRoleNone, map[string]meta.RepositoryRole{"npm": meta.RepositoryMaintainer})
	for _, path := range []string{"/api/v1/me", "/api/v1/repositories", "/api/v1/repositories/npm", "/api/v1/promotions", "/api/v1/audit?repo=npm"} {
		if r := e.asLimited(t, c, http.MethodGet, path, nil); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with roles off = %d %s", path, r.StatusCode, r.Body)
		}
	}
	v := e.bound(t, "viewer", meta.UserRoleViewer, map[string]meta.RepositoryRole{"npm": meta.RepositoryMaintainer})
	if r := e.asLimited(t, v, http.MethodGet, "/api/v1/me", nil); r.StatusCode != http.StatusOK || strings.Contains(string(r.Body), "repository_roles") {
		t.Errorf("me with roles off = %d %s", r.StatusCode, r.Body)
	}
	if r := e.asLimited(t, v, http.MethodDelete, "/api/v1/hosted/npm/files/a", nil); r.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer's binding counts with roles off: %d", r.StatusCode)
	}
}

// TestPromotionsCursorHidesOthers: promotions the caller may not read are
// left out by the query, so however many there are, the page has no cursor
// to tell of them.
func TestPromotionsCursorHidesOthers(t *testing.T) {
	e := rolesEnv(t)
	c := e.bound(t, "reader", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesTarget: meta.RepositoryReader})
	for i := range 40 {
		v := fmt.Sprintf("1.0.%d", i)
		p := meta.HostedPublish{Repo: testutil.RolesUnbound, Name: "many", Version: &meta.HostedVersion{Version: v, Metadata: []byte(`{}`)},
			Files: []meta.HostedFile{hostedFile("many/-/many-"+v+".tgz", v)}, Actor: "ci", Time: time.Now()}
		testutil.PinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
		row, err := e.store.GetHostedVersion(t.Context(), p.Repo, p.Name, v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.PromoteHosted(t.Context(), meta.HostedPromotion{From: p.Repo, To: testutil.RolesTarget, Name: p.Name, Version: v,
			Expect: p.Files, ExpectVersion: row, Actor: "ci", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if r := e.asLimited(t, c, http.MethodGet, "/api/v1/promotions?limit=1", nil); strings.TrimSpace(string(r.Body)) != `{"promotions":[]}` {
		t.Errorf("promotions = %s, want none and no cursor", r.Body)
	}
	r := e.asLimited(t, c, http.MethodPost, "/api/v1/tokens", map[string]any{"name": "own", "repositories": []string{testutil.RolesTarget}, "scopes": []string{"read"}})
	var tok struct{ Token string }
	if err := json.Unmarshal(r.Body, &tok); err != nil || tok.Token == "" {
		t.Fatalf("mint = %d %s", r.StatusCode, r.Body)
	}
	for _, q := range []string{"", "&repo=" + testutil.RolesUnbound, "&repo=" + testutil.RolesUnbound + "&package=many"} {
		r := e.do(t, http.MethodGet, "/api/v1/promotions?limit=1"+q, map[string]string{"Authorization": "Bearer " + tok.Token}, nil)
		if strings.TrimSpace(string(r.Body)) != `{"promotions":[]}` {
			t.Errorf("promotions%s with their token = %s, want none and no cursor", q, r.Body)
		}
	}
}

// TestLimitedSBOMUploader: an SBOM belongs to bytes that another repository
// may hold, so a limited caller is not told who uploaded it; a viewer is.
func TestLimitedSBOMUploader(t *testing.T) {
	e := rolesEnv(t)
	limited := e.bound(t, "nobody", meta.UserRoleNone, map[string]meta.RepositoryRole{testutil.RolesBound: meta.RepositoryMaintainer})
	viewer := e.bound(t, "vic", meta.UserRoleViewer, nil)
	for _, path := range []string{"/api/v1/sboms?repo=lib", "/api/v1/packages/lib/shown/1.0.0/sbom"} {
		for who, c := range map[string]limitedUser{"limited": limited, "viewer": viewer} {
			r := e.asLimited(t, c, http.MethodGet, path, nil)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("%s: %s = %d %s", who, path, r.StatusCode, r.Body)
			}
			if got := strings.Contains(string(r.Body), `"created_by":"ci"`); got != (who == "viewer") {
				t.Errorf("%s: %s names the uploader: %t: %s", who, path, got, r.Body)
			}
		}
	}
}
