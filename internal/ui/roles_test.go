package ui_test

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/ui"
)

// pageAccess is whom a page of the UI answers (ADR 0063, section 6).
type pageAccess int

const (
	// adminPage: only a global role; 403 whatever the bindings.
	adminPage pageAccess = iota + 1
	// listPage shows what the caller may read of the registry.
	listPage
	// noPage does not exist, for anyone.
	noPage
	// auditPage is the log of the repository `repo` names, for its
	// maintainer.
	auditPage
	// refusalOfPage is about the audit event {id}, for who may read the audit
	// log of its repository; any other is missing.
	refusalOfPage
	// buildOfPage is a recorded build, or a release, for who may read one of
	// its artifacts.
	buildOfPage
	// releaseFilePage is for who may read all of a release.
	releaseFilePage
	// readPage, promotePage and deletePage are about the repository in the
	// path, for its readers, the publishers of the target in the form, and
	// its maintainers.
	readPage
	promotePage
	deletePage
	// trashPage changes the trash of the repository in the path, for its
	// maintainers: the walk's is empty, so an entry is missing.
	trashPage
	// uploadPage is the upload form of the repository in the path, for its
	// publishers.
	uploadPage
	// propertiesPage changes the properties of what the repository in the
	// path holds, for its publishers.
	propertiesPage
	// tokenPage is about the caller's own robot tokens; anyone else's is
	// missing.
	tokenPage
	// npmLoginPage is about the npm login the request names; without one
	// it is missing.
	npmLoginPage
	// ownSessionsPage is about the caller's own sessions; anyone else's is as
	// one that has ended.
	ownSessionsPage
)

// pages classifies every route of the UI but its static files. A new one
// must be added here, and is an adminPage unless it is for people with
// roles on single repositories.
var pages = map[string]pageAccess{
	"/ui/":                              noPage, // The catch-all.
	"GET /ui/{$}":                       listPage,
	"GET /ui/repositories":              listPage,
	"GET /ui/search":                    listPage,
	"GET /ui/search/assets":             listPage,
	"GET /ui/cli-setup":                 listPage,
	"GET /ui/promotions":                listPage,
	"GET /ui/builds":                    listPage,
	"GET /ui/builds/{name}/{number}":    buildOfPage,
	"GET /ui/releases":                  listPage,
	"GET /ui/releases/{name}/{version}": buildOfPage,
	// Release 1 of shown is in part hidden, and so its manifest is too.
	"GET /ui/releases/{name}/{version}/manifest":  releaseFilePage,
	"GET /ui/releases/{name}/{version}/signature": releaseFilePage,
	"GET /ui/sboms":                            listPage,
	"GET /ui/vulnerabilities":                  listPage,
	"GET /ui/vulnerabilities/proxied":          listPage,
	"GET /ui/licences":                         listPage,
	"GET /ui/licences/components":              listPage,
	"GET /ui/audit":                            auditPage,
	"GET /ui/refused":                          auditPage,
	"GET /ui/refused/{id}":                     refusalOfPage,
	"GET /ui/repositories/{name}":              readPage,
	"GET /ui/repositories/{name}/versions":     readPage,
	"GET /ui/hosted/{repo}":                    readPage,
	"GET /ui/hosted/{repo}/files":              readPage,
	"GET /ui/hosted/{repo}/claims":             readPage,
	"GET /ui/hosted/{repo}/packages/{name...}": readPage,
	"POST /ui/repositories/{name}/promote":     promotePage,
	"GET /ui/hosted/{repo}/packages/{name}/versions/{version}/delete":  deletePage,
	"POST /ui/hosted/{repo}/packages/{name}/versions/{version}/delete": deletePage,
	"GET /ui/hosted/{repo}/files/delete/{path...}":                     deletePage,
	"POST /ui/hosted/{repo}/files/delete/{path...}":                    deletePage,

	"POST /ui/hosted/{repo}/packages/{name}/properties": propertiesPage,

	"GET /ui/hosted/{repo}/upload":  uploadPage,
	"POST /ui/hosted/{repo}/upload": uploadPage,

	"GET /ui/sboms/components":                          adminPage,
	"GET /ui/repositories/{name}/edit":                  adminPage,
	"POST /ui/repositories/{name}/edit":                 adminPage,
	"GET /ui/repositories/{name}/edit/json":             adminPage,
	"POST /ui/repositories/{name}/edit/json":            adminPage,
	"GET /ui/repositories/{name}/delete":                adminPage,
	"POST /ui/repositories/{name}/delete":               adminPage,
	"GET /ui/repositories/{name}/history/{id}":          adminPage,
	"POST /ui/repositories/{name}/history/{id}/restore": adminPage,
	"GET /ui/hosted/{repo}/claims/{name}/release":       adminPage,
	"POST /ui/hosted/{repo}/claims/{name}/release":      adminPage,
	"POST /ui/vulnerabilities/rescan":                   adminPage,

	"GET /ui/remotes/new":                         adminPage,
	"POST /ui/remotes/new":                        adminPage,
	"GET /ui/new":                                 adminPage,
	"GET /ui/new/hosted":                          adminPage,
	"POST /ui/new/hosted":                         adminPage,
	"GET /ui/new/group":                           adminPage,
	"POST /ui/new/group":                          adminPage,
	"GET /ui/remotes/new/json":                    adminPage,
	"POST /ui/remotes/new/json":                   adminPage,
	"GET /ui/export":                              adminPage,
	"GET /ui/export.yaml":                         adminPage,
	"GET /ui/export-rules.yaml":                   adminPage,
	"GET /ui/policies":                            adminPage,
	"GET /ui/policies/new":                        adminPage,
	"POST /ui/policies/new":                       adminPage,
	"GET /ui/rules/{name}":                        adminPage,
	"GET /ui/rules/{name}/edit":                   adminPage,
	"POST /ui/rules/{name}/edit":                  adminPage,
	"GET /ui/rules/{name}/delete":                 adminPage,
	"POST /ui/rules/{name}/delete":                adminPage,
	"GET /ui/rules/{name}/history/{id}":           adminPage,
	"POST /ui/rules/{name}/history/{id}/restore":  adminPage,
	"GET /ui/changes":                             adminPage,
	"GET /ui/federation":                          adminPage,
	"GET /ui/federation/new":                      adminPage,
	"POST /ui/federation/new":                     adminPage,
	"GET /ui/federation/{name}":                   adminPage,
	"GET /ui/federation/{name}/edit":              adminPage,
	"POST /ui/federation/{name}/edit":             adminPage,
	"GET /ui/federation/{name}/delete":            adminPage,
	"POST /ui/federation/{name}/delete":           adminPage,
	"GET /ui/export-federation.yaml":              adminPage,
	"GET /ui/storage":                             adminPage,
	"POST /ui/storage/reconcile":                  adminPage,
	"GET /ui/retention":                           adminPage,
	"POST /ui/retention":                          adminPage,
	"GET /ui/retention/{id}":                      adminPage,
	"GET /ui/gc":                                  adminPage,
	"POST /ui/gc":                                 adminPage,
	"GET /ui/gc/{id}":                             adminPage,
	"GET /ui/trash":                               auditPage,
	"POST /ui/trash/{repo}/empty":                 trashPage,
	"POST /ui/trash/{repo}/{id}/restore":          trashPage,
	"POST /ui/trash/{repo}/{id}/purge":            trashPage,
	"GET /ui/jobs":                                adminPage,
	"POST /ui/jobs/{id}/run":                      adminPage,
	"GET /ui/webhooks":                            adminPage,
	"POST /ui/webhooks/{name}/test":               adminPage,
	"GET /ui/webhooks/deliveries/{id}":            adminPage,
	"POST /ui/webhooks/deliveries/{id}/redeliver": adminPage,
	"GET /ui/held-names":                          adminPage,
	"POST /ui/held-names/{id}/approve":            adminPage,
	"POST /ui/held-names/{id}/refuse":             adminPage,
	"GET /ui/approvals":                           adminPage,
	"GET /ui/approvals/new":                       adminPage,
	"POST /ui/approvals/new":                      adminPage,
	"GET /ui/approvals/{id}/edit":                 adminPage,
	"POST /ui/approvals/{id}/edit":                adminPage,
	"POST /ui/approvals/{id}/revoke":              adminPage,
	"GET /ui/settings":                            adminPage,
	"GET /ui/users":                               adminPage,
	"GET /ui/users/{id}":                          adminPage,
	"GET /ui/users/{id}/disable":                  adminPage,
	"POST /ui/users/{id}/disable":                 adminPage,
	"POST /ui/users/{id}/enable":                  adminPage,
	"GET /ui/users/new":                           adminPage,
	"POST /ui/users/new":                          adminPage,
	"POST /ui/users/{id}/role":                    adminPage,
	"GET /ui/users/{id}/password":                 adminPage,
	"POST /ui/users/{id}/password":                adminPage,
	"POST /ui/users/{id}/unlock":                  adminPage,
	"POST /ui/users/{id}/mfa":                     adminPage,
	"GET /ui/users/{id}/delete":                   adminPage,
	"POST /ui/users/{id}/delete":                  adminPage,

	"GET /ui/tokens":                             tokenPage,
	"GET /ui/tokens/{name}":                      tokenPage,
	"GET /ui/tokens/{name}/revoke":               tokenPage,
	"POST /ui/tokens/{name}/revoke":              tokenPage,
	"GET /ui/tokens/{name}/rotate":               tokenPage,
	"POST /ui/tokens/{name}/rotate":              tokenPage,
	"GET /ui/robots/new":                         tokenPage,
	"POST /ui/robots/new":                        tokenPage,
	"GET /ui/npm-login":                          npmLoginPage,
	"GET /ui/sessions":                           ownSessionsPage,
	"POST /ui/sessions/end-others":               ownSessionsPage,
	"POST /ui/sessions/{session}/end":            ownSessionsPage,
	"POST /ui/users/{id}/sessions/end":           adminPage,
	"POST /ui/users/{id}/sessions/{session}/end": adminPage,
	"POST /ui/npm-login":                         npmLoginPage,

	"GET /ui/role-bindings":              adminPage,
	"GET /ui/role-bindings/new":          adminPage,
	"POST /ui/role-bindings/new":         adminPage,
	"GET /ui/role-bindings/{id}":         adminPage,
	"POST /ui/role-bindings/{id}":        adminPage,
	"GET /ui/role-bindings/{id}/delete":  adminPage,
	"POST /ui/role-bindings/{id}/delete": adminPage,
	"GET /ui/roles":                      adminPage,
	"GET /ui/new-role":                   adminPage,
	"POST /ui/new-role":                  adminPage,
	"GET /ui/roles/{name}":               adminPage,
	"POST /ui/roles/{name}":              adminPage,
	"POST /ui/roles/{name}/delete":       adminPage,
	// The pages of projects (ADR 0156) are missing while projects are
	// off, as here; TestProjectPages holds who opens them when on.
	"GET /ui/projects":                                    noPage,
	"POST /ui/projects":                                   noPage,
	"GET /ui/projects/{key}":                              noPage,
	"POST /ui/projects/{key}":                             noPage,
	"POST /ui/projects/{key}/delete":                      noPage,
	"POST /ui/projects/{key}/repositories":                noPage,
	"POST /ui/projects/{key}/repositories/{name}/sharing": noPage,
	"POST /ui/projects/{key}/repositories/{name}/delete":  noPage,
	"POST /ui/projects/{key}/assignments":                 noPage,
	"POST /ui/projects/{key}/assignments/{name}/remove":   noPage,
	"POST /ui/projects/{key}/members":                     noPage,
	"POST /ui/projects/{key}/members/{id}":                noPage,
	"POST /ui/projects/{key}/members/{id}/remove":         noPage,
	"POST /ui/projects/{key}/role-bindings":               noPage,
	"POST /ui/projects/{key}/role-bindings/{id}/delete":   noPage,
	"POST /ui/projects/{key}/tokens":                      noPage,
	"POST /ui/projects/{key}/tokens/{name}/revoke":        noPage,
	"GET /ui/user-groups":                                 adminPage,
	"GET /ui/user-groups/new":                             adminPage,
	"POST /ui/user-groups/new":                            adminPage,
	"GET /ui/user-groups/{id}":                            adminPage,
	"POST /ui/user-groups/{id}":                           adminPage,
	"POST /ui/user-groups/{id}/delete":                    adminPage,
	"POST /ui/user-groups/{id}/members":                   adminPage,
	"POST /ui/user-groups/{id}/members/{user}/remove":     adminPage,
}

// rolesConfig turns per-repository roles and scanning on and adds the
// repositories of testutil.SeedRoles.
func rolesConfig(t *testing.T) func(*config.Config) {
	t.Helper()
	text := strings.Replace(testConfig(t, "http://127.0.0.1:1", "http://127.0.0.1:2", true), "  rules:\n", "  rules:\n"+testutil.RolesRules, 1)
	with, err := config.Parse(strings.NewReader(text + testutil.RolesRepositories))
	if err != nil {
		t.Fatal(err)
	}
	return func(c *config.Config) {
		withScanning(c)
		c.OSV.Vulnerabilities = true
		c.Auth.RepositoryRoles.Enabled = true
		c.Repositories, c.Policy = with.Repositories, with.Policy
	}
}

func rolesEnv(t *testing.T) *env {
	t.Helper()
	e := newEnvConfig(t, true, nil, rolesConfig(t))
	testutil.SeedRoles(t, e.store)
	return e
}

// bindGroup gives an SSO group a role on a repository.
func (e *env) bindGroup(t *testing.T, group, repo string, role meta.RepositoryRole) {
	t.Helper()
	if _, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.ClaimSubject(e.idp.URL, group),
		Source: meta.RepositoryInFile, Repository: repo, Role: role, CreatedAt: time.Now(), CreatedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
}

// uiRoutes are the patterns the UI mounts, without its static files.
func uiRoutes(t *testing.T) []string {
	t.Helper()
	h, err := ui.New(ui.Options{Config: &config.Config{}, API: new(api.Service), Sessions: new(session.Manager), Promote: new(promote.Service), Builds: new(builds.Service), Releases: new(builds.Releases),
		Repositories: func(string) (config.Repository, http.Handler, bool) { return config.Repository{}, nil, false }})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	h.Mount(func(p string, _ http.Handler) {
		if !strings.Contains(p, "/ui/static/") {
			out = append(out, p)
		}
	})
	return out
}

// wholeReply is everything a response says: status, headers and body.
func wholeReply(r reply) string {
	var b strings.Builder
	fmt.Fprintln(&b, r.code)
	for _, k := range slices.Sorted(maps.Keys(r.header)) {
		if k != "Date" && k != "X-Request-Id" { // Both differ in every reply.
			fmt.Fprintln(&b, k, r.header[k])
		}
	}
	return b.String() + r.body
}

// checkHidden fails when r names what a limited caller may not know of.
// asked is a name the request itself held.
func checkHidden(t *testing.T, what string, r reply, maintainer bool, asked ...string) {
	t.Helper()
	s := wholeReply(r)
	for _, a := range asked {
		s = strings.ReplaceAll(s, a, "")
	}
	hidden := []string{testutil.RolesHidden}
	if !maintainer {
		hidden = append(hidden, testutil.RolesPeer, testutil.RolesPeerIP)
	}
	for _, h := range hidden {
		if i := strings.Index(strings.ToLower(s), h); i >= 0 {
			t.Errorf("%s shows %q: …%s…", what, h, s[max(0, i-160):min(len(s), i+80)])
		}
	}
}

func pagePath(pattern, repo string) (method, path string) {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		return http.MethodGet, pattern + "no-such-page"
	}
	name := "shown"
	if strings.HasPrefix(path, "/ui/repositories/") {
		name = repo
	}
	path = strings.NewReplacer("{$}", "", "{repo}", repo, "{name}", name, "{name...}", name, "{id}", "1", "{session}", "999999", "{version}", "1.0.0", "{number}", "1",
		"{path...}", "shown/-/shown-1.0.0.tgz").Replace(path)
	if strings.HasPrefix(path, "/ui/repositories/") && strings.HasSuffix(path, "/versions") {
		path += "?package=shown"
	}
	return method, path
}

var navLink = regexp.MustCompile(`href="(/ui/[^"#]*)"`)

// TestRolesWalk opens every page of the UI, and sends every form, as someone
// with role none and one role on one repository: each route must be
// classified and answer as its class says, never naming what the caller may
// not read, and a repository they may not read looks like one that is
// missing.
func TestRolesWalk(t *testing.T) {
	routes := uiRoutes(t)
	if len(routes) < 60 {
		t.Fatalf("%d routes, want all of them", len(routes))
	}
	for p := range pages {
		if !slices.Contains(routes, p) {
			t.Errorf("%s is classified and no route", p)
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
			e.bindGroup(t, "team", tt.repo, tt.role)
			c, csrf := e.signIn(t, "bob", "team")
			admin, _ := e.signIn(t, "alice", "admins")
			maintainer := tt.role == meta.RepositoryMaintainer
			group := tt.repo == testutil.RolesGroup
			for _, pattern := range routes {
				class, ok := pages[pattern]
				if !ok {
					t.Errorf("%s is not classified: may a caller with a role on one repository only open it?", pattern)
					continue
				}
				method, mine := pagePath(pattern, tt.repo)
				do := func(path string, form url.Values, want int, asked ...string) reply {
					t.Helper()
					if method == http.MethodPost {
						if form == nil {
							form = url.Values{}
						}
						form.Set("csrf", csrf)
					}
					r := e.send(t, method, path, form, nil, c)
					if r.code != want {
						t.Errorf("%s %s = %d, want %d: %s", method, path, r.code, want, mainContent(t, r.body))
					}
					checkHidden(t, method+" "+path, r, maintainer, asked...)
					return r
				}
				same := func(f func(repo string) reply) {
					t.Helper()
					a, b := wholeReply(f(testutil.RolesUnbound)), wholeReply(f(testutil.RolesMissing))
					if a = strings.ReplaceAll(a, testutil.RolesUnbound, testutil.RolesMissing); a != b {
						t.Errorf("%s tells an unreadable repository from a missing one:\n%s\n%s", pattern, a, b)
					}
				}
				sameAs := func(want int) {
					t.Helper()
					same(func(repo string) reply {
						_, path := pagePath(pattern, repo)
						return do(path, nil, want, repo)
					})
				}
				switch class {
				case adminPage:
					do(mine, nil, http.StatusForbidden)
					sameAs(http.StatusForbidden)
				case noPage:
					do(mine, nil, http.StatusNotFound)
				case listPage:
					r := do(mine, nil, http.StatusOK)
					a := e.get(t, mine, admin)
					if mine != "/ui/search" && (a.code != http.StatusOK || !strings.Contains(a.body, testutil.RolesHidden)) {
						t.Errorf("%s as an admin shows nothing hidden, so proves nothing", pattern)
					}
					// The navigation has only pages that work.
					for _, m := range navLink.FindAllStringSubmatch(between(r.body, "<nav class=\"mainnav\"", "</nav>"), -1) {
						if r := e.get(t, m[1], c); r.code != http.StatusOK {
							t.Errorf("%s links to %s, which is %d", pattern, m[1], r.code)
						}
					}
					if mine != "/ui/" && mine != "/ui/repositories" && mine != "/ui/cli-setup" {
						same(func(repo string) reply {
							r := e.get(t, mine+"?q=widget&name=shown&repo="+repo, c) // name: the file search.
							checkHidden(t, pattern+" of "+repo, r, maintainer, repo)
							return r
						})
					}
				case ownSessionsPage:
					want := http.StatusOK
					if method == http.MethodPost {
						want = http.StatusSeeOther
					}
					do(mine, nil, want)
				case auditPage:
					do(mine, nil, http.StatusForbidden)
					want := http.StatusForbidden
					if maintainer {
						want = http.StatusOK
					}
					do(mine+"?repo="+tt.repo, nil, want)
					same(func(repo string) reply { return do(mine+"?repo="+repo, nil, http.StatusForbidden, repo) })
				case refusalOfPage:
					refuse := func(repo string) string {
						n, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now(), Repo: repo, Action: meta.ActionDecision,
							Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "shown", Version: "1.0.0"}, Decision: "deny", Rule: "r", Reason: "no",
							Principal: testutil.RolesPeer, ClientIP: testutil.RolesPeerIP})
						if err != nil {
							t.Fatal(err)
						}
						return ui.RefusedPath + "/" + strconv.FormatInt(n, 10)
					}
					want := http.StatusNotFound
					if maintainer {
						want = http.StatusOK
					}
					checkHidden(t, pattern, do(refuse(tt.repo), nil, want), false)
					if a, b := wholeReply(do(refuse(testutil.RolesUnbound), nil, http.StatusNotFound)), wholeReply(do(ui.RefusedPath+"/999999", nil, http.StatusNotFound)); a != b {
						t.Errorf("%s tells an unreadable refusal from a missing one:\n%s\n%s", pattern, a, b)
					}
				case buildOfPage:
					want := http.StatusOK
					if group {
						want = http.StatusNotFound
					}
					do(mine, nil, want)
					hidden := strings.Replace(mine, "/shown/", "/zzhid-build/", 1)
					if a, b := wholeReply(do(hidden, nil, http.StatusNotFound)), wholeReply(do(hidden+"9", nil, http.StatusNotFound)); a != b {
						t.Errorf("%s tells an unreadable one from a missing one:\n%s\n%s", pattern, a, b)
					}
				case releaseFilePage:
					hidden := strings.Replace(mine, "/shown/", "/zzhid-build/", 1)
					if a, b := wholeReply(do(mine, nil, http.StatusNotFound)), wholeReply(do(hidden, nil, http.StatusNotFound)); a != b {
						t.Errorf("%s tells a release of which something is hidden from a missing one:\n%s\n%s", pattern, a, b)
					}
				case readPage:
					want := http.StatusOK
					if group && strings.HasPrefix(mine, "/ui/hosted/") {
						want = e.get(t, mine, admin).code // A group holds nothing.
					}
					r := do(mine, nil, want)
					// Every link the page offers works, but for downloads.
					for _, m := range navLink.FindAllStringSubmatch(mainContent(t, r.body), -1) {
						if l := e.get(t, strings.ReplaceAll(m[1], "&amp;", "&"), c); l.code >= http.StatusBadRequest {
							t.Errorf("%s links to %s, which is %d", mine, m[1], l.code)
						}
					}
					sameAs(http.StatusNotFound)
				case promotePage:
					form := func(to string) url.Values {
						return url.Values{"package": {"shown"}, "version": {"2.0.0"}, "to": {to}}
					}
					want := http.StatusForbidden
					if tt.role.AtLeast(meta.RepositoryPublisher) {
						want = http.StatusBadRequest // Allowed, but it is the same repository.
					}
					do(mine, form(tt.repo), want)
					do(mine, form(testutil.RolesTarget), http.StatusForbidden)
					same(func(repo string) reply { return do(mine, form(repo), http.StatusForbidden, repo) })
					same(func(repo string) reply {
						_, path := pagePath(pattern, repo)
						return do(path, form(tt.repo), http.StatusForbidden, repo)
					})
				case tokenPage:
					switch _, path, _ := strings.Cut(pattern, " "); {
					case strings.Contains(path, "{name}"):
						same(func(name string) reply {
							return do(strings.Replace(path, "{name}", name, 1), nil, http.StatusNotFound, name)
						})
					case method == http.MethodPost:
						do(path, nil, http.StatusBadRequest) // The form is empty.
					default:
						do(path, nil, http.StatusOK)
					}
				case uploadPage:
					send := func(repo string, want int) reply {
						t.Helper()
						_, path := pagePath(pattern, repo)
						if method == http.MethodGet {
							return do(path, nil, want, repo)
						}
						r := e.upload(t, path, c, uploadBody(t, csrf, filePart("shown-1.0.0.tgz", "x")))
						if r.code != want {
							t.Errorf("%s %s = %d, want %d: %s", method, path, r.code, want, mainContent(t, r.body))
						}
						checkHidden(t, method+" "+path, r, maintainer, repo)
						return r
					}
					want := http.StatusForbidden
					if tt.role.AtLeast(meta.RepositoryPublisher) {
						want = http.StatusNotFound // Allowed, but npm has no form; see TestUploadRoles.
					}
					if r := send(tt.repo, want); want == http.StatusNotFound && !strings.Contains(r.body, "takes its own client") {
						t.Errorf("%s as a publisher: %s", pattern, mainContent(t, r.body))
					}
					same(func(repo string) reply { return send(repo, http.StatusNotFound) })
				case propertiesPage:
					form := url.Values{"version": {"2.0.0"}, "key": {"build"}, "value": {"7"}}
					want := http.StatusForbidden
					if tt.role.AtLeast(meta.RepositoryPublisher) {
						want = http.StatusSeeOther
					}
					do(mine, form, want)
					same(func(repo string) reply {
						_, path := pagePath(pattern, repo)
						return do(path, form, http.StatusNotFound, repo)
					})
				case npmLoginPage:
					do(mine, url.Values{"decision": {"approve"}}, http.StatusNotFound)
				case deletePage:
					want := http.StatusForbidden
					switch {
					case maintainer && method == http.MethodGet:
						want = http.StatusOK
					case maintainer && strings.Contains(mine, "/files/"):
						want = http.StatusNotFound // Deleted just before, with its version.
					case maintainer:
						want = http.StatusSeeOther
					}
					if maintainer && strings.Contains(mine, "/files/") {
						mine = strings.ReplaceAll(mine, "1.0.0", "2.0.0")
						if method == http.MethodPost {
							want = http.StatusConflict // An npm tarball goes with its version.
						}
					}
					do(mine, nil, want)
					sameAs(http.StatusNotFound)
				case trashPage:
					want := http.StatusForbidden
					switch {
					case maintainer && strings.HasSuffix(mine, "/empty"):
						want = http.StatusOK // The page that asks first.
					case maintainer:
						want = http.StatusNotFound
					}
					do(mine, nil, want)
					sameAs(http.StatusNotFound)
				}
			}
		})
	}
}

// TestLimitedPages: what the overview and a repository's page show someone
// limited to their roles, and the controls each role gives.
func TestLimitedPages(t *testing.T) {
	e := rolesEnv(t)
	e.bindGroup(t, "readers", testutil.RolesBound, meta.RepositoryReader)
	e.bindGroup(t, "readers", testutil.RolesTarget, meta.RepositoryReader)
	e.bindGroup(t, "publishers", testutil.RolesBound, meta.RepositoryReader)
	e.bindGroup(t, "publishers", testutil.RolesTarget, meta.RepositoryPublisher)
	e.bindGroup(t, "maintainers", testutil.RolesBound, meta.RepositoryMaintainer)
	e.bindGroup(t, "maintainers", testutil.RolesTarget, meta.RepositoryPublisher)
	e.bindGroup(t, "viewers", testutil.RolesTarget, meta.RepositoryPublisher)
	reader, _ := e.signIn(t, "rita", "readers")
	publisher, pubCSRF := e.signIn(t, "paul", "publishers")
	maintainer, mainCSRF := e.signIn(t, "maria", "maintainers")
	viewer, _ := e.signIn(t, "victor", "viewers")

	r := e.get(t, "/ui/", reader)
	expect(t, "overview", r, http.StatusOK, "The repositories you have a role on.", `href="/ui/repositories/lib"`, `href="/ui/repositories/live"`)
	if !strings.Contains(r.body, `href="/ui/tokens"`) {
		t.Error("the overview has no link to the caller's own tokens")
	}
	hpAbsent(t, "overview", r, "OSV", "Policy mode", "/ui/federation", "/ui/policies", "/ui/settings", "Create repository", "npmjs")

	const (
		page    = "/ui/repositories/lib"
		pkg     = "/ui/hosted/lib/packages/shown"
		auditL  = `href="/ui/audit?repo=lib"`
		promo   = `action="/ui/repositories/lib/promote"`
		target  = "<option>live</option>"
		move    = `name="move"`
		deletes = "Delete version"
		edit    = "/ui/repositories/lib/edit"
	)
	for _, tt := range []struct {
		who             string
		c               *http.Cookie
		page, notOnPage []string
		mayDelete       bool
	}{
		{"reader", reader, nil, []string{promo, auditL, edit, "Policy", "Anonymous read"}, false},
		{"publisher", publisher, []string{promo, target}, []string{move, auditL, edit, "Policy", "Anonymous read"}, false},
		{"maintainer", maintainer, []string{promo, target, move, auditL}, []string{edit, "Policy", "Anonymous read"}, true},
		{"viewer publishing to live", viewer, []string{promo, target, "Policy mode", "Anonymous read", "zzhid-rule"}, []string{move, "zzhid-int</option>"}, false},
	} {
		r := e.get(t, page, tt.c)
		expect(t, tt.who, r, http.StatusOK, tt.page...)
		if main := mainContent(t, r.body); slices.ContainsFunc(tt.notOnPage, func(s string) bool { return strings.Contains(main, s) }) {
			t.Errorf("%s's page has one of %q:\n%s", tt.who, tt.notOnPage, main)
		}
		if r := e.get(t, pkg, tt.c); r.code != http.StatusOK || strings.Contains(r.body, deletes) != tt.mayDelete {
			t.Errorf("%s's package page = %d, want delete controls: %v", tt.who, r.code, tt.mayDelete)
		}
		if r := e.get(t, "/ui/hosted/lib/claims", tt.c); r.code != http.StatusOK || strings.Contains(mainContent(t, r.body), "/release") {
			t.Errorf("%s's claims page = %d with a release control", tt.who, r.code)
		}
	}

	form := func(csrf string, move bool) url.Values {
		v := url.Values{"csrf": {csrf}, "package": {"shown"}, "version": {"2.0.0"}, "to": {"live"}}
		if move {
			v.Set("move", "on")
		}
		return v
	}
	expect(t, "publisher moves", e.post(t, page+"/promote", form(pubCSRF, true), publisher), http.StatusForbidden)
	expect(t, "publisher promotes", e.post(t, page+"/promote", form(pubCSRF, false), publisher), http.StatusOK, "from lib to live")
	expect(t, "promotions", e.get(t, "/ui/promotions", reader), http.StatusOK, "shown-2.0.0.tgz")
	hpRedirect(t, "maintainer deletes", e.post(t, pkg+"/versions/2.0.0/delete", url.Values{"csrf": {mainCSRF}}, maintainer), pkg+"?done=version-deleted")
	r = e.get(t, "/ui/audit?repo=lib&decision=deny", maintainer)
	expect(t, "audit", r, http.StatusOK, testutil.RolesPeer, `href="/ui/audit?repo=lib">Clear`)
	hpAbsent(t, "audit", r, `value="live"`)
}
