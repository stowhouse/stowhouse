package ui_test

import (
	"cmp"
	"context"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	secretEnv  = "STOWHOUSE_UI_TEST_OIDC_SECRET" //nolint:gosec // The name of a variable, not a secret.
	secret     = "ui-test-secret"
	tokenAdmin = "stw_ui_test_admin_token_0123456789abcdefghijklmno" //nolint:gosec // Test token.
	// publicUpstream is a public address literal, so the write-time
	// address check needs no DNS.
	publicUpstream = "https://93.184.215.14/"
	hostile        = "\"><script>alert('x')</script>é '"
)

func testConfig(t *testing.T, baseURL, issuer string, ui bool) string {
	t.Helper()
	return fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %q}
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_UI_TEST_DSN, schema: public}
osv: {enabled: true, url: "http://127.0.0.1:1", ecosystems: [npm, PyPI]}
audit: {output: stderr}
auth:
  anonymous_read: false
  tokens:
    - {name: automation, sha256: %s, repositories: ["*"], scopes: [read, admin]}
policy:
  rules:
    - {name: no-malware, type: osv-malicious}
    - {name: cooldown, type: min-age, min_age: 72h}
runtime_repositories: {enabled: true, poll_interval: 1h}
ui:
  enabled: %v
  oidc:
    issuer: %q
    client_id: stowhouse
    client_secret_env: %s
    admin_groups: [admins]
    viewer_groups: [viewers]
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org/", artifact_hosts: []}
    retention: {unused_for: 30d}
    cache: {max_bytes: 100, evict_interval: 5m}
`, baseURL, filepath.Join(t.TempDir(), "blobs"), auth.Hash(tokenAdmin), ui, issuer, secretEnv)
}

// env is a running Server behind httptest with the fake identity provider
// and an in-memory store.
type env struct {
	url   string
	store *testutil.Store
	idp   *testutil.OIDCProvider
	// provider is what the configuration calls idp; empty is ui.oidc.
	provider string
	srv      *server.Server
	// logs and audit are the server's operational log and audit output.
	logs, audit *testutil.SyncBuffer
}

func newEnv(t *testing.T, ui bool) *env {
	t.Helper()
	return newEnvWith(t, ui, nil)
}

// newEnvWith is newEnv with the metadata store the server uses wrapped by
// wrap (nil: the store itself), for fault injection.
func newEnvWith(t *testing.T, ui bool, wrap func(*testutil.Store) meta.Store) *env {
	t.Helper()
	return newEnvConfig(t, ui, wrap, nil)
}

// newEnvConfig is newEnvWith with the parsed configuration passed to
// adjust (nil: as parsed) before the server is built from it, as the
// command line adjusts it.
func newEnvConfig(t *testing.T, ui bool, wrap func(*testutil.Store) meta.Store, adjust func(*config.Config)) *env {
	t.Helper()
	t.Setenv(secretEnv, secret)
	e := &env{store: testutil.NewStore(), idp: testutil.NewOIDCProvider(t, secret, false), logs: &testutil.SyncBuffer{}, audit: &testutil.SyncBuffer{}}
	var store meta.Store = e.store
	if wrap != nil {
		store = wrap(e.store)
	}
	ts := httptest.NewUnstartedServer(nil)
	e.url = "http://" + ts.Listener.Addr().String()
	cfg, err := config.Parse(strings.NewReader(testConfig(t, e.url, e.idp.URL, ui)))
	if err != nil {
		t.Fatal(err)
	}
	if adjust != nil {
		adjust(cfg)
	}
	e.srv, err = server.New(t.Context(), server.Options{
		Config: cfg, Version: "test", AuditOutput: e.audit, Logger: slog.New(slog.NewTextHandler(e.logs, nil)),
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = e.srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		_ = e.srv.Close(context.Background())
	})
	return e
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// reply is a response read in full.
type reply struct {
	code    int
	header  http.Header
	body    string
	cookies []*http.Cookie
}

func (e *env) send(t *testing.T, method, target string, form url.Values, hdr map[string]string, cookies ...*http.Cookie) reply {
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = e.url + target
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", e.url)
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
			continue
		}
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{code: resp.StatusCode, header: resp.Header, body: string(b), cookies: resp.Cookies()}
}

func (e *env) get(t *testing.T, path string, c *http.Cookie) reply {
	t.Helper()
	if c == nil {
		return e.send(t, http.MethodGet, path, nil, nil)
	}
	return e.send(t, http.MethodGet, path, nil, nil, c)
}

func (e *env) post(t *testing.T, path string, form url.Values, c *http.Cookie) reply {
	t.Helper()
	return e.send(t, http.MethodPost, path, form, nil, c)
}

func cookieNamed(cs []*http.Cookie, name string) *http.Cookie {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// signIn signs in through the fake provider as subject in group and
// returns the session cookie and the CSRF token the UI's forms carry.
func (e *env) signIn(t *testing.T, subject, group string) (*http.Cookie, string) {
	t.Helper()
	cb := e.callback(t, subject, group)
	sc := cookieNamed(cb.cookies, session.InsecureCookieName)
	if cb.code != http.StatusSeeOther || sc == nil {
		t.Fatalf("callback = %d, no session cookie: %s", cb.code, cb.body)
	}
	r := e.get(t, "/ui/", sc)
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(r.body)
	if r.code != http.StatusOK || m == nil {
		t.Fatalf("overview after sign-in = %d, no sign-out form with a CSRF token:\n%s", r.code, r.body)
	}
	return sc, html.UnescapeString(m[1])
}

// callback runs a sign-in up to and including the callback.
func (e *env) callback(t *testing.T, subject, group string) reply {
	t.Helper()
	e.idp.SetPerson(subject, map[string]any{"groups": []string{group}})
	r := e.get(t, session.LoginPath+"?provider="+cmp.Or(e.provider, "default"), nil)
	login := cookieNamed(r.cookies, "stowhouse-login")
	r = e.get(t, r.header.Get("Location"), nil)
	cb, err := url.Parse(r.header.Get("Location"))
	if err != nil || login == nil {
		t.Fatalf("sign-in did not reach the callback: %v", err)
	}
	return e.send(t, http.MethodGet, cb.RequestURI(), nil, nil, login)
}

// wantHeaders checks the UI security headers, exactly.
func wantHeaders(t *testing.T, what string, r reply) {
	t.Helper()
	for k, v := range map[string]string{
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
		"Cache-Control":           "no-store",
	} {
		if k == "Content-Security-Policy" && strings.Contains(r.body, `id="promotion-filters"`) {
			v += "; connect-src 'self'"
		}
		if got := r.header.Values(k); len(got) != 1 || got[0] != v {
			t.Errorf("%s: %s = %q, want %q", what, k, got, v)
		}
	}
}

func expect(t *testing.T, what string, r reply, code int, contains ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("%s: %d, want %d\n%s", what, r.code, code, r.body)
		return
	}
	wantHeaders(t, what, r)
	for _, s := range contains {
		if !strings.Contains(r.body, s) {
			t.Errorf("%s: body lacks %q\n%s", what, s, r.body)
		}
	}
	body := r.body
	if strings.Contains(body, `id="promotion-filters"`) {
		body = strings.Replace(body, `<script src="/ui/static/promotions.js" defer></script>`, "", 1)
	}
	if strings.Contains(body, `id="cli-setup"`) {
		body = strings.Replace(body, `<script src="/ui/static/copy.js" defer></script>`, "", 1)
	}
	body = strings.Replace(body, `<script src="/ui/static/shortcut.js" defer></script>`, "", 1)
	if strings.Contains(body, "<script") {
		t.Errorf("%s: body has a script element\n%s", what, r.body)
	}
}

// createRemote creates npm2 through the form and returns its version.
func (e *env) createRemote(t *testing.T, c *http.Cookie, csrf string) int64 {
	t.Helper()
	r := e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm2"},
		"url": {publicUpstream}, "policy": {"cooldown", "no-malware"}, "dry_run": {"on"}}, c)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm2?done=created" {
		t.Fatalf("create = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	wantHeaders(t, "create redirect", r)
	got, err := e.srv.Admin().Get(t.Context(), "npm2")
	if err != nil {
		t.Fatal(err)
	}
	return got.Version
}

func TestUIOffNotMounted(t *testing.T) {
	e := newEnv(t, false)
	for _, p := range []string{"/", "/ui/", "/ui/repositories", "/ui/static/style.css", "/ui/static/fonts/IBMPlexSans-Regular-Latin1.woff2", "/api/v1/me", "/api/v1/repositories"} {
		if r := e.send(t, http.MethodGet, p, nil, map[string]string{"Authorization": "Bearer " + tokenAdmin}); r.code != http.StatusNotFound {
			t.Errorf("GET %s with the UI off = %d, want 404", p, r.code)
		}
	}
}

func TestRootRedirectsAndAnonymousSignsIn(t *testing.T) {
	e := newEnv(t, true)
	if r := e.get(t, "/", nil); r.code != http.StatusFound || r.header.Get("Location") != "/ui/" {
		t.Errorf("GET / = %d to %q", r.code, r.header.Get("Location"))
	}
	r := e.get(t, "/ui/audit?repo=npm", nil)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != session.LoginPath+"?return="+url.QueryEscape("/ui/audit?repo=npm") {
		t.Errorf("anonymous GET = %d to %q", r.code, r.header.Get("Location"))
	}
	wantHeaders(t, "anonymous redirect", r)
	if r := e.get(t, "/ui/", nil); r.header.Get("Location") != session.LoginPath {
		t.Errorf("anonymous overview to %q", r.header.Get("Location"))
	}
	expect(t, "anonymous POST", e.post(t, "/ui/remotes/new", url.Values{"csrf": {"x"}}, nil), http.StatusUnauthorized, "Sign in")
	expect(t, "anonymous unknown page", e.get(t, "/ui/nope", nil), http.StatusSeeOther)
	r = e.get(t, "/ui/static/style.css", nil)
	if expect(t, "stylesheet", r, http.StatusOK, "prefers-color-scheme: dark"); !strings.HasPrefix(r.header.Get("Content-Type"), "text/css") {
		t.Errorf("stylesheet Content-Type %q", r.header.Get("Content-Type"))
	}
}

// TestSignInPagesInLayout checks the session package's pages use the UI
// layout and headers.
func TestSignInPagesInLayout(t *testing.T) {
	e := newEnv(t, true)
	expect(t, "not authorised", e.callback(t, "nobody", "strangers"), http.StatusForbidden,
		"Not authorised", `href="/ui/static/style.css"`)
	c, csrf := e.signIn(t, "alice", "admins")
	r := e.post(t, session.LogoutPath, url.Values{"csrf": {csrf}}, c)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != session.SignedOutPath {
		t.Fatalf("logout = %d to %q", r.code, r.header.Get("Location"))
	}
	expect(t, "signed out", e.get(t, session.SignedOutPath, nil), http.StatusOK, "Signed out", `href="/ui/static/style.css"`, `href="/ui/auth/login"`)
	if r := e.get(t, "/ui/", c); r.code != http.StatusSeeOther {
		t.Errorf("overview after sign-out = %d", r.code)
	}
}

func TestPagesRender(t *testing.T) {
	e := newEnv(t, true)
	admin, adminCSRF := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	e.createRemote(t, admin, adminCSRF)
	putArtifact(t, e.store, "left-pad", "1.3.0", time.Now().Add(-time.Hour))
	if err := e.store.ReplaceMalicious(t.Context(), "npm", nil, meta.FeedState{Ecosystem: "npm", LastAttempt: time.Now(), LastSuccess: time.Now().Add(-5 * time.Minute)}); err != nil {
		t.Fatal(err)
	}

	common := []struct{ path, title string }{
		{"/ui/", "Overview"},
		{"/ui/repositories", "Repositories"},
		{"/ui/repositories/npm", "npm"},
		{"/ui/repositories/npm2", "npm2"},
		{"/ui/repositories/npm/versions?package=left-pad", "left-pad"},
		{"/ui/audit", "Audit log"},
	}
	for _, who := range []struct {
		name  string
		c     *http.Cookie
		admin bool
	}{{"admin", admin, true}, {"viewer", viewer, false}} {
		for _, p := range common {
			r := e.get(t, p.path, who.c)
			expect(t, who.name+" "+p.path, r, http.StatusOK, "<title>"+p.title+" · stowhouse</title>", `action="/ui/auth/logout"`)
			// The page's own controls; the admin's Export entry in the
			// navigation is checked by TestShellNavigation.
			content := mainContent(t, r.body)
			hasEdit := strings.Contains(content, "/edit\"") || strings.Contains(content, "/delete\"") || strings.Contains(content, "/ui/remotes/new") || strings.Contains(content, "/ui/export")
			if hasEdit != (who.admin && p.path != "/ui/" && p.path != "/ui/audit" && p.path != "/ui/repositories/npm" && !strings.Contains(p.path, "versions")) {
				t.Errorf("%s %s: edit controls shown = %v", who.name, p.path, hasEdit)
			}
			// Beside sign-out, only an admin's in-place delete confirmation
			// on a runtime repository posts.
			forms := 1
			if who.admin && p.path == "/ui/repositories/npm2" {
				forms = 2
			}
			if n := strings.Count(r.body, `method="post"`); n != forms {
				t.Errorf("%s %s: want %d POST forms, got %d", who.name, p.path, forms, n)
			}
		}
	}

	expect(t, "overview", e.get(t, "/ui/", viewer), http.StatusOK, "Readiness", "OSV malicious-package feeds", "5m ago", "never synced", "PyPI",
		`<dl class="ledger">`, `<span class="num">2</span> total`, "1 runtime", "1 of 2 behind",
		`<span class="plate" title="npm format">npm</span> <a href="/ui/repositories/npm2">npm2</a>`, "<td>proxy</td>")
	expect(t, "file repository", e.get(t, "/ui/repositories/npm", admin), http.StatusOK, "Managed in the configuration file", "left-pad", "https://registry.npmjs.org/")
	expect(t, "runtime repository", e.get(t, "/ui/repositories/npm2", admin), http.StatusOK,
		`href="/ui/repositories/npm2/edit"`, `href="/ui/repositories/npm2/delete"`, "cooldown", "no-malware", "set on this repository", "History", "create")
	expect(t, "list", e.get(t, "/ui/repositories", viewer), http.StatusOK, ">runtime<", ">file<", "93.184.215.14")
	filtered := e.get(t, "/ui/repositories?q=NPM2", viewer)
	expect(t, "filtered repositories", filtered, http.StatusOK, `href="/ui/repositories/npm2"`, "Clear filter")
	if strings.Contains(mainContent(t, filtered.body), `href="/ui/repositories/npm"`) {
		t.Error("repository filter included an unrelated row")
	}
	expect(t, "no matching repositories", e.get(t, "/ui/repositories?q=missing", viewer), http.StatusOK, "No repositories match", "Show all repositories")
	expect(t, "versions", e.get(t, "/ui/repositories/npm/versions?package=left-pad", viewer), http.StatusOK, "1.3.0", "left-pad-1.3.0.tgz", "sha256:")

	for _, p := range []string{"/ui/remotes/new", "/ui/repositories/npm2/edit", "/ui/repositories/npm2/delete", "/ui/export"} {
		expect(t, "viewer "+p, e.get(t, p, viewer), http.StatusForbidden, "Forbidden", "viewer")
	}
	expect(t, "new form", e.get(t, "/ui/remotes/new?format=go", admin), http.StatusOK,
		`<option value="go" selected>`, `value="https://proxy.golang.org"`, `name="policy" value="no-malware"`, `name="policy" value="cooldown"`,
		`value="inherit" checked`, "<details>", `<label for="timeout">`, `name="csrf" value=`)
	expect(t, "edit form", e.get(t, "/ui/repositories/npm2/edit", admin), http.StatusOK,
		`name="version" value=`, `value="on" checked`, `value="cooldown" checked`, `value="1m"`, `value="24h"`)
	expect(t, "edit of a file repository", e.get(t, "/ui/repositories/npm/edit", admin), http.StatusConflict, "configuration file")
	expect(t, "export", e.get(t, "/ui/export", admin), http.StatusOK, "repositories:", "name: npm2",
		`href="/ui/export.yaml"`, `href="/ui/export-rules.yaml"`, `href="/ui/export-federation.yaml" download="federation.yaml">Download federation.yaml</a>`)
	expect(t, "missing repository", e.get(t, "/ui/repositories/missing", viewer), http.StatusNotFound, "There is no such repository.")
	expect(t, "unknown page", e.get(t, "/ui/nope", viewer), http.StatusNotFound, "There is no such page.")
	expect(t, "bad audit cursor", e.get(t, "/ui/audit?before=x", viewer), http.StatusBadRequest, "before")
}

// between returns the part of body from the first start up to the next
// end after it, or "" if either is missing.
func between(body, start, end string) string {
	i := strings.Index(body, start)
	if i < 0 {
		return ""
	}
	j := strings.Index(body[i:], end)
	if j < 0 {
		return ""
	}
	return body[i : i+j+len(end)]
}

// mainContent returns the page's <main> element: its own content, without
// the shell's navigation and account block.
func mainContent(t *testing.T, body string) string {
	t.Helper()
	m := between(body, `<main id="main"`, "</main>")
	if m == "" {
		t.Fatalf("page has no main element:\n%s", body)
	}
	return m
}

var ariaCurrent = regexp.MustCompile(`<a href="([^"]+)" aria-current="page">`)

// navGroup matches one group of the main navigation: its opening tag, its
// heading and its entries.
var navGroup = regexp.MustCompile(`(?s)(<details[^>]*>)\s*<summary><h2 id="(nav-[a-z]+)">([^<]+)</h2></summary>\s*<ul aria-labelledby="(nav-[a-z]+)">(.*?)</ul>\s*</details>`)

// TestShellNavigation checks the sidebar shell: every signed-in page has
// the main navigation with exactly one current entry, the right one, in a
// group that is open; the groups collapse without script (each a details
// element that the server always renders open, its heading the summary);
// the Export and Users entries are an admin's only; and the pages shown signed out (the
// session package's pages) have neither the navigation nor the account
// block with its sign-out form.
func TestShellNavigation(t *testing.T) {
	e := newEnv(t, true)
	admin, adminCSRF := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	e.createRemote(t, admin, adminCSRF)

	pages := []struct {
		path, current string
		adminOnly     bool
	}{
		{"/ui/", "/ui/", false},
		{"/ui/repositories", "/ui/repositories", false},
		{"/ui/repositories/npm", "/ui/repositories", false},
		{"/ui/repositories/npm2", "/ui/repositories", false},
		{"/ui/repositories/npm/versions?package=left-pad", "/ui/repositories", false},
		{"/ui/audit", "/ui/audit", false},
		{"/ui/remotes/new", "/ui/repositories", true},
		{"/ui/remotes/new/json", "/ui/repositories", true},
		{"/ui/repositories/npm2/edit", "/ui/repositories", true},
		{"/ui/repositories/npm2/edit/json", "/ui/repositories", true},
		{"/ui/repositories/npm2/delete", "/ui/repositories", true},
		{"/ui/export", "/ui/export", true},
	}
	for _, who := range []struct {
		name  string
		c     *http.Cookie
		admin bool
	}{{"admin", admin, true}, {"viewer", viewer, false}} {
		for _, p := range pages {
			if p.adminOnly && !who.admin {
				continue
			}
			what := who.name + " " + p.path
			r := e.get(t, p.path, who.c)
			expect(t, what, r, http.StatusOK, `class="account"`, `action="/ui/auth/logout"`)
			nav := between(r.body, `<nav class="mainnav" aria-label="Main">`, "</nav>")
			if nav == "" {
				t.Errorf("%s: no main navigation\n%s", what, r.body)
				continue
			}
			if cur := ariaCurrent.FindAllStringSubmatch(nav, -1); len(cur) != 1 || cur[0][1] != p.current {
				t.Errorf("%s: current navigation entries %q, want exactly %q", what, cur, p.current)
			}
			checkNavGroups(t, what, nav, p.current)
			if strings.Count(r.body, `<nav class="mainnav"`) != 1 {
				t.Errorf("%s: main navigation rendered more than once", what)
			}
			if hasExport := strings.Contains(nav, `href="/ui/export"`); hasExport != who.admin {
				t.Errorf("%s: Export in the navigation = %v", what, hasExport)
			}
			if hasUsers := strings.Contains(nav, `href="/ui/users"`); hasUsers != who.admin {
				t.Errorf("%s: Users in the navigation = %v", what, hasUsers)
			}
		}
	}

	c, csrf := e.signIn(t, "carol", "admins")
	if r := e.post(t, session.LogoutPath, url.Values{"csrf": {csrf}}, c); r.code != http.StatusSeeOther {
		t.Fatalf("logout = %d", r.code)
	}
	for _, tc := range []struct {
		what string
		r    reply
		code int
	}{
		{"signed out", e.get(t, session.SignedOutPath, nil), http.StatusOK},
		{"not authorised", e.callback(t, "nobody", "strangers"), http.StatusForbidden},
		{"anonymous POST", e.post(t, "/ui/remotes/new", url.Values{"csrf": {"x"}}, nil), http.StatusUnauthorized},
	} {
		expect(t, tc.what, tc.r, tc.code, `class="dock"`, `class="brand"`, `href="#main"`)
		for _, absent := range []string{`class="account"`, `class="mainnav"`, `action="/ui/auth/logout"`, `aria-current="page"`} {
			if strings.Contains(tc.r.body, absent) {
				t.Errorf("%s: signed-out page has %s\n%s", tc.what, absent, tc.r.body)
			}
		}
	}
}

// checkNavGroups checks the groups of a page's main navigation: the five
// of docs/ui.md in order, each a details element rendered open with its
// heading as the summary and labelling its list, every link inside one of
// them, no script, and the current entry in exactly one group.
func checkNavGroups(t *testing.T, what, nav, current string) {
	t.Helper()
	groups := navGroup.FindAllStringSubmatch(nav, -1)
	var names []string
	withCurrent := 0
	for _, g := range groups {
		open, id, name, labelledBy, entries := g[1], g[2], g[3], g[4], g[5]
		names = append(names, name)
		if open != "<details open>" {
			t.Errorf("%s: group %s opens with %s, want <details open>", what, name, open)
		}
		if id != labelledBy {
			t.Errorf("%s: group %s has heading id %s but its list is labelled by %s", what, name, id, labelledBy)
		}
		if !strings.Contains(entries, "<li><a href=") {
			t.Errorf("%s: group %s has no entries", what, name)
		}
		if cur := ariaCurrent.FindAllStringSubmatch(entries, -1); len(cur) == 1 && cur[0][1] == current {
			withCurrent++
		}
	}
	if want := []string{"Inventory", "Security", "Access", "History", "Storage"}; !slices.Equal(names, want) {
		t.Errorf("%s: navigation groups %q, want %q", what, names, want)
	}
	if withCurrent != 1 {
		t.Errorf("%s: %d open groups hold the current entry %s, want 1", what, withCurrent, current)
	}
	if n := strings.Count(nav, "<details"); n != len(groups) {
		t.Errorf("%s: %d details elements in the navigation, %d well-formed groups", what, n, len(groups))
	}
	if rest := navGroup.ReplaceAllString(nav, ""); strings.Contains(rest, "<a ") {
		t.Errorf("%s: a navigation entry stands outside every group:\n%s", what, rest)
	}
	if strings.Contains(nav, "<script") || strings.Contains(nav, "onclick") || strings.Contains(nav, "ontoggle") {
		t.Errorf("%s: the navigation uses script\n%s", what, nav)
	}
}

// TestViewerCannotWrite posts every form as a viewer, with a valid CSRF
// token and origin: each is 403 and nothing changes.
func TestViewerCannotWrite(t *testing.T) {
	e := newEnv(t, true)
	admin, adminCSRF := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	v := e.createRemote(t, admin, adminCSRF)
	ver := strconv.FormatInt(v, 10)
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/ui/remotes/new", url.Values{"format": {"npm"}, "name": {"npm3"}, "url": {publicUpstream}}},
		{"/ui/repositories/npm2/edit", url.Values{"url": {publicUpstream}, "version": {ver}, "timeout": {"5s"}}},
		{"/ui/repositories/npm2/delete", url.Values{"version": {ver}}},
	} {
		tc.form.Set("csrf", viewerCSRF)
		expect(t, "viewer POST "+tc.path, e.post(t, tc.path, tc.form, viewer), http.StatusForbidden, "Forbidden")
	}
	list, err := e.srv.Admin().List(t.Context())
	if err != nil || len(list) != 2 || list[1].Version != v {
		t.Fatalf("a viewer's post changed something: %+v %v", list, err)
	}
}

func TestCSRF(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	_, otherCSRF := e.signIn(t, "bob", "admins")
	form := func(token string) url.Values {
		return url.Values{"csrf": {token}, "format": {"npm"}, "name": {"npm2"}, "url": {publicUpstream}}
	}
	for _, tc := range []struct {
		name string
		form url.Values
		hdr  map[string]string
	}{
		{"no token", func() url.Values { f := form(""); f.Del("csrf"); return f }(), nil},
		{"empty token", form(""), nil},
		{"wrong token", form(csrf + "x"), nil},
		{"another session's token", form(otherCSRF), nil},
		{"cross-site origin", form(csrf), map[string]string{"Origin": "https://evil.example"}},
		{"null origin", form(csrf), map[string]string{"Origin": "null"}},
		{"no origin or referer", form(csrf), map[string]string{"Origin": ""}},
		{"cross-site referer", form(csrf), map[string]string{"Origin": "", "Referer": "https://evil.example/ui/"}},
	} {
		expect(t, tc.name, e.send(t, http.MethodPost, "/ui/remotes/new", tc.form, tc.hdr, admin), http.StatusForbidden, "Request refused")
	}
	if list, _ := e.srv.Admin().List(t.Context()); len(list) != 1 {
		t.Fatalf("a refused request created a repository: %+v", list)
	}
	r := e.send(t, http.MethodPost, "/ui/remotes/new", form(csrf), map[string]string{"Origin": "", "Referer": e.url + "/ui/remotes/new"}, admin)
	if r.code != http.StatusSeeOther {
		t.Errorf("same-site referer, right token = %d\n%s", r.code, r.body)
	}
}

// TestFormRoundTrip creates, edits and deletes a remote through the
// forms, including a stale edit and a stale delete.
func TestFormRoundTrip(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	v1 := e.createRemote(t, admin, csrf)
	expect(t, "after create", e.get(t, "/ui/repositories/npm2?done=created", admin), http.StatusOK, "Repository created.", "dry-run")

	edit := url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(v1, 10)}, "url": {publicUpstream},
		"policy": {"no-malware"}, "dry_run": {"inherit"}, "timeout": {"45s"}, "max_stale": {"0"}}
	r := e.post(t, "/ui/repositories/npm2/edit", edit, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm2?done=updated" {
		t.Fatalf("edit = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().Get(t.Context(), "npm2")
	if err != nil {
		t.Fatal(err)
	}
	u := got.Config.Upstream
	if got.Version == v1 || got.Config.DryRun != nil || len(got.Config.Policy) != 1 || got.Config.Policy[0] != "no-malware" ||
		u.Timeout.Std() != 45*time.Second || u.MaxStale != 0 || u.MetadataTTL.Std() != 5*time.Minute {
		t.Fatalf("after edit: %+v", got)
	}

	// Taken offline through the form, and shown so.
	offline := url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(got.Version, 10)}, "url": {publicUpstream},
		"policy": {"no-malware"}, "dry_run": {"inherit"}, "timeout": {"45s"}, "max_stale": {"0"}, "offline": {"on"}}
	if r := e.post(t, "/ui/repositories/npm2/edit", offline, admin); r.code != http.StatusSeeOther {
		t.Fatalf("offline = %d\n%s", r.code, r.body)
	}
	if got, err = e.srv.Admin().Get(t.Context(), "npm2"); err != nil || !got.Config.Upstream.Offline {
		t.Fatalf("after offline: %+v, %v", got, err)
	}
	const badge = `<span class="badge warn">offline</span>`
	expect(t, "offline repository", e.get(t, "/ui/repositories/npm2", admin), http.StatusOK, badge)
	expect(t, "offline in the list", e.get(t, "/ui/repositories", admin), http.StatusOK, `>offline</span>`)
	expect(t, "offline in the form", e.get(t, "/ui/repositories/npm2/edit", admin), http.StatusOK, `name="offline" value="on" checked`)

	// The form was rendered from v1; someone else has saved since.
	edit.Set("timeout", "10s")
	r = e.post(t, "/ui/repositories/npm2/edit", edit, admin)
	expect(t, "stale edit", r, http.StatusPreconditionFailed, "Someone changed this repository", `value="10s"`, `href="/ui/repositories/npm2/edit"`)
	if again, _ := e.srv.Admin().Get(t.Context(), "npm2"); again.Version != got.Version {
		t.Fatalf("a stale edit was saved: %+v", again)
	}
	expect(t, "edit without a version", e.post(t, "/ui/repositories/npm2/edit", url.Values{"csrf": {csrf}, "url": {publicUpstream}}, admin),
		http.StatusPreconditionRequired, "Someone changed this repository")

	expect(t, "unparseable fields", e.post(t, "/ui/repositories/npm2/edit", url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(got.Version, 10)},
		"url": {publicUpstream}, "timeout": {"5 minutes"}, "failure_threshold": {"many"}}, admin),
		http.StatusBadRequest, `id="timeout-error"`, `id="failure_threshold-error"`, "<details open>", `value="5 minutes"`)
	expect(t, "invalid value", e.post(t, "/ui/repositories/npm2/edit", url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(got.Version, 10)},
		"url": {publicUpstream}, "timeout": {"0"}}, admin),
		http.StatusBadRequest, `id="timeout-error">must be positive`, "<details open>")

	// The repository page confirms in place with the same fields the
	// confirmation page posts, and still links to that page.
	confirm := between(e.get(t, "/ui/repositories/npm2", admin).body, `<div id="confirm-delete" popover`, "</div>")
	for _, want := range []string{`action="/ui/repositories/npm2/delete"`, `name="csrf" value="` + csrf + `"`,
		`name="version" value="` + strconv.FormatInt(got.Version, 10) + `"`, `href="/ui/repositories/npm2/delete">confirmation page`} {
		if !strings.Contains(confirm, want) {
			t.Errorf("in-place delete confirmation lacks %q\n%s", want, confirm)
		}
	}
	expect(t, "stale delete", e.post(t, "/ui/repositories/npm2/delete", url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(v1, 10)}}, admin),
		http.StatusPreconditionFailed, "Someone changed this repository", `name="version" value="`+strconv.FormatInt(got.Version, 10)+`"`)
	r = e.post(t, "/ui/repositories/npm2/delete", url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(got.Version, 10)}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories?deleted=npm2" {
		t.Fatalf("delete = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	if _, err := e.srv.Admin().Get(t.Context(), "npm2"); err == nil {
		t.Fatal("npm2 still exists after delete")
	}
	expect(t, "after delete", e.get(t, "/ui/repositories?deleted=npm2", admin), http.StatusOK, "Repository npm2 was deleted.")
	r = e.get(t, "/ui/repositories/npm2", admin)
	expect(t, "deleted repository", r, http.StatusNotFound)
}

// TestFormErrors checks a refused create shows each problem next to its
// field and keeps what was typed.
func TestFormErrors(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	r := e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"internal"},
		"url": {"http://127.0.0.1:8080/"}, "policy": {"cooldown"}}, admin)
	expect(t, "loopback upstream", r, http.StatusBadRequest, `id="url-error"`, "allow_private_upstreams", `value="internal"`, `value="http://127.0.0.1:8080/"`,
		`value="cooldown" checked`, `aria-invalid="true"`)
	if strings.Contains(r.body, `id="name-error"`) {
		t.Errorf("the name is fine but has an error:\n%s", r.body)
	}
	expect(t, "file repository's name", e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm"}, "url": {publicUpstream}}, admin),
		http.StatusBadRequest, `id="name-error"`, "configuration file")
	expect(t, "bad name and no url", e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"Bad Name"}}, admin),
		http.StatusBadRequest, `id="name-error"`, `id="url-error"`)
	expect(t, "unknown rule", e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"x"}, "url": {publicUpstream}, "policy": {"nope"}}, admin),
		http.StatusBadRequest, `id="policy-error"`)
	e.createRemote(t, admin, csrf)
	expect(t, "existing name", e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm2"}, "url": {publicUpstream}}, admin),
		http.StatusConflict, "already exists")
	// A go remote without an upstream gets proxy.golang.org: created where
	// DNS works, refused by the address check (which names the host)
	// where it does not.
	r = e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"go"}, "name": {"gomod"}}, admin)
	switch {
	case r.code == http.StatusSeeOther:
		if g, _ := e.srv.Admin().Get(t.Context(), "gomod"); g.Config.Upstream.URL != config.DefaultGoProxyURL {
			t.Errorf("go remote upstream %q", g.Config.Upstream.URL)
		}
	case r.code != http.StatusBadRequest || !strings.Contains(r.body, "proxy.golang.org"):
		t.Errorf("go remote with the default upstream = %d\n%s", r.code, r.body)
	}
}

// putArtifact caches a version in the npm proxy.
func putArtifact(t *testing.T, s *testutil.Store, name, version string, created time.Time) {
	t.Helper()
	file := strings.ReplaceAll(name, "/", "-") + "-" + version + ".tgz"
	if err := s.PutArtifact(t.Context(), meta.Artifact{
		ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, Filename: file},
		Digest:      blob.Sum([]byte(name + version)), Size: 2048, UpstreamURL: "https://registry.npmjs.org/" + file, CreatedAt: created,
		Pin: testutil.PinBlob(t, s, blob.Sum([]byte(name+version))),
	}); err != nil {
		t.Fatal(err)
	}
}

// TestHostileNamesEscaped puts markup, quotes and non-ASCII in a package
// name and a decision reason, and checks every page escapes them.
func TestHostileNamesEscaped(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	t0 := time.Now().Add(-time.Hour)
	putArtifact(t, e.store, hostile, "1.0.0", t0)
	for _, ev := range []meta.AuditEvent{
		{Time: t0, Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: hostile, Version: "1.0.0"}, Decision: "allow"},
		{Time: t0.Add(time.Minute), Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: hostile, Version: "<img src=x>"},
			Decision: "deny", Rule: "no-malware", Reason: "MAL-1 <b onmouseover=alert(1)>bad</b>"},
		{Time: t0.Add(2 * time.Minute), Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: hostile, Version: "2.0.0"},
			Decision: "allow", Rule: "cooldown", DryRun: true},
	} {
		e.store.SeedAudit(ev) // AppendAudit refuses the name.
	}
	escaped := html.EscapeString(hostile)
	for _, p := range []string{
		"/ui/repositories/npm",
		"/ui/repositories/npm/versions?package=" + url.QueryEscape(hostile),
		"/ui/audit",
		"/ui/audit?package=" + url.QueryEscape(hostile),
	} {
		r := e.get(t, p, viewer)
		expect(t, p, r, http.StatusOK)
		for _, raw := range []string{"<script>", "<b ", "<img", "alert('x')"} {
			if strings.Contains(r.body, raw) {
				t.Errorf("%s: unescaped %q in\n%s", p, raw, r.body)
			}
		}
		if !strings.Contains(r.body, escaped) {
			t.Errorf("%s: the name is not shown escaped (%q)\n%s", p, escaped, r.body)
		}
	}
	r := e.get(t, "/ui/repositories/npm/versions?package="+url.QueryEscape(hostile), viewer)
	expect(t, "decisions", r, http.StatusOK, ">refused<", "no-malware", "MAL-1 &lt;b onmouseover=alert(1)&gt;bad&lt;/b&gt;", ">allowed<", "dry-run finding", "cooldown")
	// The link to the versions page carries the name query-escaped.
	r = e.get(t, "/ui/repositories/npm", viewer)
	if want := `versions?package=` + strings.ReplaceAll(url.QueryEscape(hostile), "+", "%20"); !strings.Contains(strings.ToLower(r.body), strings.ToLower(want)) {
		t.Errorf("versions link does not carry the escaped name:\n%s", r.body)
	}
}

// TestSearchShortcut checks what the search shortcut adds: the script is a
// same-origin file with the UI headers, every signed-in page loads it from
// inside the search form, and the form is the same GET form without it.
func TestSearchShortcut(t *testing.T) {
	e := newEnv(t, true)
	r := e.get(t, "/ui/static/shortcut.js", nil)
	if r.code != http.StatusOK || r.header.Get("Content-Type") != "text/javascript; charset=utf-8" {
		t.Fatalf("script = %d %q", r.code, r.header.Get("Content-Type"))
	}
	wantHeaders(t, "script", r)
	for _, s := range []string{`getElementById("jump-q")`, `"keydown"`, `"blur"`, "metaKey", "ctrlKey", "isConnected"} {
		if !strings.Contains(r.body, s) {
			t.Errorf("script lacks %q", s)
		}
	}
	// The policy has no connect-src outside Promotions, so the script
	// must not make requests.
	for _, s := range []string{"fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource"} {
		if strings.Contains(r.body, s) {
			t.Errorf("script uses %q", s)
		}
	}

	c, _ := e.signIn(t, "alice", "admins")
	const form = `<form class="jump" method="get" action="/ui/search" role="search">`
	for _, path := range []string{"/ui/", "/ui/repositories", "/ui/search", "/ui/audit", "/ui/nowhere"} {
		r := e.get(t, path, c)
		wantHeaders(t, path, r)
		_, box, found := strings.Cut(r.body, form)
		box, _, closed := strings.Cut(box, "</form>")
		if !found || !closed {
			t.Errorf("%s: no search form\n%s", path, r.body)
			continue
		}
		for _, s := range []string{`<input id="jump-q" name="q" type="search"`, `<kbd class="jump-key" aria-hidden="true" hidden></kbd>`, `<script src="/ui/static/shortcut.js" defer></script>`} {
			if !strings.Contains(box, s) {
				t.Errorf("%s: search form lacks %q\n%s", path, s, box)
			}
		}
		if n := strings.Count(r.body, "<script"); n != 1 {
			t.Errorf("%s: %d script elements, want 1", path, n)
		}
	}
}
