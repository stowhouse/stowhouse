//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// oidcSecretEnv holds the fake provider's client secret for the nodes, and
// oidcSecret is that secret. Several tests name the variable in their
// configuration, so TestMain sets it once for all of them.
const (
	oidcSecretEnv = "STOWHOUSE_E2E_OIDC_SECRET" //nolint:gosec // An environment variable name, not a credential.
	oidcSecret    = "e2e-oidc-client-secret"    //nolint:gosec // The fake provider's test secret.
)

// uiConfigTemplate is a node with the web UI and runtime repositories on:
// one npm repository in the file, OIDC sign-in against the fake provider,
// a read token "e2e" and an admin-scope token "automation". The poll
// interval is short so the test's budget for a change to reach the other
// replica stays well under the M3 exit test's minute. Formatted once by
// uiNodes (%[1]q base URL ... %[8]q issuer) and again by bootUINode (the
// doubled verbs).
const uiConfigTemplate = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: %[2]q, timeout: 120s}
    policy: [osv-malicious, min-age]
policy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
osv:
  url: %[3]q
  timeout: 15m
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[4]s, repositories: ["*"]}
    - {name: automation, sha256: %[5]s, repositories: ["*"], scopes: [read, admin]}
ui:
  enabled: true
  oidc:
    issuer: %[6]q
    client_id: %[7]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
runtime_repositories:
  enabled: true
  poll_interval: 1s
  # The fake upstreams listen on loopback, which the SSRF guard refuses by
  # default; production leaves this false.
  allow_private_upstreams: true
`

// TestUIOffline is the M3 UI exit test against fakes: an admin signs in
// through OIDC on one replica, adds an npm remote with the UI's form, and
// npm installs through it on the other replica within the poll budget; a
// viewer cannot create one through the UI or the API; an admin-scope token
// can, and the export carries both. Then the admin creates a runtime
// min-age rule and a remote naming it, edits the rule and restores its
// first version through the UI, and every replica refuses, allows and
// refuses again a young version within the poll budget, while a viewer
// cannot change the rule. Last, the admin creates a robot token in the UI,
// which reads through every replica within the poll budget, and revokes
// it, after which every replica refuses it. With STOWHOUSE_TEST_POSTGRES_DSN set
// (CI) the two replicas are `stowhouse serve` processes on one Postgres
// schema; without it, two in-process servers share one in-memory store.
func TestUIOffline(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")

	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "e2e-ui-dep", "1.0.0", nil, old)
	reg.Add(t, "e2e-ui-app", "1.0.0", map[string]string{"e2e-ui-dep": "^1.0.0"}, old)
	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "npm", fakeupstream.RecordedOSV(t, "npm")...)

	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, digest := newToken(t)
	adminToken, adminDigest := newToken(t)

	a, b := uiNodes(t, func(baseURL string) string {
		return strings.Replace(fmt.Sprintf(uiConfigTemplate, baseURL, reg.URL, feed.URL, digest, adminDigest, idp.URL, idp.ClientID),
			"ui:\n", "ui:\n  title: Acme <packages>\n  banner: {text: \"Moving on Friday & back by noon\", level: warning, url: \"https://wiki.example.com/move\"}\n", 1)
	})

	admin := signInUI(t, idp, a, "alice", "stowhouse-admins")
	viewer := signInUI(t, idp, b, "victor", "stowhouse-viewers")

	t.Run("the title and banner are on every page, before sign-in too, and not in API or client errors", func(t *testing.T) {
		pages := map[string]string{"overview": admin.do(t, http.MethodGet, "/ui/", "", "", nil).body, "not found": viewer.do(t, http.MethodGet, "/ui/nope", "", "", nil).body}
		_, pages["signed out"], _ = tokenGet(t, b.url+"/ui/auth/signed-out", "")
		for name, body := range pages {
			for _, want := range []string{" · Acme &lt;packages&gt;</title>", "Moving on Friday &amp; back by noon", `href="https://wiki.example.com/move"`} {
				if !strings.Contains(body, want) {
					t.Errorf("%s lacks %q\n%s", name, want, body)
				}
			}
		}
		for _, path := range []string{"/api/v1/me", "/repository/nope/x", "/version"} {
			if _, body, err := tokenGet(t, a.url+path, "wrong"); err != nil || strings.Contains(body, "Acme") || strings.Contains(body, "Moving") {
				t.Errorf("%s = %v\n%s", path, err, body)
			}
		}
	})

	t.Run("the UI's pages and stylesheet name no other origin and its fonts are served from the binary", func(t *testing.T) {
		assets := &http.Client{Timeout: 30 * time.Second}
		fetch := func(path string) (http.Header, string) {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, a.url+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := assets.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s without sign-in = %d", path, resp.StatusCode)
			}
			return resp.Header, string(b)
		}
		home := admin.do(t, http.MethodGet, "/ui/", "", "", nil)
		for _, m := range assetRef.FindAllStringSubmatch(home.body, -1) {
			if !strings.HasPrefix(m[1], "/ui/") {
				t.Errorf("the overview loads %q, which is not under /ui/", m[1])
			}
		}
		hdr, css := fetch("/ui/static/style.css")
		if csp := hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "font-src 'self'") {
			t.Errorf("stylesheet Content-Security-Policy = %q", csp)
		}
		if strings.Contains(css, "//") || strings.Contains(css, "@import") {
			t.Error("the stylesheet names another origin or imports a stylesheet")
		}
		fonts := cssFontRef.FindAllStringSubmatch(css, -1)
		if len(fonts) == 0 {
			t.Fatal("the stylesheet names no font file")
		}
		for _, m := range fonts {
			hdr, body := fetch("/ui/static/" + m[1])
			if ct := hdr.Get("Content-Type"); ct != "font/woff2" || !strings.HasPrefix(body, "wOF2") {
				t.Errorf("%s: Content-Type %q, %d bytes, want a WOFF2 font", m[1], ct, len(body))
			}
			if cc := hdr.Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
				t.Errorf("%s: Cache-Control %q", m[1], cc)
			}
		}
	})

	t.Run("admin creates an npm remote in the UI and npm installs through the other replica", func(t *testing.T) {
		r := admin.postForm(t, "/ui/remotes/new", url.Values{
			"csrf": {admin.csrf}, "format": {"npm"}, "name": {"npm-ui"}, "url": {reg.URL},
			"policy": {"osv-malicious", "min-age"}, "dry_run": {"inherit"},
		})
		if r.code != http.StatusOK || r.path != "/ui/repositories/npm-ui" {
			t.Fatalf("create through the form ended at %d %s, want 200 /ui/repositories/npm-ui\n%s", r.code, r.path, r.body)
		}
		created := time.Now()

		// The replica that wrote it serves it at once.
		code, body, err := tokenGet(t, a.url+"/repository/npm-ui/e2e-ui-app", token)
		if err != nil || code != http.StatusOK {
			t.Fatalf("packument through the writing replica = %d %v\n%s", code, err, body)
		}

		// The other replica picks it up on its next poll (1s). Retry the
		// real install until then, within a budget well under a minute.
		const budget = 30 * time.Second
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "app", "version": "1.0.0", "private": true,
			"dependencies": map[string]string{"e2e-ui-app": "^1.0.0"},
		})
		var out string
		for attempt := 1; ; attempt++ {
			out, err = npmRun(t, npm, dir, b.url+"/repository/npm-ui", token, "install")
			if err == nil {
				t.Logf("npm install through the other replica succeeded %v after the create (attempt %d)", time.Since(created).Round(time.Millisecond), attempt)
				break
			}
			if time.Since(created) > budget {
				t.Fatalf("npm install through the other replica still fails %v after the create: %v\n%s\nreplica logs:\n%s", budget, err, out, b.logs.String())
			}
			time.Sleep(500 * time.Millisecond)
		}
		for pkg, want := range map[string]string{"e2e-ui-app": "1.0.0", "e2e-ui-dep": "1.0.0"} {
			if got := npmVersion(t, dir, pkg); got != want {
				t.Errorf("%s: installed %q, want %s\n%s", pkg, got, want, out)
			}
		}
		if !b.served(t, "npm:e2e-ui-app@1.0.0") {
			t.Errorf("the other replica's audit log has no serve event for npm:e2e-ui-app@1.0.0")
		}
	})

	t.Run("viewer cannot create a remote", func(t *testing.T) {
		r := viewer.postForm(t, "/ui/remotes/new", url.Values{
			"csrf": {viewer.csrf}, "format": {"npm"}, "name": {"npm-viewer"}, "url": {reg.URL},
		})
		if r.code != http.StatusForbidden {
			t.Errorf("viewer's form POST = %d %s, want 403\n%s", r.code, r.path, r.body)
		}
		// The API with the session cookie, a valid CSRF token and a
		// same-origin Origin: refused for the role, not the CSRF check.
		r = viewer.do(t, http.MethodPost, "/api/v1/repositories", "application/json",
			`{"name":"npm-viewer","format":"npm","type":"proxy","upstream":{"url":"`+reg.URL+`"}}`,
			map[string]string{"X-CSRF-Token": viewer.apiCSRF(t)})
		if r.code != http.StatusForbidden || strings.Contains(r.body, "CSRF") {
			t.Errorf("viewer's API POST = %d, want 403 for the role\n%s", r.code, r.body)
		}
	})

	t.Run("admin token creates through the API and the export has both remotes", func(t *testing.T) {
		code, body := bearer(t, http.MethodPost, a.url+"/api/v1/repositories", adminToken,
			`{"name":"npm-api","format":"npm","type":"proxy","upstream":{"url":"`+reg.URL+`"},"policy":["osv-malicious"]}`)
		if code != http.StatusCreated {
			t.Fatalf("API create with the admin token = %d\n%s", code, body)
		}
		code, body = bearer(t, http.MethodGet, b.url+"/api/v1/export/repositories", adminToken, "")
		if code != http.StatusOK {
			t.Fatalf("export = %d\n%s", code, body)
		}
		for _, want := range []string{"repositories:", "name: npm-ui", "name: npm-api", "url: " + reg.URL} {
			if !strings.Contains(body, want) {
				t.Errorf("export lacks %q:\n%s", want, body)
			}
		}
		if strings.Contains(body, "npm-viewer") {
			t.Errorf("export has the viewer's refused remote:\n%s", body)
		}
		if code, _ := bearer(t, http.MethodGet, a.url+"/api/v1/export/repositories", token, ""); code != http.StatusForbidden {
			t.Errorf("export with a read-only token = %d, want 403", code)
		}
	})

	t.Run("admin manages a runtime rule and restores an earlier version on every replica", func(t *testing.T) {
		// e2e-rule-pkg@1.0.0 is two hours old: a 24h minimum age refuses
		// it, a 1h one allows it. 0.9.0 is old enough for both, so the
		// packument always exists.
		reg.Add(t, "e2e-rule-pkg", "0.9.0", nil, old)
		reg.Add(t, "e2e-rule-pkg", "1.0.0", nil, time.Now().Add(-2*time.Hour))
		replicas := []*node{a, b}
		const pkg = "/repository/npm-rule/e2e-rule-pkg"

		r := admin.postForm(t, "/ui/policies/new", url.Values{
			"csrf": {admin.csrf}, "name": {"e2e-hold"}, "type": {"min-age"}, "min_age": {"24h"}, "on_error": {"fail-closed"},
		})
		if r.code != http.StatusOK || r.path != "/ui/rules/e2e-hold" {
			t.Fatalf("create rule through the form ended at %d %s, want 200 /ui/rules/e2e-hold\n%s", r.code, r.path, r.body)
		}
		r = admin.postForm(t, "/ui/remotes/new", url.Values{
			"csrf": {admin.csrf}, "format": {"npm"}, "name": {"npm-rule"}, "url": {reg.URL},
			"policy": {"e2e-hold"}, "dry_run": {"inherit"},
		})
		if r.code != http.StatusOK || r.path != "/ui/repositories/npm-rule" {
			t.Fatalf("create remote naming the runtime rule ended at %d %s, want 200 /ui/repositories/npm-rule\n%s", r.code, r.path, r.body)
		}
		waitVersion(t, replicas, pkg, token, "1.0.0", false, "the 24h rule")

		// Edit the rule: the form carries the version it was rendered from.
		r = admin.do(t, http.MethodGet, "/ui/rules/e2e-hold/edit", "", "", nil)
		r = admin.postForm(t, "/ui/rules/e2e-hold/edit", url.Values{
			"csrf": {admin.csrf}, "version": {formField(t, r, "version")},
			"type": {"min-age"}, "min_age": {"1h"}, "on_error": {"fail-closed"},
		})
		if r.code != http.StatusOK || r.path != "/ui/rules/e2e-hold" {
			t.Fatalf("edit rule through the form ended at %d %s, want 200 /ui/rules/e2e-hold\n%s", r.code, r.path, r.body)
		}
		waitVersion(t, replicas, pkg, token, "1.0.0", true, "the rule edited to 1h")

		// The edit's version page shows the diff; the create's carries the
		// current version for its Restore form.
		updated := ruleChange(t, admin, "e2e-hold", "update")
		r = admin.do(t, http.MethodGet, fmt.Sprintf("/ui/rules/e2e-hold/history/%d", updated), "", "", nil)
		if r.code != http.StatusOK || !strings.Contains(r.body, "- ") || !strings.Contains(r.body, "24h0m0s") || !strings.Contains(r.body, "1h0m0s") {
			t.Fatalf("version page of the edit (change %d) = %d, want 200 with a diff from 24h to 1h\n%s", updated, r.code, r.body)
		}
		created := ruleChange(t, admin, "e2e-hold", "create")
		r = admin.do(t, http.MethodGet, fmt.Sprintf("/ui/rules/e2e-hold/history/%d", created), "", "", nil)
		r = admin.postForm(t, fmt.Sprintf("/ui/rules/e2e-hold/history/%d/restore", created), url.Values{
			"csrf": {admin.csrf}, "version": {formField(t, r, "version")},
		})
		if r.code != http.StatusOK || r.path != "/ui/rules/e2e-hold" {
			t.Fatalf("restore of change %d ended at %d %s, want 200 /ui/rules/e2e-hold\n%s", created, r.code, r.path, r.body)
		}
		waitVersion(t, replicas, pkg, token, "1.0.0", false, "the restored 24h rule")
		if id := ruleChange(t, admin, "e2e-hold", "restore"); id <= created {
			t.Errorf("restore recorded as change %d, want one after the create %d", id, created)
		}

		code, body := bearer(t, http.MethodGet, b.url+"/api/v1/export/rules", adminToken, "")
		if code != http.StatusOK || !strings.Contains(body, "name: e2e-hold") || !strings.Contains(body, "24h") {
			t.Errorf("rules export = %d, want the restored e2e-hold rule\n%s", code, body)
		}
	})

	t.Run("viewer cannot change a runtime rule", func(t *testing.T) {
		r := viewer.do(t, http.MethodGet, "/ui/rules/e2e-hold", "", "", nil)
		if r.code != http.StatusOK || strings.Contains(r.body, "/ui/rules/e2e-hold/edit") {
			t.Errorf("viewer's rule page = %d, want 200 with no edit link\n%s", r.code, r.body)
		}
		r = viewer.postForm(t, "/ui/rules/e2e-hold/edit", url.Values{
			"csrf": {viewer.csrf}, "type": {"min-age"}, "min_age": {"1m"}, "on_error": {"fail-open"},
		})
		if r.code != http.StatusForbidden {
			t.Errorf("viewer's rule form POST = %d %s, want 403\n%s", r.code, r.path, r.body)
		}
		r = viewer.do(t, http.MethodPut, "/api/v1/rules/e2e-hold", "application/json",
			`{"name":"e2e-hold","type":"min-age","min_age":"1m"}`,
			map[string]string{"X-CSRF-Token": viewer.apiCSRF(t), "If-Match": "*"})
		if r.code != http.StatusForbidden || strings.Contains(r.body, "CSRF") {
			t.Errorf("viewer's API PUT = %d, want 403 for the role\n%s", r.code, r.body)
		}
		r = viewer.do(t, http.MethodGet, "/api/v1/rules/e2e-hold", "", "", nil)
		if r.code != http.StatusOK || !strings.Contains(r.body, `"min_age":"24h0m0s"`) {
			t.Errorf("rule after the viewer's attempts = %d, want min_age still 24h0m0s\n%s", r.code, r.body)
		}
	})

	t.Run("admin creates and revokes a robot token in the UI on every replica", func(t *testing.T) {
		r := admin.postForm(t, "/ui/robots/new", url.Values{
			"csrf": {admin.csrf}, "name": {"e2e-robot"}, "repositories": {"npm-ui"}, "scopes": {"read"}, "expires": {"1d"},
		})
		m := regexp.MustCompile(`<textarea id="secret" class="secret"[^>]*>(stw_[^<]+)</textarea>`).FindStringSubmatch(r.body)
		if r.code != http.StatusCreated || m == nil {
			t.Fatalf("create token through the form = %d %s with no secret\n%s", r.code, r.path, r.body)
		}
		robot := html.UnescapeString(m[1])
		if p := admin.do(t, http.MethodGet, "/ui/tokens/e2e-robot", "", "", nil); p.code != http.StatusOK || strings.Contains(p.body, robot) {
			t.Errorf("token page = %d, want 200 without the secret", p.code)
		}
		const pkg = "/repository/npm-ui/e2e-ui-app"
		waitStatus(t, []*node{a, b}, pkg, robot, http.StatusOK, "the created robot token")
		if code, _, err := tokenGet(t, a.url+"/repository/npm/e2e-ui-app", robot); err != nil || code != http.StatusForbidden {
			t.Errorf("robot token on a repository it lacks = %d %v, want 403", code, err)
		}
		if p := viewer.postForm(t, "/ui/tokens/e2e-robot/revoke", url.Values{"csrf": {viewer.csrf}}); p.code != http.StatusForbidden {
			t.Errorf("viewer's revoke = %d, want 403", p.code)
		}
		r = admin.postForm(t, "/ui/tokens/e2e-robot/revoke", url.Values{"csrf": {admin.csrf}})
		if r.code != http.StatusOK || r.path != "/ui/tokens/e2e-robot" || !strings.Contains(r.body, "Token revoked.") {
			t.Fatalf("revoke through the form ended at %d %s\n%s", r.code, r.path, r.body)
		}
		waitStatus(t, []*node{a, b}, pkg, robot, http.StatusUnauthorized, "the revoked robot token")
	})

	a.stop(t)
	b.stop(t)
}

// waitStatus waits until a GET of path with token answers want on every
// replica, within a budget of a few poll intervals. why names the token
// state in failures.
func waitStatus(t *testing.T, replicas []*node, path, token string, want int, why string) {
	t.Helper()
	const budget = 15 * time.Second
	start := time.Now()
	for i, n := range replicas {
		for {
			code, body, err := tokenGet(t, n.url+path, token)
			if err == nil && code == want {
				t.Logf("replica %d: %s answers %d with %s %v after the change", i, path, want, why, time.Since(start).Round(time.Millisecond))
				break
			}
			if time.Since(start) > budget {
				t.Fatalf("replica %d: with %s, %s = %d %v, want %d, %v after the change\n%s\nreplica logs:\n%s",
					i, why, path, code, err, want, budget, body, n.logs.String())
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
}

// waitVersion waits until the packument at path lists version (want true)
// or no longer does (want false) on every replica, within a budget of a few
// poll intervals, and logs how long each replica took. why names the rule
// state in failures.
func waitVersion(t *testing.T, replicas []*node, path, token, version string, want bool, why string) {
	t.Helper()
	const budget = 15 * time.Second
	start := time.Now()
	for i, n := range replicas {
		for attempt := 1; ; attempt++ {
			code, body, err := tokenGet(t, n.url+path, token)
			var doc struct {
				Versions map[string]json.RawMessage `json:"versions"`
			}
			if err == nil && code == http.StatusOK && json.Unmarshal([]byte(body), &doc) == nil {
				if _, has := doc.Versions[version]; has == want {
					t.Logf("replica %d: %s %s listed=%v %v after the change (attempt %d)", i, path, version, want, time.Since(start).Round(time.Millisecond), attempt)
					break
				}
			}
			if time.Since(start) > budget {
				t.Fatalf("replica %d: with %s, %s %s listed=%v still not seen %v after the change: %d %v\n%s\nreplica logs:\n%s",
					i, why, path, version, want, budget, code, err, body, n.logs.String())
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
}

// formField returns the value of the hidden form field name on p.
func formField(t *testing.T, p page, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`).FindStringSubmatch(p.body)
	if p.code != http.StatusOK || m == nil {
		t.Fatalf("page %s = %d with no %s field:\n%s", p.path, p.code, name, p.body)
	}
	return html.UnescapeString(m[1])
}

// ruleChange returns the ID of the newest change of the rule name with
// action, from its history in the admin API.
func ruleChange(t *testing.T, br *browser, name, action string) int64 {
	t.Helper()
	r := br.do(t, http.MethodGet, "/api/v1/rules/"+url.PathEscape(name)+"/history", "", "", nil)
	var h struct {
		Changes []struct {
			ID     int64  `json:"id"`
			Action string `json:"action"`
		} `json:"changes"`
	}
	if err := json.Unmarshal([]byte(r.body), &h); err != nil || r.code != http.StatusOK {
		t.Fatalf("history of rule %s = %d %v\n%s", name, r.code, err, r.body)
	}
	for _, c := range h.Changes {
		if c.Action == action {
			return c.ID
		}
	}
	t.Fatalf("history of rule %s has no %s change:\n%s", name, action, r.body)
	return 0
}

// uiNodes boots two replicas on one metadata store, each with the
// configuration cfg returns for its own base URL.
func uiNodes(t *testing.T, cfg func(baseURL string) string) (*node, *node) {
	t.Helper()
	dir := t.TempDir()
	blobs := filepath.Join(dir, "blobs")
	schema := "e2e_" + randHex(6)
	dsn := os.Getenv(dsnEnv)
	var store *testutil.Store
	if dsn != "" {
		dropSchemaAtCleanup(t, dsn, schema)
	} else {
		t.Logf("%s unset: running both replicas in-process on one in-memory metadata store", dsnEnv)
		store = testutil.NewStore()
	}
	var nodes [2]*node
	for i := range nodes {
		addr := freeAddr(t)
		auditPath := filepath.Join(dir, fmt.Sprintf("audit-%d.log", i))
		cfgPath := filepath.Join(dir, fmt.Sprintf("stowhouse-%d.yaml", i))
		src := fmt.Sprintf(cfg("http://"+addr), blobs, auditPath, schema)
		if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		var n *node
		if dsn != "" {
			n = bootBinary(t, cfgPath, dsn, addr)
		} else {
			n = bootInProcess(t, cfgPath, store, addr)
		}
		n.auditPath, n.cfgPath = auditPath, cfgPath
		// One at a time, so the second replica starts on a migrated schema.
		waitReady(t, n, 60*time.Second)
		nodes[i] = n
	}
	return nodes[0], nodes[1]
}

// browser is a signed-in person: a cookie jar holding the session cookie,
// and the CSRF token the UI's forms carry.
type browser struct {
	client *http.Client
	base   string
	csrf   string
}

// page is a response read in full, after redirects.
type page struct {
	code int
	path string
	body string
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// assetRef finds what a page loads (stylesheets, scripts, images) and
// cssFontRef the font files a stylesheet names, relative to itself.
var (
	assetRef   = regexp.MustCompile(`(?:href|src)="([^"]+\.(?:css|js|png|svg|ico|woff2))"`)
	cssFontRef = regexp.MustCompile(`url\("(fonts/[A-Za-z0-9-]+\.woff2)"\)`)
)

// signInUI signs in to n as subject, a member of group, through the real
// flow: /ui/ redirects to the sign-in, the sign-in to the fake provider's
// authorization endpoint, which approves and redirects to the callback,
// which sets the session cookie and redirects back to /ui/.
func signInUI(t *testing.T, idp *testutil.OIDCProvider, n *node, subject, group string) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	br := &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
	if n.client != nil {
		br.client.Transport = n.client.Transport
	}
	idp.SetPerson(subject, map[string]any{"name": subject, "groups": []string{group}})
	r := br.do(t, http.MethodGet, "/ui/", "", "", nil)
	m := csrfField.FindStringSubmatch(r.body)
	if r.code != http.StatusOK || r.path != "/ui/" || m == nil {
		t.Fatalf("sign-in as %s ended at %d %s with no CSRF token:\n%s", subject, r.code, r.path, r.body)
	}
	br.csrf = html.UnescapeString(m[1])
	return br
}

// do sends a request from the browser's origin and follows redirects.
func (br *browser) do(t *testing.T, method, path, contentType, body string, hdr map[string]string) page {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, br.base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", br.base)
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := br.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return page{code: resp.StatusCode, path: resp.Request.URL.Path, body: string(b)}
}

func (br *browser) postForm(t *testing.T, path string, form url.Values) page {
	t.Helper()
	return br.do(t, http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode(), nil)
}

// apiCSRF returns the session's CSRF token as /api/v1/me reports it.
func (br *browser) apiCSRF(t *testing.T) string {
	t.Helper()
	r := br.do(t, http.MethodGet, "/api/v1/me", "", "", nil)
	var me struct {
		Role      string `json:"role"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal([]byte(r.body), &me); err != nil || r.code != http.StatusOK || me.CSRFToken == "" {
		t.Fatalf("/api/v1/me = %d %v\n%s", r.code, err, r.body)
	}
	return me.CSRFToken
}

// bearer sends an API request with a bearer token and no cookie.
func bearer(t *testing.T, method, target, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// tokenGet is a GET with a bearer token.
func tokenGet(t *testing.T, target, token string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), err
}
