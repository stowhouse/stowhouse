package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestSettingsPage checks the global settings page shows the effective
// configuration by file key and source on its tabs, to a viewer as to an
// admin, read-only, and never a secret, the name of the variable that
// holds one or a static token.
func TestSettingsPage(t *testing.T) {
	e := newEnv(t, true)
	viewer, vcsrf := e.signIn(t, "victor", "viewers")
	r := e.get(t, "/ui/settings", viewer)
	expect(t, "general", r, http.StatusOK, "<h1>Global settings</h1>",
		`<a href="/ui/settings?tab=general" aria-current="page">General</a>`, `<a href="/ui/settings?tab=identity">OIDC &amp; identity</a>`,
		`<a href="/ui/settings?tab=usage">Usage &amp; export</a>`, `<a href="/ui/settings?tab=retention">Retention &amp; GC</a>`,
		"<code>server.base_url</code>", e.url, "<code>policy.dry_run</code>", "<code>osv.enabled</code>", "<code>scan.enabled</code>",
		`<code>policy.rules</code></th>`, `<a href="/ui/policies">2</a>`, `<span class="badge muted">file</span>`,
		"<code>storage.metadata.postgres.dsn_env</code>", ">redacted</span>",
		`<a href="/ui/settings" aria-current="page">Global settings`)
	if strings.Contains(r.body, "auth.anonymous_read") || strings.Contains(r.body, "gc.interval") {
		t.Errorf("the General tab shows another tab's settings:\n%s", r.body)
	}
	if strings.Contains(r.body, "<form") && strings.Contains(r.body, `action="/ui/settings`) {
		t.Error("the settings page has a form")
	}
	pages := r.body
	for tab, want := range map[string][]string{
		"identity":  {"<code>auth.anonymous_read</code>", "<code>ui.oidc.client_id</code>", "stowhouse", "<code>ui.oidc.client_secret_env</code>", ">redacted</span>", "<code>auth.tokens</code>", "admins"},
		"usage":     {"<code>usage.reconcile_interval</code>", "<code>access.enabled</code>", "<code>replication.source</code>"},
		"retention": {"<code>retention.interval</code>", "<code>gc.mode</code>", "<code>gc.interval</code>"},
	} {
		r := e.get(t, "/ui/settings?tab="+tab, viewer)
		expect(t, tab, r, http.StatusOK, want...)
		if strings.Contains(r.body, "server.base_url") {
			t.Errorf("the %s tab shows the General tab's settings", tab)
		}
		pages += r.body
	}
	for _, secret := range []string{secretEnv, secret, "STOWHOUSE_UI_TEST_DSN", "automation", "registry.npmjs.org"} {
		if strings.Contains(pages, secret) {
			t.Errorf("the settings pages hold %q", secret)
		}
	}
	expect(t, "unknown tab", e.get(t, "/ui/settings?tab=nope", viewer), http.StatusOK, "<code>server.base_url</code>")

	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "admin", e.get(t, "/ui/settings", admin), http.StatusOK, "<code>server.base_url</code>")
	if r := e.post(t, "/ui/settings", url.Values{"csrf": {csrf}, "policy.dry_run": {"true"}}, admin); r.code != http.StatusMethodNotAllowed && r.code != http.StatusNotFound {
		t.Errorf("admin post = %d", r.code)
	}
	if r := e.post(t, "/ui/settings", url.Values{"csrf": {vcsrf}}, viewer); r.code != http.StatusMethodNotAllowed && r.code != http.StatusNotFound {
		t.Errorf("viewer post = %d", r.code)
	}
	if r := e.get(t, "/ui/settings", nil); r.code == http.StatusOK {
		t.Errorf("anonymous = %d", r.code)
	}
}

// TestSettingsPageLists checks a list reads as one: in brackets with its
// strings quoted, and "[]" rather than "not set" when it is empty.
func TestSettingsPageLists(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "general", e.get(t, "/ui/settings", viewer), http.StatusOK,
		"<td>[]</td>", "<td>[&#34;npm&#34;, &#34;PyPI&#34;]</td>", `<span class="muted">not set</span>`)
	expect(t, "identity", e.get(t, "/ui/settings?tab=identity", viewer), http.StatusOK, "<td>[&#34;admins&#34;]</td>")
}

// TestSettingsPageListenFlag checks server.listen reads as set by the
// command-line flag when `serve -listen` replaced it, and as the file's
// otherwise; every other setting stays the file's.
func TestSettingsPageListenFlag(t *testing.T) {
	listen := regexp.MustCompile(`(?s)<code>server\.listen</code></th>\s*<td>([^<]*)</td>\s*<td><span class="badge (\w+)"[^>]*>(\w+)</span>`)
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.OverrideListen("127.0.0.1:18081") })
	viewer, _ := e.signIn(t, "victor", "viewers")
	r := e.get(t, "/ui/settings", viewer)
	expect(t, "flag", r, http.StatusOK, "<code>server.listen</code>")
	if m := listen.FindStringSubmatch(r.body); m == nil || m[1] != "127.0.0.1:18081" || m[2] != "accent" || m[3] != "flag" {
		t.Errorf("server.listen row = %q\n%s", m, r.body)
	}
	if n := strings.Count(r.body, ">flag</span>"); n != 1 {
		t.Errorf("%d settings read as a flag's, want 1", n)
	}

	e = newEnv(t, true)
	viewer, _ = e.signIn(t, "victor", "viewers")
	r = e.get(t, "/ui/settings", viewer)
	if m := listen.FindStringSubmatch(r.body); m == nil || m[1] != "127.0.0.1:0" || m[3] != "file" {
		t.Errorf("server.listen row = %q", m)
	}
	if strings.Contains(r.body, ">flag</span>") {
		t.Error("a setting reads as a flag's without the flag")
	}
}
