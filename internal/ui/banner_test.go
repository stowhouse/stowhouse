package ui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/ui"
)

// sitePages gets a page of each kind: signed in, an error, a refused form,
// and those of people who are not signed in.
func sitePages(t *testing.T, e *env) map[string]reply {
	t.Helper()
	c, csrf := e.signIn(t, "victor", "viewers")
	pages := map[string]reply{
		"overview":          e.get(t, "/ui/", c),
		"not found":         e.get(t, "/ui/nope", c),
		"forbidden":         e.get(t, "/ui/remotes/new", c),
		"refused form":      e.post(t, "/ui/remotes/new", url.Values{"csrf": {"wrong"}}, c),
		"not authorised":    e.callback(t, "nobody", "strangers"),
		"local sign-in":     e.get(t, session.LocalLoginPath, nil),
		"signed out":        e.get(t, session.SignedOutPath, nil),
		"anonymous post":    e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}}, nil),
		"callback mismatch": e.get(t, "/ui/auth/callback?state=x&code=y", nil),
	}
	for name, code := range map[string]int{"overview": 200, "not found": 404, "forbidden": 403, "refused form": 403,
		"not authorised": 403, "local sign-in": 200, "signed out": 200, "anonymous post": 401} {
		if pages[name].code != code {
			t.Errorf("%s = %d, want %d", name, pages[name].code, code)
		}
	}
	return pages
}

func newSiteEnv(t *testing.T, title string, b *config.Banner) *env {
	t.Helper()
	return newEnvConfig(t, true, nil, func(cfg *config.Config) {
		cfg.UI.LocalUsers.Enabled = true
		cfg.UI.Title, cfg.UI.Banner = title, b
	})
}

// TestSiteTextOff checks no page has a trace of the title and banner when
// neither is set.
func TestSiteTextOff(t *testing.T) {
	for name, r := range sitePages(t, newSiteEnv(t, "", nil)) {
		expect(t, name, r, r.code, " · stowhouse</title>", "Skip to content</a>\n<header class=\"dock\">",
			`<span class="mark" aria-hidden="true"></span>stowhouse</a>`)
		if strings.Contains(r.body, "site-banner") || strings.Contains(r.body, "brand-name") {
			t.Errorf("%s has a banner or title element:\n%s", name, r.body)
		}
	}
}

// TestSiteTextEscaped puts markup in the title, the banner and its link, and
// checks every page, before sign-in too, shows them once and escaped.
func TestSiteTextEscaped(t *testing.T) {
	e := newSiteEnv(t, `</title><b>"A&B"`, &config.Banner{Text: `<img src=x onerror=alert(1)>'"&`, Level: config.BannerWarning, URL: `https://wiki.example.com/"><b>?a=1&b=2`})
	for name, r := range sitePages(t, e) {
		expect(t, name, r, r.code, ` · &lt;/title&gt;&lt;b&gt;&#34;A&amp;B&#34;</title>`,
			`<span class="brand-name"><bdi>&lt;/title&gt;&lt;b&gt;&#34;A&amp;B&#34;</bdi></span>`,
			`<section class="site-banner warning" aria-label="Notice">`, `<span class="visually-hidden">Warning: </span>`,
			`<bdi>&lt;img src=x onerror=alert(1)&gt;&#39;&#34;&amp;</bdi>`,
			`<a href="https://wiki.example.com/%22%3e%3cb%3e?a=1&amp;b=2">More information</a>`)
		if strings.Contains(r.body, "<b>") || strings.Contains(r.body, "<img") || strings.Count(r.body, "<section class=\"site-banner") != 1 {
			t.Errorf("%s: unescaped, or not one banner:\n%s", name, r.body)
		}
		if strings.Index(r.body, "site-banner") > strings.Index(r.body, "<header") {
			t.Errorf("%s: the banner is not above the header", name)
		}
	}
	// Not in what programs read.
	for _, p := range []string{"/api/v1/me", "/api/v1/nope", "/repository/nope/x", "/version"} {
		if r := e.get(t, p, nil); strings.Contains(r.body, "onerror") || strings.Contains(r.body, "A&") {
			t.Errorf("%s has the title or banner:\n%s", p, r.body)
		}
	}
}

// TestSiteBannerInfo checks an information notice without a link.
func TestSiteBannerInfo(t *testing.T) {
	w := httptest.NewRecorder()
	ui.PageWriter(&config.Config{UI: config.UI{Banner: &config.Banner{Text: "Hello", Level: config.BannerInfo}}})(w, http.StatusOK, session.Page{Title: "Sign in"})
	body := w.Body.String()
	if !strings.Contains(body, `<section class="site-banner" aria-label="Notice">`) || !strings.Contains(body, "<bdi>Hello</bdi></p>") ||
		strings.Contains(body, "Warning:") || strings.Contains(body, "More information") || !strings.Contains(body, " · stowhouse</title>") {
		t.Errorf("page:\n%s", body)
	}
}
