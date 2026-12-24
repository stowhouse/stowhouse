package ui_test

import (
	"html"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestCLISetup checks the CLI setup page: the chooser, a repository's
// configuration built from server.base_url, the link from the top bar and
// the repository page, the Copy script and where it is loaded, and that no
// token is on it.
func TestCLISetup(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	h := config.DefaultHosted()
	if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(e.url, "http://")

	r := e.get(t, "/ui/cli-setup", viewer)
	expect(t, "chooser", r, http.StatusOK, `<h1>CLI setup</h1>`, `<option value="npm">npm (npm)</option>`,
		`<option value="npm-int">npm-int (npm)</option>`, `<option value="" selected>choose a repository</option>`)
	if strings.Contains(r.body, "<pre") || strings.Contains(r.body, "copy.js") {
		t.Errorf("chooser has a snippet or the script\n%s", r.body)
	}

	r = e.get(t, "/ui/cli-setup?repo=npm", viewer)
	expect(t, "proxy", r, http.StatusOK, `<option value="npm" selected>npm (npm)</option>`,
		"registry="+e.url+"/repository/npm/\n", "//"+host+"/repository/npm/:_authToken=${STOWHOUSE_TOKEN}",
		`<button type="button" class="secondary copy" data-copy="snippet-npmrc" aria-label="Copy npm, pnpm and Yarn Classic" hidden>Copy</button>`,
		`<pre class="yaml" id="snippet-npmrc"`, `<script src="/ui/static/copy.js" defer></script>`,
		"Every request needs a token", `<a href="/ui/repositories/npm">npm</a>`)
	if strings.Contains(r.body, "npm publish") {
		t.Errorf("a proxy's page shows publishing\n%s", r.body)
	}
	for _, secret := range []string{tokenAdmin, "stw_", secret} {
		if strings.Contains(html.UnescapeString(r.body), secret) {
			t.Errorf("the page has %q", secret)
		}
	}

	r = e.get(t, "/ui/cli-setup?repo=npm-int", viewer)
	expect(t, "hosted", r, http.StatusOK, "npm publish --registry "+e.url+"/repository/npm-int/")

	// A group whose writable member is read-only takes no publishes, so
	// its page shows none.
	ro := config.Hosted{Deployment: config.DeployReadOnly, MaxUploadBytes: 1 << 20}
	for _, repo := range []config.Repository{
		{Name: "npm-ro", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &ro},
		{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm-ro", "npm"}, WritableMember: "npm-ro"}},
	} {
		if _, err := e.srv.Admin().Create(t.Context(), "alice", repo); err != nil {
			t.Fatalf("create %s: %v", repo.Name, err)
		}
	}
	r = e.get(t, "/ui/cli-setup?repo=npm-all", viewer)
	expect(t, "group over a read-only member", r, http.StatusOK, "registry="+e.url+"/repository/npm-all/")
	if strings.Contains(r.body, "npm publish") {
		t.Errorf("a group with a read-only writable member shows publishing\n%s", r.body)
	}

	// A writable group: publishing is authorized against the writable
	// member, so the page names it and says the token must cover it.
	if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: "npm-pub", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"npm-int", "npm"}, WritableMember: "npm-int"}}); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, "/ui/cli-setup?repo=npm-pub", viewer)
	expect(t, "writable group", r, http.StatusOK, "npm publish --registry "+e.url+"/repository/npm-pub/",
		`its writable member, <a href="/ui/cli-setup?repo=npm-int">npm-int</a>`, "must cover that repository too")
	for _, page := range []string{"npm-int", "npm-all"} {
		if r := e.get(t, "/ui/cli-setup?repo="+page, viewer); strings.Contains(r.body, "its writable member") {
			t.Errorf("%s: the page names a writable member\n%s", page, r.body)
		}
	}

	expect(t, "unknown repository", e.get(t, "/ui/cli-setup?repo=nope", viewer), http.StatusNotFound, "There is no such repository.")

	// Every page links to it from the top bar, and a repository's page
	// links to its own configuration.
	r = e.get(t, "/ui/repositories/npm-int", viewer)
	expect(t, "repository page", r, http.StatusOK, `href="/ui/cli-setup">CLI setup</a>`, `href="/ui/cli-setup?repo=npm-int">CLI setup</a>`)

	// The script is served from this origin, and only this page loads it
	// (expect); the policy is every page's, with no connect-src
	// (wantHeaders).
	r = e.get(t, "/ui/static/copy.js", nil)
	if r.code != http.StatusOK || !strings.HasPrefix(r.header.Get("Content-Type"), "text/javascript") || !strings.Contains(r.body, "navigator.clipboard") {
		t.Errorf("copy.js: %d %q", r.code, r.header.Get("Content-Type"))
	}
	if r := e.get(t, "/ui/cli-setup?repo=npm", nil); r.code != http.StatusSeeOther {
		t.Errorf("anonymous: %d, want a redirect to sign-in", r.code)
	}
}
