package ui_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormCredential creates, edits and unlinks a remote with a
// credential of the credentials directory (ADR 0088) through the form.
func TestRemoteFormCredential(t *testing.T) {
	const value = "dir-s3cret-value"
	dir := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("corp", "hosts: [93.184.215.14]\ntoken: "+value)
	put("broken", "token: "+value)

	plain := newEnv(t, true)
	c, _ := plain.signIn(t, "ada", "admins")
	if r := plain.get(t, "/ui/remotes/new", c); strings.Contains(r.body, `name="credential"`) {
		t.Error("the form has the field without a credentials directory")
	}

	e := newEnvConfig(t, true, nil, func(cfg *config.Config) { cfg.UpstreamCredentials.Dir = dir })
	c, csrf := e.signIn(t, "ada", "admins")
	pages := ""
	r := e.get(t, "/ui/remotes/new", c)
	expect(t, "new form", r, http.StatusOK, `<option value="corp">corp (bearer, for 93.184.215.14)</option>`)
	if strings.Contains(r.body, `value="broken"`) {
		t.Error("an unusable credential is offered")
	}
	pages += r.body

	form := url.Values{"csrf": {csrf}, "name": {"private"}, "format": {"npm"}, "url": {"https://93.184.215.15/"}, "dry_run": {"inherit"}, "credential": {"corp"}}
	r = e.post(t, "/ui/remotes/new", form, c)
	expect(t, "another host", r, http.StatusBadRequest, `id="credential-error"`, "may not be sent to", `<option value="corp" selected>`)
	pages += r.body
	form.Set("url", "https://93.184.215.14/")
	expect(t, "create", e.post(t, "/ui/remotes/new", form, c), http.StatusSeeOther)
	r = e.get(t, "/ui/repositories/private", c)
	expect(t, "page", r, http.StatusOK, "Upstream credential", "<code>corp</code>")
	pages += r.body

	stored := func() string {
		t.Helper()
		got, err := e.srv.Admin().Get(t.Context(), "private")
		if err != nil {
			t.Fatal(err)
		}
		return got.Config.Upstream.CredentialName()
	}
	// A page without the field keeps the credential; the empty choice
	// takes it away. The URL may change, within the credential's hosts.
	edit := url.Values{"csrf": {csrf}, "version": {"1"}, "url": {"https://93.184.215.14/npm"}, "dry_run": {"inherit"}}
	expect(t, "edit without the field", e.post(t, "/ui/repositories/private/edit", edit, c), http.StatusSeeOther)
	if got := stored(); got != "corp" {
		t.Errorf("credential after an edit without the field = %q", got)
	}

	if err := os.Remove(filepath.Join(dir, "corp.yaml")); err != nil {
		t.Fatal(err)
	}
	put("other", "hosts: [93.184.215.14]\ntoken: "+value)
	r = e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "name": {"x"}, "format": {"npm"}, "url": {"https://93.184.215.14/"}, "credential": {"corp"}}, c)
	expect(t, "gone", r, http.StatusBadRequest, "there is no credential")
	for _, path := range []string{"/ui/repositories/private", "/ui/repositories", "/ui/repositories/private/edit"} {
		pages += e.get(t, path, c).body
	}
	expect(t, "page without the credential", e.get(t, "/ui/repositories/private", c), http.StatusOK, "Upstream not contacted.")
	expect(t, "list", e.get(t, "/ui/repositories", c), http.StatusOK, "no upstream credential")
	expect(t, "edit form", e.get(t, "/ui/repositories/private/edit", c), http.StatusOK, `<option value="corp" selected>corp (cannot be used)</option>`)

	edit.Set("version", "2")
	edit.Set("credential", "")
	expect(t, "unlink", e.post(t, "/ui/repositories/private/edit", edit, c), http.StatusSeeOther)
	if got := stored(); got != "" {
		t.Errorf("credential after choosing none = %q", got)
	}
	if strings.Contains(pages+e.logs.String()+e.audit.String(), value) {
		t.Error("a page or a log holds the secret")
	}
}
