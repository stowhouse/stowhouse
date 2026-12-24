package ui_test

import (
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestHostedAndGroupPages checks that the repository pages show what a
// hosted and a group repository are (type, deployment, members) and none
// of a proxy's upstream settings, and that the proxy form is not used to
// edit them.
func TestHostedAndGroupPages(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	h := config.DefaultHosted()
	for _, r := range []config.Repository{
		{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm-int", "npm"}, WritableMember: "npm-int"}},
		{Name: "files-all", Format: config.FormatGeneric, Type: config.TypeGroup, Group: &config.Group{Members: []string{"files"}}},
	} {
		if r.Name == "files-all" {
			ro := config.Hosted{Deployment: config.DeployReadOnly, MaxUploadBytes: 1 << 20}
			if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &ro}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.srv.Admin().Create(t.Context(), "alice", r); err != nil {
			t.Fatalf("create %s: %v", r.Name, err)
		}
	}
	sum := sha1.Sum([]byte("x")) //nolint:gosec // See the import.
	files := []meta.HostedFile{{Path: "@acme/widget/-/widget-1.0.0.tgz", Digest: blob.Sum([]byte("x")), Size: 1, SHA1: sum[:]}}
	testutil.PinFiles(t, e.store, files)
	if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: files, Actor: "ci", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}

	r := e.get(t, "/ui/repositories", viewer)
	expect(t, "list", r, http.StatusOK, "<th scope=\"col\">Type</th>", "<td>hosted</td>", "<td>group</td>", "<td>proxy</td>", "npm-int, npm", "hosted here")

	r = e.get(t, "/ui/repositories/npm-int", viewer)
	expect(t, "hosted", r, http.StatusOK, "Published packages", "a version or file is published once", "512.0 MiB per file",
		`href="/ui/hosted/npm-int/packages/@acme%2Fwidget"`, `href="/ui/hosted/npm-int">Browse files and claims</a>`,
		`<h1><span class="plate" title="npm format">npm</span>npm-int</h1>`)
	for _, absent := range []string{"Upstream timeout", "Artifact hosts", "Circuit breaker", "Cached packages"} {
		if strings.Contains(mainContent(t, r.body), absent) {
			t.Errorf("hosted page shows %q", absent)
		}
	}
	expect(t, "hosted client URL", r, http.StatusOK, "/repository/npm-int/</code>")
	// An oci repository is reached under /v2/, not /repository/.
	if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatal(err)
	}
	expect(t, "oci client URL", e.get(t, "/ui/repositories/images", viewer), http.StatusOK, "/v2/images/</code>")
	expect(t, "read-only hosted", e.get(t, "/ui/repositories/files", viewer), http.StatusOK, "read-only: nothing may be published", "1.0 MiB per file", "Nothing published yet.")

	r = e.get(t, "/ui/repositories/npm-all", admin)
	expect(t, "group", r, http.StatusOK, `<a href="/ui/repositories/npm-int">npm-int</a> <span class="badge accent">writable</span>`,
		`<a href="/ui/repositories/npm">npm</a></li>`, "none of its own", "stores nothing of its own", `href="/ui/repositories/npm-all/edit/json"`)
	for _, absent := range []string{"Upstream timeout", "Cached packages", "Deployment"} {
		if strings.Contains(mainContent(t, r.body), absent) {
			t.Errorf("group page shows %q", absent)
		}
	}
	expect(t, "read-only group", e.get(t, "/ui/repositories/files-all", viewer), http.StatusOK, "none: the group is read-only")

	// The proxy form is for proxies only.
	r = e.get(t, "/ui/repositories/npm-int/edit", admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm-int/edit/json" {
		t.Errorf("edit form of a hosted repository = %d to %q", r.code, r.header.Get("Location"))
	}
	r = e.post(t, "/ui/repositories/npm-int/edit", url.Values{"csrf": {csrf}, "version": {"1"}, "url": {publicUpstream}}, admin)
	expect(t, "proxy form posted for a hosted repository", r, http.StatusConflict, "edit it as JSON")
	if got, err := e.srv.Admin().Get(t.Context(), "npm-int"); err != nil || got.Config.Type != config.TypeHosted {
		t.Errorf("after the refused form: %+v, %v", got.Config, err)
	}
	expect(t, "JSON editor", e.get(t, "/ui/repositories/npm-int/edit/json", admin), http.StatusOK, "&#34;hosted&#34;")

	// JSON mode creates a hosted repository.
	r = e.post(t, "/ui/remotes/new/json", url.Values{"csrf": {csrf}, "spec": {`{"name": "pypi-int", "format": "pypi", "type": "hosted"}`}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create hosted in JSON mode = %d\n%s", r.code, r.body)
	}
	expect(t, "created hosted", e.get(t, "/ui/repositories/pypi-int", viewer), http.StatusOK, "<dd>hosted</dd>", "Nothing published yet.")
}
