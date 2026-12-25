package ui_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestBuildPages lists builds, shows one with what became of it, compares
// two, and leads from a version and a file to their builds.
func TestBuildPages(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "empty", e.get(t, "/ui/builds", viewer), http.StatusOK, `<a href="/ui/builds" aria-current="page">Builds`, "No builds yet.", "PUT /api/v1/builds/")
	createHosted(t, e, "images", config.FormatOCI, func(*config.Repository) {})
	image := blob.Sum([]byte("image"))
	if _, err := e.store.PutOCIManifest(t.Context(), meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: "images", Name: "app", Digest: image,
		MediaType: "application/vnd.oci.image.manifest.v1+json", Size: 5}, Tag: "v1", Actor: "ci", Time: time.Now(), Pin: testutil.PinBlob(t, e.store, image)}); err != nil {
		t.Fatal(err)
	}
	widget := func(version string) meta.BuildArtifact {
		return meta.BuildArtifact{Repo: "npm-int", Ecosystem: config.FormatNPM, Name: "@acme/widget", Version: version}
	}
	file := meta.BuildArtifact{Repo: "files", Ecosystem: config.FormatGeneric, Name: "dist/a.txt"}
	record := func(number, link string, as ...meta.BuildArtifact) {
		t.Helper()
		b := meta.Build{Name: "acme/web", Number: number, URL: link, Revision: "rev-" + number, Artifacts: as, StartedAt: time.Now(), CreatedAt: time.Now(), CreatedBy: "ci-token"}
		if _, created, err := e.store.PutBuild(t.Context(), b, meta.BuildClaim{Repo: "npm-int", Package: "@acme/widget"}); err != nil || !created {
			t.Fatal(created, err)
		}
	}
	record("1", "https://ci.example/1", widget("1.0.0"), file)
	record("2", "javascript:alert(1)", widget("1.1.0"), file, meta.BuildArtifact{Repo: "images", Ecosystem: config.FormatOCI, Name: "app", Tag: "v1"})

	r := e.get(t, "/ui/builds", viewer)
	expect(t, "list", r, http.StatusOK, `<a href="/ui/builds/acme%2Fweb/2">acme/web 2</a>`, "3 artifacts", "rev-1", "ci-token")
	if strings.Index(r.body, "acme/web 2") > strings.Index(r.body, "acme/web 1") {
		t.Error("the latest build is not first")
	}
	r = e.get(t, "/ui/builds?limit=1&name=acme%2Fweb", viewer)
	expect(t, "first page", r, http.StatusOK, "acme/web 2", `rel="next"`, `value="acme/web"`)
	hpAbsent(t, "first page", r, "acme/web 1")
	expect(t, "past the end", e.get(t, "/ui/builds?before=1", viewer), http.StatusOK, "No older builds.")
	expect(t, "no such name", e.get(t, "/ui/builds?name=nope", viewer), http.StatusOK, "No build of this name")
	expect(t, "a bad parameter", e.get(t, "/ui/builds?limit=x", viewer), http.StatusBadRequest, "This cannot be shown")

	r = e.get(t, "/ui/builds/acme%2Fweb/1", viewer)
	expect(t, "build", r, http.StatusOK, `href="https://ci.example/1" rel="noopener noreferrer"`, "rev-1", `<a href="/ui/hosted/npm-int/packages/@acme%2Fwidget#v-1.0.0">@acme/widget</a>`,
		`>present</span>`, `<a href="/ui/hosted/files/packages/dist%2Fa.txt">`, "1.0.0.tgz")
	r = e.get(t, "/ui/builds/acme%2Fweb/2?compare=1", viewer)
	expect(t, "compared", r, http.StatusOK, "1 changed, 1 added, 0 removed, 1 unchanged", ">added</span>", "v1 <code title=\""+image.String(), `<a href="/ui/builds/acme%2Fweb/1">`)
	hpAbsent(t, "a script URL", r, `href="javascript:`)
	expect(t, "compared with none", e.get(t, "/ui/builds/acme%2Fweb/2?compare=9", viewer), http.StatusNotFound, "There is no such build")
	expect(t, "missing", e.get(t, "/ui/builds/acme%2Fweb/9", viewer), http.StatusNotFound, "There is no such build")

	// What a build says of itself and of what it used (ADR 0145).
	detailed := func(number string, deps ...meta.BuildDependency) {
		t.Helper()
		start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		b := meta.Build{Name: "acme/web", Number: number, Artifacts: []meta.BuildArtifact{widget("1.1.0")}, StartedAt: start, CreatedAt: time.Now(), CreatedBy: "ci-token",
			BuildDetails: meta.BuildDetails{FinishedAt: start.Add(150 * time.Second), VCSURL: "javascript:alert(2)", Branch: "main<b>", AgentName: "jenkins", AgentVersion: "2.4",
				Environment: map[string]string{"RUNNER_OS": "<script>x</script>"}, Dependencies: deps,
				Issues: []meta.BuildIssue{{Key: "WEB-7", URL: "https://issues.example/WEB-7", Summary: "Ship"}, {Key: "WEB-8", URL: "javascript:alert(3)"}}}}
		if _, created, err := e.store.PutBuild(t.Context(), b, meta.BuildClaim{Repo: "npm-int", Package: "@acme/widget"}); err != nil || !created {
			t.Fatal(created, err)
		}
	}
	pad := blob.Sum([]byte("pad"))
	detailed("3", meta.BuildDependency{Module: "ui", Name: "left-pad", Version: "1.3.0", Scope: "dev", Digest: pad}, meta.BuildDependency{Module: "ui", Name: "log4j-core", Version: "2.14.1"},
		meta.BuildDependency{Name: "gone", Version: "1"})
	detailed("4", meta.BuildDependency{Module: "ui", Name: "left-pad", Version: "1.3.0", Scope: "dev", Digest: pad}, meta.BuildDependency{Module: "ui", Name: "log4j-core", Version: "2.17.1"},
		meta.BuildDependency{Module: "ui", Repo: "npm-int", Name: "new", Version: "2"})
	r = e.get(t, "/ui/builds/acme%2Fweb/4", viewer)
	expect(t, "details", r, http.StatusOK, "<dt>Finished</dt>", "<dt>CI system</dt><dd>jenkins 2.4</dd>", `<a href="https://issues.example/WEB-7" rel="noopener noreferrer">WEB-7</a>`,
		`<h2 id="used-h">Used</h2>`, "log4j-core", "2.17.1", `title="`+pad.String(), `<a href="/ui/repositories/npm-int">npm-int</a>`,
		`<h2 id="env-h">Environment</h2>`, "<code>RUNNER_OS</code>", "&lt;script&gt;x&lt;/script&gt;", "main&lt;b&gt;")
	hpAbsent(t, "details", r, `href="javascript:`)
	hpAbsent(t, "details", r, "<script>x")
	r = e.get(t, "/ui/builds/acme%2Fweb/4?compare=3", viewer)
	expect(t, "dependencies compared", r, http.StatusOK, "<h3>Used</h3>", "<p>1 changed, 1 added, 1 removed, 1 unchanged.</p>", "<td>2.14.1</td><td>2.17.1</td>")
	hpAbsent(t, "a build without details", e.get(t, "/ui/builds/acme%2Fweb/2", viewer), `id="used-h"`)

	if _, err := e.store.DeleteHostedVersion(t.Context(), "npm-int", "@acme/widget", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, "/ui/builds/acme%2Fweb/1", viewer)
	expect(t, "after a delete", r, http.StatusOK, ">gone</span>", "@acme/widget", "1.0.0.tgz")
	hpAbsent(t, "after a delete", r, "packages/@acme%2Fwidget#v-1.0.0")

	// From what is stored to its builds.
	const ofWidget, ofFile = "/ui/builds?package=%40acme%2Fwidget&repository=npm-int&version=1.1.0", "/ui/builds?path=dist%2Fa.txt&repository=files"
	expect(t, "version", e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", viewer), http.StatusOK, strings.ReplaceAll(`href="`+ofWidget+`"`, "&", "&amp;"))
	expect(t, "file", e.get(t, "/ui/hosted/files/packages/dist%2Fa.txt", viewer), http.StatusOK, strings.ReplaceAll(`href="`+ofFile+`"`, "&", "&amp;"))
	r = e.get(t, ofWidget, viewer)
	expect(t, "builds of a version", r, http.StatusOK, "acme/web 2", "@acme/widget 1.1.0")
	hpAbsent(t, "builds of a version", r, "acme/web 1<")
	expect(t, "builds of a file", e.get(t, ofFile, viewer), http.StatusOK, "acme/web 2", "acme/web 1")
	expect(t, "never built", e.get(t, "/ui/builds?package=plain&repository=npm-int&version=0.1.0", viewer), http.StatusOK, "No build recorded it.")
	expect(t, "no such repository", e.get(t, "/ui/builds?package=plain&repository=nope&version=0.1.0", viewer), http.StatusNotFound, "There is no such version or file")
	if r := e.get(t, "/ui/builds", nil); r.code != http.StatusSeeOther {
		t.Errorf("signed out = %d", r.code)
	}
}
