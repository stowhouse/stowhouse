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

// TestReleasePages lists releases and shows one with what became of its
// versions, where it was promoted, and its manifest.
func TestReleasePages(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "empty", e.get(t, "/ui/releases", viewer), http.StatusOK, `<a href="/ui/releases" aria-current="page">Releases`, "No releases yet.", "PUT /api/v1/releases/")
	createHosted(t, e, "images", config.FormatOCI, func(*config.Repository) {})
	image := blob.Sum([]byte("image"))
	if _, err := e.store.PutOCIManifest(t.Context(), meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: "images", Name: "app", Digest: image,
		MediaType: "application/vnd.oci.image.manifest.v1+json", Size: 5}, Tag: "v1", Actor: "ci", Time: time.Now(), Pin: testutil.PinBlob(t, e.store, image)}); err != nil {
		t.Fatal(err)
	}
	widget := meta.BuildArtifact{Repo: "npm-int", Ecosystem: config.FormatNPM, Name: "@acme/widget", Version: "1.0.0"}
	file := meta.BuildArtifact{Repo: "files", Ecosystem: config.FormatGeneric, Name: "dist/a.txt"}
	release := func(version, signature string, entries ...meta.BuildArtifact) meta.Release {
		t.Helper()
		var sig []byte
		if signature != "" {
			sig = []byte(signature)
		}
		r, created, err := e.store.PutRelease(t.Context(), meta.Release{Name: "acme/web", Version: version, Entries: entries, CreatedAt: time.Now(), CreatedBy: "ci-token"},
			meta.BuildClaim{Repo: "npm-int", Package: "@acme/widget"},
			func(meta.Release, string) (manifest, signatures []byte, err error) {
				return []byte(`{"m":1}`), sig, nil
			})
		if err != nil || !created {
			t.Fatal(created, err)
		}
		return r
	}
	release("1.0", "", widget, file, meta.BuildArtifact{Repo: "images", Ecosystem: config.FormatOCI, Name: "app", Tag: "v1"})
	signed := release("1.1", `{"s":1}`, file)
	src, err := e.store.GetHostedFile(t.Context(), "files", "dist/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PromoteRelease(t.Context(), meta.ReleasePromotion{ReleaseID: signed.ID, Actor: "promoter", Time: time.Now(),
		Units: []meta.ReleaseUnit{{File: &meta.FilePromotion{From: "files", To: "files-live", Path: "dist/a.txt", ToPath: "dist/a.txt", Expect: src, Actor: "promoter", Time: time.Now()}}}}); err != nil {
		t.Fatal(err)
	}

	r := e.get(t, "/ui/releases", viewer)
	expect(t, "list", r, http.StatusOK, `<a href="/ui/releases/acme%2Fweb/1.1">acme/web 1.1</a>`, "ci-token")
	if strings.Index(r.body, "acme/web 1.1") > strings.Index(r.body, "acme/web 1.0") {
		t.Error("the latest release is not first")
	}
	r = e.get(t, "/ui/releases?limit=1&name=acme%2Fweb", viewer)
	expect(t, "first page", r, http.StatusOK, "acme/web 1.1", `rel="next"`, `value="acme/web"`)
	hpAbsent(t, "first page", r, "acme/web 1.0")
	expect(t, "past the end", e.get(t, "/ui/releases?before=1", viewer), http.StatusOK, "No older releases.")
	expect(t, "no such name", e.get(t, "/ui/releases?name=nope", viewer), http.StatusOK, "No release of this name")
	expect(t, "a bad parameter", e.get(t, "/ui/releases?repository=x", viewer), http.StatusBadRequest, "This cannot be shown")

	const one, two = "/ui/releases/acme%2Fweb/1.0", "/ui/releases/acme%2Fweb/1.1"
	r = e.get(t, one, viewer)
	expect(t, "release", r, http.StatusOK, `<a href="/ui/hosted/npm-int/packages/@acme%2Fwidget#v-1.0.0">@acme/widget</a>`, ">present</span>", "1.0.0.tgz",
		"v1 <code title=\""+image.String(), "Not promoted yet", "not signed")
	hpAbsent(t, "release", r, "cannot be promoted now")
	expect(t, "promoted", e.get(t, two, viewer), http.StatusOK, `<a href="/ui/repositories/files-live">files-live</a>`, "1 version", "promoter", one[:len(one)-3]+"1.1/signature")
	if r := e.get(t, two+"/manifest", viewer); r.code != http.StatusOK || r.body != `{"m":1}` || r.header.Get("Content-Disposition") != `attachment; filename="release.json"` {
		t.Errorf("manifest = %d %s %v", r.code, r.body, r.header)
	}
	if r := e.get(t, two+"/signature", viewer); r.code != http.StatusOK || r.body != `{"s":1}` {
		t.Errorf("signature = %d %s", r.code, r.body)
	}
	expect(t, "no signature", e.get(t, one+"/signature", viewer), http.StatusNotFound, "not signed")
	expect(t, "missing", e.get(t, "/ui/releases/acme%2Fweb/9", viewer), http.StatusNotFound, "There is no such release")

	if _, err := e.store.DeleteHostedVersion(t.Context(), "npm-int", "@acme/widget", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, one, viewer)
	expect(t, "after a delete", r, http.StatusOK, ">gone</span>", "1 of its versions is deleted or changed", "cannot be promoted now")
	hpAbsent(t, "after a delete", r, "packages/@acme%2Fwidget#v-1.0.0")
	if r := e.get(t, "/ui/releases", nil); r.code != http.StatusSeeOther {
		t.Errorf("signed out = %d", r.code)
	}
}
