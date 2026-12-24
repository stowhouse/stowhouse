package conan

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestHosted: what a client uploads is listed and served as it was, until
// it is removed.
func TestHosted(t *testing.T) {
	e := newEnv(t)
	f, a, b := e.recipe("one"), e.binary("a"), e.binary("b")
	dir := e.pushRecipe("free", "corplib/1.0", f)
	rec := "v2/conans/corplib/1.0/_/_"
	binA := e.pushBinary("free", dir, pkgA, a)
	binB := e.pushBinary("free", dir, pkgB, b)
	e.want(201, "", http.MethodPut, "free", binA+"/files/metadata/logs/build.txt", tokWriter, []byte("done"))
	if e.latest("free", rec) != f.Revision || e.revs("free", rec) != f.Revision || e.latest("free", dir+"/packages/"+pkgA) != a.Revision || e.revs("free", dir+"/packages/"+pkgB) != b.Revision {
		t.Error("other revisions")
	}
	if got := e.files("free", dir); got != "conan_export.tgz conan_sources.tgz conanfile.py conanmanifest.txt" {
		t.Errorf("files = %q", got)
	}
	if got := e.files("free", binA); got != "conan_package.tgz conaninfo.txt conanmanifest.txt metadata/logs/build.txt" {
		t.Errorf("files of a binary = %q", got)
	}
	for d, files := range map[string]map[string][]byte{dir: f.Files, binA: a.Files, binB: b.Files} {
		for n, want := range files {
			if got := e.want(200, "", http.MethodGet, "free", d+"/files/"+n, tokReader, nil).Body.String(); got != string(want) {
				t.Errorf("%s: other content", n)
			}
		}
	}
	var infos map[string]struct{ Content string }
	e.get("free", rec+"/search", &infos)
	if len(infos) != 2 || !strings.HasPrefix(infos[pkgA].Content, "[settings]") {
		t.Errorf("binaries = %v", infos)
	}
	if got := e.search("free", "corp*"); got != "corplib/1.0" {
		t.Errorf("search = %q", got)
	}
	co := "conan:corplib@1.0#" + f.Revision
	if n := e.audited(meta.ActionServe, co, ""); n != 10 {
		t.Errorf("%d serve events, want 10", n)
	}
	vs, err := e.store.ListHostedVersions(t.Context(), "free", "corplib")
	if err != nil || len(vs) != 1 {
		t.Fatalf("versions = %v, %v", vs, err)
	}
	if want := `{"licences":["MIT"],"description":"A library","topics":["cpp","lib"]}`; string(vs[0].Metadata) != want {
		t.Errorf("metadata = %s, want %s", vs[0].Metadata, want)
	}

	// Removing, as the client does it.
	e.want(403, "", http.MethodDelete, "free", dir, tokWriter, nil)
	e.want(405, "", http.MethodDelete, "free", dir+"/files/conanfile.py", tokDeleter, nil)
	e.want(200, "", http.MethodDelete, "free", binA, tokDeleter, nil)
	e.want(404, "", http.MethodGet, "free", dir+"/packages/"+pkgA+"/latest", tokReader, nil)
	e.want(404, "", http.MethodGet, "free", binA+"/files/conaninfo.txt", tokReader, nil)
	e.want(404, "", http.MethodDelete, "free", binA, tokDeleter, nil)
	e.want(200, "", http.MethodDelete, "free", dir+"/packages", tokDeleter, nil)
	e.want(404, "", http.MethodDelete, "free", dir+"/packages", tokDeleter, nil)
	e.get("free", dir+"/search", &infos)
	if e.latest("free", rec) != f.Revision {
		t.Error("the recipe went with its binaries")
	}
	e.want(200, "", http.MethodDelete, "free", dir, tokDeleter, nil)
	for _, p := range []string{rec + "/latest", rec + "/revisions", dir + "/files", dir + "/files/conanfile.py", dir} {
		e.want(404, "", map[bool]string{true: http.MethodDelete, false: http.MethodGet}[p == dir], "free", p, tokDeleter, nil)
	}
	// It can come back.
	e.pushRecipe("free", "corplib/1.0", f)
	e.latest("free", rec)
}

// TestHostedImmutable: a revision does not change, in a repository with
// allow_redeploy either.
func TestHostedImmutable(t *testing.T) {
	e := newEnv(t)
	f, a := e.recipe("one"), e.binary("a")
	dir := e.pushRecipe("free", "corplib/1.0", f)
	bin := e.pushBinary("free", dir, pkgA, a)
	other := maps.Clone(f.Files)
	other["conanmanifest.txt"] = append([]byte("1999999999"), f.Files["conanmanifest.txt"][10:]...)
	other["conan_export.tgz"] = fakeupstream.ConanArchive(t, map[string]string{"conandata.yml": "sources: {}\n"})
	e.push("free", dir, fakeupstream.ConanFiles{Files: other})
	if got := e.want(200, "", http.MethodGet, "free", dir+"/files/conanmanifest.txt", tokReader, nil).Body.String(); got != string(f.Files["conanmanifest.txt"]) {
		t.Error("a repeated upload replaced the manifest")
	}
	for p, body := range map[string][]byte{
		dir + "/files/conanfile.py": []byte("import os"), dir + "/files/conanmanifest.txt": e.recipe("two").Files["conanmanifest.txt"],
		dir + "/files/conan_sources.tgz": fakeupstream.ConanArchive(t, map[string]string{"src/a.c": "evil"}),
		bin + "/files/conan_package.tgz": e.binary("evil").Files["conan_package.tgz"], bin + "/files/conaninfo.txt": []byte("x"),
	} {
		e.want(409, "does not change", http.MethodPut, "free", p, tokWriter, body)
	}
	for repo, want := range map[string]int{"free": 201, "int": 409} {
		d := e.pushRecipe(repo, "corplib/2.0", f) + "/files/metadata/sbom.json"
		e.want(201, "", http.MethodPut, repo, d, tokWriter, []byte("1"))
		e.want(201, "", http.MethodPut, repo, d, tokWriter, []byte("1"))
		e.want(want, "", http.MethodPut, repo, d, tokWriter, []byte("2"))
	}
}

// TestHostedUpload: what an upload is refused for.
func TestHostedUpload(t *testing.T) {
	e := newEnv(t)
	f, a := e.recipe("one"), e.binary("a")
	ref := func(s string) string { return fakeupstream.ConanDir(s) + "/revisions/" + f.Revision }
	py, mf := f.Files["conanfile.py"], f.Files["conanmanifest.txt"]
	for _, c := range []struct {
		status        int
		sub, p, token string
		body          []byte
	}{
		{403, "", ref("corplib/1.0") + "/files/conanfile.py", tokReader, py},
		{403, "", ref("other/1.0") + "/files/conanfile.py", tokScoped, py},
		{403, "", ref("corplib/1.0@acme/stable") + "/files/conanfile.py", tokScoped, py},
		{400, "lowercase", ref("CorpLib/1.0") + "/files/conanfile.py", tokWriter, py},
		{404, "", ref("corplib/1.0") + "/files/evil.sh", tokWriter, py},
		{405, "conan upload", ref("corplib/1.0") + "/files", tokWriter, py},
		{404, "before its binaries", ref("corplib/1.0") + "/packages/" + pkgA + "/revisions/" + a.Revision + "/files/conaninfo.txt", tokWriter, py},
		{409, "no files yet", ref("corplib/1.0") + "/files/metadata/a", tokWriter, py},
		{400, "has no conanfile.py", ref("corplib/1.0") + "/files/conanmanifest.txt", tokWriter, mf},
		{201, "", ref("corplib/1.0") + "/files/conanfile.py", tokWriter, py},
		{400, "conan_export", ref("corplib/1.0") + "/files/conanmanifest.txt", tokWriter, mf},
		{201, "", ref("corplib/1.0") + "/files/conan_export.tgz", tokWriter, f.Files["conan_export.tgz"]},
		{201, "", ref("corplib/1.0") + "/files/conan_sources.tgz", tokWriter, []byte("no archive")},
		{400, "conan_sources.tgz", ref("corplib/1.0") + "/files/conanmanifest.txt", tokWriter, mf},
		{400, "make revision", ref("corplib/1.0") + "/files/conanmanifest.txt", tokWriter, e.recipe("two").Files["conanmanifest.txt"]},
	} {
		e.want(c.status, c.sub, http.MethodPut, "int", c.p, c.token, c.body)
	}
	e.want(404, "", http.MethodGet, "int", ref("corplib/1.0")+"/files/conanfile.py", tokReader, nil)
	if got := e.search("int", "*"); got != "" {
		t.Errorf("an upload that did not end is found: %q", got)
	}
	// What the client repeats makes it whole.
	e.want(201, "", http.MethodPut, "int", ref("corplib/1.0")+"/files/conan_sources.tgz", tokScoped, f.Files["conan_sources.tgz"])
	e.want(201, "", http.MethodPut, "int", ref("corplib/1.0")+"/files/conanmanifest.txt", tokScoped, mf)
	if got := e.search("int", "*"); got != "corplib/1.0" {
		t.Errorf("search = %q", got)
	}
	// A rule judges the publish, once its files are there.
	for n, b := range f.Files {
		if n != manifestFile {
			e.want(201, "", http.MethodPut, "int", ref("corplib/0.9")+"/files/"+n, tokWriter, b)
		}
	}
	e.want(403, "too old", http.MethodPut, "int", ref("corplib/0.9")+"/files/conanmanifest.txt", tokWriter, mf)
	if n := len(e.pendingRows()); n != 3 {
		t.Errorf("%d notes of uploads are left, want the 3 of the refused one", n)
	}
}

// pendingRows are the notes of uploads that did not end.
func (e *env) pendingRows() []string {
	e.t.Helper()
	var out []string
	for _, n := range []string{"conanfile.py", "conan_export.tgz", "conan_sources.tgz"} {
		for _, v := range []string{"0.9", "1.0"} {
			p := pendingDir + fakeupstream.ConanDir("corplib/"+v) + "/revisions/" + e.recipe("one").Revision + "/files/" + n
			if _, err := e.store.GetHostedIndex(e.t.Context(), "int", p); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// TestHostedExpired: a file of an upload that nobody went on with for a day
// is not taken for one of today's.
func TestHostedExpired(t *testing.T) {
	e := newEnv(t)
	f := fakeupstream.ConanRecipe(t, py("MIT", "x"), nil, nil)
	p := fakeupstream.ConanDir("corplib/1.0") + "/revisions/" + f.Revision + "/files/"
	h := e.raw["int"].(*HostedHandler)
	h.now = func() time.Time { return time.Now().Add(-25 * time.Hour) }
	e.want(201, "", http.MethodPut, "int", p+recipeFile, tokWriter, f.Files[recipeFile])
	h.now = time.Now
	e.want(400, "has no conanfile.py", http.MethodPut, "int", p+manifestFile, tokWriter, f.Files[manifestFile])
}

// TestHostedPolicy: rules judge what is read, and a binary by its own age.
func TestHostedPolicy(t *testing.T) {
	e := newEnv(t)
	f, a := e.recipe("one"), e.binary("a")
	dir := e.pushRecipe("young", "corplib/1.0", f)
	bin := e.pushBinary("young", dir, pkgA, a)
	rec := "v2/conans/corplib/1.0/_/_"
	for _, p := range []string{rec + "/latest", rec + "/revisions", rec + "/search", dir + "/files", dir + "/files/conanfile.py", dir + "/search", dir + "/packages/" + pkgA + "/latest", bin + "/files/conaninfo.txt"} {
		e.want(403, "rule age", http.MethodGet, "young", p, tokReader, nil)
	}
	if got := e.search("young", "corplib/*"); got != "" {
		t.Errorf("search = %q", got)
	}
}

// TestHostedNames: a client sees only the names it may read.
func TestHostedNames(t *testing.T) {
	e := newEnv(t)
	e.pushRecipe("int", "corplib/1.0", e.recipe("one"))
	e.pushRecipe("int", "corplib/1.0@acme/stable", e.recipe("one"))
	e.pushRecipe("int", "other/1.0", e.recipe("one"))
	for token, want := range map[string]string{tokReader: "corplib/1.0 corplib/1.0@acme/stable other/1.0", tokScoped: "corplib/1.0"} {
		var d struct{ Results []string }
		if err := json.Unmarshal(e.want(200, "", http.MethodGet, "int", "v2/conans/search?q=*", token, nil).Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(slices.Sorted(slices.Values(d.Results)), " "); got != want {
			t.Errorf("search = %q, want %q", got, want)
		}
	}
	e.want(403, "", http.MethodGet, "int", "v2/conans/other/1.0/_/_/latest", tokScoped, nil)
	e.want(401, "", http.MethodGet, "int", "v2/conans/other/1.0/_/_/latest", "", nil)
}
