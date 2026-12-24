package conan

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// anHourAgo is a time as remotes write it.
func anHourAgo() string {
	return time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000000+00:00")
}

func TestUser(t *testing.T) {
	e := newEnv(t)
	for _, repo := range []string{"one", "int", "all"} {
		rec := e.want(200, "", http.MethodGet, repo, "v1/ping", tokReader, nil)
		if c := rec.Header().Get("X-Conan-Server-Capabilities"); c != "revisions" {
			t.Errorf("%s: capabilities %q", repo, c)
		}
		if got := e.want(200, "", http.MethodGet, repo, "v2/users/check_credentials", tokReader, nil).Body.String(); got != "reader" {
			t.Errorf("%s: the user is %q", repo, got)
		}
		if got := e.want(200, "", http.MethodGet, repo, "v2/users/authenticate", tokReader, nil).Body.String(); got != tokReader {
			t.Errorf("%s: the token is %q", repo, got)
		}
		for _, p := range []string{"v2/users/check_credentials", "v2/users/authenticate"} {
			e.want(401, "", http.MethodGet, repo, p, "", nil)
			e.want(401, "", http.MethodGet, repo, p, "unset", nil)
		}
	}
	if n := len(e.up.Requests()); n != 0 {
		t.Errorf("the upstream got %d requests", n)
	}
}

func TestProxyServes(t *testing.T) {
	e := newEnv(t)
	f, b := e.recipe("one"), e.binary("a")
	dir := e.up.Add("zlib/1.3.1", f, "")
	bin := e.up.AddBinary(dir, pkgA, b, "")
	e.up.Set(bin+"/files/metadata/logs/build.txt", []byte("done"))
	rec := "v2/conans/zlib/1.3.1/_/_"
	if got := e.latest("one", rec); got != f.Revision {
		t.Fatalf("latest = %s, want %s", got, f.Revision)
	}
	if got := e.revs("one", rec); got != f.Revision {
		t.Fatalf("revisions = %s", got)
	}
	if got := e.files("one", dir); got != "conan_export.tgz conan_sources.tgz conanfile.py conanmanifest.txt" {
		t.Errorf("files = %s", got)
	}
	if got := e.latest("one", dir+"/packages/"+pkgA); got != b.Revision {
		t.Errorf("latest binary = %s", got)
	}
	if got := e.files("one", bin); got != "conan_package.tgz conaninfo.txt conanmanifest.txt metadata/logs/build.txt" {
		t.Errorf("files of the binary = %s", got)
	}
	e.want(200, `"content":"[settings]`, http.MethodGet, "one", dir+"/search?list_only=False", tokReader, nil)
	e.want(200, "done", http.MethodGet, "one", bin+"/files/metadata/logs/build.txt", tokReader, nil)
	for d, files := range map[string]map[string][]byte{dir: f.Files, bin: b.Files} {
		for n, want := range files {
			for range 2 {
				if got := e.want(200, "", http.MethodGet, "one", d+"/files/"+n, tokReader, nil).Body.String(); got != string(want) {
					t.Errorf("%s: other content", n)
				}
			}
			if got := slices.DeleteFunc(e.up.Requests(), func(p string) bool { return p != "/"+d+"/files/"+n }); len(got) != 1 {
				t.Errorf("%s was fetched %d times", n, len(got))
			}
		}
	}
	co := "conan:zlib@1.3.1#" + f.Revision
	if n := e.audited("serve", co, ""); n != 14 {
		t.Errorf("%d serve events, want 14", n)
	}
	arts, err := e.store.ListPackageArtifacts(t.Context(), "one", "zlib", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range arts {
		if a.Filename == "files/conanfile.py" && !slices.Equal(a.Licences, []string{"MIT"}) {
			t.Errorf("licences = %v", a.Licences)
		}
		if p, ok := CachedPath(a.Coordinates.Name, a.Coordinates.Version, a.Filename); !ok || e.do(http.MethodGet, "one", p, tokReader, nil).Code != 200 {
			t.Errorf("CachedPath(%s, %s) = %q, %v", a.Coordinates, a.Filename, p, ok)
		}
	}
	e.want(405, "read-only", http.MethodPut, "one", dir+"/files/conanfile.py", tokWriter, nil)
	for _, p := range []string{"", "v2/conans/zlib", rec + "/revisions/xyz/files", dir + "/files/evil.sh", dir + "/files/conan_package.tgz",
		dir + "/files/metadata/../conanfile.py", "v2/conans/zl%20ib/1/_/_/latest", "v1/conans/zlib/1.3.1/_/_"} {
		e.want(404, "", http.MethodGet, "one", p, tokReader, nil)
	}
	e.want(404, "", http.MethodGet, "one", "v2/conans/none/1.0/_/_/latest", tokReader, nil)
	e.want(404, "", http.MethodGet, "one", dir+"/packages/"+pkgB+"/latest", tokReader, nil)
}

// TestProxyRevisionGone: a lock file still gets what was cached of a
// revision the upstream has removed.
func TestProxyRevisionGone(t *testing.T) {
	e := newEnv(t)
	f := e.recipe("one")
	dir := e.up.Add("zlib/1.3.1", f, "")
	e.want(200, "", http.MethodGet, "one", dir+"/files/conanfile.py", tokReader, nil)
	e.up.Remove(dir)
	e.want(200, "", http.MethodGet, "one", dir+"/files/conanfile.py", tokReader, nil)
	e.want(404, "", http.MethodGet, "aged", dir+"/files/conanfile.py", tokReader, nil)
}

func TestProxyPolicy(t *testing.T) {
	e := newEnv(t)
	old, young := e.recipe("old"), e.recipe("young")
	dir := e.up.Add("fmt/10.0", old, "")
	fresh := e.up.Add("fmt/10.0", young, anHourAgo())
	oldBin, newBin := e.binary("old"), e.binary("new")
	e.up.AddBinary(dir, pkgA, oldBin, "")
	e.up.AddBinary(dir, pkgA, newBin, anHourAgo())
	onlyNew := e.up.AddBinary(dir, pkgB, newBin, anHourAgo())
	e.up.Add("fmt/11.0", e.recipe("11"), anHourAgo())
	e.up.Add("fmt/0.9", e.recipe("0.9"), "")
	rec := "v2/conans/fmt/10.0/_/_"

	// The newest is too young: the one before is the latest.
	if got := e.latest("one", rec); got != young.Revision {
		t.Errorf("latest = %s, want the young one", got)
	}
	if got := e.latest("aged", rec); got != old.Revision {
		t.Errorf("aged: latest = %s, want the old one", got)
	}
	if got := e.revs("aged", rec); got != old.Revision {
		t.Errorf("aged: revisions = %s", got)
	}
	co := "conan:fmt@10.0#" + young.Revision
	if n := e.audited("decision", co, "age"); n != 1 {
		t.Errorf("%d refusals audited for two lists, want 1: %v", n, e.audit.Lines(t))
	}
	e.want(403, "rule age", http.MethodGet, "aged", fresh+"/files", tokReader, nil)
	e.want(403, "rule age", http.MethodGet, "aged", fresh+"/files/conanfile.py", tokReader, nil)
	e.want(403, "rule age", http.MethodGet, "aged", "v2/conans/fmt/11.0/_/_/latest", tokReader, nil)
	e.want(403, "too old", http.MethodGet, "one", "v2/conans/fmt/0.9/_/_/revisions", tokReader, nil)

	// A young binary of an old recipe is not there, so that it is built.
	if got := e.latest("aged", dir+"/packages/"+pkgA); got != oldBin.Revision {
		t.Errorf("aged: latest binary = %s, want the old one", got)
	}
	e.want(404, "", http.MethodGet, "aged", dir+"/packages/"+pkgB+"/latest", tokReader, nil)
	e.want(403, "the binary "+pkgB, http.MethodGet, "aged", onlyNew+"/files/conan_package.tgz", tokReader, nil)

	// A range finds no version of which nothing is allowed.
	for repo, want := range map[string]string{"one": "fmt/10.0 fmt/11.0", "aged": "fmt/0.9 fmt/10.0", "mit": "fmt/0.9 fmt/10.0 fmt/11.0"} {
		if got := e.search(repo, "fmt/*"); got != want {
			t.Errorf("%s: search = %q, want %q", repo, got, want)
		}
	}
	if got := e.search("one", "f*"); got != "fmt/10.0 fmt/11.0" {
		t.Errorf("a wide search = %q", got)
	}
}

// TestProxyUndated: min-age counts from the first sight of a revision that
// has no time.
func TestProxyUndated(t *testing.T) {
	e := newEnv(t)
	dir := e.up.Add("fmt/10.0", e.recipe("old"), "")
	e.up.SetTime(dir, "soon")
	e.want(403, "rule age", http.MethodGet, "aged", "v2/conans/fmt/10.0/_/_/latest", tokReader, nil)
	e.want(200, "", http.MethodGet, "one", "v2/conans/fmt/10.0/_/_/latest", tokReader, nil)
}

func TestProxyLicence(t *testing.T) {
	e := newEnv(t)
	for ref, licence := range map[string]string{"good/1.0": "MIT", "bad/1.0": "GPL-3.0-only"} {
		e.up.Add(ref, fakeupstream.ConanRecipe(t, py(licence, ref), nil, nil), "")
	}
	for name, want := range map[string]int{"good": 200, "bad": 403} {
		rec := "v2/conans/" + name + "/1.0/_/_"
		rev := e.latest("mit", rec)
		e.want(want, "", http.MethodGet, "mit", rec+"/revisions/"+rev+"/files", tokReader, nil)
		e.want(want, "", http.MethodGet, "mit", rec+"/revisions/"+rev+"/files/conanfile.py", tokReader, nil)
	}
}

func TestProxyIntegrity(t *testing.T) {
	good := map[string]string{"include/a.h": "a", "lib/liba.a": "b"}
	for name, change := range map[string]func(e *env, dir, bin string){
		"recipe": func(e *env, dir, _ string) { e.up.Set(dir+"/files/conanfile.py", []byte("import os")) },
		"recipe manifest": func(e *env, dir, _ string) {
			e.up.Set(dir+"/files/conanmanifest.txt", []byte("1\nconanfile.py: 0123456789abcdef0123456789abcdef\n"))
		},
		"no manifest": func(e *env, dir, _ string) { e.up.Set(dir+"/files/conanmanifest.txt", nil) },
		"info":        func(e *env, _, bin string) { e.up.Set(bin+"/files/conaninfo.txt", []byte("[settings]")) },
		"changed file": func(e *env, _, bin string) {
			e.up.Set(bin+"/files/conan_package.tgz", fakeupstream.ConanArchive(e.t, map[string]string{"include/a.h": "evil", "lib/liba.a": "b"}))
		},
		"added file": func(e *env, _, bin string) {
			e.up.Set(bin+"/files/conan_package.tgz", fakeupstream.ConanArchive(e.t, map[string]string{"include/a.h": "a", "lib/liba.a": "b", "bin/evil": "x"}))
		},
		"missing file": func(e *env, _, bin string) {
			e.up.Set(bin+"/files/conan_package.tgz", fakeupstream.ConanArchive(e.t, map[string]string{"include/a.h": "a"}))
		},
		"no archive": func(e *env, _, bin string) { e.up.Set(bin+"/files/conan_package.tgz", []byte("<html>")) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			f := e.recipe("x")
			dir := e.up.Add("zlib/1.3.1", f, "")
			bin := e.up.AddBinary(dir, pkgA, fakeupstream.ConanBinary(t, "[settings]\n", good), "")
			change(e, dir, bin)
			bad := 0
			for _, p := range []string{dir + "/files/conanfile.py", bin + "/files/conaninfo.txt", bin + "/files/conan_package.tgz"} {
				rec := e.do(http.MethodGet, "one", p, tokReader, nil)
				if rec.Code == 200 {
					continue
				}
				bad++
				if rec.Code != 502 || !strings.Contains(rec.Body.String(), "cannot be verified") {
					t.Errorf("%s = %d %s", p, rec.Code, rec.Body)
				}
			}
			if bad != 1 || e.audited("decision", "conan:zlib@1.3.1#"+f.Revision, "conan:manifest") != 1 {
				t.Errorf("%d files refused, want 1 that is audited", bad)
			}
		})
	}
	// A revision that is a commit says nothing of the files; the manifest
	// does.
	e := newEnv(t)
	f := e.recipe("scm")
	f.Revision = strings.Repeat("ab", 20)
	dir := e.up.Add("zlib/1.3.1", f, "")
	e.want(200, "", http.MethodGet, "one", dir+"/files/conanfile.py", tokReader, nil)
	e.up.Set(dir+"/files/conan_sources.tgz", fakeupstream.ConanArchive(t, map[string]string{"src/a.c": "evil"}))
	e.want(502, "", http.MethodGet, "one", dir+"/files/conan_sources.tgz", tokReader, nil)
}

func TestProxySearch(t *testing.T) {
	e := newEnv(t)
	for _, ref := range []string{"zlib/1.10", "zlib/1.9", "zlib/2.0@acme/stable", "zlib-ng/2.0", "evil/1.0", "evil/1.0@acme/stable"} {
		e.up2.Release(t, ref, "")
	}
	for pattern, want := range map[string]string{
		"zlib/*": "zlib/1.9 zlib/1.10 zlib/2.0@acme/stable", "ZLIB": "zlib/1.9 zlib/1.10 zlib/2.0@acme/stable", "zlib/1.9": "zlib/1.9", "zlib/*@acme/*": "zlib/2.0@acme/stable",
		"zlib*": "zlib/1.9 zlib/1.10 zlib/2.0@acme/stable zlib-ng/2.0", "": "zlib/1.9 zlib/1.10 zlib/2.0@acme/stable zlib-ng/2.0", "evil/*": "", "none/*": "", "*/2.0": "zlib/2.0@acme/stable zlib-ng/2.0",
	} {
		if got := e.search("two", pattern); got != want {
			t.Errorf("search %q = %q, want %q", pattern, got, want)
		}
	}
	for _, p := range e.up2.Requests() {
		if strings.Contains(p, "evil") {
			t.Errorf("the upstream was asked %s", p)
		}
	}
	if _, err := e.store.GetDocument(t.Context(), "two", searchPath+"/none"); err == nil {
		t.Error("the empty answer about a name anybody may choose is kept")
	}
	e.want(403, "", http.MethodGet, "two", "v2/conans/evil/1.0/_/_/latest", tokReader, nil)
	e.want(400, "too long", http.MethodGet, "two", "v2/conans/search?q="+strings.Repeat("a", 500), tokReader, nil)
}

func TestProxyMalformed(t *testing.T) {
	e := newEnv(t)
	e.up.Set("v2/conans/a/1/_/_/revisions", []byte("<html></html>"))
	e.want(502, "Conan 2 remote", http.MethodGet, "one", "v2/conans/a/1/_/_/latest", tokReader, nil)
	e.up.Set("v2/conans/bb/1/_/_/revisions", []byte(`{"revisions":[{"revision":"../../x","time":""},{"revision":"0123456789abcdef0123456789abcdef","time":"2020-01-02T03:04:05.123+0000"}]}`))
	if got := e.revs("one", "v2/conans/bb/1/_/_"); got != "0123456789abcdef0123456789abcdef" {
		t.Errorf("revisions = %q", got)
	}
}
