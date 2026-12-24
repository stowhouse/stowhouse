package composer

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // What Composer repositories state.
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestProxy: the metadata has the versions policy allows, with nothing that
// leads past the proxy, and their zips come through it.
func TestProxy(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "v2.0.0", map[string]any{"replace": map[string]any{"acme/old": "self.version"}, "transport-options": map[string]any{"ssl": map[string]any{"verify_peer": false}}})
	one := e.up.Add(t, "acme/web", "1.0.0", nil)
	e.up.Add(t, "acme/web", "0.9.0", nil)
	e.up.Add(t, "acme/web", "dev-main", nil)

	var rootDoc root
	e.get("one", rootPath, &rootDoc)
	if rootDoc.MetadataURL != base+"one/p2/%package%.json" || rootDoc.Advisories == nil || rootDoc.Advisories.APIURL != base+"one/"+advisoriesPath || rootDoc.Available != nil {
		t.Errorf("packages.json = %+v", rootDoc)
	}
	vs, warning := e.listed("one", "acme/web", false)
	if got := e.versions("one", "acme/web", false); got != "v2.0.0 1.0.0" || warning != "" {
		t.Errorf("versions %q, warning %q", got, warning)
	}
	for _, m := range vs {
		for _, k := range notServed {
			if m[k] != nil {
				t.Errorf("%s is passed on: %s", k, m[k])
			}
		}
	}
	if vs[0].str("version_normalized") != "2.0.0.0" || string(vs[0]["replace"]) != `{"acme/old":"self.version"}` || vs[1]["replace"] != nil {
		t.Errorf("members %s", vs)
	}
	p, d := e.dist("one", "acme/web", "1.0.0")
	commit := fakeupstream.ComposerCommit("acme/web", "1.0.0")
	if p != "dists/acme/web/1.0.0/"+commit+".zip" || d.Reference != commit || d.SHASum != "" {
		t.Errorf("dist %+v", d)
	}
	for range 2 {
		if !bytes.Equal(e.install("one", "acme/web", "1.0.0"), one) {
			t.Error("another zip")
		}
	}
	zipPath := "/zips/acme/web/" + commit + ".zip"
	if n := count(e.up.Requests(), zipPath); n != 1 {
		t.Errorf("the zip was fetched %d times", n)
	}
	// The path without the commit is of what is listed now.
	if got := e.want(200, "", "GET", "one", "dists/acme/web/1.0.0.zip", tokReader, nil); !bytes.Equal(got.Body.Bytes(), one) || got.Header().Get("Content-Type") != ZipContentType {
		t.Error("another zip at the short path")
	}
	// Refused versions: neither listed nor served, nor fetched.
	old := fakeupstream.ComposerCommit("acme/web", "0.9.0")
	e.want(403, "too old", "GET", "one", "dists/acme/web/0.9.0/"+old+".zip", tokReader, nil)
	if slices.Contains(e.up.Requests(), "/zips/acme/web/"+old+".zip") || e.audited(meta.ActionDecision, "composer:acme/web@0.9.0", "no-old") == 0 {
		t.Error("a refused version was fetched, or not audited")
	}
	if e.audited(meta.ActionServe, "composer:acme/web@1.0.0", "") != 3 {
		t.Error("downloads are not audited")
	}
	// A branch has no place in the order that the rule's versions need.
	if vs, warning := e.listed("one", "acme/web", true); len(vs) != 0 || !strings.Contains(warning, "cannot be compared") {
		t.Errorf("branches %s, warning %q", vs, warning)
	}
}

func count(list []string, s string) (n int) {
	for _, x := range list {
		if x == s {
			n++
		}
	}
	return n
}

// TestProxyRequests: what a proxy answers to other requests.
func TestProxyRequests(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "1.0.0", nil)
	e.up2.Add(t, "evil/web", "1.0.0", nil)
	for _, c := range []struct {
		status      int
		sub         string
		method      string
		repo, p     string
		token, body string
	}{
		{200, "acme/web", "GET", "one", "p2/Acme/Web.json", tokReader, ""},
		{404, "", "GET", "one", "p2/acme/none.json", tokReader, ""},
		{404, "not found", "GET", "one", "p2/../acme.json", tokReader, ""},
		{404, "not found", "GET", "one", "p/acme/web.json", tokReader, ""},
		{404, "no version 9.0.0", "GET", "one", "dists/acme/web/9.0.0.zip", tokReader, ""},
		{404, "update the lock file", "GET", "one", "dists/acme/web/dev-main/" + strings.Repeat("a", 40) + ".zip", tokReader, ""},
		{403, "upstream patterns", "GET", "two", "p2/evil/web.json", tokReader, ""},
		{403, "upstream patterns", "GET", "two", "dists/evil/web/1.0.0.zip", tokReader, ""},
		{405, "read-only", "PUT", "one", "dists/acme/web/1.0.0.zip", tokWriter, "x"},
		{401, "", "GET", "one", "p2/acme/web.json", "", ""},
	} {
		e.want(c.status, c.sub, c.method, c.repo, c.p, c.token, []byte(c.body))
	}
	if slices.Contains(e.up2.Requests(), "/p2/evil/web.json") {
		t.Error("a name the patterns exclude was asked for")
	}
	// A client that has the document is told so.
	rec := e.do("GET", "one", "p2/acme/web.json", tokReader, nil)
	if rec.Header().Get("ETag") == "" || rec.Header().Get("Last-Modified") != "" {
		t.Errorf("headers %v: Composer would keep its copy by Last-Modified whatever policy says", rec.Header())
	}
}

// TestProxyRefusesAll: a package of which nothing is left is an empty list,
// so that a client looks for it nowhere else, with the reason.
func TestProxyRefusesAll(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/old", "0.1.0", nil)
	e.up.Add(t, "acme/git", "1.0.0", map[string]any{"dist": nil})
	for name, why := range map[string]string{"acme/old": "too old", "acme/git": "no zip"} {
		if vs, warning := e.listed("one", name, false); len(vs) != 0 || !strings.Contains(warning, why) {
			t.Errorf("%s: %v %q, want none and %q", name, vs, warning, why)
		}
	}
}

// TestProxyUnusable: a version that cannot be served as it is described is
// left out, whatever is wrong with it.
func TestProxyUnusable(t *testing.T) {
	e := newEnv(t)
	for v, with := range map[string]map[string]any{
		"1.0.0":  nil,
		"1.1.0":  {"dist": map[string]any{"type": "tar"}},
		"1.2.0":  {"name": "acme/other"},
		"1.3.0":  {"version_normalized": "9.0.0.0"},
		"1.4.0":  {"dist": map[string]any{"shasum": "zz"}},
		"nonsen": nil,
	} {
		e.up.Add(t, "acme/web", v, with)
	}
	e.up.Add(t, "acme/web", "1.5.0", map[string]any{"type": "metapackage", "dist": nil, "require": map[string]any{"acme/db": "1.0"}})
	vs, _ := e.listed("one", "acme/web", false)
	if got := e.versions("one", "acme/web", false); got != "1.0.0 1.5.0" {
		t.Fatalf("versions %q", got)
	}
	if vs[1]["dist"] != nil {
		t.Errorf("a metapackage has a dist: %s", vs[1])
	}
}

// TestProxyIntegrity: a zip that is not the one described is not served.
func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t)
	good := e.up.Add(t, "acme/sum", "1.0.0", nil)
	sum := sha1.Sum(good) //nolint:gosec // As above.
	e.up.Add(t, "acme/sum", "1.0.0", map[string]any{"dist": map[string]any{"shasum": hex.EncodeToString(sum[:])}})
	if p, d := e.dist("one", "acme/sum", "1.0.0"); !strings.HasSuffix(p, "-"+d.SHASum+".zip") || d.SHASum == "" {
		t.Errorf("dist %q %+v", p, d)
	}
	e.install("one", "acme/sum", "1.0.0")

	e.up.Add(t, "acme/sum", "2.0.0", map[string]any{"dist": map[string]any{"shasum": strings.Repeat("0", 40)}})
	e.up.Add(t, "acme/web", "1.0.0", nil)
	e.up.SetZip("acme/web", fakeupstream.ComposerCommit("acme/web", "1.0.0"), fakeupstream.ComposerZip(t, strings.Repeat("b", 40), map[string]any{"name": "acme/web"}))
	e.up.Add(t, "acme/html", "1.0.0", nil)
	e.up.SetZip("acme/html", fakeupstream.ComposerCommit("acme/html", "1.0.0"), []byte("<html>sign in</html>"))
	for name, v := range map[string]string{"acme/sum": "2.0.0", "acme/web": "1.0.0", "acme/html": "1.0.0"} {
		p, _ := e.dist("one", name, v)
		e.want(502, "cannot be verified", "GET", "one", p, tokReader, nil)
		if e.audited(meta.ActionDecision, "composer:"+name+"@"+v, config.RuleComposerDigest) != 1 {
			t.Errorf("%s: not audited", name)
		}
	}
	// A zip that says nothing of its commit is taken.
	e.up.Add(t, "acme/plain", "1.0.0", nil)
	e.up.SetZip("acme/plain", fakeupstream.ComposerCommit("acme/plain", "1.0.0"), fakeupstream.ComposerZip(t, "", map[string]any{"name": "acme/plain"}))
	e.install("one", "acme/plain", "1.0.0")
}

// TestProxyMovedRelease: a release stays the commit it was first served
// from; a branch moves.
func TestProxyMovedRelease(t *testing.T) {
	e := newEnv(t)
	first := e.up.Add(t, "acme/web", "1.0.0", nil)
	before, _ := e.dist("one", "acme/web", "1.0.0")
	e.install("one", "acme/web", "1.0.0")
	moved := map[string]any{"dist": map[string]any{"reference": strings.Repeat("c", 40)}}
	e.up.Add(t, "acme/web", "1.0.0", moved)
	after, _ := e.dist("one", "acme/web", "1.0.0")
	if before == after {
		t.Fatal("the zip of another commit has the same path")
	}
	e.want(502, "commit "+strings.Repeat("c", 40)+" now", "GET", "one", after, tokReader, nil)
	if e.audited(meta.ActionDecision, "composer:acme/web@1.0.0", config.RuleComposerReference) != 1 {
		t.Error("not audited")
	}
	// Lock files that name the commit it was keep working.
	if got := e.want(200, "", "GET", "one", before, tokReader, nil); !bytes.Equal(got.Body.Bytes(), first) {
		t.Error("another zip at the first path")
	}

	b1 := e.up2.Add(t, "acme/web", "dev-main", nil)
	p1, _ := e.dist("two", "acme/web", "dev-main")
	e.install("two", "acme/web", "dev-main")
	b2 := e.up2.Add(t, "acme/web", "dev-main", moved)
	if !bytes.Equal(e.install("two", "acme/web", "dev-main"), b2) || !bytes.Equal(e.want(200, "", "GET", "two", p1, tokReader, nil).Body.Bytes(), b1) {
		t.Error("a branch's commits are mixed up")
	}
	if e.audited(meta.ActionServe, "composer:acme/web@dev-main#"+strings.Repeat("c", 40), "") != 1 {
		t.Error("a branch is not audited with its commit")
	}
}

// TestProxyMovedReleaseSpelled: a tag that is deleted and pushed again in
// another spelling of its version is the same release, moved.
func TestProxyMovedReleaseSpelled(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "v1.0.0", nil)
	e.install("one", "acme/web", "v1.0.0")
	c := strings.Repeat("c", 40)
	e.up.Add(t, "acme/web", "1.0.0", map[string]any{"dist": map[string]any{"reference": c}})
	after, _ := e.dist("one", "acme/web", "1.0.0")
	e.want(502, "commit "+c+" now", "GET", "one", after, tokReader, nil)
	// Another release is not.
	e.up.Add(t, "acme/web", "1.0.1", nil)
	e.install("one", "acme/web", "1.0.1")
	// Nor is a branch of the same number, whose commits change.
	e.up2.Add(t, "acme/web", "1.0.x-dev", nil)
	e.install("two", "acme/web", "1.0.x-dev")
	e.up2.Add(t, "acme/web", "v1.0.x-dev", map[string]any{"dist": map[string]any{"reference": c}})
	e.install("two", "acme/web", "v1.0.x-dev")
}

// TestProxyBranchPath: a branch whose name has slashes is served.
func TestProxyBranchPath(t *testing.T) {
	e := newEnv(t)
	b := e.up2.Add(t, "acme/web", "dev-feature/one", nil)
	if !bytes.Equal(e.install("two", "acme/web", "dev-feature/one"), b) {
		t.Error("another zip")
	}
}

// TestProxyHosts: a zip on a host that is not allowed is refused with its
// name, and an upstream.url that is not where the metadata is too.
func TestProxyHosts(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "1.0.0", map[string]any{"dist": map[string]any{"url": "https://gitlab.example/x.zip"}})
	p, _ := e.dist("one", "acme/web", "1.0.0")
	e.want(502, "https://gitlab.example", "GET", "one", p, tokReader, nil)
	for want, edit := range map[string]func(map[string]any){
		"set upstream.url to https://repo.example": func(m map[string]any) { m["metadata-url"] = "https://repo.example/p2/%package%.json" },
		"Composer 1": func(m map[string]any) { delete(m, "metadata-url") },
		"describes acme/web in its packages.json": func(m map[string]any) {
			m["packages"] = map[string]any{"acme/web": map[string]any{}}
		},
	} {
		e.up.EditRoot(edit)
		e.want(502, want, "GET", "one", "p2/acme/web.json", tokReader, nil)
	}
}

// TestGitHubURL: the archive GitHub's API leads to is asked for itself.
func TestGitHubURL(t *testing.T) {
	e := newEnv(t)
	h := e.raw["one"].(*Handler)
	commit := strings.Repeat("a", 40)
	api := "https://api.github.com/repos/php-fig/log/zipball/" + commit
	if got, want := h.fetchURL(api), "https://codeload.github.com/php-fig/log/legacy.zip/"+commit; got != want {
		t.Errorf("fetchURL = %s, want %s", got, want)
	}
	for _, u := range []string{api + "/x", "https://api.github.com/repos/php-fig/log/tarball/" + commit, "https://example.com/a.zip"} {
		if got := h.fetchURL(u); got != u {
			t.Errorf("fetchURL(%s) = %s", u, got)
		}
	}
}

// TestProxyAge: min-age counts from when the repository says it had the
// version, and from when this server saw it if it does not say. The commit's
// own time does not make a version old.
func TestProxyAge(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/seen", "1.0.0", nil)
	e.up.Add(t, "acme/undated", "1.0.0", map[string]any{"time": nil, "published-time": nil})
	e.up.Add(t, "acme/author", "1.0.0", map[string]any{"published-time": nil})
	e.up.Add(t, "acme/new", "1.0.0", map[string]any{"published-time": "2099-01-01T00:00:00+00:00"})
	for name, want := range map[string]string{"acme/seen": "1.0.0", "acme/undated": "", "acme/author": "", "acme/new": ""} {
		if got := e.versions("aged", name, false); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// TestProxyStandIns: a package of the upstream cannot say that it is one of
// ours.
func TestProxyStandIns(t *testing.T) {
	e := newEnv(t)
	e.push("int", "corp/auth", "1.0.0", nil)
	links := map[string]any{"corp/auth": "*", "Corp/Auth": "1.0", "acme/x": "*"}
	e.up.Add(t, "acme/web", "1.0.0", map[string]any{"replace": links, "provide": map[string]any{"corp/auth": "*"}})
	vs, _ := e.listed("one", "acme/web", false)
	if got := string(vs[0]["replace"]); got != `{"acme/x":"*"}` {
		t.Errorf("replace %s", got)
	}
	if got := string(vs[0]["provide"]); got != `{}` {
		t.Errorf("provide %s", got)
	}
}

// TestProxyRoot: what the upstream says of its packages is passed on, less
// what the patterns exclude.
func TestProxyRoot(t *testing.T) {
	e := newEnv(t)
	e.up2.EditRoot(func(m map[string]any) {
		m["available-packages"] = []any{"evil/web", "Acme/Web", "acme/db"}
		delete(m["security-advisories"].(map[string]any), "api-url")
	})
	var d root
	e.get("two", rootPath, &d)
	if strings.Join(d.Available, " ") != "acme/db acme/web" || d.Advisories == nil || d.Advisories.APIURL != "" {
		t.Errorf("packages.json = %+v", d)
	}
	e.up2.EditRoot(func(m map[string]any) { delete(m["security-advisories"].(map[string]any), "api-url") })
	var all root
	if e.get("two", rootPath, &all); all.Advisories != nil {
		t.Error("Composer refuses advisories without a list of packages or a URL")
	}
	for _, c := range []struct{ in, want string }{{"acme/**", "acme/*"}, {"acme/* corp/x", "acme/* corp/x"}, {"**", ""}, {"a?/x", ""}} {
		if got := strings.Join(clientPatterns(strings.Fields(c.in)), " "); got != c.want {
			t.Errorf("clientPatterns(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestCachedPath: a cached file has a path in the repository, and the other
// way round.
func TestCachedPath(t *testing.T) {
	id := strings.Repeat("a", 40)
	for _, c := range []struct{ vers, file, want string }{
		{"1.0.0", id + ".zip", "dists/acme/web/1.0.0/" + id + ".zip"},
		{"dev-main#" + id, id + ".zip", "dists/acme/web/dev-main/" + id + ".zip"},
		{"dev-main#" + id, strings.Repeat("b", 40) + ".zip", ""},
		{"1.0.0", "x.zip", ""},
	} {
		got, ok := CachedPath("acme/web", c.vers, c.file)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("CachedPath(%s, %s) = %q %v, want %q", c.vers, c.file, got, ok, c.want)
		}
	}
	if p, ok := VersionPath("acme/web", "dev-a/b#"+id); !ok || p != "dists/acme/web/dev-a/b/"+id+".zip" {
		t.Errorf("VersionPath = %q %v", p, ok)
	}
	if _, ok := VersionPath("acme/web", "1.0.0/../../x"); ok {
		t.Error("a version leads out of the repository")
	}
}

// TestDescribe: search shows a package's newest release.
func TestDescribe(t *testing.T) {
	doc, _ := json.Marshal(map[string]any{"packages": map[string]any{"acme/web": []any{
		map[string]any{"version": "2.0.0-beta1", "description": "beta"}, map[string]any{"version": "1.10.0", "description": "new", "keywords": []any{"k"}},
		map[string]any{"version": "1.9.0", "description": "old"}}}})
	d, ok, err := Format{}.Describe("p2/acme/web.json", bodyOf(doc))
	if err != nil || !ok || d.Name != "acme/web" || d.Version != "1.10.0" || d.Description != "new" || len(d.Keywords) != 1 {
		t.Errorf("Describe = %+v %v %v", d, ok, err)
	}
	if names, _ := (Format{}).CachedPackage(config.Repository{}, "p2/acme/web~dev.json"); len(names) != 1 || names[0] != "acme/web" {
		t.Errorf("CachedPackage = %v", names)
	}
}
