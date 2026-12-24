package ui_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// putFiles stores a generic file at each path of repo.
func putFiles(t *testing.T, e *env, repo string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		put := meta.HostedPublish{Repo: repo, Name: p, Actor: "ci", Time: time.Now(), Files: []meta.HostedFile{hpFile(p, p)}}
		testutil.PinFiles(t, e.store, put.Files)
		if _, err := e.store.PutHosted(t.Context(), put); err != nil {
			t.Fatal(err)
		}
	}
}

// TestHostedFolders browses hosted repositories by folder: breadcrumbs,
// folders with how many files they hold, files with their version and
// download, paging, and the way to the list of all files and back.
func TestHostedFolders(t *testing.T) {
	e, _ := hpEnv(t)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	r := e.get(t, "/ui/hosted/files/files", viewer)
	expect(t, "root", r, http.StatusOK, `<a href="/ui/hosted/files/files" aria-current="page">Files</a>`, `<nav class="folder-path" aria-label="Folder">`,
		`<span aria-current="page">files</span>`, `<a class="filename" href="/ui/hosted/files/files?dir=dist%2F">dist/</a>`, "3 files</td>",
		`<a href="/ui/hosted/files/files?prefix=">List every file of the repository</a>`)
	hpAbsent(t, "root", r, "a.txt", "Next page")
	r = e.get(t, "/ui/hosted/files/files?dir=dist%2F", viewer)
	expect(t, "folder", r, http.StatusOK, "<title>dist/ in files", `<a href="/ui/hosted/files/files">files</a>`, `<span aria-current="page">dist</span>`,
		`<th scope="row" class="pkg"><span class="filename">a.txt</span></th>`, `<a href="/repository/files/dist/a.txt">Download<span class="visually-hidden"> a.txt</span></a>`,
		`<a href="/ui/hosted/files/packages/dist%2Fa.txt">Details<span class="visually-hidden"> of a.txt</span></a>`, `title="`+hpFile("", "1").Digest.String()+`"`,
		`href="/ui/hosted/files/files?dir=dist%2Fsub%2F">sub/</a>`, "1 file</td>", `<input id="prefix" name="prefix" value="dist/"`,
		`<a href="/ui/hosted/files/files?prefix=dist%2F">List every file below this folder</a>`, "asks for credentials that may read the repository")
	hpAbsent(t, "folder, viewer", r, "c.txt", "Delete file")
	expect(t, "folder, admin", e.get(t, "/ui/hosted/files/files?dir=dist", admin), http.StatusOK,
		`<a href="/ui/hosted/files/files/delete/dist/a.txt">Delete file<span class="visually-hidden"> a.txt</span></a>`)

	r = e.get(t, "/ui/hosted/files/files?dir=dist/&limit=1", viewer)
	expect(t, "first page", r, http.StatusOK, ">a.txt<", `href="/ui/hosted/files/files?after=dist%2Fa.txt&amp;dir=dist%2F&amp;limit=1" rel="next">Next page</a>`)
	hpAbsent(t, "first page", r, ">b.txt<", "First page")
	r = e.get(t, "/ui/hosted/files/files?after=dist%2Fb.txt&dir=dist%2F&limit=1", viewer)
	expect(t, "last page", r, http.StatusOK, ">sub/</a>", `<a href="/ui/hosted/files/files?dir=dist%2F&amp;limit=1">First page</a>`)
	hpAbsent(t, "last page", r, ">b.txt<", "Next page")
	expect(t, "past the end", e.get(t, "/ui/hosted/files/files?dir=dist/&after=dist/sub/", viewer), http.StatusOK, "No more files.")

	expect(t, "a list leads back", e.get(t, "/ui/hosted/files/files?prefix=dist/su", viewer), http.StatusOK,
		"dist/sub/c.txt", `<a href="/ui/hosted/files/files?dir=dist%2F">Browse folders</a>`)
	expect(t, "no such folder", e.get(t, "/ui/hosted/files/files?dir=nope", viewer), http.StatusNotFound, "There is no folder nope in files.")
	expect(t, "a file is no folder", e.get(t, "/ui/hosted/files/files?dir=dist/a.txt", viewer), http.StatusNotFound, "There is no folder dist/a.txt")
	expect(t, "an endless folder", e.get(t, "/ui/hosted/files/files?after=x&dir="+strings.Repeat("/", 5000), viewer), http.StatusBadRequest, "at most 4096 bytes")
	expect(t, "empty", e.get(t, "/ui/hosted/py/files", viewer), http.StatusOK, "No files stored yet.")
	expect(t, "proxy", e.get(t, "/ui/hosted/npm/files?dir=", viewer), http.StatusNotFound, "is a proxy repository")

	// A file of a version leads to the version.
	expect(t, "npm", e.get(t, "/ui/hosted/npm-int/files?dir=@acme/widget/-", viewer), http.StatusOK,
		`<a href="/ui/hosted/npm-int/packages/@acme%2Fwidget#v-1.1.0">@acme/widget 1.1.0</a>`, `<a href="/repository/npm-int/@acme/widget/-/widget-1.1.0.tgz">Download`)
	expect(t, "npm package", e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", viewer), http.StatusOK, `<section class="panel" id="v-1.1.0"`)
}

// TestHostedFolderFormats checks where a file is downloaded in formats whose
// clients ask for another path than it is stored at, and that an oci
// repository says it has no files.
func TestHostedFolderFormats(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	createHosted(t, e, "crates", config.FormatCargo, nil)
	createHosted(t, e, "mods", config.FormatGo, nil)
	createHosted(t, e, "images", config.FormatOCI, nil)
	for _, p := range []meta.HostedPublish{
		{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "1.0+local"}, Files: []meta.HostedFile{hpFile("demo/1.0/demo-1.0.tar.gz", "s")}},
		{Repo: "crates", Name: "demo", Version: &meta.HostedVersion{Version: "1.0.0"}, Files: []meta.HostedFile{hpFile("de/mo/demo/demo-1.0.0.crate", "c")}},
		{Repo: "mods", Name: "example.com/Mod", Version: &meta.HostedVersion{Version: "v1.0.0"}, Files: []meta.HostedFile{hpFile("example.com/!mod/@v/v1.0.0.zip", "z")}},
	} {
		p.Actor, p.Time = "ci", time.Now()
		testutil.PinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string][]string{
		"py/files?dir=demo/1.0/":             {`href="/repository/py/files/demo/1.0/demo-1.0.tar.gz">Download`, `href="/ui/hosted/py/packages/demo#v-1.0&#43;local">demo 1.0&#43;local</a>`},
		"crates/files?dir=de/mo/demo/":       {`href="/repository/crates/api/v1/crates/demo/1.0.0/download">Download`},
		"mods/files?dir=example.com/!mod/@v": {`href="/repository/mods/example.com/!mod/@v/v1.0.0.zip">Download`},
		"images/files":                       {"no files at paths", `<a href="/ui/hosted/images/claims">Claims</a>`},
		"images/files?prefix=x":              {"no files at paths"},
	} {
		r := e.get(t, "/ui/hosted/"+path, viewer)
		expect(t, path, r, http.StatusOK, want...)
		if strings.HasPrefix(path, "images") {
			hpAbsent(t, path, r, "Path starts with", "No files stored yet")
		}
	}
}

// TestHostedFolderOddNames follows the links of folders whose names a URL
// or a page could take for something else.
func TestHostedFolderOddNames(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	createHosted(t, e, "odd", config.FormatGeneric, nil)
	deep := strings.Repeat("d/", 20)
	putFiles(t, e, "odd", "a//f1", "/f2", "../f3", "x/%2F/f4", "x/%2e%2e/f5", "x/a&dir=b#c?/f6", `x/"><script>/f7`, "x/ü+1/f8", "x/javascript:1/f9", deep+"f10")
	for dir, want := range map[string]struct{ parent, name, link, file string }{
		"a//":             {"a/", "(no name)", "a%2F%2F", "f1"},
		"/":               {"", "(no name)", "%2F", "f2"},
		"../":             {"", "..", "..%2F", "f3"},
		"x/%2F/":          {"x/", "%2F", "x%2F%252F%2F", "f4"},
		"x/%2e%2e/":       {"x/", "%2e%2e", "x%2F%252e%252e%2F", "f5"},
		"x/a&dir=b#c?/":   {"x/", "a&amp;dir=b#c?", "x%2Fa%26dir%3Db%23c%3F%2F", "f6"},
		`x/"><script>/`:   {"x/", "&#34;&gt;&lt;script&gt;", "x%2F%22%3E%3Cscript%3E%2F", "f7"},
		"x/ü+1/":          {"x/", "ü&#43;1", "x%2F%C3%BC%2B1%2F", "f8"},
		"x/javascript:1/": {"x/", "javascript:1", "x%2Fjavascript%3A1%2F", "f9"},
	} {
		r := e.get(t, "/ui/hosted/odd/files?"+url.Values{"dir": {want.parent}}.Encode(), viewer)
		link := "/ui/hosted/odd/files?dir=" + want.link
		expect(t, dir+" in its parent", r, http.StatusOK, `href="`+link+`">`, want.name)
		r = e.get(t, link, viewer)
		expect(t, dir, r, http.StatusOK, `<span class="filename">`+want.file+`</span>`, want.name)
		hpAbsent(t, dir, r, `"><script>`)
		// What a browser would rewrite has no link that leads elsewhere.
		if strings.Contains(dir, "//") || dir == "/" || dir == "../" {
			hpAbsent(t, dir, r, ">Download<span")
		} else {
			expect(t, dir, r, http.StatusOK, ">Download<span")
		}
	}
	expect(t, "encoded download", e.get(t, "/ui/hosted/odd/files?dir=x%2F%252F%2F", viewer), http.StatusOK, `href="/repository/odd/x/%252F/f4"`)

	r := e.get(t, "/ui/hosted/odd/files?"+url.Values{"dir": {deep}}.Encode(), viewer)
	expect(t, "deep", r, http.StatusOK, `<span title="8 more folders">…</span>`, ">f10<")
	if n := strings.Count(r.body, `<li><a href="/ui/hosted/odd/files?dir=d`); n != 11 {
		t.Errorf("%d folders above a deep one are links, want 11", n)
	}
}

// TestHostedFolderCounts shows that a folder has more files than are
// counted.
func TestHostedFolderCounts(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	createHosted(t, e, "full", config.FormatGeneric, nil)
	put := meta.HostedPublish{Repo: "full", Name: "all", Actor: "ci", Time: time.Now()}
	for i := range meta.MaxFolderCount + 1 {
		put.Files = append(put.Files, hpFile(fmt.Sprintf("many/%d", i), "x"))
	}
	testutil.PinFiles(t, e.store, put.Files)
	if _, err := e.store.PutHosted(t.Context(), put); err != nil {
		t.Fatal(err)
	}
	expect(t, "count", e.get(t, "/ui/hosted/full/files", viewer), http.StatusOK, `<td class="num">over 1000 files</td>`)
}
