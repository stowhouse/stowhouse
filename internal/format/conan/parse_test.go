package conan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	md5A = "0123456789abcdef0123456789abcdef"
	md5B = "fedcba9876543210fedcba9876543210"
)

func TestParsePath(t *testing.T) {
	rev := "v2/conans/zlib/1.3/_/_/revisions/" + md5A
	bin := rev + "/packages/" + pkgA + "/revisions/" + md5B
	for p, want := range map[string]kind{
		"v1/ping": kindPing, "v2/users/authenticate": kindAuthenticate, "v2/users/check_credentials": kindCredentials, "v2/conans/search": kindSearch,
		"v2/conans/zlib/1.3/_/_/latest": kindLatest, "v2/conans/zlib/1.3/acme/stable/revisions": kindRevisions, "v2/conans/zlib/1.3/_/_/search": kindSearchInfos,
		rev: kindRevision, rev + "/search": kindSearchInfos, rev + "/files": kindFiles, rev + "/files/conanfile.py": kindFile, rev + "/packages": kindPackages,
		rev + "/packages/" + pkgA: kindPackage, rev + "/packages/" + pkgA + "/latest": kindLatest, rev + "/packages/" + pkgA + "/revisions": kindRevisions,
		bin: kindRevision, bin + "/files": kindFiles, bin + "/files/conaninfo.txt": kindFile, bin + "/files/metadata/a/b": kindFile,
		"": kindNone, "v2/conans/zlib/1.3/_/_": kindNone, "v2/conans/zl ib/1.3/_/_/latest": kindNone, "v2/conans/../1.3/_/_/latest": kindNone,
		rev + "/files/conaninfo.txt": kindNone, bin + "/files/conanfile.py": kindNone, bin + "/files/metadata/": kindNone, bin + "/files/metadata/../a": kindNone,
		strings.ToUpper(rev): kindNone, rev[:len(rev)-1] + "/files": kindNone, rev + "/packages/xyz": kindNone,
	} {
		if got := parsePath(p); got.kind != want {
			t.Errorf("parsePath(%q) = %v, want %v", p, got.kind, want)
		}
	}
	for _, c := range [][3]string{{"zlib", "1.3#" + md5A, "zlib/1.3"}, {"acme/stable/zlib", "1.3", "zlib/1.3@acme/stable"}, {"acme/_/zlib", "1.3", "zlib/1.3@acme"}} {
		r, _, ok := recipeOf(c[0], c[1])
		if !ok || r.String() != c[2] || r.packageName() != c[0] {
			t.Errorf("recipeOf(%q, %q) = %v %v", c[0], c[1], r, ok)
		}
		if again, ok := parseRecipe(r.String()); !ok || again != r {
			t.Errorf("parseRecipe(%q) = %v %v", r, again, ok)
		}
	}
	for _, c := range [][2]string{{"_/_/zlib", "1"}, {"a/zlib", "1"}, {"zlib", "1#x"}, {"zlib", "1#"}, {"zlib", ""}, {"zlib", "1/2"}} {
		if r, _, ok := recipeOf(c[0], c[1]); ok {
			t.Errorf("recipeOf(%q) = %v", c, r)
		}
	}
	if !HostedFilePath("zlib", "1.3#"+md5A, rev+"/files/conanfile.py") || HostedFilePath("zlib", "1.3", rev+"/files/conanfile.py") ||
		HostedFilePath("zlib", "1.3#"+md5B, rev+"/files/conanfile.py") || HostedFilePath("zlib", "1.3#"+md5A, rev+"/files") {
		t.Error("HostedFilePath")
	}
}

func TestReadRecipe(t *testing.T) {
	for _, c := range []struct{ src, licences, description, topics string }{
		{"class A(ConanFile):\n    license = \"MIT\"\n    description = 'A ' \\\n      'thing'\n    topics = (\"a\", 'b',)\n", "MIT", "A thing", "a|b"},
		{"class A(ConanFile):\n    license = [\n  \"MIT\", # one\n  \"Zlib\"\n    ]\n", "MIT|Zlib", "", ""},
		{"class A(ConanFile):\n    description = \"\"\"Two\n  lines\"\"\"\n    license = (\"GPL-2.0-only\"\n      \" OR MIT\")\n", "GPL-2.0-only OR MIT", "Two lines", ""},
		// What only running it would tell.
		{"class A(ConanFile):\n    license = LICENCE\n", "", "", ""},
		{"class A(ConanFile):\n    license = \"MIT\" + x\n", "", "", ""},
		{"class A(ConanFile):\n    license = f\"{x}\"\n", "", "", ""},
		{"class A(ConanFile):\n    license = \"MIT\" if x else \"GPL\"\n", "", "", ""},
		{"class A(ConanFile):\n    license = \"MIT\"\n    license = \"GPL\"\n", "", "", ""},
		{"class A(ConanFile):\n    license = \"\\x4dIT\"\n", "", "", ""},
		// Not the class's.
		{"license = \"MIT\"\n", "", "", ""},
		{"class A(ConanFile):\n    def f(self):\n        license = \"MIT\"\n", "", "", ""},
		{"class A(ConanFile):\n    \"\"\"\n    license = \"GPL\"\n    \"\"\"\n    license = \"MIT\"\n", "MIT", "", ""},
		{"class A(ConanFile):\n    # license = \"GPL\"\n    license = u\"MIT\"\n", "MIT", "", ""},
		{"class A(ConanFile):\n    license = \"MIT", "", "", ""},
		{"", "", "", ""},
	} {
		got := readRecipe(c.src)
		if strings.Join(got.licences, "|") != c.licences || got.description != c.description || strings.Join(got.topics, "|") != c.topics {
			t.Errorf("readRecipe(%q) = %+v", c.src, got)
		}
	}
}

// FuzzReadRecipe: no input makes it fail or run on.
func FuzzReadRecipe(f *testing.F) {
	f.Add("class A(ConanFile):\n    license = (\"MIT\", 'x' \\\n 'y')\n    description = '''a\\n'''\n")
	f.Fuzz(func(_ *testing.T, src string) { readRecipe(src) })
}

func TestParseManifest(t *testing.T) {
	m, err := parseManifest([]byte("1700000000\na: b: " + md5A + "\nconanfile.py: " + md5B + "\n"))
	if err != nil || m["a: b"] != md5A || m["conanfile.py"] != md5B {
		t.Errorf("%v, %v", m, err)
	}
	for _, s := range []string{"", "x\n", "1\nconanfile.py\n", "1\nconanfile.py: 12\n", "1\na: " + md5A + "\na: " + md5A + "\n", "1\n\xff: " + md5A + "\n"} {
		if _, err := parseManifest([]byte(s)); !errors.Is(err, errContent) {
			t.Errorf("parseManifest(%q): %v", s, err)
		}
	}
}

// archive returns a .tgz with these entries.
func archive(t *testing.T, hdrs ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, h := range hdrs {
		body := ""
		if h.Typeflag == tar.TypeReg {
			body = "x"
			h.Size = 1
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(tw, body)
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestCheckArchive(t *testing.T) {
	sumOf := func(s string) string { h, _ := sum(strings.NewReader(s)); return h }
	reg := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644} }
	link := func(n, to string, typ byte) tar.Header { return tar.Header{Name: n, Linkname: to, Typeflag: typ} }
	m := manifest{"conaninfo.txt": md5A, "a": sumOf("x"), "lib/b": sumOf("x"), "lib/l": sumOf("b")}
	good := []tar.Header{{Name: "lib/", Typeflag: tar.TypeDir}, reg("a"), link("lib/b", "a", tar.TypeLink), link("lib/l", "b", tar.TypeSymlink)}
	for name, c := range map[string]struct {
		entries []tar.Header
		want    string
	}{
		"good":             {good, ""},
		"link to a folder": {append(slices.Clone(good), link("lib64", "lib", tar.TypeSymlink)), ""},
		"link out":         {append(slices.Clone(good), link("etc", "../../etc", tar.TypeSymlink)), "which conanmanifest.txt does not list"},
		"absolute link":    {append(slices.Clone(good), link("etc", "/etc", tar.TypeSymlink)), "does not list"},
		"below a link":     {append(slices.Clone(good), link("lib64", "lib", tar.TypeSymlink), reg("lib64/x")), "below a link"},
		"other link":       {[]tar.Header{reg("a"), reg("lib/b"), link("lib/l", "c", tar.TypeSymlink)}, "has MD5"},
		"hard link first":  {[]tar.Header{link("lib/b", "a", tar.TypeLink)}, "no file before it"},
		"twice":            {[]tar.Header{reg("a"), reg("a")}, "twice"},
		"outside":          {[]tar.Header{reg("../a")}, "entry"},
		"absolute":         {[]tar.Header{reg("/a")}, "entry"},
		"device":           {[]tar.Header{{Name: "a", Typeflag: tar.TypeChar}}, "neither"},
		"info inside":      {append(slices.Clone(good), reg("conaninfo.txt")), "does not list"},
		"lacking":          {good[:2], "lacks"},
	} {
		b := archive(t, c.entries...)
		err := m.checkFile("conan_package.tgz", section(bytes.NewReader(b), int64(len(b))), int64(len(b)))
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, errContent) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	broken := errors.New("disk")
	b := archive(t, good...)
	err := m.checkFile("conan_package.tgz", func() (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(bytes.NewReader(b[:20]), iotest.ErrReader(broken))), nil
	}, int64(len(b)))
	if !errors.Is(err, broken) || errors.Is(err, errContent) {
		t.Errorf("a store that cannot be read: %v", err)
	}
	if err := (manifest{}).checkArchive("x.tgz", binaryArchive, section(bytes.NewReader(b), int64(len(b))), 0); !errors.Is(err, errContent) {
		t.Errorf("an archive of files that are not listed: %v", err)
	}
}

func TestQuery(t *testing.T) {
	parse := func(q, more string) query {
		t.Helper()
		x, err := parseQuery(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x?q="+url.QueryEscape(q)+more, http.NoBody))
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	r := recipe{name: "zlib", version: "1.3.1", user: "acme", channel: "stable"}
	for q, want := range map[string]bool{
		"zlib": true, "zlib/*": true, "zlib/1.3.1": true, "ZLIB/1.*": true, "z?ib": true, "zlib/1.[23].1": true, "zlib/1.[!3].1": false, "zlib/1.3.1@acme/stable": true,
		"zlib/1.3.1@acme": true, "zlib/1.4": false, "lib": false, "*lib*": true, "": true, "zlib/1-3-1": false, "zlib/1.[3.1": false, "*@acme/*": true,
	} {
		if got := parse(q, "").matches(r); got != want {
			t.Errorf("%q matches: %v", q, got)
		}
	}
	if parse("ZLIB", "&ignorecase=False").matches(r) {
		t.Error("an exact search ignores case")
	}
	for q, want := range map[string]string{"zlib/*": "zlib", "ZLIB": "zlib", "z*": "", "": "", "zlib/1.0@a/b": "zlib"} {
		if got := parse(q, "").name; got != want {
			t.Errorf("%q names %q, want %q", q, got, want)
		}
	}
}

func TestWithoutPartial(t *testing.T) {
	rev := "v2/conans/zlib/1.3/_/_/revisions/" + md5A
	a, b := rev+"/packages/"+pkgA+"/revisions/"+md5B+"/files/", rev+"/packages/"+pkgB+"/revisions/"+md5B+"/files/"
	var files []meta.HostedFile
	for _, p := range []string{rev + "/files/conanfile.py", a + "conaninfo.txt", a + "conanmanifest.txt", b + "conaninfo.txt", b + "conanmanifest.txt", b + "conan_package.tzst"} {
		files = append(files, meta.HostedFile{Path: p})
	}
	got := WithoutPartial(files)
	if len(got) != 4 || len(files) != 6 || slices.ContainsFunc(got, func(f meta.HostedFile) bool { return strings.HasPrefix(f.Path, a) }) {
		t.Errorf("%v", got)
	}
}
