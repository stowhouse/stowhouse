package pypi

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
)

func TestFileVersion(t *testing.T) {
	for _, tc := range []struct {
		project, file, want string
		ok                  bool
	}{
		{"six", "six-1.17.0-py2.py3-none-any.whl", "1.17.0", true},
		{"typing-extensions", "typing_extensions-4.12.2-py3-none-any.whl", "4.12.2", true},
		{"numpy", "numpy-2.1.0-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", "2.1.0", true},
		{"six", "six-1.17.0.tar.gz", "1.17.0", true},
		{"six", "SIX-1.17.0.TAR.GZ", "1.17.0", true},
		{"zope-interface", "zope.interface-6.0.tar.gz", "6.0", true},
		{"python-dateutil", "python-dateutil-2.8.2.tar.gz", "2.8.2", true},
		{"foo", "foo-1.0-1.zip", "1.0-1", true},
		{"pyyaml", "PyYAML-3.10.win32-py2.7.exe", "", false},
		{"setuptools", "setuptools-0.6c11-py2.7.egg", "0.6c11", true},
		{"pywin32", "pywin32-306-cp312-cp312-win_amd64.whl", "306", true},
		{"six", "six-1.17.0-py3-none.whl", "", false},          // too few wheel tags
		{"six", "other-1.0.tar.gz", "", false},                 // another project
		{"six", "six.tar.gz", "", false},                       // no version
		{"six", "six-.tar.gz", "", false},                      // empty version
		{"six", "six-1.0.rpm", "", false},                      // unknown kind
		{"six", "six-1/0.tar.gz", "", false},                   // path separator
		{"six", "six-1 0.tar.gz", "", false},                   // whitespace
		{"six", "..", "", false},                               // traversal
		{"six", "six-1.0-py3-none-any.whl\x00.whl", "", false}, // control character
	} {
		got, ok := fileVersion(tc.project, tc.file)
		if got != tc.want || ok != tc.ok {
			t.Errorf("fileVersion(%q, %q) = %q, %v; want %q, %v", tc.project, tc.file, got, ok, tc.want, tc.ok)
		}
	}
}

func TestVersionKey(t *testing.T) {
	for in, want := range map[string]string{
		"1.0":        "1.0",
		"1.0-1":      "1.0.post1",
		"1.0RC1":     "1.0rc1",
		"v2.0":       "2.0",
		"0.6c11":     "0.6rc11",
		"not-pep440": "not-pep440",
	} {
		if got := versionKey(in); got != want {
			t.Errorf("versionKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNegotiate(t *testing.T) {
	for _, tc := range []struct {
		accept []string
		want   string
	}{
		{nil, mediaHTML},
		{[]string{"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01"}, mediaJSON},   // uv
		{[]string{"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"}, mediaJSON}, // pip
		{[]string{"text/html"}, mediaHTML},
		{[]string{"*/*"}, mediaHTML},
		{[]string{"application/*"}, mediaHTMLv1},
		{[]string{"application/vnd.pypi.simple.latest+json"}, mediaJSON},
		{[]string{"application/vnd.pypi.simple.latest+html"}, mediaHTMLv1},
		{[]string{"text/html, application/vnd.pypi.simple.v1+json"}, mediaJSON},
		{[]string{"text/html", "application/vnd.pypi.simple.v1+json;q=0.5"}, mediaHTML},
		{[]string{"APPLICATION/VND.PYPI.SIMPLE.V1+JSON"}, mediaJSON},
		{[]string{"*/*, application/vnd.pypi.simple.v1+json;q=0"}, mediaHTML},
		{[]string{"application/vnd.pypi.simple.v1+json;q=1.5, text/html;q=0.1"}, mediaHTML}, // invalid q drops the range
		{[]string{"application/vnd.pypi.simple.v1+json;q=0.001, text/html;q=0"}, mediaJSON},
		{[]string{"application/json"}, ""},
		{[]string{"text/html;q=0"}, ""},
		{[]string{""}, ""},
	} {
		got, ok := negotiate(tc.accept)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("negotiate(%q) = %q, %v; want %q", tc.accept, got, ok, tc.want)
		}
	}
}

func TestParsePath(t *testing.T) {
	for _, tc := range []struct {
		path string
		want route
		ok   bool
	}{
		{"/simple/", route{kind: routeRoot}, true},
		{"/simple/six/", route{kind: routeProject, project: "six"}, true},
		{"/simple/six", route{kind: routeRedirect, project: "six"}, true},
		{"/simple/Zope.Interface/", route{kind: routeRedirect, project: "zope-interface"}, true},
		{"/simple/a%2Fb/", route{}, false},
		{"/simple/-x/", route{}, false},
		{"/simple/x-/", route{}, false},
		{"/simple//", route{}, false},
		{"/files/six/1.17.0/six-1.17.0.tar.gz", route{kind: routeFile, project: "six", version: "1.17.0", file: "six-1.17.0.tar.gz"}, true},
		{"/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl.metadata",
			route{kind: routeFile, project: "six", version: "1.17.0", file: "six-1.17.0-py2.py3-none-any.whl", metadata: true}, true},
		{"/files/foo/1.0%2B1/foo-1.0%2B1.tar.gz", route{kind: routeFile, project: "foo", version: "1.0+1", file: "foo-1.0+1.tar.gz"}, true},
		{"/files/six/1.0/six-1.17.0.tar.gz", route{}, false},
		{"/files/six/1.17.0/six-1.17.0.tar.gz/x", route{}, false},
		{"/files/six/1.17.0/%2e%2e", route{}, false},
		{"/files/six/1.17.0/six-1.17.0.tar.gz%zz", route{}, false},
		{"/integrity/six/1.17.0/six-1.17.0.tar.gz/provenance",
			route{kind: routeIntegrity, project: "six", version: "1.17.0", file: "six-1.17.0.tar.gz"}, true},
		{"/integrity/foo/1.0%2B1/foo-1.0%2B1.tar.gz/provenance", route{kind: routeIntegrity, project: "foo", version: "1.0+1", file: "foo-1.0+1.tar.gz"}, true},
		{"/integrity/six/1.17.0/six-1.17.0-py2.py3-none-any.whl.metadata/provenance", route{}, false},
		{"/integrity/six/1.0/six-1.17.0.tar.gz/provenance", route{}, false},
		{"/integrity/Six/1.17.0/six-1.17.0.tar.gz/provenance", route{}, false},
		{"/integrity/six/1.17.0/six-1.17.0.tar.gz/other", route{}, false},
		{"/integrity/six/1.17.0/six-1.17.0.tar.gz", route{}, false},
		{"/integrity/six/1.17.0/%zz/provenance", route{}, false},
		{"", route{}, false},
		{"/", route{}, false},
	} {
		got, err := parsePath(tc.path)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("parsePath(%q) = %+v, %v; want %+v", tc.path, got, err, tc.want)
		}
	}
}

// FuzzFileVersion checks fileVersion never panics, and that whatever it
// accepts is safe in a URL path segment and in coordinates, round-trips
// through the file route, and has a coordinate-valid versionKey.
func FuzzFileVersion(f *testing.F) {
	for _, s := range []string{
		"six-1.17.0-py2.py3-none-any.whl", "zope.interface-6.0.tar.gz", "foo-1.0-1.zip",
		"setuptools-0.6c11-py2.7.egg", "a-b-c-1.0.tar.gz", "six-1!2.0+local.7.tar.bz2",
	} {
		f.Add("six", s)
	}
	f.Fuzz(func(t *testing.T, project, file string) {
		project = normalize(project)
		ver, ok := fileVersion(project, file)
		if !ok {
			return
		}
		if ver == "" || strings.ContainsAny(ver, "/\\ \t\n") || !safeFilename(file) {
			t.Fatalf("unsafe result %q for %q", ver, file)
		}
		if validProject(project) {
			rt, err := parsePath(filePath(project, ver, file))
			if err != nil || rt.file != file || rt.version != ver || rt.project != project {
				t.Fatalf("route round trip of %q: %+v, %v", file, rt, err)
			}
			c := coord.Coordinates{Ecosystem: "pypi", Name: project, Version: versionKey(ver)}
			if err := c.Validate(); err != nil {
				t.Fatalf("coordinates for %q: %v", file, err)
			}
		}
	})
}

// FuzzNegotiate checks negotiate never panics and only ever picks an offer.
func FuzzNegotiate(f *testing.F) {
	for _, s := range []string{
		"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01",
		"*/*;q=0.8", "text/*;q=1.000", "a;q=", ";;,,", "application/vnd.pypi.simple.latest+json;q=0.5;level=1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, accept string) {
		got, ok := negotiate([]string{accept})
		if ok != (got != "") || (ok && got != mediaJSON && got != mediaHTMLv1 && got != mediaHTML) {
			t.Fatalf("negotiate(%q) = %q, %v", accept, got, ok)
		}
	})
}
