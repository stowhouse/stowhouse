package pypi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestProjectNameFromRequest checks the rendered page names the requested,
// normalised project, not upstream's spelling, and that a page for another
// project is refused on both the page and the file path.
func TestProjectNameFromRequest(t *testing.T) {
	page := func(name string) []byte {
		return []byte(`{"meta":{"api-version":"1.1"},"name":` + name + `,"files":[` +
			`{"filename":"some_pkg-1.0.tar.gz","url":"https://files.pythonhosted.org/p/some_pkg-1.0.tar.gz",` +
			`"hashes":{"sha256":"` + strings.Repeat("a", 64) + `"},"upload-time":"2020-01-01T00:00:00Z"}]}`)
	}

	t.Run("upstream spelling not echoed", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.idx.set("/simple/some-pkg/", page(`"Some_Pkg"`))
		resp, body := e.get(t, "/simple/some-pkg/", http.Header{"Accept": {mediaJSON}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("json: status %d %s", resp.StatusCode, body)
		}
		var doc struct{ Name string }
		if err := json.Unmarshal(body, &doc); err != nil || doc.Name != "some-pkg" {
			t.Errorf("json name = %q (%v), want some-pkg", doc.Name, err)
		}
		resp, body = e.get(t, "/simple/some-pkg/", http.Header{"Accept": {mediaHTML}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("html: status %d %s", resp.StatusCode, body)
		}
		if strings.Contains(string(body), "Some_Pkg") || !strings.Contains(string(body), "<title>Links for some-pkg</title>") ||
			!strings.Contains(string(body), "<h1>Links for some-pkg</h1>") {
			t.Errorf("html names upstream's spelling:\n%s", body)
		}
	})

	for _, tc := range []struct{ name, docName string }{
		{"other project", `"evil-pkg"`},
		{"missing name", `""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			e.idx.set("/simple/some-pkg/", page(tc.docName))
			if resp, body := e.get(t, "/simple/some-pkg/", http.Header{"Accept": {mediaJSON}}); resp.StatusCode != http.StatusBadGateway {
				t.Errorf("page status %d, want 502: %s", resp.StatusCode, body)
			}
			resp, body := e.get(t, "/files/some-pkg/1.0/some_pkg-1.0.tar.gz", nil)
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("file status %d, want 502: %s", resp.StatusCode, body)
			}
		})
	}
}

func TestCanonicalVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.0": "1", "1.0.0": "1", "1": "1", "0.0": "0", "1.10.0": "1.10", "2.0rc1": "2rc1", "1.0-1": "1.post1",
		"v1.0.0.dev0": "1.dev0", "1!2.0": "1!2", "1.0+Local.0": "1+local.0", "1.2.0.3": "1.2.0.3",
	} {
		if got, ok := canonicalVersion(in); !ok || got != want {
			t.Errorf("canonicalVersion(%q) = %q, %t; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "latest", "bar-1.0", "1.0 x"} {
		if got, ok := canonicalVersion(bad); ok {
			t.Errorf("canonicalVersion(%q) = %q, want not PEP 440", bad, got)
		}
	}
}

func TestUploadFileVersion(t *testing.T) {
	for _, tc := range []struct {
		project, file, canonical, want string
	}{
		{"acme", "acme-1.0.tar.gz", "1", "1.0"},
		{"acme", "ACME-1.0.0.ZIP", "1", "1.0.0"},
		{"foo-bar", "foo_bar-2.0.tar.gz", "2", "2.0"},
		{"foo-bar", "foo-bar-2.0.tar.gz", "2", "2.0"},
		{"foo", "foo-1.0-1.tar.gz", "1.post1", "1.0-1"},
		{"acme", "Acme-1.0.0-py3-none-any.whl", "1", "1.0.0"},
		{"acme", "acme-1.0-1-py3-none-any.whl", "1", "1.0"},
		// Not a distribution of the release.
		{"foo", "foo-bar-1.0.tar.gz", "1", ""},
		{"foo", "foo-1.1.tar.gz", "1", ""},
		{"foo", "other-1.0.tar.gz", "1", ""},
		{"foo", "foo-1.0.tar.bz2x", "1", ""},
		{"foo", "foo-1.0-py3.whl", "1", ""},
		{"foo", "foo-latest-py3-none-any.whl", "1", ""},
	} {
		got, ok := uploadFileVersion(tc.project, tc.file, tc.canonical)
		if ok != (tc.want != "") || got != tc.want {
			t.Errorf("uploadFileVersion(%q, %q, %q) = %q, %t; want %q", tc.project, tc.file, tc.canonical, got, ok, tc.want)
		}
	}
}

func TestSameDistribution(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"acme-1.0.tar.gz", "ACME-1.0.tar.gz", true},
		{"acme-1.0.tar.gz", "acme-1.0.0.zip", true},
		{"acme-1.0-py3-none-any.whl", "Acme-1.0.0-PY3-none-any.whl", true},
		{"acme-1.0-py3-none-any.whl", "acme-1.0-cp312-cp312-win_amd64.whl", false},
		{"acme-1.0-1-py3-none-any.whl", "acme-1.0-py3-none-any.whl", false},
		{"acme-1.0-py3-none-any.whl", "acme-1.0.tar.gz", false},
		{"acme-1.0.exe", "ACME-1.0.EXE", true},
		{"acme-1.0.exe", "acme-1.0.msi", false},
	} {
		if got := sameDistribution(tc.a, tc.b); got != tc.same {
			t.Errorf("sameDistribution(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.same)
		}
	}
}
