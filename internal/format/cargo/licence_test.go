package cargo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/toml"
)

func TestManifestLicence(t *testing.T) {
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"cargo normalized", "[package]\nedition = \"2021\"\nname = \"x\"\nversion = \"1.0.0\"\nlicense = \"MIT OR Apache-2.0\"\n\n[dependencies.serde]\nversion = \"1\"\n", "MIT OR Apache-2.0"},
		{"none", "[package]\nname = \"x\"\nlicense-file = \"LICENSE\"\n", ""},
		{"empty document", "", ""},
		{"comments and blank lines", "# license = \"GPL-3.0-only\"\n\n[package] # the package\n  license = 'MIT' # trailing\r\n", "MIT"},
		{"other table", "[lib]\nlicense = \"GPL-3.0-only\"\n[package]\nname = \"x\"\n", ""},
		{"nested table", "[package.metadata]\nlicense = \"GPL-3.0-only\"\n", ""},
		{"array table", "[[bin]]\nlicense = \"GPL-3.0-only\"\n[package]\nlicense = \"ISC\"\n", "ISC"},
		{"dotted key at top level", "package.license = \"MIT\"\n", "MIT"},
		{"dotted with spaces and quotes", "\"package\" . 'license' = \"MIT\"\n", "MIT"},
		{"quoted table header", "[\"package\"]\n\"license\" = \"MIT\"\n", "MIT"},
		{"inline table", "package = { name = \"x\", license = \"Zlib\" }\n", "Zlib"},
		{"multi-line basic hides a key", "[package]\ndescription = \"\"\"\nlicense = \"GPL-3.0-only\"\n[fake]\n\"\"\"\nlicense = \"MIT\"\n", "MIT"},
		{"multi-line literal hides a key", "[package]\ndescription = '''\n[package]\nlicense = 'GPL'\n'''\nlicense = \"MIT\"\n", "MIT"},
		{"array of strings with brackets", "[package]\nkeywords = [\"a]\", 'b#', \"\"\"c\"\"\",\n  # comment\n  1, [2, {x = 3}],\n]\nlicense = \"MIT\"\n", "MIT"},
		{"escapes", "[package]\nlicense = \"MIT \\u004fR Apache-2.0\\t\"\n", "MIT OR Apache-2.0\t"},
		{"long escapes", "[package]\nlicense = \"\\U0001F600\\b\\f\\r\\n\\e\\\"\\\\\"\n", "\U0001F600\b\f\r\n\x1b\"\\"},
		{"multi-line basic value", "[package]\nlicense = \"\"\"\nMIT \\\n   OR ISC\"\"\"\n", "MIT OR ISC"},
		{"multi-line basic ending in quotes", "[package]\nlicense = \"\"\"a\"\"\"\"\"\n", "a\"\""},
		{"multi-line literal value", "[package]\nlicense = '''\r\nMIT'''\n", "MIT"},
		{"multi-line literal ending in quotes", "[package]\nlicense = '''a'''''\n", "a''"},
		{"empty inline table and array", "[package]\nx = {}\ny = []\nlicense = \"MIT\"\n", "MIT"},
		{"workspace inheritance", "[package]\nlicense.workspace = true\n", ""},
		{"crlf", "[package]\r\nlicense = \"MIT\"\r\n", "MIT"},
		{"multi-line basic with CRLF start", "[package]\r\nlicense = \"\"\"\r\nMIT\"\"\"\r\n", "MIT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := manifestLicence(tc.doc)
			if err != nil || got != tc.want {
				t.Errorf("manifestLicence = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestManifestLicenceErrors(t *testing.T) {
	for _, tc := range []struct {
		name, doc, msg string
	}{
		{"twice", "[package]\nlicense = \"MIT\"\nlicense = \"GPL-3.0-only\"\n", "package.license given twice"},
		{"twice across forms", "package.license = \"MIT\"\n[package]\nlicense = 'ISC'\n", "given twice"},
		{"not a string", "[package]\nlicense = 7\n", "package.license is not a string"},
		{"no equals", "[package]\nlicense \"MIT\"\n", `expected "=" after a key`},
		{"no key", "[package]\n= \"MIT\"\n", "expected a key"},
		{"no value", "[package]\nlicense =\n", "expected a value"},
		{"junk after value", "[package]\nlicense = \"MIT\" x\n", "after a value"},
		{"unclosed header", "[package\nlicense = \"MIT\"\n", `table header not closed by "]"`},
		{"unclosed array header", "[[bin]\n", `table header not closed by "]]"`},
		{"junk after header", "[package] x\n", "after a value"},
		{"bad header key", "[]\n", "expected a key"},
		{"unclosed basic", "[package]\nlicense = \"MIT\n", "basic string not closed on its line"},
		{"unclosed basic at end", "[package]\nlicense = \"MIT", "string not closed"},
		{"unclosed literal", "[package]\nlicense = 'MIT\n", "literal string not closed"},
		{"unclosed multi-line basic", "[package]\nlicense = \"\"\"MIT\n", "string not closed"},
		{"unclosed multi-line literal", "[package]\nlicense = '''MIT\n", "multi-line literal string not closed"},
		{"bad escape", "[package]\nlicense = \"\\q\"\n", `invalid escape \q`},
		{"escape at end", "[package]\nlicense = \"\\", "string not closed"},
		{"short unicode escape", "[package]\nlicense = \"\\u12\"", `short \u escape`},
		{"bad unicode escape", "[package]\nlicense = \"\\uZZZZ\"\n", `invalid \u escape`},
		{"surrogate escape", "[package]\nlicense = \"\\uD800\"\n", `invalid \u escape`},
		{"line-ending backslash in a basic string", "[package]\nlicense = \"MIT \\\nISC\"\n", "invalid escape"},
		{"backslash space without newline", "[package]\nlicense = \"\"\"MIT \\ x\"\"\"\n", "invalid escape"},
		{"unclosed array", "[package]\nx = [1, 2\n", `expected "," or "]" in an array`},
		{"bad inline table", "[package]\nx = {a = 1 b = 2}\n", `expected "," or "}" in an inline table`},
		{"bad inline key", "[package]\nx = {= 1}\n", "expected a key"},
		{"too deep", "[package]\nx = " + strings.Repeat("[", toml.MaxDepth+2) + strings.Repeat("]", toml.MaxDepth+2) + "\n", "nested deeper"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := manifestLicence(tc.doc)
			if !errors.Is(err, toml.ErrSyntax) || !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("err = %v, want toml.ErrSyntax containing %q", err, tc.msg)
			}
		})
	}
}

// FuzzManifestLicence checks the Cargo.toml reader never panics or loops,
// fails only with toml.ErrSyntax, and finds a licence that a well-formed
// [package] table states however the document around it is written.
func FuzzManifestLicence(f *testing.F) {
	for _, s := range []string{
		"[package]\nlicense = \"MIT\"\n",
		"package = { license = 'ISC' }\n",
		"[a]\nx = \"\"\"\n[package]\nlicense = \"no\"\n\"\"\"\n",
		"x = [\"]\", {y = '#'}]\n",
		"[package]\nlicense = \"\\u00e9\"\n",
		"[[bin]]\nname = 'x'\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		_, err := manifestLicence(doc)
		if err != nil && !errors.Is(err, toml.ErrSyntax) {
			t.Fatalf("manifestLicence(%q) error does not wrap toml.ErrSyntax: %v", doc, err)
		}
		if err != nil || strings.Contains(doc, "license") {
			return
		}
		// A document with no key named license stays licence-free when a
		// [package] table with one is appended after it.
		got, err := manifestLicence(doc + "\n[package]\nlicense = \"MIT\"\n")
		if err == nil && got != "MIT" {
			t.Fatalf("appended licence read as %q from %q", got, doc)
		}
	})
}

// crate builds a .crate (tar.gz) of files.
func crate(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, f := range files {
		hdr := &tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}
		if strings.HasSuffix(f[0], "/") {
			hdr.Typeflag, hdr.Size = tar.TypeDir, 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCrateLicences(t *testing.T) {
	for _, tc := range []struct {
		file, dir string
		want      []string
	}{
		{"crates/cfg-if-1.0.0.crate", "cfg-if-1.0.0", []string{"MIT OR Apache-2.0"}},
		{"crates/Inflector-0.11.4.crate", "Inflector-0.11.4", []string{"BSD-2-Clause"}},
		{"crates/itoa-1.0.19.crate", "itoa-1.0.19", []string{"MIT OR Apache-2.0"}},
	} {
		got, err := crateLicences(bytes.NewReader(readFixture(t, tc.file)), tc.dir)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, %v; want %q", tc.file, got, err, tc.want)
		}
	}
	got, err := crateLicences(bytes.NewReader(crate(t,
		[2]string{"x-1.0.0/", ""},
		[2]string{"other-1.0.0/Cargo.toml", "[package]\nlicense = \"GPL-3.0-only\"\n"},
		[2]string{"x-1.0.0/sub/Cargo.toml", "[package]\nlicense = \"GPL-3.0-only\"\n"},
		[2]string{"x-1.0.0/Cargo.toml", "[package]\nname = \"x\"\n"},
	)), "x-1.0.0")
	if err != nil || got != nil {
		t.Errorf("no licence: %q, %v", got, err)
	}

	for _, tc := range []struct {
		name string
		data []byte
		msg  string
	}{
		{"not gzip", []byte("plain"), "crate has no Cargo.toml"},
		{"no Cargo.toml", crate(t, [2]string{"x-1.0.0/src/lib.rs", ""}), "no x-1.0.0/Cargo.toml"},
		{"bad tar", func() []byte {
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			_, _ = zw.Write(bytes.Repeat([]byte{'x'}, 1024))
			_ = zw.Close()
			return b.Bytes()
		}(), "crate has no Cargo.toml"},
		{"bad manifest", crate(t, [2]string{"x-1.0.0/Cargo.toml", "[package\n"}), "cargo: x-1.0.0/Cargo.toml: not TOML"},
		{"manifest too large", crate(t, [2]string{"x-1.0.0/Cargo.toml", strings.Repeat("#", int(maxManifestBytes)+1)}), "larger than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := crateLicences(bytes.NewReader(tc.data), "x-1.0.0")
			if err == nil || !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("err = %v, want %q", err, tc.msg)
			}
		})
	}

	t.Run("scan limit", func(t *testing.T) {
		old := maxCrateScanBytes
		maxCrateScanBytes = 4096
		t.Cleanup(func() { maxCrateScanBytes = old })
		_, err := crateLicences(bytes.NewReader(crate(t,
			[2]string{"x-1.0.0/big", strings.Repeat("x", 8192)},
			[2]string{"x-1.0.0/Cargo.toml", "[package]\nlicense = \"MIT\"\n"},
		)), "x-1.0.0")
		if err == nil || !strings.Contains(err.Error(), "none in the first 4096 bytes") {
			t.Errorf("err = %v", err)
		}
	})
}

func licenceRule(p config.LicenceParams) config.Rule {
	return config.Rule{Name: "licences", Type: config.RuleLicence, OnError: config.FailClosed, Params: &p}
}

// TestDownloadLicenceRule checks a download is judged by the licence in
// the crate's Cargo.toml: the crate is fetched once for the check and
// then served from the cache, a refusal is audited, and a failure to
// fetch the crate is answered as that failure.
func TestDownloadLicenceRule(t *testing.T) {
	rule := licenceRule(config.LicenceParams{Allow: []string{"MIT", "Apache-2.0"}, OnUnknown: config.OnUnknownDeny})

	t.Run("allowed", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{rule}})
		for range 2 {
			resp, body := e.get(t, "/api/v1/crates/cfg-if/1.0.0/download")
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, "crates/cfg-if-1.0.0.crate")) {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
		}
		if n := len(e.upstreamRequests("/crates/")); n != 1 {
			t.Errorf("%d upstream downloads, want 1", n)
		}
		if !strings.Contains(e.audit.String(), `"cache":"miss"`) {
			t.Errorf("the first serve is not a miss: %s", e.audit.String())
		}
		if got := e.store.RecordedLicences(testRepo); len(got) != 1 || !slices.Equal(got["cfg-if@1.0.0 cfg-if-1.0.0.crate"], []string{"MIT OR Apache-2.0"}) {
			t.Errorf("recorded licences: %q", got)
		}
	})

	t.Run("refused", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{rule}})
		resp, body := e.get(t, "/api/v1/crates/Inflector/0.11.4/download")
		if resp.StatusCode != http.StatusForbidden ||
			!strings.Contains(string(body), `licence "BSD-2-Clause" refused: BSD-2-Clause is not allowed`) {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if !auditDenied(t, e, "cargo:Inflector@0.11.4", "licences") {
			t.Errorf("audit lacks the refusal: %s", e.audit.String())
		}
		// The index still lists it: the licence is not in the index.
		resp, body = e.get(t, "/in/fl/inflector")
		if resp.StatusCode != http.StatusOK || !slices.Contains(versions(t, body), "0.11.4") {
			t.Errorf("index: status %d %v", resp.StatusCode, versions(t, body))
		}
	})

	t.Run("unknown", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{rule}})
		e.up.Add(t, "bare", "0.1.0", nil, time.Now().Add(-48*time.Hour))
		resp, body := e.get(t, "/api/v1/crates/bare/0.1.0/download")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "licence unknown (no licence declared); refused by on_unknown: deny") {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
	})

	// Without a rule that asks for it.
	t.Run("recorded", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.Add(t, "bare", "0.1.0", nil, time.Now().Add(-48*time.Hour))
		for _, p := range []string{"itoa/1.0.19", "bare/0.1.0"} {
			if resp, body := e.get(t, "/api/v1/crates/"+p+"/download"); resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
		}
		got := e.store.RecordedLicences(testRepo)
		if none := got["bare@0.1.0 bare-0.1.0.crate"]; len(got) != 2 || !slices.Equal(got["itoa@1.0.19 itoa-1.0.19.crate"], []string{"MIT OR Apache-2.0"}) || none == nil || len(none) != 0 {
			t.Errorf("recorded licences: %#v", got)
		}
	})

	t.Run("fetch failures", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{rule}})
		e.up.Tamper("cfg-if", "1.0.0", []byte("not the crate"))
		resp, body := e.get(t, "/api/v1/crates/cfg-if/1.0.0/download")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "does not match the checksum") {
			t.Errorf("tampered: status %d %s", resp.StatusCode, body)
		}
		if !auditDenied(t, e, "cargo:cfg-if@1.0.0", IntegrityRule) {
			t.Errorf("audit lacks the integrity refusal: %s", e.audit.String())
		}
		e = newEnv(t, envOptions{rules: []config.Rule{rule}})
		e.up.SetDL("https://evil.example/{crate}/{version}")
		resp, body = e.get(t, "/api/v1/crates/itoa/1.0.18/download")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "artifact_hosts") {
			t.Errorf("dl host: status %d %s", resp.StatusCode, body)
		}
	})

	t.Run("config.json failure", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		w := httptest.NewRecorder()
		err := &configError{fmt.Errorf("%w: config.json has no dl", errMalformed)}
		e.handler.crateFailed(t.Context(), w, audit.Request{}, coords("itoa", "1.0.18"), "itoa@1.0.18", err)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "config.json") {
			t.Errorf("status %d %s", w.Code, w.Body.String())
		}
		if err.Error() != "cargo: malformed upstream document: config.json has no dl" || !errors.Is(err, errMalformed) {
			t.Errorf("Error() = %q", err.Error())
		}
	})
}
