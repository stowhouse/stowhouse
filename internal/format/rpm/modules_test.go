package rpm

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const sampleModules = `---
document: modulemd
version: 2
data:
  name: nodejs
  stream: "20"
  version: 1
  context: a1b2c3d4
  summary: Node.js
  description: >-
    Javascript runtime.
  license:
    module: [ MIT ]
  artifacts:
    rpms:
      - nodejs-1:20.1.0-1.module_el9+1+a1b2c3d4.x86_64
...
---
document: modulemd-defaults
version: 1
data:
  module: nodejs
  stream: "20"
  profiles:
    "20": [ common ]
...
`

func TestCheckModules(t *testing.T) {
	old := maxModuleDocBytes
	t.Cleanup(func() { maxModuleDocBytes = old })
	for what, in := range map[string]string{
		"sample":                  sampleModules,
		"no leading marker":       "document: modulemd\nversion: 2\ndata: {name: a}\n",
		"byte order mark":         "\xef\xbb\xbf" + sampleModules,
		"comment before":          "# modules\n" + sampleModules,
		"translations":            "---\ndocument: modulemd-translations\nversion: 1\ndata: {module: a, stream: b, modified: 1}\n",
		"two documents in a file": "---\ndocument: modulemd\nversion: 2\ndata: {a: 1}\n---\ndocument: modulemd-obsoletes\nversion: 1\ndata: {a: 1}\n",
	} {
		if err := checkModules([]byte(in)); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, in := range map[string]string{
		"empty":             "",
		"comments only":     "# nothing\n",
		"marker only":       "---\n",
		"not YAML":          "document: [\n",
		"a scalar":          "just text\n",
		"a list":            "- document: modulemd\n",
		"unknown type":      "---\ndocument: modulemd-packager\nversion: 3\ndata: {a: 1}\n",
		"no type":           "---\nversion: 2\ndata: {a: 1}\n",
		"no version":        "---\ndocument: modulemd\ndata: {a: 1}\n",
		"version not a int": "---\ndocument: modulemd\nversion: two\ndata: {a: 1}\n",
		"version zero":      "---\ndocument: modulemd\nversion: 0\ndata: {a: 1}\n",
		"no data":           "---\ndocument: modulemd\nversion: 2\n",
		"data a list":       "---\ndocument: modulemd\nversion: 2\ndata: [a]\n",
		"second is bad":     sampleModules + "---\ndocument: nope\nversion: 1\ndata: {a: 1}\n",
		"xml":               sampleUpdateinfo,
		"gzip":              "\x1f\x8b\x08\x00",
		"control character": "---\ndocument: modulemd\nversion: 2\ndata: {a: \"\x01\"}\n",
		"invalid UTF-8":     "---\ndocument: modulemd\nversion: 2\ndata: {a: \xff}\n",
	} {
		if err := checkModules([]byte(in)); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	// One document is bounded, the stream is not (but for the upload's
	// limit): many small documents pass where one big one does not.
	maxModuleDocBytes = len(sampleModules) - 1
	if err := checkModules([]byte(sampleModules)); err != nil {
		t.Errorf("two documents each under the bound: %v", err)
	}
	maxModuleDocBytes = 40
	if err := checkModules([]byte("---\ndocument: modulemd\nversion: 2\ndata: {a: 1}\n")); err == nil || !strings.Contains(err.Error(), "larger than 40") {
		t.Errorf("a document over the bound: %v", err)
	}
}

func TestHostedModules(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT rpm", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	rec := e.do(http.MethodPut, "rpms", ModulesFile, tokWrite, []byte(sampleModules))
	wantCode(t, "PUT modules", rec, http.StatusCreated)
	if loc := rec.Header().Get("Location"); loc != "/repository/rpms/"+ModulesFile {
		t.Errorf("Location = %s", loc)
	}
	m, _ := e.metadata("rpms")
	d := dataOf(t, m, "modules")
	if !strings.HasSuffix(d.href, "-modules.yaml.gz") || d.openDigest != blob.Sum([]byte(sampleModules)) || d.openSize != int64(len(sampleModules)) {
		t.Errorf("modules entry = %+v", d)
	}
	if got := gunzip(t, e.get("rpms", d.href)); string(got) != sampleModules {
		t.Errorf("modules served:\n%s", got)
	}
	up := e.do(http.MethodGet, "rpms", ModulesFile, tokRead, nil)
	if up.Body.String() != sampleModules || up.Header().Get("Content-Type") != "application/yaml" ||
		up.Header().Get("Content-Security-Policy") != "sandbox; default-src 'none'" {
		t.Errorf("GET of the upload: %s %v", up.Body, up.Header())
	}
	// Replaced, not versioned; refused when invalid or by a package token.
	next := strings.Replace(sampleModules, "nodejs", "nodejs2", 1)
	wantCode(t, "PUT modules again", e.do(http.MethodPut, "rpms", ModulesFile, tokWrite, []byte(next)), http.StatusOK)
	wantCode(t, "PUT XML as modules", e.do(http.MethodPut, "rpms", ModulesFile, tokWrite, []byte(sampleUpdateinfo)), http.StatusBadRequest)
	wantCode(t, "PUT modules, scoped", e.do(http.MethodPut, "rpms", ModulesFile, tokScoped, []byte(sampleModules)), http.StatusForbidden)
	wantCode(t, "PUT modules, read-only", e.do(http.MethodPut, "frozen", ModulesFile, tokWrite, []byte(sampleModules)), http.StatusMethodNotAllowed)
	m2, _ := e.metadata("rpms")
	if d2 := dataOf(t, m2, "modules"); string(gunzip(t, e.get("rpms", d2.href))) != next || m2.newest < m.newest {
		t.Error("the replaced modules are not served, or the revision went back")
	}
	wantCode(t, "DELETE modules", e.do(http.MethodDelete, "rpms", ModulesFile, tokDelete, nil), http.StatusNoContent)
	m3, _ := e.metadata("rpms")
	for _, d := range m3.data {
		if d.typ == "modules" {
			t.Error("a deleted modules.yaml is still listed")
		}
	}
	if log := e.audit.String(); !strings.Contains(log, `"coords":"rpm:repodata/modules.yaml@current"`) {
		t.Errorf("the upload is not audited:\n%s", log)
	}
}

func TestHostedModulesStoredDocument(t *testing.T) {
	e := newHostedEnv(t)
	info, err := e.blobs.Put(t.Context(), strings.NewReader("---\ndocument: x\n"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f := meta.HostedFile{Path: ModulesFile, Digest: info.Digest, Size: info.Size}
	if err := CheckStoredDocument(t.Context(), e.blobs, f); err == nil {
		t.Error("an import of an invalid modules.yaml is accepted")
	}
	if !HostedFilePath(ModulesFile, "current", ModulesFile) {
		t.Error("modules.yaml is not a document path")
	}
}

func FuzzCheckModules(f *testing.F) {
	for _, s := range []string{sampleModules, "", "---\n", "---\n---\n", "document: modulemd\nversion: 2\ndata: {}\n", "...\n---\n", "a: &x [*x]\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(_ *testing.T, b []byte) {
		old := maxModuleDocBytes
		maxModuleDocBytes = 1 << 12
		defer func() { maxModuleDocBytes = old }()
		_ = checkModules(b)
	})
}
