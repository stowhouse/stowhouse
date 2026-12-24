package pypi

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
)

const formMetadata = "Metadata-Version: 2.4\nName: Acme.Widget\nVersion: 1.0\nSummary: A widget\nKeywords: a,b\n" +
	"Requires-Python: >=3.9\nClassifier: License :: OSI Approved\nClassifier: Programming Language :: Python :: 3\n\nReadme.\n"

func zipFile(t *testing.T, name, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func tarGzFile(t *testing.T, name, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// putFile is the PUT the web UI's upload form makes.
func (e *hostedEnv) putFile(repo, token, file string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequestWithContext(format.WithFormUpload(e.t.Context()), http.MethodPut, format.MountPath(repo)+url.PathEscape(file), bytes.NewReader(body))
	r.ContentLength = -1
	r.SetBasicAuth("x", token)
	w := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(w, r)
	return w
}

// A file from the form becomes the release a client's upload of it makes.
func TestFormUpload(t *testing.T) {
	const wheelName, sdistName = "Acme.Widget-1.0-py3-none-any.whl", "acme_widget-1.0.tar.gz"
	whl := zipFile(t, "Acme.Widget-1.0.dist-info/METADATA", formMetadata)
	sd := tarGzFile(t, "acme_widget-1.0/PKG-INFO", formMetadata)
	e := newHostedEnv(t)
	rec := e.putFile(repoPkgs, tokWriter, wheelName, whl)
	expect(t, "wheel", rec, http.StatusCreated)
	if !strings.Contains(rec.Body.String(), `"path":"acme-widget/1.0/`+wheelName+`"`) {
		t.Errorf("answer = %s", rec.Body)
	}
	expect(t, "sdist", e.putFile(repoPkgs, tokWriter, sdistName, sd), http.StatusCreated)

	client := newHostedEnv(t)
	for _, d := range []dist{{file: wheelName, content: whl, filetype: "bdist_wheel", name: "Acme.Widget", version: "1.0"},
		{file: sdistName, content: sd, filetype: "sdist", name: "Acme.Widget", version: "1.0"}} {
		expect(t, "client's "+d.file, client.upload(repoPkgs, tokWriter, d.form(
			formPart{name: "summary", value: "A widget"}, formPart{name: "keywords", value: "a,b"}, formPart{name: "requires_python", value: ">=3.9"},
			formPart{name: "classifiers", value: "License :: OSI Approved"}, formPart{name: "classifiers", value: "Programming Language :: Python :: 3"})), http.StatusOK)
	}
	a, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "acme-widget", "1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := client.store.GetHostedVersion(t.Context(), repoPkgs, "acme-widget", "1")
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Metadata) != string(b.Metadata) {
		t.Errorf("stored metadata:\n form   %s\n client %s", a.Metadata, b.Metadata)
	}
	fa, fb := e.page(repoPkgs, "acme-widget", tokReader), client.page(repoPkgs, "acme-widget", tokReader)
	for i := range fb.Files {
		for _, k := range []string{"filename", "url", "size", "requires-python"} {
			if len(fa.Files) != len(fb.Files) || fa.Files[i][k] != fb.Files[i][k] {
				t.Fatalf("project page: form %v, client %v", fa.Files, fb.Files)
			}
		}
	}
	expect(t, "again", e.putFile(repoPkgs, tokWriter, wheelName, whl), http.StatusConflict)
	expect(t, "the same sdist as a zip", e.putFile(repoPkgs, tokWriter, "acme-widget-1.0.zip", zipFile(t, "acme-widget-1.0/PKG-INFO", formMetadata)), http.StatusConflict)
	expect(t, "redeploy, new", e.putFile(repoRedeploy, tokWriter, wheelName, whl), http.StatusCreated)
	expect(t, "redeploy", e.putFile(repoRedeploy, tokWriter, wheelName, whl), http.StatusOK)
}

func TestFormUploadRefused(t *testing.T) {
	e := newHostedEnv(t)
	good := zipFile(t, "x-1.0.dist-info/METADATA", "Name: x\nVersion: 1.0\n\n")
	const name = "x-1.0-py3-none-any.whl"
	for _, tt := range []struct {
		what, repo, token, file string
		body                    []byte
		code                    int
		says                    string
	}{
		{"reader", repoPkgs, tokReader, name, good, 403, ""},
		{"outside the token's paths", repoPkgs, tokScoped, name, good, 403, "may not write"},
		{"read-only", repoFrozen, tokWriter, name, good, 405, "read-only"},
		{"too large", repoSmall, tokWriter, name, bytes.Repeat([]byte("x"), smallLimit+1), 413, "limit"},
		{"over the quota", "quota", tokWriter, name, good, 403, "quota"},
		{"egg", repoPkgs, tokWriter, "x-1.0-py3.9.egg", good, 400, "is not the name of a wheel"},
		{"another sdist kind", repoPkgs, tokWriter, "x-1.0.tar.bz2", good, 400, "is not the name of a wheel"},
		{"a space", repoPkgs, tokWriter, "x -1.0-py3-none-any.whl", good, 400, "invalid file name"},
		{"a slash", repoPkgs, tokWriter, "../x-1.0-py3-none-any.whl", good, 400, "invalid file name"},
		{"a long name", repoPkgs, tokWriter, strings.Repeat("x", 250) + "-1.0-py3-none-any.whl", good, 400, "longer than"},
		{"no version", repoPkgs, tokWriter, "x-latest-py3-none-any.whl", good, 400, "is not the name of a wheel"},
		{"no archive", repoPkgs, tokWriter, name, []byte("x"), 400, "no readable METADATA"},
		{"no metadata", repoPkgs, tokWriter, name, zipFile(t, "y", ""), 400, "no readable METADATA"},
		{"two names", repoPkgs, tokWriter, name, zipFile(t, "x-1.0.dist-info/METADATA", "Name: x\nName: y\nVersion: 1.0\n\n"), 400, "no readable METADATA"},
		{"another project", repoPkgs, tokWriter, name, zipFile(t, "x-1.0.dist-info/METADATA", "Name: y\nVersion: 1.0\n\n"), 400, "the metadata in the file says"},
		{"another version", repoPkgs, tokWriter, "x-2.0-py3-none-any.whl", good, 400, "the metadata in the file says"},
		{"sdist without metadata", repoPkgs, tokWriter, "x-1.0.tar.gz", tarGzFile(t, "x-1.0/setup.py", ""), 400, "no readable PKG-INFO"},
	} {
		rec := e.putFile(tt.repo, tt.token, tt.file, tt.body)
		expect(t, tt.what, rec, tt.code)
		if !strings.Contains(rec.Body.String(), tt.says) {
			t.Errorf("%s: %q does not say %q", tt.what, rec.Body, tt.says)
		}
	}
	if got := e.projects(tokReader); len(got) != 0 {
		t.Errorf("projects after refusals = %v", got)
	}
	// Without the form's mark the route does not exist.
	expect(t, "a client's PUT", e.do(http.MethodPut, repoPkgs, "/"+name, tokWriter, bytes.NewReader(good)), http.StatusNotFound)
}
