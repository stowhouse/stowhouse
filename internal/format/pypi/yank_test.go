package pypi

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// realWheel is a wheel pip and uv install: a module, and a dist-info with
// METADATA, WHEEL and RECORD.
func realWheel(t *testing.T, name, version string) dist {
	t.Helper()
	d := wheel(name, version)
	mod := strings.ReplaceAll(normalize(name), "-", "_")
	info := mod + "-" + version + ".dist-info/"
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range [][2]string{
		{mod + ".py", "VERSION = '" + version + "'\n"},
		{info + "METADATA", "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\nSummary: A test wheel\n"},
		{info + "WHEEL", "Wheel-Version: 1.0\nGenerator: stowhouse-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"},
		{info + "RECORD", mod + ".py,,\n" + info + "METADATA,,\n" + info + "WHEEL,,\n" + info + "RECORD,,\n"},
	} {
		w, err := z.Create(f[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(f[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	d.content = b.Bytes()
	return d
}

func (e *hostedEnv) yank(repo, project, version, token, reason string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodPost, repo, "/yank/"+project+"/"+version, token,
		strings.NewReader(url.Values{"reason": {reason}}.Encode()), "Content-Type", "application/x-www-form-urlencoded")
}

// yankedOf maps each file of the page to its "yanked" member.
func yankedOf(p pageDoc) map[string]any {
	out := map[string]any{}
	for _, f := range p.Files {
		out[f["filename"].(string)] = f["yanked"] //nolint:forcetypeassert // Test: a panic is a failure.
	}
	return out
}

func TestHostedYank(t *testing.T) {
	e := newHostedEnv(t)
	one, two, src := wheel("Acme.Widget", "1.0"), wheel("Acme.Widget", "2.0"), sdist("Acme.Widget", "2.0")
	for _, d := range []dist{one, two, src} {
		expect(t, "upload "+d.file, e.upload(repoPkgs, tokWriter, d.form()), http.StatusOK)
	}

	// Who may: a yank needs the delete scope, its undoing the write scope,
	// each on the project.
	expect(t, "yank anonymous", e.yank(repoPkgs, "acme-widget", "2.0", "", ""), http.StatusUnauthorized)
	expect(t, "yank by a reader", e.yank(repoPkgs, "acme-widget", "2.0", tokReader, ""), http.StatusForbidden)
	expect(t, "yank by a writer", e.yank(repoPkgs, "acme-widget", "2.0", tokWriter, ""), http.StatusForbidden)
	expect(t, "yank outside the token's paths", e.yank(repoPkgs, "other", "2.0", tokScoped, ""), http.StatusForbidden)
	expect(t, "unyank by a deleter", e.do(http.MethodDelete, repoPkgs, "/yank/acme-widget/2.0", tokDeleter, nil), http.StatusForbidden)
	if got := yankedOf(e.page(repoPkgs, "acme-widget", tokReader)); got[two.file] != false || got[one.file] != false {
		t.Fatalf("refused yanks changed the page: %v", got)
	}

	// What is refused.
	expect(t, "yank a missing release", e.yank(repoPkgs, "acme-widget", "9.0", tokDeleter, ""), http.StatusNotFound)
	expect(t, "yank a missing project", e.yank(repoPkgs, "nothing", "1.0", tokDeleter, ""), http.StatusNotFound)
	expect(t, "yank no version", e.yank(repoPkgs, "acme-widget", "not-a-version", tokDeleter, ""), http.StatusNotFound)
	expect(t, "GET yank", e.get(repoPkgs, "/yank/acme-widget/2.0", tokDeleter), http.StatusMethodNotAllowed)
	for name, reason := range map[string]string{
		"long": strings.Repeat("x", MaxYankReason+1), "two lines": "a\nb", "control": "a\x1bb", "not UTF-8": "a\xffb", "padded": " a",
	} {
		expect(t, "yank with a "+name+" reason", e.yank(repoPkgs, "acme-widget", "2.0", tokDeleter, reason), http.StatusBadRequest)
	}
	expect(t, "yank in a read-only repository", e.yank(repoFrozen, "acme-widget", "2.0", tokDeleter, ""), http.StatusMethodNotAllowed)

	// A yank marks every file of the release, in JSON and in HTML, and
	// leaves the other release alone. The spelling of the project and the
	// version in the request does not matter.
	const reason = `broken on <3.9> & "later"`
	rec := e.yank(repoPkgs, "Acme_Widget", "2.0.0", tokDeleter, reason)
	expect(t, "yank", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `"yanked":true`) {
		t.Errorf("yank body = %s", rec.Body.String())
	}
	got := yankedOf(e.page(repoPkgs, "acme-widget", tokReader))
	if got[two.file] != reason || got[src.file] != reason || got[one.file] != false {
		t.Errorf("yanked = %v", got)
	}
	rec = e.get(repoPkgs, "/simple/acme-widget/", tokReader, "Accept", mediaHTML)
	expect(t, "HTML page", rec, http.StatusOK)
	const attr = `data-yanked="broken on &lt;3.9&gt; &amp; &#34;later&#34;"`
	if body := rec.Body.String(); strings.Count(body, attr) != 2 || strings.Contains(body, "<3.9>") {
		t.Errorf("HTML page:\n%s", body)
	}
	// The JSON API says so too.
	rec = e.get(repoPkgs, "/pypi/acme-widget/2.0/json", tokReader)
	expect(t, "JSON API", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `"yanked":true`) || !strings.Contains(rec.Body.String(), `"yanked_reason":"broken on`) {
		t.Errorf("JSON API: %s", rec.Body.String())
	}
	// A yanked file is still served: a pinned requirement installs it.
	expect(t, "GET a yanked file", e.get(repoPkgs, "/files/acme-widget/2.0/"+two.file, tokReader), http.StatusOK)
	if v, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "acme-widget", "2"); err != nil || v.Deprecated != YankMark(reason) {
		t.Errorf("stored mark = %q, %v", v.Deprecated, err)
	}

	// A yank without a reason is the bare flag, and replaces the reason.
	expect(t, "yank again, no reason", e.yank(repoPkgs, "acme-widget", "2.0", tokDeleter, ""), http.StatusOK)
	if got := yankedOf(e.page(repoPkgs, "acme-widget", tokReader)); got[two.file] != true {
		t.Errorf("yanked without a reason = %v", got)
	}
	rec = e.get(repoPkgs, "/simple/acme-widget/", tokReader, "Accept", mediaHTML)
	if strings.Count(rec.Body.String(), `data-yanked=""`) != 2 {
		t.Errorf("HTML page without a reason:\n%s", rec.Body.String())
	}

	// Taking it back.
	expect(t, "unyank", e.do(http.MethodDelete, repoPkgs, "/yank/acme-widget/2.0", tokWriter, nil), http.StatusOK)
	if got := yankedOf(e.page(repoPkgs, "acme-widget", tokReader)); got[two.file] != false || got[src.file] != false {
		t.Errorf("after unyank = %v", got)
	}
	acts := e.auditActions(repoPkgs)
	if n := len(slices.DeleteFunc(acts, func(a string) bool { return a != "hosted_deprecate pypi:acme-widget@2" })); n != 3 {
		t.Errorf("hosted_deprecate events = %d, want 3", n)
	}
}

func TestYankMark(t *testing.T) {
	for _, tc := range []struct {
		mark   string
		yanked bool
		reason string
	}{
		{"", false, ""},
		{YankMark(""), true, ""},
		{YankMark("why"), true, "why"},
		{YankMark("yanked: twice"), true, "yanked: twice"},
		{"came from elsewhere", true, "came from elsewhere"},
		{"yankedx", true, "yankedx"},
	} {
		if y, r := Yanked(tc.mark); y != tc.yanked || r != tc.reason {
			t.Errorf("Yanked(%q) = %v, %q", tc.mark, y, r)
		}
	}
}

// TestHostedCoreMetadata: a stored wheel's METADATA is served beside it
// (PEP 658) and the page names it; a file without one is not advertised.
func TestHostedCoreMetadata(t *testing.T) {
	e := newHostedEnv(t)
	whl, fake, src := realWheel(t, "Acme.Widget", "1.0"), wheel("Acme.Widget", "2.0"), sdist("Acme.Widget", "1.0")
	for _, d := range []dist{whl, fake, src} {
		expect(t, "upload "+d.file, e.upload(repoPkgs, tokWriter, d.form()), http.StatusOK)
	}
	page := e.page(repoPkgs, "acme-widget", tokReader)
	for _, f := range page.Files {
		want := f["filename"] == whl.file
		if f["core-metadata"] != want || f["data-dist-info-metadata"] != want {
			t.Errorf("%v: core-metadata = %v, data-dist-info-metadata = %v, want %v", f["filename"], f["core-metadata"], f["data-dist-info-metadata"], want)
		}
		// PEP 700.
		if _, ok := f["upload-time"].(string); !ok || f["size"] == nil {
			t.Errorf("%v: upload-time = %v, size = %v", f["filename"], f["upload-time"], f["size"])
		}
	}
	if !slices.Equal(page.Versions, []string{"1.0", "2.0"}) {
		t.Errorf("versions = %v", page.Versions)
	}
	rec := e.get(repoPkgs, "/simple/acme-widget/", tokReader, "Accept", mediaHTML)
	if strings.Count(rec.Body.String(), `data-core-metadata="true" data-dist-info-metadata="true"`) != 1 {
		t.Errorf("HTML page:\n%s", rec.Body.String())
	}

	path := "/files/acme-widget/1.0/" + whl.file + ".metadata"
	rec = e.get(repoPkgs, path, tokReader)
	expect(t, "GET metadata", rec, http.StatusOK)
	if !strings.HasPrefix(rec.Body.String(), "Metadata-Version: 2.1\nName: Acme.Widget\n") {
		t.Errorf("metadata = %q", rec.Body.String())
	}
	sum := sha256.Sum256(rec.Body.Bytes())
	if rec.Header().Get("ETag") != `"`+hex.EncodeToString(sum[:])+`"` {
		t.Errorf("ETag = %q", rec.Header().Get("ETag"))
	}
	expect(t, "HEAD metadata", e.do(http.MethodHead, repoPkgs, path, tokReader, nil), http.StatusOK)
	expect(t, "metadata anonymous", e.get(repoPkgs, path, ""), http.StatusUnauthorized)
	expect(t, "metadata of a wheel without", e.get(repoPkgs, "/files/acme-widget/2.0/"+fake.file+".metadata", tokReader), http.StatusNotFound)
	expect(t, "metadata of an sdist", e.get(repoPkgs, "/files/acme-widget/1.0/"+src.file+".metadata", tokReader), http.StatusNotFound)
	expect(t, "metadata of a missing wheel", e.get(repoPkgs, "/files/acme-widget/3.0/acme_widget-3.0-py3-none-any.whl.metadata", tokReader), http.StatusNotFound)
	expect(t, "DELETE metadata", e.do(http.MethodDelete, repoPkgs, path, tokDeleter, nil), http.StatusMethodNotAllowed)

	// Policy judges the metadata as it judges the wheel.
	aged := realWheel(t, "Aged", "1.0")
	expect(t, "upload to aged", e.upload(repoAged, tokWriter, aged.form()), http.StatusOK)
	expect(t, "refused wheel", e.get(repoAged, "/files/aged/1.0/"+aged.file, tokReader), http.StatusForbidden)
	expect(t, "its metadata", e.get(repoAged, "/files/aged/1.0/"+aged.file+".metadata", tokReader), http.StatusForbidden)
}

// TestHostedYankClients: pip and uv skip a yanked release unless a
// requirement pins it, and read the wheel's metadata file.
func TestHostedYankClients(t *testing.T) {
	python := testutil.LookClient(t, "python3")
	e := newHostedEnv(t)
	for _, v := range []string{"1.0", "2.0"} {
		expect(t, "upload "+v, e.upload(repoPkgs, tokWriter, realWheel(t, "acme-widget", v).form()), http.StatusOK)
	}
	expect(t, "yank", e.yank(repoPkgs, "acme-widget", "2.0", tokDeleter, "broken"), http.StatusOK)
	var metadataReads atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, metadataSuffix) {
			metadataReads.Add(1)
		}
		e.handlers[repoPkgs].ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	u.User = url.UserPassword("__token__", tokReader)
	index := u.String() + "/repository/" + repoPkgs + "/simple/"
	has := func(dir, version string) bool {
		_, err := os.Stat(filepath.Join(dir, "acme_widget-"+version+".dist-info"))
		return err == nil
	}

	t.Run("pip", func(t *testing.T) {
		venv := filepath.Join(t.TempDir(), "venv")
		if out, err := run(t, python, "-m", "venv", venv); err != nil {
			t.Skipf("python3 -m venv: %v\n%s", err, out)
		}
		pip := filepath.Join(venv, "bin", "pip")
		before := metadataReads.Load()
		target := t.TempDir()
		if out, err := run(t, pip, "install", "--no-cache-dir", "--target", target, "--index-url", index, "acme-widget"); err != nil || !has(target, "1.0") {
			t.Fatalf("pip install acme-widget: %v\n%s", err, out)
		}
		if metadataReads.Load() == before {
			t.Error("pip did not read the wheel's metadata file")
		}
		target = t.TempDir()
		out, err := run(t, pip, "install", "--no-cache-dir", "--target", target, "--index-url", index, "acme-widget==2.0")
		if err != nil || !has(target, "2.0") {
			t.Fatalf("pip install acme-widget==2.0: %v\n%s", err, out)
		}
		if !strings.Contains(out, "yanked") || !strings.Contains(out, "broken") {
			t.Errorf("pip does not warn of the yank and its reason:\n%s", out)
		}
		if out, err := run(t, pip, "install", "--no-cache-dir", "--target", t.TempDir(), "--index-url", index, "acme-widget>=2"); err == nil {
			t.Errorf("pip installed a yanked release for a range\n%s", out)
		}
	})

	t.Run("uv", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		install := func(req string) (string, string, error) {
			target := t.TempDir()
			out, err := run(t, uv, "pip", "install", "--no-cache", "--python", python, "--target", target, "--index-url", index, req)
			return target, out, err
		}
		before := metadataReads.Load()
		if target, out, err := install("acme-widget"); err != nil || !has(target, "1.0") {
			t.Fatalf("uv pip install acme-widget: %v\n%s", err, out)
		}
		if metadataReads.Load() == before {
			t.Error("uv did not read the wheel's metadata file")
		}
		if target, out, err := install("acme-widget==2.0"); err != nil || !has(target, "2.0") {
			t.Fatalf("uv pip install acme-widget==2.0: %v\n%s", err, out)
		}
		if _, out, err := install("acme-widget>=2"); err == nil {
			t.Errorf("uv installed a yanked release for a range\n%s", out)
		}
	})

	// Taken back, the release is what a bare requirement gets.
	expect(t, "unyank", e.do(http.MethodDelete, repoPkgs, "/yank/acme-widget/2.0", tokWriter, nil), http.StatusOK)
	t.Run("uv after unyank", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		target := t.TempDir()
		out, err := run(t, uv, "pip", "install", "--no-cache", "--python", python, "--target", target, "--index-url", index, "acme-widget")
		if err != nil || !has(target, "2.0") {
			t.Fatalf("uv pip install acme-widget: %v\n%s", err, out)
		}
	})
}
