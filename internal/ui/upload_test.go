package ui_test

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// formPart is one part of an upload form, a file when file is set.
type formPart struct {
	name, file, contentType, body string
}

func filePart(file, body string) formPart {
	return formPart{name: "files", file: file, contentType: "application/octet-stream", body: body}
}

func fieldPart(name, value string) formPart { return formPart{name: name, body: value} }

// sentForm is an encoded form.
type sentForm struct {
	contentType string
	body        io.Reader
	length      int64 // Content-Length, when body does not tell
}

// uploadBody is the upload form with a CSRF token, "" for a form without,
// and parts after it.
func uploadBody(t *testing.T, csrf string, parts ...formPart) sentForm {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if csrf != "" {
		parts = append([]formPart{fieldPart("csrf", csrf)}, parts...)
	}
	for _, p := range parts {
		writePart(t, w, p)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return sentForm{contentType: w.FormDataContentType(), body: &b}
}

func writePart(t *testing.T, w *multipart.Writer, p formPart) {
	t.Helper()
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q`, p.name))
	if p.name == "files" {
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="files"; filename="%s"`, p.file))
	}
	if p.contentType != "" {
		h.Set("Content-Type", p.contentType)
	}
	pw, err := w.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(pw, p.body); err != nil {
		t.Fatal(err)
	}
}

// upload posts an upload form as a browser does. hdr overrides headers, ""
// removing one.
func (e *env) upload(t *testing.T, path string, c *http.Cookie, form sentForm, hdr ...string) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+path, form.body)
	if err != nil {
		t.Fatal(err)
	}
	if form.length > 0 {
		req.ContentLength = form.length
	}
	req.Header.Set("Content-Type", form.contentType)
	req.Header.Set("Origin", e.url)
	for kv := range slices.Chunk(hdr, 2) {
		req.Header.Set(kv[0], kv[1])
		if kv[1] == "" {
			req.Header.Del(kv[0])
		}
	}
	if c != nil {
		req.AddCookie(c)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{code: resp.StatusCode, header: resp.Header, body: string(b), cookies: resp.Cookies()}
}

// stored are the paths of a repository's files.
func (e *env) stored(t *testing.T, repo string) []string {
	t.Helper()
	fs, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: repo, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Path)
	}
	return out
}

func (e *env) wantStored(t *testing.T, what, repo string, want ...string) {
	t.Helper()
	if got := e.stored(t, repo); !slices.Equal(got, want) {
		t.Errorf("%s: %s holds %q, want %q", what, repo, got, want)
	}
}

// wheel is the smallest file the server takes as a wheel of name version.
func wheel(t *testing.T, name, version string, more ...string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create(name + "-" + version + ".dist-info/METADATA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(w, "Metadata-Version: 2.1\nName: %s\nVersion: %s\nSummary: a test wheel\nRequires-Python: >=3.9\n%s\nLong text.\n", name, version, strings.Join(append(more, ""), "\n")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Every format's form publishes as its client does: under the client's
// path, in the person's name, audited, and shown on the files page.
func TestUploadFormats(t *testing.T) {
	const keyEnv, rsaEnv = "STOWHOUSE_UI_TEST_PGP", "STOWHOUSE_UI_TEST_RSA"
	t.Setenv(rsaEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	t.Setenv(keyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		// Their signing keys come from the environment, which a runtime
		// repository cannot name.
		with, err := config.Parse(strings.NewReader(testConfig(t, "http://127.0.0.1:1", "http://127.0.0.1:2", true) + `  - {name: deb, format: apt, type: hosted, apt: {signing_key_env: ` + keyEnv + `, distributions: [stable, testing], components: [main]}}
  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_env: ` + keyEnv + `}}
  - {name: alp, format: apk, type: hosted, apk: {signing_key_env: ` + rsaEnv + `}}
  - {name: hexpkgs, format: hex, type: hosted, hex: {signing_key_env: ` + rsaEnv + `}}
`))
		if err != nil {
			t.Fatal(err)
		}
		c.Repositories = with.Repositories
	})
	c, csrf := e.signIn(t, "alice", "admins")
	createHosted(t, e, "files", config.FormatGeneric, nil)
	createHosted(t, e, "mvn", config.FormatMaven, nil)
	createHosted(t, e, "py", config.FormatPyPI, nil)
	createHosted(t, e, "charts", config.FormatHelm, nil)
	createHosted(t, e, "channel", config.FormatConda, nil)
	createHosted(t, e, "gems", config.FormatRubyGems, nil)
	createHosted(t, e, "tf", config.FormatTerraform, nil)
	createHosted(t, e, "tfmod", config.FormatTerraform, nil)
	createHosted(t, e, "php", config.FormatComposer, nil)
	createHosted(t, e, "dart", config.FormatPub, nil)
	createHosted(t, e, "cols", config.FormatAnsible, nil)
	createHosted(t, e, "rpkgs", config.FormatCRAN, nil)
	createHosted(t, e, "rbins", config.FormatCRAN, nil)
	createHosted(t, e, "spm", config.FormatSwift, nil)
	rpm := fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Version: "1.0", Release: "1", Arch: "noarch", Epoch: -1})
	for _, tt := range []struct {
		repo   string
		labels []string // what its form has
		parts  []formPart
		stored []string
		to     string // the files page's prefix
	}{
		{"files", []string{"Folder", "File name"}, []formPart{fieldPart("folder", "/tools/v1/"), fieldPart("filename", ""), filePart("a.bin", "a"), filePart("b.bin", "b")},
			[]string{"tools/v1/a.bin", "tools/v1/b.bin"}, "tools/v1/"},
		{"mvn", []string{"groupId", "artifactId", "Version"}, []formPart{fieldPart("group", "com.example"), fieldPart("artifact", "app"), fieldPart("version", "1.0"),
			filePart("app-1.0.jar", "jar"), filePart("pom.xml", "<project/>")},
			[]string{"com/example/app/1.0/app-1.0.jar", "com/example/app/1.0/app-1.0.pom"}, "com/example/app/1.0/"},
		{"py", []string{"Files"}, []formPart{filePart("Demo_Pkg-1.0-py3-none-any.whl", wheel(t, "Demo_Pkg", "1.0"))},
			[]string{"demo-pkg/1.0/Demo_Pkg-1.0-py3-none-any.whl"}, "demo-pkg/1.0/Demo_Pkg-1.0-py3-none-any.whl"},
		{"charts", []string{"Files"}, []formPart{filePart("web-0.1.0.tgz", string(fakeupstream.HelmChart(t, "web", "0.1.0", "")))}, []string{"charts/web/web-0.1.0.tgz"}, "charts/web/web-0.1.0.tgz"},
		{"channel", []string{"Platform", "Files"}, []formPart{fieldPart("subdir", "noarch"), filePart("old-tool-1.0-0.tar.bz2", string(fakeupstream.OldCondaPackage)),
			filePart("web-1.0-0.conda", string(fakeupstream.CondaFile(t, fakeupstream.CondaPackage{Name: "web", Version: "1.0", Build: "0", Subdir: "noarch"})))},
			[]string{"noarch/old-tool-1.0-0.tar.bz2", "noarch/web-1.0-0.conda"}, "noarch/"},
		{"alp", []string{"Architecture", "Files"}, []formPart{fieldPart("arch", "x86_64"), filePart("web-1.0-r0.apk", string(fakeupstream.APKFile(t, fakeupstream.APKPackage{Name: "web", Version: "1.0-r0", Arch: "x86_64"})))},
			[]string{"x86_64/web-1.0-r0.apk"}, "x86_64/web-1.0-r0.apk"},
		{"gems", []string{"Files", "gem push"}, []formPart{filePart("web-1.0-java.gem", string(fakeupstream.GemFile(t, fakeupstream.Gem{Name: "web", Version: "1.0", Platform: "java"})))},
			[]string{"gems/web-1.0-java.gem"}, "gems/web-1.0-java.gem"},
		{"tf", []string{"Name", "Version", "Files"}, []formPart{fieldPart("tfname", "Corp/web"), fieldPart("version", "1.0.0"),
			filePart("terraform-provider-web_1.0.0_linux_amd64.zip", string(fakeupstream.TerraformZip(t, "web", "1.0.0", ""))),
			filePart("terraform-provider-web_1.0.0_darwin_arm64.zip", string(fakeupstream.TerraformZip(t, "web", "1.0.0", "")))},
			[]string{"v1/providers/corp/web/1.0.0/terraform-provider-web_1.0.0_darwin_arm64.zip", "v1/providers/corp/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip"}, "v1/providers/corp/web/1.0.0/"},
		{"tfmod", []string{"Name"}, []formPart{fieldPart("tfname", "corp/net/aws"), fieldPart("version", "1.0.0"), filePart("net-1.0.0.tar.gz", string(fakeupstream.TerraformModule(t, ".tar.gz", "x")))},
			[]string{"v1/modules/corp/net/aws/1.0.0/module.tar.gz"}, "v1/modules/corp/net/aws/1.0.0/module.tar.gz"},
		{"php", []string{"Name", "Version"}, []formPart{fieldPart("composername", "Corp/Web"), fieldPart("version", "1.0.0"), filePart("web-main.zip", string(fakeupstream.ComposerZip(t, "", map[string]any{"name": "corp/web"})))},
			[]string{"dists/corp/web/1.0.0.zip"}, "dists/corp/web/1.0.0.zip"},
		{"spm", []string{"Name", "Version"}, []formPart{fieldPart("swiftname", "Corp.Web"), fieldPart("version", "1.0.0"), filePart("web.zip", string(fakeupstream.SwiftPackage(t, "web", "1.0.0")))},
			[]string{"corp/web/1.0.0.zip"}, "corp/web/1.0.0.zip"},
		{"rpkgs", []string{"R version", "macOS build", "R CMD build"}, []formPart{fieldPart("rversion", ""), fieldPart("macplatform", ""), filePart("web_1.0-2.tar.gz", string(fakeupstream.CRANSource(t, "web", "1.0-2", nil)))},
			[]string{"src/contrib/web_1.0-2.tar.gz"}, "src/contrib/web_1.0-2.tar.gz"},
		{"rbins", []string{"R version"}, []formPart{fieldPart("rversion", "4.4"), fieldPart("macplatform", "big-sur-arm64"),
			filePart("web_1.0-2.zip", string(fakeupstream.CRANWindowsBinary(t, "web", "1.0-2", nil))), filePart("web_1.0-2.tgz", string(fakeupstream.CRANMacBinary(t, "web", "1.0-2", nil)))},
			[]string{"bin/macosx/big-sur-arm64/contrib/4.4/web_1.0-2.tgz", "bin/windows/contrib/4.4/web_1.0-2.zip"}, "bin/"},
		{"hexpkgs", []string{"Files", "mix hex.build"}, []formPart{filePart("web-1.0.0.tar", string(uploadHexTarball(t, "web", "1.0.0")))},
			[]string{"tarballs/web-1.0.0.tar"}, "tarballs/web-1.0.0.tar"},
		{"cols", []string{"Files", "ansible-galaxy collection build"}, []formPart{filePart("corp-web-1.0.0.tar.gz", string(fakeupstream.AnsibleCollection(t, "corp", "web", "1.0.0", nil)))},
			[]string{"download/corp-web-1.0.0.tar.gz"}, "download/corp-web-1.0.0.tar.gz"},
		{"dart", []string{"Files", "pubspec.yaml"}, []formPart{filePart("corp_web-1.0.0.tar.gz", string(fakeupstream.PubArchive(t, "name: corp_web\nversion: 1.0.0\n", nil)))},
			[]string{"packages/corp_web/versions/1.0.0.tar.gz"}, "packages/corp_web/versions/1.0.0.tar.gz"},
		{"deb", []string{"Distribution", "Component"}, []formPart{fieldPart("distribution", "testing"), fieldPart("component", "main"),
			filePart("hello_1.0_amd64.deb", string(fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")))},
			[]string{"pool/testing/main/h/hello/hello_1.0_amd64.deb"}, "pool/testing/main/h/hello/hello_1.0_amd64.deb"},
		{"rpms", []string{"Files"}, []formPart{filePart("hello-1.0-1.noarch.rpm", string(rpm))}, nil, ""},
	} {
		path := "/ui/hosted/" + tt.repo + "/upload"
		expect(t, tt.repo+" form", e.get(t, path, c), http.StatusOK, append(tt.labels, `enctype="multipart/form-data"`, "512.0 MiB")...)
		expect(t, tt.repo+" page links it", e.get(t, "/ui/repositories/"+tt.repo, c), http.StatusOK, `href="`+path+`"`)
		expect(t, tt.repo+" content links it", e.get(t, "/ui/hosted/"+tt.repo, c), http.StatusOK, `href="`+path+`"`)
		form := uploadBody(t, csrf, tt.parts...)
		r := e.upload(t, path, c, form)
		if tt.stored == nil { // Where rpm stores it is its own business.
			tt.stored = e.stored(t, tt.repo)
			tt.to = strings.Join(tt.stored, "")
		}
		to := "/ui/hosted/" + tt.repo + "/files?" + url.Values{"done": {"uploaded"}, "prefix": {tt.to}}.Encode()
		hpRedirect(t, tt.repo+" upload", r, to)
		e.wantStored(t, tt.repo, tt.repo, tt.stored...)
		expect(t, tt.repo+" files", e.get(t, to, c), http.StatusOK, "Uploaded.", tt.stored[0], "alice")
		if got := strings.Count(e.audit.String(), `"repo":"`+tt.repo+`"`); got != len(tt.stored) {
			t.Errorf("%s: %d audit events, want one a file", tt.repo, got)
		}
	}
	if s := e.audit.String(); !strings.Contains(s, "hosted_publish") || !strings.Contains(s, "127.0.0.1") || strings.Contains(s, `"principal":"anonymous"`) {
		t.Errorf("audit log:\n%s", s)
	}
	v, err := e.store.GetHostedVersion(t.Context(), "py", "demo-pkg", "1")
	if err != nil || !strings.Contains(string(v.Metadata), `"requires_python":"\u003e=3.9"`) || !strings.Contains(string(v.Metadata), "a test wheel") {
		t.Errorf("stored metadata of the wheel = %s, %v", v.Metadata, err)
	}
	// The PUT that carries a wheel is the form's own: no client has it.
	if r := e.send(t, http.MethodPut, "/repository/py/Demo_Pkg-2.0-py3-none-any.whl", nil, map[string]string{"Authorization": "Bearer " + tokenAdmin}); r.code == http.StatusCreated || r.code == http.StatusOK {
		t.Errorf("a client's PUT of a wheel = %d", r.code)
	}
}

// What was typed stays, and each refusal lands on its field or file with
// the repository's own words; nothing is stored.
func TestUploadRefusals(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		with, err := config.Parse(strings.NewReader(strings.Replace(testConfig(t, "http://127.0.0.1:1", "http://127.0.0.1:2", true), "  rules:\n",
			"  rules:\n    - {name: licences, type: licence, licence: {deny: [AGPL-3.0-only]}}\n", 1)))
		if err != nil {
			t.Fatal(err)
		}
		c.Policy = with.Policy
	})
	c, csrf := e.signIn(t, "alice", "admins")
	createHosted(t, e, "files", config.FormatGeneric, func(r *config.Repository) { r.Hosted.MaxUploadBytes = 1000 })
	createHosted(t, e, "full", config.FormatGeneric, func(r *config.Repository) { r.Quota = &config.RepositoryQuota{MaxBytes: 10} })
	createHosted(t, e, "mvn", config.FormatMaven, nil)
	createHosted(t, e, "py", config.FormatPyPI, func(r *config.Repository) { r.Policy = []string{"licences"} })
	createHosted(t, e, "charts", config.FormatHelm, nil)
	createHosted(t, e, "channel", config.FormatConda, nil)
	createHosted(t, e, "gems", config.FormatRubyGems, nil)
	createHosted(t, e, "tf", config.FormatTerraform, nil)
	createHosted(t, e, "php", config.FormatComposer, nil)
	createHosted(t, e, "dart", config.FormatPub, nil)
	createHosted(t, e, "spm", config.FormatSwift, nil)
	tfNames := func(n, v string) []formPart { return []formPart{fieldPart("tfname", n), fieldPart("version", v)} }
	gav := func(g, a, v string) []formPart {
		return []formPart{fieldPart("group", g), fieldPart("artifact", a), fieldPart("version", v)}
	}
	many := []formPart{fieldPart("folder", "many")}
	for i := range 17 {
		many = append(many, filePart(fmt.Sprintf("f%02d", i), "x"))
	}
	for _, tt := range []struct {
		name, repo string
		parts      []formPart
		code       int
		contains   []string
		kept       int // files stored before the refusal
	}{
		{"no file", "files", []formPart{fieldPart("folder", "tools"), filePart("", "")}, 400, []string{"Choose at least one file.", `value="tools"`}, 0},
		{"nothing at all", "files", nil, 400, []string{"Choose at least one file."}, 0},
		{"no platform", "channel", []formPart{filePart("a-1-0.conda", "x")}, 400, []string{"Required."}, 0},
		{"no such platform", "channel", []formPart{fieldPart("subdir", "../linux-64"), filePart("a-1-0.conda", "x")}, 400, []string{"Not a platform"}, 0},
		{"another platform", "channel", []formPart{fieldPart("subdir", "linux-64"), filePart("old-tool-1.0-0.tar.bz2", string(fakeupstream.OldCondaPackage))}, 400, []string{"for noarch, and not for linux-64"}, 0},
		{"a gem of another name", "gems", []formPart{filePart("web-2.0.gem", string(fakeupstream.GemFile(t, fakeupstream.Gem{Name: "web", Version: "1.0"})))}, 400, []string{"web-1.0"}, 0},
		{"no gem", "gems", []formPart{filePart("web-2.0.tgz", "x")}, 400, []string{"end in .gem"}, 0},
		{"no name or version", "tf", []formPart{filePart("a.zip", "x")}, 400, []string{"Required."}, 0},
		{"bad name and version", "tf", append(tfNames("web", "v1"), filePart("a.zip", "x")), 400, []string{"Not a name", "Not a version"}, 0},
		{"another provider's zip", "tf", append(tfNames("corp/web", "1.0.0"), filePart("terraform-provider-db_1.0.0_linux_amd64.zip", "x")), 400, []string{"must be named as the hint says"}, 0},
		{"composer without a name", "php", []formPart{filePart("a.zip", "x")}, 400, []string{"Required."}, 0},
		{"composer bad name and version", "php", []formPart{fieldPart("composername", "web"), fieldPart("version", "one two"), filePart("a.zip", "x")}, 400, []string{"Not a name", "Not a version"}, 0},
		{"composer no zip", "php", []formPart{fieldPart("composername", "corp/web"), fieldPart("version", "1.0.0"), filePart("a.zip", "x")}, 400, []string{"not a usable package"}, 0},
		{"swift name without a scope", "spm", []formPart{fieldPart("swiftname", "web"), fieldPart("version", "1.0.0"), filePart("web.zip", "x")}, 400, []string{"Not a package identifier"}, 0},
		{"swift no archive", "spm", []formPart{fieldPart("swiftname", "corp.web"), fieldPart("version", "1.0.0"), filePart("web.zip", "x")}, 400, []string{"not a usable source archive"}, 0},
		{"pub archive named otherwise", "dart", []formPart{filePart("package.tar.gz", "x")}, 400, []string{"The name must be"}, 0},
		{"pub archive of another version", "dart", []formPart{filePart("corp_web-2.0.0.tar.gz", string(fakeupstream.PubArchive(t, "name: corp_web\nversion: 1.0.0\n", nil)))}, 400, []string{"says it is corp_web 1.0.0"}, 0},
		{"pub no archive", "dart", []formPart{filePart("corp_web-2.0.0.tar.gz", "x")}, 400, []string{"not gzip"}, 0},
		{"no zip", "tf", append(tfNames("corp/net/aws", "1.0.0"), filePart("m.zip", "x")), 400, []string{"not a usable archive"}, 0},
		{"folder traversal", "files", []formPart{fieldPart("folder", "../../etc"), filePart("passwd", "x")}, 400, []string{"Not a folder path", `value="../../etc"`, "<code>passwd</code>"}, 0},
		{"folder with a dot segment", "files", []formPart{fieldPart("folder", "a/./b"), filePart("x", "x")}, 400, []string{"Not a folder path"}, 0},
		{"folder with a doubled slash", "files", []formPart{fieldPart("folder", "a//b"), filePart("x", "x")}, 400, []string{"Not a folder path"}, 0},
		{"folder with a backslash", "files", []formPart{fieldPart("folder", `a\..\b`), filePart("x", "x")}, 400, []string{"Not a folder path"}, 0},
		{"folder of markup", "files", []formPart{fieldPart("folder", `"><script src=x>`), filePart("x", "x")}, 400, []string{"Not a folder path", `value="&#34;&gt;&lt;script src=x&gt;"`}, 0},
		{"file name with a path", "files", []formPart{fieldPart("filename", "../x"), filePart("a", "x")}, 400, []string{"Not a file name"}, 0},
		{"file name for two", "files", []formPart{fieldPart("filename", "one"), filePart("a", "x"), filePart("b", "x")}, 400, []string{"for one file only", "Stored before that", "<code>one</code>"}, 1},
		{"file called ..", "files", []formPart{filePart("..", "x")}, 400, []string{"cannot store a file of this name"}, 0},
		{"file with a backslash path", "files", []formPart{filePart(`C:\\temp\\x.bin`, "x")}, 400, []string{"cannot store a file of this name"}, 0},
		{"file with a space", "files", []formPart{filePart("my file.bin", "x")}, 400, []string{"cannot store a file of this name"}, 0},
		{"too large", "files", []formPart{filePart("big", strings.Repeat("x", 1001)), filePart("next", "x")}, 413, []string{"limit of 1000 bytes", "<code>next</code>"}, 0},
		{"too many files", "files", many, 400, []string{"at most 16 files", "<code>f16</code>", "many/f15"}, 16},
		{"unknown field", "files", []formPart{fieldPart("path", "x"), filePart("x", "x")}, 400, []string{"not expected"}, 0},
		{"field twice", "files", []formPart{fieldPart("folder", "a"), fieldPart("folder", "b"), filePart("x", "x")}, 400, []string{"not expected"}, 0},
		{"field after a file", "files", []formPart{filePart("late", "x"), fieldPart("folder", "a")}, 400, []string{"not expected", "<code>late</code>"}, 1},
		{"field not text", "files", []formPart{fieldPart("folder", "\xff"), filePart("x", "x")}, 400, []string{"not UTF-8"}, 0},
		{"fields too long", "files", []formPart{fieldPart("folder", strings.Repeat("a", 70<<10)), filePart("x", "x")}, 413, []string{"fields are too long"}, 0},
		{"quota", "full", []formPart{filePart("a", strings.Repeat("x", 11))}, 403, []string{"quota"}, 0},
		{"maven without coordinates", "mvn", []formPart{filePart("a-1.jar", "x")}, 400, []string{"Required.", `aria-invalid="true"`, `id="group-error"`}, 0},
		{"maven bad coordinates", "mvn", append(gav("com/example", "..", "1 0"), filePart("a-1.jar", "x")), 400, []string{"Not a groupId", "Not an artifactId", "Not a version", `value="com/example"`}, 0},
		{"maven other file", "mvn", append(gav("com.example", "app", "1.0"), filePart("app-2.0.jar", "x")), 400, []string{"start with app-1.0", `value="com.example"`}, 0},
		{"maven checksum", "mvn", append(gav("com.example", "app", "1.0"), filePart("app-1.0.jar.sha1", "x")), 400, []string{"Checksum files are not uploaded"}, 0},
		{"maven metadata", "mvn", append(gav("com.example", "app", "1.0"), filePart("maven-metadata.xml", "x")), 400, []string{"must be pom.xml or start with"}, 0},
		{"policy", "py", []formPart{filePart("blocked-1.0-py3-none-any.whl", wheel(t, "blocked", "1.0", "License-Expression: AGPL-3.0-only"))}, 403, []string{"refused by policy rule licences", "AGPL-3.0-only"}, 0},
		{"not a wheel", "py", []formPart{filePart("a.txt", "x")}, 400, []string{"files that end in .whl"}, 0},
		{"wheel without a version", "py", []formPart{filePart("a.whl", "x")}, 400, []string{"is not the name of a wheel"}, 0},
		{"wheel that is none", "py", []formPart{filePart("good-1.0-py3-none-any.whl", "x")}, 400, []string{"no readable METADATA"}, 0},
		{"wheel of another project", "py", []formPart{filePart("good-1.0-py3-none-any.whl", wheel(t, "other", "1.0"))}, 400, []string{"the metadata in the file says"}, 0},
		{"chart that is none", "charts", []formPart{filePart("web-0.1.0.tgz", "x")}, 400, []string{"web-0.1.0.tgz: "}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := len(e.stored(t, tt.repo))
			form := uploadBody(t, csrf, tt.parts...)
			r := e.upload(t, "/ui/hosted/"+tt.repo+"/upload", c, form)
			expect(t, tt.name, r, tt.code, append(tt.contains, `role="alert"`, `enctype="multipart/form-data"`)...)
			if n := len(e.stored(t, tt.repo)) - before; n != tt.kept {
				t.Errorf("%d files stored, want %d: %q", n, tt.kept, e.stored(t, tt.repo))
			}
		})
	}
	if s := e.logs.String(); strings.Contains(s, "level=ERROR") {
		t.Errorf("a refusal is logged as a failure:\n%s", s)
	}
}

// A file that exists is refused or replaced as the repository's deployment
// policy says; a read-only repository and one of another kind have no form.
func TestUploadDeployment(t *testing.T) {
	e := newEnv(t, true)
	c, csrf := e.signIn(t, "alice", "admins")
	createHosted(t, e, "once", config.FormatGeneric, nil)
	createHosted(t, e, "again", config.FormatGeneric, func(r *config.Repository) { r.Hosted.Deployment = config.DeployAllowRedeploy })
	createHosted(t, e, "frozen", config.FormatGeneric, func(r *config.Repository) { r.Hosted.Deployment = config.DeployReadOnly })
	createHosted(t, e, "js", config.FormatNPM, nil)
	send := func(repo string, files ...string) reply {
		t.Helper()
		var parts []formPart
		for _, f := range files {
			parts = append(parts, filePart(f, "body of "+f+time.Now().String()))
		}
		form := uploadBody(t, csrf, parts...)
		return e.upload(t, "/ui/hosted/"+repo+"/upload", c, form)
	}
	expect(t, "once form", e.get(t, "/ui/hosted/once/upload", c), http.StatusOK, "not replaced")
	expect(t, "again form", e.get(t, "/ui/hosted/again/upload", c), http.StatusOK, "is replaced.")
	hpRedirect(t, "first", send("once", "b"), "/ui/hosted/once/files?done=uploaded&prefix=b")
	// A partial failure: a stays, b is refused, c is not tried.
	expect(t, "second", send("once", "a", "b", "c"), http.StatusConflict, "choose the remaining files again", "Not everything was uploaded.", "<code>a</code>", "b: ", "exists", "Not tried:", "<code>c</code>")
	e.wantStored(t, "after a refusal", "once", "a", "b")
	send("again", "b")
	r := send("again", "a", "b")
	hpRedirect(t, "redeploy", r, "/ui/hosted/again/files?done=replaced&prefix=")
	expect(t, "redeployed", e.get(t, r.header.Get("Location"), c), http.StatusOK, "replaced an earlier one")

	expect(t, "read-only form", e.get(t, "/ui/hosted/frozen/upload", c), http.StatusConflict, "read-only")
	expect(t, "read-only upload", send("frozen", "a"), http.StatusConflict, "read-only")
	expect(t, "npm", e.get(t, "/ui/hosted/js/upload", c), http.StatusNotFound, "takes its own client")
	expect(t, "proxy", e.get(t, "/ui/hosted/npm/upload", c), http.StatusNotFound, "Only hosted repositories")
	expect(t, "missing", e.get(t, "/ui/hosted/none/upload", c), http.StatusNotFound, "There is no such repository.")
	for _, repo := range []string{"frozen", "js", "npm"} {
		hpAbsent(t, repo+" page", e.get(t, "/ui/repositories/"+repo, c), "Upload files")
	}

	// A group links to its writable member.
	if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: "all", Format: config.FormatGeneric, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"again", "once"}, WritableMember: "once"}}); err != nil {
		t.Fatal(err)
	}
	expect(t, "group page", e.get(t, "/ui/repositories/all", c), http.StatusOK, `href="/ui/hosted/once/upload"`)
	expect(t, "group form", e.get(t, "/ui/hosted/all/upload", c), http.StatusNotFound, "is a group")
}

// The token and the origin are checked before anything of a file is read.
func TestUploadCSRF(t *testing.T) {
	e := newEnv(t, true)
	c, csrf := e.signIn(t, "alice", "admins")
	createHosted(t, e, "files", config.FormatGeneric, nil)
	const path = "/ui/hosted/files/upload"
	file := filePart("a", "x")
	for _, tt := range []struct {
		name  string
		csrf  string
		parts []formPart
		hdr   []string
	}{
		{"no token", "", []formPart{file}, nil},
		{"wrong token", "wrong", []formPart{file}, nil},
		{"token after the file", "", []formPart{file, fieldPart("csrf", csrf)}, nil},
		{"token after a field", "", []formPart{fieldPart("folder", "x"), fieldPart("csrf", csrf), file}, nil},
		{"token as a file", "", []formPart{{name: "files", file: "csrf", body: csrf}, file}, nil},
		{"token in a header only", "", []formPart{file}, []string{"X-CSRF-Token", csrf}},
		{"other origin", csrf, []formPart{file}, []string{"Origin", "https://evil.example"}},
		{"null origin", csrf, []formPart{file}, []string{"Origin", "null"}},
		{"no origin", csrf, []formPart{file}, []string{"Origin", ""}},
		{"not multipart", csrf, []formPart{file}, []string{"Content-Type", "application/x-www-form-urlencoded"}},
		{"no boundary", csrf, []formPart{file}, []string{"Content-Type", "multipart/form-data"}},
	} {
		form := uploadBody(t, tt.csrf, tt.parts...)
		expect(t, tt.name, e.upload(t, path, c, form, tt.hdr...), http.StatusForbidden, "Request refused")
	}
	form := uploadBody(t, csrf, file)
	expect(t, "signed out", e.upload(t, path, nil, form), http.StatusUnauthorized, "Signed out")
	form = uploadBody(t, "", file)
	expect(t, "a token", e.upload(t, path, nil, form, "Authorization", "Bearer "+tokenAdmin), http.StatusForbidden, "for people who signed in")
	e.wantStored(t, "after refusals", "files")

	// The answer to a wrong token does not wait for the file.
	pr, pw := io.Pipe()
	defer pw.Close()
	w := multipart.NewWriter(pw)
	go func() {
		writeHead(w, "wrong")
		_, _ = w.CreateFormFile("files", "never-ends")
	}()
	expect(t, "wrong token, endless file", e.upload(t, path, c, sentForm{contentType: w.FormDataContentType(), body: pr, length: 1 << 40}), http.StatusForbidden, "Request refused")
}

func writeHead(w *multipart.Writer, csrf string) { _ = w.WriteField("csrf", csrf) }

// Someone uploads with exactly the rights they have as a client: a
// publisher of the repository, whatever they may read.
func TestUploadRoles(t *testing.T) {
	e := newEnvConfig(t, true, nil, rolesConfig(t))
	for _, r := range []string{"mine", "other"} {
		createHosted(t, e, r, config.FormatGeneric, nil)
	}
	const path = "/ui/hosted/mine/upload"
	for i, tt := range []struct {
		name, group string
		role        meta.RepositoryRole
		want        int // of the form; an upload is 303 for 200
	}{
		{"admin", "admins", "", 200},
		{"viewer", "viewers", "", 403},
		{"viewer who publishes", "viewers", meta.RepositoryPublisher, 200},
		{"reader", "team", meta.RepositoryReader, 403},
		{"publisher", "team", meta.RepositoryPublisher, 200},
		{"maintainer", "team", meta.RepositoryMaintainer, 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var id int64
			if tt.role != "" {
				b, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.ClaimSubject(e.idp.URL, tt.group),
					Source: meta.RepositoryAtRuntime, Repository: "mine", Role: tt.role, CreatedAt: time.Now(), CreatedBy: "alice"})
				if err != nil {
					t.Fatal(err)
				}
				id = b.ID
			}
			c, csrf := e.signIn(t, fmt.Sprintf("user%d", i), tt.group)
			expect(t, "form", e.get(t, path, c), tt.want)
			page := e.get(t, "/ui/repositories/mine", c)
			if got := strings.Contains(page.body, "Upload files"); got != (tt.want == 200) {
				t.Errorf("the repository's page links the form: %t", got)
			}
			name := fmt.Sprintf("f%d", i)
			form := uploadBody(t, csrf, filePart(name, "x"))
			want := tt.want
			if want == 200 {
				want = http.StatusSeeOther
			}
			expect(t, "upload", e.upload(t, path, c, form), want)
			if got := slices.Contains(e.stored(t, "mine"), name); got != (tt.want == 200) {
				t.Errorf("stored: %t", got)
			}
			if tt.group == "team" {
				form = uploadBody(t, csrf, filePart(name, "x"))
				expect(t, "another repository", e.upload(t, "/ui/hosted/other/upload", c, form), http.StatusNotFound)
			}
			if id != 0 {
				if _, err := e.store.DeleteRoleBinding(t.Context(), id); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Rights that end while a file is on its way end the upload: the file is
// not published, the ones before it stay.
func TestUploadRevokedMeanwhile(t *testing.T) {
	e := newEnv(t, true)
	createHosted(t, e, "files", config.FormatGeneric, nil)
	c, csrf := e.signIn(t, "bob", "admins")
	pr, pw := io.Pipe()
	w := multipart.NewWriter(pw)
	go func() {
		writeHead(w, csrf)
		a, _ := w.CreateFormFile("files", "a")
		_, _ = io.WriteString(a, "a")
		b, _ := w.CreateFormFile("files", "b")
		_, _ = b.Write(bytes.Repeat([]byte("b"), 1<<20))
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if fs, _ := e.store.ListHostedFiles(context.Background(), meta.HostedFileFilter{Repo: "files", Limit: 10}); len(fs) == 1 {
				break
			}
		}
		_, _ = e.store.DeleteExpiredSessions(context.Background(), time.Now().Add(100*time.Hour), time.Now().Add(100*time.Hour))
		_, _ = b.Write([]byte("end"))
		_ = w.Close()
		_ = pw.Close()
	}()
	r := e.upload(t, "/ui/hosted/files/upload", c, sentForm{contentType: w.FormDataContentType(), body: pr})
	expect(t, "revoked", r, http.StatusUnauthorized, "Your session ended", "<code>a</code>")
	hpAbsent(t, "revoked", r, `enctype="multipart/form-data"`)
	e.wantStored(t, "after the session ended", "files", "a")
}

// A form cut short publishes nothing of the file it was cut in.
func TestUploadCutShort(t *testing.T) {
	e := newEnv(t, true)
	createHosted(t, e, "files", config.FormatGeneric, nil)
	c, csrf := e.signIn(t, "bob", "admins")
	form := uploadBody(t, csrf, filePart("a", "whole"), filePart("b", strings.Repeat("x", 5000)))
	b, _ := io.ReadAll(form.body)
	r := e.upload(t, "/ui/hosted/files/upload", c, sentForm{contentType: form.contentType, body: bytes.NewReader(b[:len(b)-1000])})
	expect(t, "cut in b", r, http.StatusBadRequest, "b: The upload was cut short", "<code>a</code>")
	e.wantStored(t, "after a cut", "files", "a")
	// Cut after a whole file, before the form's end.
	form = uploadBody(t, csrf, filePart("c", "whole"))
	b, _ = io.ReadAll(form.body)
	r = e.upload(t, "/ui/hosted/files/upload", c, sentForm{contentType: form.contentType, body: bytes.NewReader(b[:len(b)-4])})
	expect(t, "cut before the end", r, http.StatusBadRequest, "cut short", "<code>c</code>")
}

// A failure of the store is a 500 that says nothing of it.
func TestUploadStoreFailure(t *testing.T) {
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store { return failingPublish{s} })
	createHosted(t, e, "files", config.FormatGeneric, nil)
	c, csrf := e.signIn(t, "bob", "admins")
	form := uploadBody(t, csrf, filePart("a", "x"))
	r := e.upload(t, "/ui/hosted/files/upload", c, form)
	expect(t, "store failure", r, http.StatusInternalServerError, "The server failed to store the file")
	hpAbsent(t, "store failure", r, "secret-dsn")
}

type failingPublish struct{ *testutil.Store }

func (failingPublish) PutHosted(context.Context, meta.HostedPublish) (meta.HostedPutResult, error) {
	return meta.HostedPutResult{}, fmt.Errorf("connect secret-dsn")
}

func uploadHexTarball(t *testing.T, name, version string) []byte {
	t.Helper()
	b, _, _ := fakeupstream.HexTarball(t, fakeupstream.HexPackage{Name: name, Version: version, Licences: []string{"MIT"}})
	return b
}
