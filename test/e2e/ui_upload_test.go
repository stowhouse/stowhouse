//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// uploadConfig is a node people upload to, formatted as
// repositoryRolesConfig: %[1]q base URL, %[2]q and %[3]s the identity
// provider and its client, %[4]s the sha256 of a token that reads, %[5]q
// the Maven upstream.
const uploadConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: files, format: generic, type: hosted, hosted: {max_upload_bytes: 1048576}}
  - {name: py, format: pypi, type: hosted}
  - {name: jars, format: maven, type: hosted}
  - {name: central, format: maven, type: proxy, upstream: {url: %[5]q}}
  - {name: maven, format: maven, type: group, group: {members: [jars, central], writable_member: jars}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  repository_roles: {enabled: true}
  tokens:
    - {name: reader, sha256: %[4]s, repositories: ["*"]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
`

// uploadFile is one file of an upload form.
type uploadFile struct {
	name string
	body []byte
}

// uploadForm writes the form as a browser does: the CSRF token, the fields
// in order (name, value, ...), then the files.
func uploadForm(w *multipart.Writer, csrf string, fields []string, files ...uploadFile) error {
	fields = append([]string{"csrf", csrf}, fields...)
	for i := 0; i < len(fields); i += 2 {
		if err := w.WriteField(fields[i], fields[i+1]); err != nil {
			return err
		}
	}
	for _, f := range files {
		p, err := w.CreateFormFile("files", f.name)
		if err != nil {
			return err
		}
		if _, err := p.Write(f.body); err != nil {
			return err
		}
	}
	return w.Close()
}

// upload sends the upload form of repo with plain HTTP.
func (br *browser) upload(t *testing.T, repo string, fields []string, files ...uploadFile) page {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if err := uploadForm(w, br.csrf, fields, files...); err != nil {
		t.Fatal(err)
	}
	return br.do(t, http.MethodPost, "/ui/hosted/"+repo+"/upload", w.FormDataContentType(), b.String(), nil)
}

// TestUIUpload uploads through the web UI's form on one replica, as someone
// whose only right is to publish, and has curl, uv, pip and mvn download and
// install the packages from the other (ADR 0084).
func TestUIUpload(t *testing.T) {
	t.Parallel()
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	addPlexusUtils(t, up, old)
	token, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(uploadConfig, baseURL, idp.URL, idp.ClientID, digest, up.URL)
	})
	admin := signInUI(t, idp, a, "alice", "stowhouse-admins")
	for _, repo := range []string{"files", "py", "jars"} {
		r := admin.do(t, http.MethodPost, "/api/v1/role-bindings", "application/json",
			`{"repository": "`+repo+`", "role": "publisher", "claim_value": "team"}`, map[string]string{"X-CSRF-Token": admin.csrf})
		if r.code != http.StatusCreated {
			t.Fatalf("bind team to %s = %d\n%s", repo, r.code, r.body)
		}
	}
	pat := signInUI(t, idp, a, "pat", "team")
	uploaded := func(t *testing.T, p page) {
		t.Helper()
		if p.code != http.StatusOK || !strings.HasSuffix(p.path, "/files") || !strings.Contains(p.body, "Uploaded.") {
			t.Fatalf("upload ended at %d %s\n%s", p.code, p.path, p.body)
		}
	}

	t.Run("generic, curl", func(t *testing.T) {
		curl := testutil.LookClient(t, "curl")
		body := []byte("tool \x00\r\n--not-the-boundary\r\n")
		uploaded(t, pat.upload(t, "files", []string{"folder", "tools/v1", "filename", ""}, uploadFile{"tool.bin", body}))
		cmd := exec.CommandContext(t.Context(), curl, "-sSf", "-H", "@-", b.url+"/repository/files/tools/v1/tool.bin") //nolint:gosec // Test client.
		cmd.Stdin = strings.NewReader("Authorization: Bearer " + token + "\n")
		out, err := cmd.Output()
		if err != nil || !bytes.Equal(out, body) {
			t.Fatalf("curl: %v, %q", err, out)
		}
		p := pat.upload(t, "files", []string{"folder", "tools/v1"}, uploadFile{"new.bin", body}, uploadFile{"tool.bin", body}, uploadFile{"last.bin", body})
		if p.code != http.StatusConflict || !strings.Contains(p.body, "tools/v1/new.bin") || !strings.Contains(p.body, "last.bin") || !strings.Contains(p.body, `value="tools/v1"`) {
			t.Errorf("a file that exists = %d\n%s", p.code, p.body)
		}
		// Several times the limit: the answer still arrives.
		if p := pat.upload(t, "files", nil, uploadFile{"big.bin", make([]byte, 20<<20)}); p.code != http.StatusRequestEntityTooLarge || !strings.Contains(p.body, "1048576 bytes") {
			t.Errorf("a file over the limit = %d\n%s", p.code, p.body)
		}
	})

	t.Run("an upload longer than a page's time", func(t *testing.T) {
		t.Parallel()
		pr, pw := io.Pipe()
		w := multipart.NewWriter(pw)
		go func() {
			_ = w.WriteField("csrf", pat.csrf)
			p, _ := w.CreateFormFile("files", "slow.bin")
			for range 34 {
				time.Sleep(time.Second)
				_, _ = p.Write(make([]byte, 1000))
			}
			_ = w.Close()
			_ = pw.Close()
		}()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, a.url+"/ui/hosted/files/upload", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.Header.Set("Origin", a.url)
		resp, err := (&http.Client{Jar: pat.client.Jar}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if body, err := io.ReadAll(resp.Body); err != nil || !strings.Contains(string(body), "Uploaded.") {
			t.Errorf("a slow upload = %d %v\n%s", resp.StatusCode, err, body)
		}
	})

	t.Run("pypi, uv and pip", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		python := testutil.LookClient(t, "python3")
		dir := writeProject(t, "stw-form-lib", "0.1.0")
		if out, err := uvRun(t, uv, dir, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		var files []uploadFile
		for _, n := range []string{"stw_form_lib-0.1.0-py3-none-any.whl", "stw_form_lib-0.1.0.tar.gz"} {
			body, err := os.ReadFile(filepath.Join(dir, "dist", n)) //nolint:gosec // A file uv just built.
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, uploadFile{n, body})
		}
		uploaded(t, pat.upload(t, "py", nil, files...))
		index := withToken(t, b.url+"/repository/py/simple/", token)
		for name, only := range map[string]string{"wheel": "--only-binary", "sdist": "--no-binary"} {
			target := t.TempDir()
			out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, only, "stw-form-lib", "--target", target, "--index-url", index, "stw-form-lib")
			if err != nil || !exists(filepath.Join(target, "stw_form_lib/__init__.py")) {
				t.Errorf("uv pip install of the %s: %v\n%s", name, err, out)
			}
		}
		venv := filepath.Join(t.TempDir(), "venv")
		if out, err := uvRun(t, python, t.TempDir(), "-m", "venv", venv); err != nil {
			t.Fatalf("python3 -m venv: %v\n%s", err, out)
		}
		if out, err := pipRun(t, filepath.Join(venv, "bin", "pip"), "install", "--no-cache-dir", "--only-binary", ":all:", "--index-url", index, "stw-form-lib"); err != nil {
			t.Errorf("pip install: %v\n%s", err, out)
		}
	})

	t.Run("maven, mvn", func(t *testing.T) {
		mvn := mavenTools(t)
		uploaded(t, pat.upload(t, "jars", []string{"group", "e2e.hosted", "artifact", "parent", "version", "1.0"},
			uploadFile{"pom.xml", hostedPOM("parent", "1.0", "pom")}))
		uploaded(t, pat.upload(t, "jars", []string{"group", "e2e.hosted", "artifact", "ext", "version", "1.0"},
			uploadFile{"ext-1.0.jar", emptyJar(t)}, uploadFile{"pom.xml", hostedPOM("ext", "1.0", "jar")}))
		e := newMavenEnv(t, mvn, b.url+"/repository/maven", token)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>e2e.hosted</groupId><artifactId>parent</artifactId><version>1.0</version><relativePath/></parent>
  <artifactId>app</artifactId>
  <packaging>pom</packaging>
  <build><extensions><extension><groupId>e2e.hosted</groupId><artifactId>ext</artifactId><version>1.0</version></extension></extensions></build>
</project>
`), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := e.run(t, dir, "validate"); err != nil || !e.has("e2e/hosted/ext/1.0/ext-1.0.jar") || !e.has("e2e/hosted/parent/1.0/parent-1.0.pom") {
			t.Errorf("mvn validate: %v\n%s", err, out)
		}
	})

	t.Run("a viewer has no form", func(t *testing.T) {
		victor := signInUI(t, idp, b, "victor", "stowhouse-viewers")
		if p := victor.do(t, http.MethodGet, "/ui/hosted/files/upload", "", "", nil); p.code != http.StatusForbidden {
			t.Errorf("form = %d", p.code)
		}
		if p := victor.upload(t, "files", nil, uploadFile{"victor.bin", []byte("x")}); p.code != http.StatusForbidden {
			t.Errorf("upload = %d", p.code)
		}
		if code, _ := bearer(t, http.MethodGet, b.url+"/repository/files/victor.bin", token, ""); code != http.StatusNotFound {
			t.Errorf("the viewer's file = %d", code)
		}
	})

	var published []string
	for _, l := range a.audit(t) {
		if l.Action == "hosted_publish" {
			published = append(published, l.Coords)
			if l.Principal != "pat" {
				t.Errorf("%s published by %q", l.Coords, l.Principal)
			}
		}
	}
	if !slices.Contains(published, "generic:tools/v1/tool.bin") {
		t.Errorf("published: %q", published)
	}
}
