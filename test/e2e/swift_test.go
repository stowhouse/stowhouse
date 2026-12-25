//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const swiftConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: spm-up
    format: swift
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-new-web]
  - {name: spm-int, format: swift, type: hosted}
  - {name: spm-prod, format: swift, type: hosted}
  - {name: spm-open, format: swift, type: hosted, anonymous_read: true}
  - name: spm
    format: swift
    type: group
    group: {members: [spm-up, spm-int], writable_member: spm-int}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: swift, packages: [mona.web], versions: [">=1.10.0"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// swiftDo sends a request as SwiftPM sends it: with the media type of the
// registry API's first version for kind ("json", "zip" or "swift"), and
// the token as SwiftPM sends one it has stored.
func swiftDo(t *testing.T, method, url, token, kind string, body io.Reader, contentType string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/vnd.swift.registry.v1+"+kind)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("Content-Version"); got != "1" {
		t.Errorf("%s %s = %d with Content-Version %q", method, url, resp.StatusCode, got)
	}
	if resp.StatusCode >= 400 && method != http.MethodHead && resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("%s %s = %d as %s, want problem details", method, url, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	return resp.StatusCode, b, resp.Header
}

// swiftReleases returns the releases a registry lists of a package.
func swiftReleases(t *testing.T, repo, pkg, token string) string {
	t.Helper()
	status, b, _ := swiftDo(t, http.MethodGet, repo+"/"+pkg, token, "json", nil, "")
	if status != http.StatusOK {
		t.Fatalf("GET %s of %s = %d %s", pkg, repo, status, b)
	}
	var d struct {
		Releases map[string]struct {
			URL string `json:"url"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	var vs []string
	for v, rel := range d.Releases {
		vs = append(vs, v)
		if rel.URL != repo+"/"+pkg+"/"+v {
			t.Errorf("%s lists %s %s at %s", repo, pkg, v, rel.URL)
		}
	}
	sort.Strings(vs)
	return strings.Join(vs, " ")
}

// swiftPublish publishes a release as `swift package-registry publish`
// does: one multipart request.
func swiftPublish(t *testing.T, repo, pkg, version, token string, archive []byte, metadata string) (int, []byte, http.Header) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, p := range [][3]string{{"source-archive", "application/zip", string(archive)}, {"metadata", "application/json", metadata}} {
		hdr := textproto.MIMEHeader{}
		hdr.Set("Content-Disposition", `form-data; name="`+p[0]+`"`)
		hdr.Set("Content-Type", p[1])
		hdr.Set("Content-Transfer-Encoding", "binary")
		w, err := mw.CreatePart(hdr)
		if err == nil {
			_, err = io.WriteString(w, p[2])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return swiftDo(t, http.MethodPut, repo+"/"+pkg+"/"+version, token, "json", &body, mw.FormDataContentType())
}

// TestSwift checks a proxy of a Swift package registry, a hosted one and a
// group of both over HTTP with the requests SwiftPM makes, and then, when
// swift is on PATH, with SwiftPM itself.
func TestSwift(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewSwift(t)
	up.Add(t, "mona", "web", "1.2.0", nil)
	web := up.Add(t, "mona", "web", "1.9.0", map[string]any{"metadata": map[string]any{"repositoryURLs": []string{"https://git.example/mona/web.git"}}})
	up.Add(t, "mona", "web", "1.10.0", nil) // refused, and newer than 1.9.0
	up.Add(t, "corp", "app", "99.0.0", nil) // the confusion
	up.Add(t, "mona", "bad", "1.0.0", nil)
	up.Replace("mona", "bad", "1.0.0", fakeupstream.SwiftPackage(t, "bad", "6.6.6"))
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(swiftConfig, up.URL, pushSum, readSum), 60*time.Second)
	repo := func(name string) string { return n.url + "/repository/" + name }

	// Resolving and downloading, as SwiftPM does it.
	if vs := swiftReleases(t, repo("spm-up"), "mona/web", readTok); vs != "1.2.0 1.9.0" {
		t.Errorf("the proxy lists %s", vs)
	}
	status, manifest, _ := swiftDo(t, http.MethodGet, repo("spm-up")+"/mona/web/1.9.0/Package.swift", readTok, "swift", nil, "")
	if status != http.StatusOK || !strings.Contains(string(manifest), "// web 1.9.0") {
		t.Errorf("the manifest = %d %s", status, manifest)
	}
	status, b, _ := swiftDo(t, http.MethodGet, repo("spm-up")+"/mona/web/1.9.0", readTok, "json", nil, "")
	var rel struct {
		ID        string `json:"id"`
		Resources []struct {
			Name, Type, Checksum string
		} `json:"resources"`
	}
	sum := sha256.Sum256(web)
	if err := json.Unmarshal(b, &rel); status != http.StatusOK || err != nil || rel.ID != "mona.web" || len(rel.Resources) != 1 || rel.Resources[0].Checksum != hex.EncodeToString(sum[:]) {
		t.Errorf("the release = %d %s", status, b)
	}
	status, got, hdr := swiftDo(t, http.MethodGet, repo("spm-up")+"/mona/web/1.9.0.zip", readTok, "zip", nil, "")
	if status != http.StatusOK || !bytes.Equal(got, web) || hdr.Get("Digest") != "sha-256="+base64.StdEncoding.EncodeToString(sum[:]) {
		t.Errorf("the archive = %d, Digest %s", status, hdr.Get("Digest"))
	}
	status, b, _ = swiftDo(t, http.MethodGet, repo("spm")+"/identifiers?url="+url.QueryEscape("https://git.example/mona/web.git"), readTok, "json", nil, "")
	if status != http.StatusOK || !strings.Contains(string(b), `"mona.web"`) {
		t.Errorf("identifiers = %d %s", status, b)
	}
	// Logging in.
	for token, want := range map[string]int{readTok: http.StatusOK, "": http.StatusUnauthorized, "stw_" + "wrong": http.StatusUnauthorized} {
		if status, b, _ := swiftDo(t, http.MethodPost, repo("spm")+"/login", token, "json", nil, ""); status != want {
			t.Errorf("login with %q = %d %s, want %d", token, status, b, want)
		}
	}

	// Publishing, to the hosted registry and through the group.
	own := fakeupstream.SwiftPackage(t, "own", "1.0.0")
	if status, b, _ := swiftPublish(t, repo("spm-int"), "corp/own", "1.0.0", readTok, own, `{}`); status != http.StatusForbidden {
		t.Errorf("a publish with a token that may only read = %d %s", status, b)
	}
	status, b, hdr = swiftPublish(t, repo("spm-int"), "corp/own", "1.0.0", pushTok, own, `{"description":"Our own."}`)
	if status != http.StatusCreated || hdr.Get("Location") != repo("spm-int")+"/corp/own/1.0.0" {
		t.Fatalf("publish = %d %s, Location %s", status, b, hdr.Get("Location"))
	}
	if status, b, _ := swiftPublish(t, repo("spm-int"), "corp/own", "1.0.0", pushTok, own, `{}`); status != http.StatusConflict {
		t.Errorf("a second publish = %d %s", status, b)
	}
	status, b, hdr = swiftPublish(t, repo("spm"), "corp/app", "1.0.0", pushTok, fakeupstream.SwiftPackage(t, "app", "1.0.0"), `{}`)
	if status != http.StatusCreated || hdr.Get("Location") != repo("spm")+"/corp/app/1.0.0" {
		t.Fatalf("publish through the group = %d %s, Location %s", status, b, hdr.Get("Location"))
	}
	// The upstream's corp.app 99.0.0 is not the group's.
	if vs := swiftReleases(t, repo("spm"), "corp/app", readTok); vs != "1.0.0" {
		t.Errorf("the group lists %q of a hosted package", vs)
	}
	if vs := swiftReleases(t, repo("spm"), "mona/web", readTok); vs != "1.2.0 1.9.0" {
		t.Errorf("the group lists %q of the proxy's package", vs)
	}

	for path, want := range map[string]int{
		"spm-up/mona/web/1.10.0.zip": http.StatusForbidden, "spm-up/mona/web/1.10.0": http.StatusForbidden,
		"spm-up/mona/bad/1.0.0.zip": http.StatusBadGateway, "spm/corp/app/99.0.0.zip": http.StatusNotFound,
		"spm/mona/none": http.StatusNotFound,
	} {
		kind := "json"
		if strings.HasSuffix(path, ".zip") {
			kind = "zip"
		}
		if status, body, _ := swiftDo(t, http.MethodGet, repo(path), readTok, kind, nil, ""); status != want {
			t.Errorf("GET %s = %d %s, want %d", path, status, body, want)
		}
	}
	if status, _, _ := swiftDo(t, http.MethodGet, repo("spm")+"/mona/web", readTok, "json; x", nil, ""); status != http.StatusOK {
		t.Errorf("a media type with a parameter = %d", status)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, repo("spm")+"/mona/web", nil)
	req.Header.Set("Accept", "application/vnd.swift.registry.v2+json")
	req.Header.Set("Authorization", "Bearer "+readTok)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("version 2 of the API: %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}

	// A cached release is promoted with its manifests.
	body := `{"from":"spm-up","to":"spm-prod","package":"mona.web","version":"1.9.0"}`
	if status, out := promotePost(t, n.url, pushTok, body); status != http.StatusCreated {
		t.Fatalf("promotion = %d %v", status, out)
	}
	status, manifest, _ = swiftDo(t, http.MethodGet, repo("spm-prod")+"/mona/web/1.9.0/Package.swift", readTok, "swift", nil, "")
	if status != http.StatusOK || !strings.Contains(string(manifest), "// web 1.9.0") {
		t.Errorf("the promoted release's manifest = %d %s", status, manifest)
	}
	if status, got, _ := swiftDo(t, http.MethodGet, repo("spm-prod")+"/mona/web/1.9.0.zip", readTok, "zip", nil, ""); status != http.StatusOK || !bytes.Equal(got, web) {
		t.Errorf("the promoted release's archive = %d", status)
	}

	testSwiftPM(t, n, pushTok)

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "swift:mona.web@1.9.0" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "swift:mona.web@1.10.0" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "swift:mona.bad@1.0.0" && l.Rule == "swift:checksum":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "swift:corp.own@1.0.0" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d checksum refusals, %d publishes; want each", served, refused, tampered, published)
	}
}

// testSwiftPM is TestSwift's part with SwiftPM itself. The node speaks
// http, over which SwiftPM sends no credentials, so the registry it uses is
// one that anonymous clients may read. No Swift toolchain was at hand when
// this was written: it has not been run.
func testSwiftPM(t *testing.T, n *node, pushTok string) {
	bin, err := exec.LookPath("swift")
	if err != nil {
		if os.Getenv("STOWHOUSE_REQUIRE_SWIFT") == "1" {
			t.Fatal("swift is not on PATH")
		}
		t.Log("swift is not on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_SWIFT=1 makes this a failure)")
		return
	}
	registry := n.url + "/repository/spm-open"
	if status, b, _ := swiftPublish(t, registry, "corp/own", "1.0.0", pushTok, fakeupstream.SwiftPackage(t, "own", "1.0.0"), `{}`); status != http.StatusCreated {
		t.Fatalf("publish = %d %s", status, b)
	}
	home, dir := t.TempDir(), t.TempDir()
	swift := func(args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "HOME="+home, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	manifest := "// swift-tools-version:5.10\nimport PackageDescription\n\nlet package = Package(\n    name: \"consumer\",\n" +
		"    dependencies: [.package(id: \"corp.own\", from: \"1.0.0\")],\n" +
		"    targets: [.target(name: \"consumer\", dependencies: [.product(name: \"own\", package: \"corp.own\")])]\n)\n"
	if err := os.WriteFile(filepath.Join(dir, "Package.swift"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "Sources", "consumer"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Sources", "consumer", "consumer.swift"), []byte("import own\npublic let used = own.version\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := swift("package-registry", "set", "--allow-insecure-http", registry); err != nil {
		t.Fatalf("swift package-registry set: %v\n%s", err, out)
	}
	if out, err := swift("package", "resolve"); err != nil {
		t.Fatalf("swift package resolve: %v\n%s", err, out)
	}
	resolved, err := os.ReadFile(filepath.Join(dir, "Package.resolved"))
	if err != nil || !strings.Contains(string(resolved), `"corp.own"`) || !strings.Contains(string(resolved), `"1.0.0"`) {
		t.Errorf("Package.resolved: %v\n%s", err, resolved)
	}
	if out, err := swift("build"); err != nil {
		t.Errorf("swift build: %v\n%s", err, out)
	}
}
