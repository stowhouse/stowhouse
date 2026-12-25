//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const pubConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: dart-up
    format: pub
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-new-web]
  - {name: dart-int, format: pub, type: hosted}
  - name: dart
    format: pub
    type: group
    group: {members: [dart-up, dart-int], writable_member: dart-int}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: pub, packages: [web], versions: [">=1.10.0"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// pubDo sends a request with token as `dart pub` sends it, and returns the
// status and the body.
func pubDo(t *testing.T, method, url, token string, body io.Reader, contentType string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/vnd.pub.v2+json")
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
	return resp.StatusCode, b, resp.Header
}

// pubVersions returns the versions a repository lists of a package, and the
// URL of the archive of the last.
func pubVersions(t *testing.T, repo, name, token string) (versions, archive string) {
	t.Helper()
	status, b, _ := pubDo(t, http.MethodGet, repo+"/api/packages/"+name, token, nil, "")
	if status != http.StatusOK {
		t.Fatalf("GET %s of %s = %d %s", name, repo, status, b)
	}
	var d struct {
		Versions []struct {
			Version    string `json:"version"`
			ArchiveURL string `json:"archive_url"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	var vs []string
	for _, v := range d.Versions {
		vs = append(vs, v.Version)
		archive = v.ArchiveURL
	}
	return strings.Join(vs, " "), archive
}

// TestPub checks a proxy of a pub repository, a hosted one and a group of
// both over HTTP, and then, when dart is on PATH, with `dart pub`: it gets a
// package through the proxy, publishes one to the hosted repository and to
// the group, and gets both through the group, where a name the hosted
// member has never comes from the proxy.
func TestPub(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewPub(t)
	up.Add(t, "web", "1.2.0", nil)
	web := up.Add(t, "web", "1.9.0", map[string]any{"dependencies": map[string]string{"lib": "^2.0.0"}})
	up.Add(t, "web", "1.10.0", nil) // refused, and newer than 1.9.0
	up.Add(t, "lib", "2.0.0", nil)
	up.Add(t, "app", "99.0.0", nil) // the confusion
	up.Add(t, "bad", "1.0.0", map[string]any{"archive_sha256": strings.Repeat("ab", 32)})
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(pubConfig, up.URL, pushSum, readSum), 60*time.Second)
	repo := func(name string) string { return n.url + "/repository/" + name }

	// The protocol, which needs no client.
	vs, archive := pubVersions(t, repo("dart-up"), "web", readTok)
	if vs != "1.2.0 1.9.0" || archive != repo("dart-up")+"/packages/web/versions/1.9.0.tar.gz" {
		t.Errorf("the proxy lists %s, the last at %s", vs, archive)
	}
	if status, got, _ := pubDo(t, http.MethodGet, archive, readTok, nil, ""); status != http.StatusOK || !bytes.Equal(got, web) {
		t.Errorf("the proxy serves other bytes than the upstream's (%d)", status)
	}
	status, _, hdr := pubDo(t, http.MethodGet, repo("dart-up")+"/api/packages/web", "", nil, "")
	if challenge := hdr.Get("WWW-Authenticate"); status != http.StatusUnauthorized || !strings.HasPrefix(challenge, `Bearer realm="pub", message="`) {
		t.Errorf("without a token: %d, challenge %q", status, challenge)
	}
	own, _ := fakeupstream.PubPackage(t, "own", "1.0.0", nil)
	if status, body, _ := pubDo(t, http.MethodPut, repo("dart-int")+"/packages/own/versions/1.0.0.tar.gz", readTok, bytes.NewReader(own), ""); status != http.StatusForbidden {
		t.Errorf("a PUT with a token that may only read = %d %s", status, body)
	}
	if status, body, _ := pubDo(t, http.MethodPut, repo("dart-int")+"/packages/own/versions/1.0.0.tar.gz", pushTok, bytes.NewReader(own), ""); status != http.StatusCreated {
		t.Fatalf("PUT = %d %s", status, body)
	}
	if vs, _ := pubVersions(t, repo("dart"), "own", readTok); vs != "1.0.0" {
		t.Errorf("the group lists %q of a hosted package", vs)
	}
	for path, want := range map[string]int{
		"dart-up/packages/web/versions/1.10.0.tar.gz": http.StatusForbidden, "dart-up/api/archives/bad-1.0.0.tar.gz": http.StatusBadGateway,
		"dart-up/api/packages/web/versions/1.10.0": http.StatusForbidden, "dart/api/packages/web/advisories": http.StatusOK,
		"dart-up/api/packages/versions/new": http.StatusMethodNotAllowed,
	} {
		if status, body, _ := pubDo(t, http.MethodGet, repo(path), readTok, nil, ""); status != want {
			t.Errorf("GET %s = %d %s, want %d", path, status, body, want)
		}
	}
	testDartPub(t, n, readTok, pushTok)

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "pub:web@1.9.0" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "pub:web@1.10.0" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "pub:bad@1.0.0" && l.Rule == "pub:checksum":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "pub:own@1.0.0" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d checksum refusals, %d publishes; want each", served, refused, tampered, published)
	}
}

// testDartPub is TestPub's part with a real client, which `make tools-dart`
// installs.
func testDartPub(t *testing.T, n *node, readTok, pushTok string) {
	bin, err := exec.LookPath("dart")
	if err != nil {
		if os.Getenv("STOWHOUSE_REQUIRE_DART") == "1" {
			t.Fatal("dart is not on PATH")
		}
		t.Log("dart is not on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_DART=1 makes this a failure)")
		return
	}
	repo := func(name string) string { return n.url + "/repository/" + name }
	home := t.TempDir()
	// dart runs in dir with a home of its own: its tokens and its cache of
	// packages are there. hosted is PUB_HOSTED_URL.
	dart := func(dir, hosted string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
		cmd.Dir = dir
		cmd.Env = append([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "PUB_CACHE=" + filepath.Join(home, "cache-"+filepath.Base(dir)),
			"PATH=" + os.Getenv("PATH"), "PUB_HOSTED_URL=" + hosted, "CI=true", "STOW_READ=" + readTok, "STOW_PUSH=" + pushTok}, testutil.LoaderEnv()...)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	project := func(name, pubspec string, files map[string]string) string {
		t.Helper()
		dir := filepath.Join(home, name)
		files["pubspec.yaml"] = pubspec
		for p, body := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	const sdk = "environment:\n  sdk: '>=3.0.0 <4.0.0'\n"
	locked := func(dir, name, version, from string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "pubspec.lock")) //nolint:gosec // The test's own directory.
		if err != nil {
			t.Fatal(err)
		}
		// The entry of the package, up to the next one.
		_, entry, found := strings.Cut(string(b), "\n  "+name+":\n")
		entry, _, _ = strings.Cut(entry, "\n    version:")
		_, rest, _ := strings.Cut(string(b), "\n  "+name+":\n"+entry)
		if !found || !strings.Contains(entry, `url: "`+from+`/"`) || !strings.HasPrefix(rest, "\n    version: \""+version+"\"") {
			t.Errorf("pubspec.lock of %s does not have %s %s from %s:\n%s", filepath.Base(dir), name, version, from, b)
		}
	}

	// Without a token the client says how one is added.
	one := project("one", "name: one\n"+sdk+"dependencies:\n  web: ^1.0.0\n", map[string]string{})
	if out, err := dart(one, repo("dart-up"), "pub", "get"); err == nil || !strings.Contains(out, "dart pub token add") {
		t.Errorf("dart pub get without a token: %v\n%s", err, out)
	}
	for name, env := range map[string]string{"dart-up": "STOW_READ", "dart": "STOW_PUSH", "dart-int": "STOW_PUSH"} {
		if out, err := dart(home, repo(name), "pub", "token", "add", repo(name), "--env-var", env); err != nil {
			t.Fatalf("dart pub token add: %v\n%s", err, out)
		}
	}

	// Through the proxy: the newest version policy allows, and what it
	// depends on.
	if out, err := dart(one, repo("dart-up"), "pub", "get"); err != nil {
		t.Fatalf("dart pub get through the proxy: %v\n%s", err, out)
	}
	locked(one, "web", "1.9.0", repo("dart-up"))
	locked(one, "lib", "2.0.0", repo("dart-up"))
	bad := project("bad", "name: bad_user\n"+sdk+"dependencies:\n  bad: ^1.0.0\n", map[string]string{})
	if out, err := dart(bad, repo("dart-up"), "pub", "get"); err == nil {
		t.Errorf("dart pub get took an archive that is not what the repository says:\n%s", out)
	}
	pinned := project("pinned", "name: pinned\n"+sdk+"dependencies:\n  web: 1.10.0\n", map[string]string{})
	if out, err := dart(pinned, repo("dart-up"), "pub", "get"); err == nil {
		t.Errorf("dart pub get took the refused version:\n%s", out)
	}

	// dart pub publish, to the hosted repository and through the group. The
	// second is a name that the upstream has too.
	publish := func(to, name, version string) string {
		t.Helper()
		dir := project(name+"-src", "name: "+name+"\nversion: "+version+"\ndescription: A package of this test, which is published to a repository of its own.\n"+
			"homepage: https://example.com/"+name+"\npublish_to: "+to+"\n"+sdk, map[string]string{
			"lib/" + name + ".dart": "/// The version.\nconst String version = '" + name + " " + version + "';\n",
			"LICENSE":               "No licence.\n", "README.md": "# " + name + "\n", "CHANGELOG.md": "## " + version + "\n\n- The first.\n",
		})
		out, err := dart(dir, "", "pub", "publish", "--force")
		if err != nil {
			t.Fatalf("dart pub publish %s to %s: %v\n%s", name, to, err, out)
		}
		return out
	}
	if out := publish(repo("dart-int"), "tool", "0.1.0"); !strings.Contains(out, "Published tool 0.1.0") {
		t.Errorf("dart pub publish did not print the repository's message:\n%s", out)
	}
	publish(repo("dart"), "app", "1.0.0")
	dir := project("again-src", "name: tool\nversion: 0.1.0\ndescription: A package of this test, which is published twice.\nhomepage: https://example.com/tool\npublish_to: "+
		repo("dart-int")+"\n"+sdk, map[string]string{"lib/tool.dart": "const int x = 1;\n", "LICENSE": "No licence.\n", "README.md": "# tool\n", "CHANGELOG.md": "## 0.1.0\n"})
	if out, err := dart(dir, "", "pub", "publish", "--force"); err == nil || !strings.Contains(out, "already") {
		t.Errorf("dart pub publish of a version that is there: %v\n%s", err, out)
	}

	// Through the group: the hosted package, the proxy's, and of the name
	// both have the hosted one.
	two := project("two", "name: two\n"+sdk+"dependencies:\n  web: ^1.0.0\n  tool: ^0.1.0\n  app: any\n", map[string]string{})
	if out, err := dart(two, repo("dart"), "pub", "get"); err != nil {
		t.Fatalf("dart pub get through the group: %v\n%s", err, out)
	}
	locked(two, "web", "1.9.0", repo("dart"))
	locked(two, "tool", "0.1.0", repo("dart"))
	locked(two, "app", "1.0.0", repo("dart"))
}
