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

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// composerConfig is a node that nobody may read without a token: a proxy of
// a Composer repository, a hosted repository and a group of both. %[1]q is
// the upstream's URL, %[2]s and %[3]s the sha256 of a token that may write
// and of one that may only read. The doubled verbs are boot's.
const composerConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: php-up
    format: composer
    type: proxy
    upstream: {url: %[1]q, metadata_ttl: 0s}
    policy: [no-new-web]
  - {name: php-int, format: composer, type: hosted}
  - name: php
    format: composer
    type: group
    group: {members: [php-up, php-int], writable_member: php-int, exclusive: ["corp/**"]}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: composer, packages: [acme/web], versions: [">=2.0.0"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// TestComposer checks a proxy of a Composer repository, a hosted repository
// and a group of both over HTTP, and then, when composer is on PATH, runs
// updates, installs and an audit of a project with it.
func TestComposer(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewComposer(t)
	up.Add(t, "acme/web", "1.9.0", nil)
	web := up.Add(t, "acme/web", "v1.10.0", map[string]any{"require": map[string]any{"acme/lib": "^1.0"}})
	up.Add(t, "acme/web", "2.0.0", nil) // refused
	up.Add(t, "acme/lib", "1.2.0", nil)
	up.Add(t, "acme/lib", "dev-main", nil)
	up.Add(t, "corp/db", "99.0.0", nil) // the confusion
	up.Add(t, "acme/fork", "1.0.0", map[string]any{"replace": map[string]any{"corp/db": "99.0.0"}})
	up.Add(t, "acme/bad", "1.0.0", map[string]any{"dist": map[string]any{"shasum": strings.Repeat("0", 40)}})
	up.Advise("acme/lib", "PKSA-1", "<2.0")
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(composerConfig, up.URL, pushSum, readSum), 60*time.Second)

	send := func(method, path, token string, body []byte, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, n.url+"/repository/"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.SetBasicAuth("token", token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s = %d %.300s (%v), want %d", method, path, resp.StatusCode, b, err, want)
		}
		return b
	}

	// The protocol, which needs no client.
	commit := func(name, version string) string {
		return "dists/" + name + "/" + version + "/" + fakeupstream.ComposerCommit(name, version) + ".zip"
	}
	send(http.MethodGet, "php/packages.json", "", nil, http.StatusUnauthorized)
	if b := send(http.MethodGet, "php/packages.json", readTok, nil, http.StatusOK); !bytes.Contains(b, []byte(n.url+"/repository/php/p2/%package%.json")) {
		t.Errorf("packages.json: %s", b)
	}
	if b := string(send(http.MethodGet, "php/p2/acme/web.json", readTok, nil, http.StatusOK)); strings.Contains(b, `"2.0.0"`) ||
		strings.Contains(b, "git.example") || !strings.Contains(b, n.url+"/repository/php/"+commit("acme/web", "v1.10.0")) {
		t.Errorf("metadata: %s", b)
	}
	if b := send(http.MethodGet, "php/"+commit("acme/web", "v1.10.0"), readTok, nil, http.StatusOK); !bytes.Equal(b, web) {
		t.Error("another zip than the upstream's")
	}
	send(http.MethodGet, "php/"+commit("acme/web", "v1.10.0"), "", nil, http.StatusUnauthorized)
	send(http.MethodGet, "php/"+commit("acme/web", "2.0.0"), readTok, nil, http.StatusForbidden)
	send(http.MethodGet, "php/"+commit("acme/bad", "1.0.0"), readTok, nil, http.StatusBadGateway)
	db := fakeupstream.ComposerZip(t, "", map[string]any{"name": "corp/db", "autoload": map[string]any{"files": []string{"src/value.php"}}})
	send(http.MethodPut, "php/dists/corp/db/1.0.0.zip", readTok, db, http.StatusForbidden)
	send(http.MethodPut, "php/dists/corp/db/1.0.0.zip", pushTok, db, http.StatusCreated)
	send(http.MethodPut, "php-int/dists/corp/db/1.0.0.zip", pushTok, db, http.StatusConflict)
	send(http.MethodGet, "php/"+commit("corp/db", "99.0.0"), readTok, nil, http.StatusNotFound)
	// An audit is a read, although it is a POST.
	if b := string(send(http.MethodPost, "php/api/security-advisories/", readTok, []byte("packages[0]=acme/lib&packages[1]=corp/db"), http.StatusOK)); !strings.Contains(b, "PKSA-1") || !strings.Contains(b, "1 package was not audited") {
		t.Errorf("audit: %s", b)
	}
	for _, names := range up.Asked() {
		if strings.Contains(strings.Join(names, " "), "corp/") {
			t.Errorf("the upstream was asked about %q", names)
		}
	}

	if bin, err := exec.LookPath("composer"); err == nil {
		t.Run("client", func(t *testing.T) { composerClient(t, n, bin, readTok) })
	} else if os.Getenv("STOWHOUSE_REQUIRE_COMPOSER") == "1" {
		t.Error("composer is not on PATH")
	} else {
		t.Log("composer is not on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_COMPOSER=1 makes this a failure)")
	}

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "composer:acme/web@v1.10.0" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "composer:acme/web@2.0.0" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "composer:acme/bad@1.0.0" && l.Rule == "composer:digest":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "composer:corp/db@1.0.0" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d digest refusals, %d publishes; want each", served, refused, tampered, published)
	}
}

// composerClient is TestComposer's part with a real client, bin.
func composerClient(t *testing.T, n *node, bin, token string) {
	host := strings.TrimPrefix(n.url, "http://")
	basic := fmt.Sprintf(`{"http-basic":{%q:{"username":"token","password":%q}}}`, host, token)
	bearer := fmt.Sprintf(`{"bearer":{%q:%q}}`, host, token)
	project := func(repo string, require map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		b, err := json.Marshal(map[string]any{
			"name": "corp/app", "version": "1.0.0", "require": require, "minimum-stability": "stable",
			"repositories": []any{map[string]string{"type": "composer", "url": n.url + "/repository/" + repo}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"secure-http": false, "audit": map[string]any{"block-insecure": false}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "composer.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	run := func(dir, credentials string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append(args, "--no-interaction", "--no-ansi")...) //nolint:gosec // Test runs the client under test.
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "COMPOSER_HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "COMPOSER_ALLOW_SUPERUSER=1", "COMPOSER_AUTH=" + credentials}
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	must := func(dir, credentials string, args ...string) string {
		t.Helper()
		out, err := run(dir, credentials, args...)
		if err != nil {
			t.Fatalf("composer %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	value := func(dir, name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "vendor", name, "src", "value.php")) //nolint:gosec // The test's own directory.
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// The newest version policy allows, what it requires, and ours, not the
	// upstream's of the name; then again from the lock file, without a cache.
	dir := project("php", map[string]string{"acme/web": ">=1.0", "corp/db": "*"})
	must(dir, basic, "update", "--no-audit")
	for name, v := range map[string]string{"acme/web": "v1.10.0", "acme/lib": "1.2.0"} {
		if got := value(dir, name); !strings.Contains(got, fakeupstream.ComposerCommit(name, v)) {
			t.Errorf("%s is not %s: %s", name, v, got)
		}
	}
	if got := value(dir, "corp/db"); !strings.Contains(got, "'corp/db '") {
		t.Errorf("corp/db is not the hosted one: %s", got)
	}
	if err := os.RemoveAll(filepath.Join(dir, "vendor")); err != nil {
		t.Fatal(err)
	}
	must(dir, bearer, "install")
	value(dir, "acme/web")
	// It exits with a status of its own when it finds something.
	if out, err := run(dir, basic, "audit"); err == nil || !strings.Contains(out, "Bad PKSA-1") {
		t.Errorf("composer audit: %v\n%s", err, out)
	}

	dir = project("php", map[string]string{"acme/lib": "dev-main"})
	must(dir, basic, "update", "--no-audit")
	if got := value(dir, "acme/lib"); !strings.Contains(got, fakeupstream.ComposerCommit("acme/lib", "dev-main")) {
		t.Errorf("the branch is another commit: %s", got)
	}
	// A package that says it replaces ours does not stand in for it.
	dir = project("php", map[string]string{"acme/fork": "*", "corp/db": "*"})
	must(dir, basic, "update", "--no-audit")
	value(dir, "corp/db")

	for what, c := range map[string]struct {
		repo, credentials, name, version, says string
	}{
		"a refused version":        {"php", basic, "acme/web", "^2.0", "acme/web"},
		"another zip than stated":  {"php", basic, "acme/bad", "*", "cannot be verified"},
		"the upstream's of ours":   {"php", basic, "corp/db", "99.0.0", "corp/db"},
		"without a token":          {"php", "{}", "acme/web", "*", "401"},
		"a hosted repository only": {"php-int", basic, "acme/web", "*", "could not be found"},
	} {
		if out, err := run(project(c.repo, map[string]string{c.name: c.version}), c.credentials, "update", "--no-audit"); err == nil || !strings.Contains(out, c.says) {
			t.Errorf("%s: %v, want a failure with %q\n%s", what, err, c.says, out)
		}
	}
}
