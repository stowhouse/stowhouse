//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// apkConfig is a node that nobody may read without a token: a proxy of
// Alpine's repositories, a hosted repository and a group of both. %[1]q is
// the upstream's URL, %[2]q its public key, %[3]s to %[5]s the sha256 of a
// token that may write, of one that may only read and of one that may
// delete. The doubled verbs are boot's.
const apkConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
signing_keys:
  - {name: alpine, key_envs: [` + apkOldKeyEnv + `, ` + apkNewKeyEnv + `], repositories: [alpine-up, alpine-int, alpine]}
repositories:
  - name: alpine-up
    format: apk
    type: proxy
    upstream: {url: %[1]q, metadata_ttl: 0s}
    apk: {keys: [%[2]q], signing_key: alpine}
    policy: [no-new-web]
  - {name: alpine-int, format: apk, type: hosted, apk: {signing_key: alpine}}
  - name: alpine
    format: apk
    type: group
    apk: {signing_key: alpine}
    group: {members: [alpine-up, alpine-int], writable_member: alpine-int, exclusive: ["corp*"]}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: apk, packages: [web], versions: [">=2.0-r0"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[3]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[4]s, repositories: ["*"], scopes: [read]}
    - {name: cleaner, sha256: %[5]s, repositories: ["*"], scopes: [read, delete]}
`

const (
	apkOldKeyEnv = "STOWHOUSE_E2E_APK_KEY"
	apkNewKeyEnv = "STOWHOUSE_E2E_APK_NEXT_KEY"
	apkMain      = "v3.22/main"
)

// TestAPK checks a proxy of Alpine's repositories, a hosted repository and a
// group of both over HTTP, and then, when apk is on PATH, updates, searches,
// installs and upgrades with it.
func TestAPK(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewAPK(t)
	add := func(p fakeupstream.APKPackage) []byte {
		p.Arch = "x86_64"
		return up.Add(apkMain+"/x86_64", p)
	}
	web := add(fakeupstream.APKPackage{Name: "web", Version: "1.10-r0", Depends: "so:libweb.so.1"})
	add(fakeupstream.APKPackage{Name: "web", Version: "1.9-r3", Depends: "so:libweb.so.1"})
	add(fakeupstream.APKPackage{Name: "web", Version: "2.0-r0"})
	add(fakeupstream.APKPackage{Name: "libweb", Version: "1.0-r0", Provides: "so:libweb.so.1=1.0"})
	add(fakeupstream.APKPackage{Name: "corpdb", Version: "99.0-r0"})                       // the confusion
	add(fakeupstream.APKPackage{Name: "helper", Version: "1.0-r0", Provides: "corpdb=99"}) // and by another name
	add(fakeupstream.APKPackage{Name: "bad", Version: "1.0-r0"})
	up.SetFile("/"+apkMain+"/x86_64/bad-1.0-r0.apk", fakeupstream.APKFile(t, fakeupstream.APKPackage{Name: "bad", Version: "1.0-r0", Arch: "x86_64", License: "other"}))
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	delTok, delSum := newToken(t)
	n := boot(t, fmt.Sprintf(apkConfig, up.URL, up.Key.PublicKey(t), pushSum, readSum, delSum), 60*time.Second,
		apkOldKeyEnv+"="+fakeupstream.NewAPKKey(t, 1).PrivateKey(t), apkNewKeyEnv+"="+fakeupstream.NewAPKKey(t, 2).PrivateKey(t))

	send := func(method, path, token string, body []byte, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, n.url+"/repository/"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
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
		return string(b)
	}

	// The protocol, which needs no client.
	send(http.MethodGet, "alpine/"+apkMain+"/x86_64/APKINDEX.tar.gz", "", nil, http.StatusUnauthorized)
	send(http.MethodGet, "alpine/"+apkMain+"/x86_64/APKINDEX.tar.gz", readTok, nil, http.StatusOK)
	keys := strings.Fields(send(http.MethodGet, "alpine/keys/", readTok, nil, http.StatusOK))
	if len(keys) != 2 || !strings.HasSuffix(keys[0], ".rsa.pub") {
		t.Fatalf("keys: %q", keys)
	}
	if b := send(http.MethodGet, "alpine/"+apkMain+"/x86_64/web-1.10-r0.apk", readTok, nil, http.StatusOK); b != string(web) {
		t.Error("another package than the upstream's")
	}
	send(http.MethodGet, "alpine/"+apkMain+"/x86_64/web-2.0-r0.apk", readTok, nil, http.StatusForbidden)
	send(http.MethodGet, "alpine/"+apkMain+"/x86_64/bad-1.0-r0.apk", readTok, nil, http.StatusBadGateway)
	send(http.MethodGet, "alpine/"+apkMain+"/x86_64/corpdb-99.0-r0.apk", readTok, nil, http.StatusNotFound)
	corpdb := func(version, arch string) []byte {
		return fakeupstream.APKFile(t, fakeupstream.APKPackage{Name: "corpdb", Version: version, Arch: arch, Depends: "web"})
	}
	send(http.MethodPut, "alpine/x86_64/corpdb-1.0-r0.apk", readTok, corpdb("1.0-r0", "x86_64"), http.StatusForbidden)
	send(http.MethodPut, "alpine/x86_64/corpdb-1.0-r0.apk", pushTok, corpdb("1.0-r0", "x86_64"), http.StatusCreated)
	send(http.MethodPut, "alpine/x86_64/corpdb-1.0-r0.apk", pushTok, corpdb("1.0-r0", "x86_64"), http.StatusConflict)

	if bin, err := exec.LookPath("apk"); err == nil {
		t.Run("client", func(t *testing.T) {
			apkClient(t, n, bin, readTok, keys, func(name string) string {
				return send(http.MethodGet, "alpine/keys/"+name, readTok, nil, http.StatusOK)
			}, func() {
				send(http.MethodPut, "alpine-int/noarch/corpdb-1.1-r0.apk", pushTok, corpdb("1.1-r0", "noarch"), http.StatusCreated)
			})
		})
	} else if os.Getenv("STOWHOUSE_REQUIRE_APK") == "1" {
		t.Error("apk is not on PATH")
	} else {
		t.Log("apk is not on PATH: only the protocol was tested (make tools-apk installs it; STOWHOUSE_REQUIRE_APK=1 makes this a failure)")
	}
	send(http.MethodDelete, "alpine-int/x86_64/corpdb-1.0-r0.apk", pushTok, nil, http.StatusForbidden)
	send(http.MethodDelete, "alpine-int/x86_64/corpdb-1.0-r0.apk", delTok, nil, http.StatusNoContent)

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "apk:web@1.10-r0.x86_64" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "apk:web@2.0-r0.x86_64" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "apk:bad@1.0-r0.x86_64" && l.Rule == "apk:checksum":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "apk:corpdb@1.0-r0.x86_64" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d checksum refusals, %d publishes; want each", served, refused, tampered, published)
	}
	for _, r := range up.Requests() {
		if strings.Contains(r, "corp") {
			t.Errorf("the upstream was asked %s", r)
		}
	}
}

// apkClient is TestAPK's part with a real client, bin. key returns one of
// keys, the public keys by name, and newer publishes corpdb 1.1-r0.
func apkClient(t *testing.T, n *node, bin, readTok string, keys []string, key func(name string) string, newer func()) {
	out, err := exec.CommandContext(t.Context(), bin, "--version").CombinedOutput() //nolint:gosec // Test runs the client under test.
	if err != nil {
		t.Fatalf("apk --version: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	v3 := strings.HasPrefix(string(out), "apk-tools 3")
	u, err := url.Parse(n.url)
	if err != nil {
		t.Fatal(err)
	}
	netrc := filepath.Join(t.TempDir(), "netrc")
	if err := os.WriteFile(netrc, []byte("machine "+u.Hostname()+" login token password "+readTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// system makes the root of a system that installs from repo and trusts
	// the i-th of keys, or none.
	system := func(repo string, i int) string {
		t.Helper()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc", "apk", "keys"), 0o750); err != nil {
			t.Fatal(err)
		}
		write := func(name string, b []byte) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(root, "etc", "apk", name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("repositories", []byte(n.url+"/repository/"+repo+"\n"))
		write("arch", []byte("x86_64\n"))
		if i >= 0 {
			write("keys/"+keys[i], []byte(key(keys[i])))
		}
		return root
	}
	run := func(root string, args ...string) (string, error) {
		t.Helper()
		all := []string{"--root", root, "--no-progress", "--no-cache"}
		if v3 && os.Getuid() != 0 && slices.Contains(args, "--initdb") {
			args = append(args, "--usermode") // which only add has
		}
		cmd := exec.CommandContext(t.Context(), bin, append(all, args...)...) //nolint:gosec // As above.
		cmd.Env = []string{"HOME=" + root, "NETRC=" + netrc, "PATH=" + os.Getenv("PATH")}
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	must := func(root string, args ...string) string {
		t.Helper()
		out, err := run(root, args...)
		if err != nil {
			t.Fatalf("apk %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	fails := func(root, says string, args ...string) {
		t.Helper()
		if out, err := run(root, args...); err == nil || !strings.Contains(out, says) {
			t.Errorf("apk %s: %v, want a failure with %q\n%s", strings.Join(args, " "), err, says, out)
		}
	}
	installed := func(root, want string) {
		t.Helper()
		if out := must(root, "info", "-v"); !strings.Contains("\n"+out, "\n"+want+"\n") {
			t.Errorf("%s is not installed:\n%s", want, out)
		}
	}

	// Either of the two keys is enough, and without one nothing is trusted.
	for i := range keys {
		root := system("alpine/"+apkMain, i)
		if out := must(root, "search", "-v", "web"); !strings.Contains(out, "web-1.10-r0") || strings.Contains(out, "web-2.0") {
			t.Errorf("search with key %d: %s", i, out)
		}
	}
	untrusted := system("alpine/"+apkMain, -1)
	must(untrusted, "add", "--initdb")
	fails(untrusted, "UNTRUSTED", "update")

	// An own package with its dependencies from the upstream, in the newest
	// version that is allowed; the names of others' packages do not matter.
	root := system("alpine/"+apkMain, 0)
	must(root, "add", "--initdb", "corpdb")
	installed(root, "corpdb-1.0-r0")
	installed(root, "web-1.10-r0")
	installed(root, "libweb-1.0-r0")
	fails(root, "unable to select packages", "add", "web=2.0-r0")
	fails(root, "unable to select packages", "add", "helper")
	fails(system("alpine/"+apkMain, 0), "bad-1.0-r0", "add", "--initdb", "bad") // on its own: apk tries again at each upgrade

	// A package for every architecture is an update of one for this.
	newer()
	must(root, "upgrade", "--available")
	installed(root, "corpdb-1.1-r0")
	must(root, "del", "corpdb")

	hosted := system("alpine-int", 1)
	if out := must(hosted, "search", "-v"); !strings.Contains(out, "corpdb-1.1-r0") || strings.Contains(out, "web-") {
		t.Errorf("search of the hosted repository: %s", out)
	}
	dir := t.TempDir()
	must(hosted, "fetch", "--output", dir, "corpdb")
	if _, err := os.Stat(filepath.Join(dir, "corpdb-1.1-r0.apk")); err != nil {
		t.Error(err)
	}
}
