//go:build e2e

package e2e

import (
	"bytes"
	"cmp"
	"crypto/sha256"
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

// requireAptEnv=1 makes a missing apt-get a failure instead of a skip of
// the real-client steps. Whether the CI runner keeps apt-get and gpgv
// (or sqv) is not guaranteed across environments, so the steps skip
// without them unless required.
const requireAptEnv = "STOWHOUSE_REQUIRE_APT"

// aptConfig is a node with one apt proxy of %[1]q verified against the
// keyring file %[2]q, open to anonymous reads. The doubled verbs are
// boot's.
const aptConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: debian
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], distributions: [bookworm], architectures: [amd64]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth: {anonymous_read: true}
`

// TestApt is the apt proxy's end-to-end test (ADR 0037): a node in front
// of a fake signed archive serves its verified InRelease, indexes and
// .debs over HTTP, refuses a .deb whose bytes do not match its verified
// Packages stanza (audited under apt-checksum) and an InRelease that does
// not verify; then, when apt-get is on PATH, real apt updates from the
// node with signed-by pointing at the archive key and downloads a .deb.
func TestApt(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewApt(t, fakeupstream.AptOptions{ValidFor: 24 * time.Hour})
	for _, arch := range fakeupstream.AptArchitectures {
		up.Add(t, "bookworm", "main", "hello", "2.10-3", arch, nil)
		up.Add(t, "bookworm", "main", "evil", "1.0", arch, nil)
	}
	up.Add(t, "bookworm", "main", "docs", "1:1.0-1", "all", nil)
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	n := boot(t, fmt.Sprintf(aptConfig, up.URL, keyring), 60*time.Second)
	repo := n.url + "/repository/debian"

	in := httpGet(t, repo+"/dists/bookworm/InRelease", http.StatusOK)
	if !bytes.Equal(in, up.File("dists/bookworm/InRelease")) {
		t.Error("InRelease is not the archive's bytes")
	}
	httpGet(t, repo+"/dists/bookworm/main/binary-amd64/Packages.gz", http.StatusOK)
	hello := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	if body := httpGet(t, repo+"/"+hello, http.StatusOK); !bytes.Equal(body, up.File(hello)) {
		t.Error("hello .deb is not the archive's bytes")
	}
	if !aptServed(t, n, "apt:hello@2.10-3") {
		t.Error("no serve audit event for apt:hello@2.10-3")
	}
	httpGet(t, repo+"/"+fakeupstream.DebPath("main", "docs", "1:1.0-1", "all"), http.StatusOK)
	aptResume(t, repo+"/"+hello, up.File(hello))

	evil := fakeupstream.DebPath("main", "evil", "1.0", "amd64")
	up.Tamper(evil, []byte("not the package the signed index lists"))
	httpGet(t, repo+"/"+evil, http.StatusBadGateway)
	n.requireRefusal(t, "apt:evil@1.0", "apt-checksum", "does not match")

	aptClient(t, up, keyring, repo)

	// An archive whose InRelease stops verifying is refused from then on
	// (a fresh node: the first one has it cached for metadata_ttl).
	up.Tamper("dists/bookworm/InRelease", bytes.Replace(in, []byte("Suite: bookworm"), []byte("Suite: bookwurm"), 1))
	n2 := boot(t, fmt.Sprintf(aptConfig, up.URL, keyring), 60*time.Second)
	httpGet(t, n2.url+"/repository/debian/dists/bookworm/InRelease", http.StatusBadGateway)
}

// aptServed reports whether the audit log has an anonymous serve event
// for coords. The event is written once the handler returns, which can be
// just after the client has its response.
func aptServed(t *testing.T, n *node, coords string) bool {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, l := range n.audit(t) {
			if l.Action == "serve" && l.Coords == coords && l.Principal == "anonymous" {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// aptResume resumes a download of the .deb at url (whose content is
// whole) the way apt does: a Range from the bytes it has, under an
// If-Range with the Last-Modified date of the first response.
func aptResume(t *testing.T, url string, whole []byte) {
	t.Helper()
	get := func(hdr http.Header) (int, http.Header, []byte) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = hdr
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, body
	}
	_, first, _ := get(http.Header{})
	modified := first.Get("Last-Modified")
	if first.Get("Accept-Ranges") != "bytes" || modified == "" {
		t.Fatalf("GET %s: Accept-Ranges %q, Last-Modified %q", url, first.Get("Accept-Ranges"), modified)
	}
	have := len(whole) / 2
	status, hdr, rest := get(http.Header{"Range": {fmt.Sprintf("bytes=%d-", have)}, "If-Range": {modified}})
	want := fmt.Sprintf("bytes %d-%d/%d", have, len(whole)-1, len(whole))
	if status != http.StatusPartialContent || hdr.Get("Content-Range") != want || !bytes.Equal(rest, whole[have:]) {
		t.Errorf("resumed GET %s: status %d, Content-Range %q (want %q), %d bytes", url, status, hdr.Get("Content-Range"), want, len(rest))
	}
	status, _, _ = get(http.Header{"Range": {fmt.Sprintf("bytes=%d-", len(whole))}, "If-Range": {modified}})
	if status != http.StatusRequestedRangeNotSatisfiable {
		t.Errorf("GET %s from its end: status %d, want 416", url, status)
	}
}

// httpGet fetches url, fails the test unless the status is want, and
// returns the body.
func httpGet(t *testing.T, url string, want int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != want {
		t.Fatalf("GET %s = %d, want %d: %.300s", url, resp.StatusCode, want, body)
	}
	return body
}

// aptClient runs real apt against repo: apt-get update verifies the
// InRelease stowhouse passes through with the archive key (signed-by),
// then apt-get download fetches hello's .deb and refuses evil's. apt runs
// unprivileged on a private root (Dir), so it touches nothing of the
// host's.
func aptClient(t *testing.T, up *fakeupstream.Apt, keyring, repo string) {
	t.Helper()
	run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%s] %s bookworm main\n", keyring, repo))
	if run == nil {
		return
	}
	if out, err := run("", "update"); err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
		t.Fatalf("apt-get update: %v\n%s", err, out)
	}
	dl := t.TempDir()
	if out, err := run(dl, "download", "hello"); err != nil {
		t.Fatalf("apt-get download hello: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dl, "hello_2.10-3_amd64.deb"))
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(up.File(fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")))
	if sha256.Sum256(got) != want {
		t.Error("apt downloaded other bytes than the archive's hello .deb")
	}
	if out, err := run(dl, "download", "evil"); err == nil {
		t.Errorf("apt-get download of the tampered evil .deb succeeded:\n%s", out)
	}
	aptClientResume(t, up, repo, run)
	t.Logf("apt-get update, download and a resumed download through stowhouse verified with the archive key")
}

// aptClientResume has real apt finish a half-downloaded hello .deb: the
// partial file carries the Last-Modified date of an earlier response, as
// apt leaves it, so apt asks for the rest with Range and If-Range and
// must be answered 206.
func aptClientResume(t *testing.T, up *fakeupstream.Apt, repo string, run func(dir string, extra ...string) (string, error)) {
	t.Helper()
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	whole := up.File(p)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, repo+"/"+p, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	modified, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		t.Fatalf("HEAD %s: Last-Modified %q: %v", p, resp.Header.Get("Last-Modified"), err)
	}
	archives := t.TempDir()
	partial := filepath.Join(archives, "partial", "hello_2.10-3_amd64.deb")
	if err := os.Mkdir(filepath.Dir(partial), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partial, whole[:len(whole)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(partial, modified, modified); err != nil {
		t.Fatal(err)
	}
	out, err := run("", "-o", "Dir::Cache::archives="+archives, "-o", "Debug::Acquire::http=1", "install", "-y", "--download-only", "hello")
	if err != nil {
		t.Fatalf("apt-get install --download-only hello: %v\n%s", err, out)
	}
	if !strings.Contains(out, fmt.Sprintf("Range: bytes=%d-", len(whole)/2)) || !strings.Contains(out, "206 Partial Content") {
		t.Errorf("apt did not resume hello's download with a Range answered 206:\n%s", out)
	}
	got, err := os.ReadFile(filepath.Join(archives, "hello_2.10-3_amd64.deb"))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !bytes.Equal(got, whole) {
		t.Error("the resumed hello .deb is not the archive's bytes")
	}
}

// aptRunner prepares a private apt root (Dir) with sources as its
// sources.list and returns a function running apt-get on it in dir (""
// for the root), or nil, having logged or failed as requireAptEnv says,
// when apt-get is not on PATH. apt runs unprivileged and touches nothing
// of the host's.
func aptRunner(t *testing.T, sources string) func(dir string, extra ...string) (string, error) {
	t.Helper()
	run, _ := aptRunnerRoot(t, sources)
	return run
}

// aptRunnerRoot is aptRunner that also returns apt's private root, for a
// test that installs into it.
func aptRunnerRoot(t *testing.T, sources string) (func(dir string, extra ...string) (string, error), string) {
	t.Helper()
	aptGet, err := exec.LookPath("apt-get")
	if err != nil {
		msg := "apt-get is not on PATH, so the real apt client steps of " + t.Name() + " do not run"
		if os.Getenv(requireAptEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireAptEnv)
		}
		t.Logf("%s; set %s=1 to make this a failure", msg, requireAptEnv)
		return nil, ""
	}
	root := t.TempDir()
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "etc/apt/sources.list.d",
		"var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/apt/sources.list"), []byte(sources), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"-o", "Dir=" + root,
		"-o", "Dir::State::status=" + filepath.Join(root, "var/lib/dpkg/status"),
		"-o", "Debug::NoLocking=1",
		"-o", "APT::Architecture=amd64",
		"-o", "APT::Architectures=amd64",
		"-o", "Acquire::Languages=none",
		"-o", "Acquire::Retries=0",
	}
	if os.Getuid() == 0 {
		// As root apt drops to the _apt user for downloads, which cannot
		// write the test's private directories.
		args = append(args, "-o", "APT::Sandbox::User=root")
	}
	return func(dir string, extra ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), aptGet, append(append([]string{}, args...), extra...)...) //nolint:gosec // The test's own apt-get arguments.
		cmd.Dir = cmp.Or(dir, root)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}, root
}
