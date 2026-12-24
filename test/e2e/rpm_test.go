//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// requireDNFEnv=1 makes a missing dnf a failure instead of a skip of the
// real-client steps. CI installs dnf and sets this switch so a runner
// without it fails the job.
const requireDNFEnv = "STOWHOUSE_REQUIRE_DNF"

// rpmConfig is a node with one rpm proxy of %[1]q verified against the
// keyring file %[2]q, refusing versions published less than a day ago,
// open to anonymous reads. The doubled verbs are boot's.
const rpmConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
policy:
  rules:
    - {name: age, type: min-age, min_age: 24h}
repositories:
  - name: fedora
    format: rpm
    type: proxy
    upstream: {url: %[1]q}
    rpm: {keyring_files: [%[2]q]}
    policy: [age]
osv: {enabled: false}
audit: {output: %%[2]q}
auth: {anonymous_read: true}
`

// TestRPM is the rpm proxy's end-to-end test (ADR 0047): a node in front
// of a fake signed repository serves a repomd.xml rewritten to list a
// primary without the version under the minimum age, serves the other
// .rpm and refuses that one and a tampered one (audited under
// rpm-checksum), and refuses a repomd.xml whose signature does not
// verify; then, when dnf is on PATH, real dnf reads the repository from
// the node into a private installroot and downloads a package.
func TestRPM(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	up.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "noarch"})
	up.Add(fakeupstream.RPMPackage{Name: "fresh", Version: "1.0", Release: "1", Arch: "noarch", Published: time.Now().Add(-time.Hour)})
	up.Add(fakeupstream.RPMPackage{Name: "evil", Version: "1.0", Release: "1", Arch: "noarch"})
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "repo.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	n := boot(t, fmt.Sprintf(rpmConfig, up.URL, keyring), 60*time.Second)
	repo := n.url + "/repository/fedora"

	repomd := httpGet(t, repo+"/repodata/repomd.xml", 200)
	if bytes.Contains(repomd, []byte(up.DataHref("primary"))) {
		t.Error("the served repomd.xml lists upstream's unfiltered primary")
	}
	httpGet(t, repo+"/repodata/repomd.xml.asc", 404)
	hello := fakeupstream.RPMPath("hello", "2.12", "1.fc40", "noarch")
	if body := httpGet(t, repo+"/"+hello, 200); !bytes.Equal(body, up.File(hello)) {
		t.Error("hello is not the repository's bytes")
	}
	if !aptServed(t, n, "rpm:hello@2.12-1.fc40.noarch") {
		t.Error("no serve audit event for rpm:hello@2.12-1.fc40.noarch")
	}
	httpGet(t, repo+"/"+fakeupstream.RPMPath("fresh", "1.0", "1", "noarch"), 403)
	n.requireRefusal(t, "rpm:fresh@1.0-1.noarch", "age", "minimum age")

	evil := fakeupstream.RPMPath("evil", "1.0", "1", "noarch")
	up.Tamper(evil, []byte("not the package the signed metadata lists"))
	httpGet(t, repo+"/"+evil, 502)
	n.requireRefusal(t, "rpm:evil@1.0-1.noarch", "rpm-checksum", "does not match")

	dnfClient(t, up, repo)

	// A repository whose repomd.xml stops verifying is refused from then
	// on (a fresh node: the first one has it cached for metadata_ttl).
	up.Tamper("repodata/repomd.xml", bytes.Replace(up.File("repodata/repomd.xml"), []byte("<revision>"), []byte("<revision>1"), 1))
	n2 := boot(t, fmt.Sprintf(rpmConfig, up.URL, keyring), 60*time.Second)
	httpGet(t, n2.url+"/repository/fedora/repodata/repomd.xml", 502)
}

// dnfClient runs real dnf against repo with a private installroot,
// configuration and cache, so it touches nothing of the host's: makecache
// reads the filtered metadata, download fetches hello and finds no fresh
// (filtered out by min-age). gpgcheck is off because the fake packages
// are not real signed rpms; repo_gpgcheck is off as the filtered
// repomd.xml requires.
func dnfClient(t *testing.T, up *fakeupstream.RPM, repo string) {
	t.Helper()
	run := dnfRunner(t, fmt.Sprintf("baseurl=%s/\ngpgcheck=0\nrepo_gpgcheck=0\n", repo))
	if run == nil {
		return
	}
	if out, err := run("makecache"); err != nil {
		t.Fatalf("dnf makecache: %v\n%s", err, out)
	}
	dl := t.TempDir()
	if out, err := run("download", "--destdir="+dl, "hello"); err != nil {
		t.Fatalf("dnf download hello: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dl, "hello-2.12-1.fc40.noarch.rpm"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(up.File(fakeupstream.RPMPath("hello", "2.12", "1.fc40", "noarch"))) {
		t.Error("dnf downloaded other bytes than the repository's hello")
	}
	if out, err := run("download", "--destdir="+dl, "fresh"); err == nil && !strings.Contains(out, "No package") && !strings.Contains(out, "No match") {
		t.Errorf("dnf download of fresh, filtered out by min-age, succeeded:\n%s", out)
	}
	t.Logf("dnf makecache and download through stowhouse read the filtered metadata")
}

// dnfRunner returns a function running real dnf (or dnf5) with a private
// installroot, configuration and cache and one enabled repository,
// "stowhouse", whose .repo section holds repoConf; nil, with a log line,
// when dnf is not on PATH (a failure with requireDNFEnv=1).
func dnfRunner(t *testing.T, repoConf string) func(extra ...string) (string, error) {
	t.Helper()
	dnf, err := exec.LookPath("dnf")
	if err != nil {
		dnf, err = exec.LookPath("dnf5")
	}
	if err != nil {
		msg := "dnf is not on PATH, so the real dnf client steps of " + t.Name() + " do not run"
		if os.Getenv(requireDNFEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireDNFEnv)
		}
		t.Logf("%s; set %s=1 to make this a failure", msg, requireDNFEnv)
		return nil
	}
	root := dnfRoot(t)
	reposDir := filepath.Join(root, "etc/yum.repos.d")
	// dnf 4 sets up its file logging before it applies --setopt=logdir,
	// so nothing else creates the log directory hawkey.log goes in.
	for _, dir := range []string{reposDir, filepath.Join(root, "log")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// Ubuntu's dnf.conf has dnf leave out a repository that fails, and
	// succeed.
	conf := "[stowhouse]\nname=stowhouse\nenabled=1\nmetadata_expire=0\nskip_if_unavailable=0\n" + repoConf
	if err := os.WriteFile(filepath.Join(reposDir, "stowhouse.repo"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--installroot=" + root, "--releasever=40", "--assumeyes",
		"--setopt=reposdir=" + reposDir, "--setopt=cachedir=" + filepath.Join(root, "cache"),
		"--setopt=logdir=" + filepath.Join(root, "log"), "--disablerepo=*", "--enablerepo=stowhouse",
	}
	return func(extra ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), dnf, append(append([]string{}, args...), extra...)...) //nolint:gosec // The test's own dnf arguments.
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

// TestRPMPaths is the end-to-end test of ADR 0047's amendment: one
// stowhouse repository in front of an upstream holding rpm repositories
// at <release>/<arch> serves each below rpm.paths' "$releasever/$basearch",
// answers a mirrorlist and a metalink naming itself, and resumes a
// download by Range; then, when dnf is on PATH, real dnf reads the
// repository with its own $releasever and $basearch in baseurl, through
// mirrorlist= and through metalink= (which checks repomd.xml against the
// hashes the metalink lists).
func TestRPMPaths(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	up.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "noarch"})
	up.Add(fakeupstream.RPMPackage{Name: "fresh", Version: "1.0", Release: "1", Arch: "noarch", Published: time.Now().Add(-time.Hour)})
	up.Publish(t)
	// The upstream tree: the repository under /pub/40/<any architecture>,
	// whatever $basearch is on the machine running dnf.
	tree := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		segs := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 4)
		if len(segs) != 4 || segs[0] != "pub" || segs[1] != "40" {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + segs[3]
		up.ServeHTTP(w, r2)
	}))
	t.Cleanup(tree.Close)
	keyring := filepath.Join(t.TempDir(), "repo.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(fmt.Sprintf(rpmConfig, tree.URL+"/pub", keyring),
		"rpm: {keyring_files: [", `rpm: {paths: ["$releasever/$basearch"], keyring_files: [`, 1)
	n := boot(t, cfg, 60*time.Second)
	repo := n.url + "/repository/fedora"
	site := repo + "/40/x86_64"

	repomd := httpGet(t, site+"/repodata/repomd.xml", 200)
	httpGet(t, repo+"/repodata/repomd.xml", 404)
	httpGet(t, repo+"/41/x86_64/repodata/repomd.xml", 404)
	hello := fakeupstream.RPMPath("hello", "2.12", "1.fc40", "noarch")
	want := up.File(hello)
	if body := httpGet(t, site+"/"+hello, 200); !bytes.Equal(body, want) {
		t.Error("hello is not the repository's bytes")
	}
	httpGet(t, site+"/"+fakeupstream.RPMPath("fresh", "1.0", "1", "noarch"), 403)
	n.requireRefusal(t, "rpm:fresh@1.0-1.noarch", "age", "minimum age")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, site+"/"+hello, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=4-")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(rest, want[4:]) {
		t.Errorf("resumed download = %d %q, want 206 and the rest of the file", resp.StatusCode, rest)
	}

	if ml := httpGet(t, site+"/mirrorlist", 200); string(ml) != site+"/\n" {
		t.Errorf("mirrorlist = %q, want %q", ml, site+"/\n")
	}
	metalink := string(httpGet(t, site+"/metalink", 200))
	if sum := fmt.Sprintf(`<hash type="sha256">%x</hash>`, sha256.Sum256(repomd)); !strings.Contains(metalink, sum) ||
		!strings.Contains(metalink, site+"/repodata/repomd.xml</url>") {
		t.Errorf("metalink does not list the served repomd.xml's SHA-256 and URL:\n%s", metalink)
	}

	for name, conf := range map[string]string{
		"baseurl":    "baseurl=" + repo + "/$releasever/$basearch/\n",
		"mirrorlist": "mirrorlist=" + repo + "/$releasever/$basearch/mirrorlist\n",
		"metalink":   "metalink=" + repo + "/$releasever/$basearch/metalink\n",
	} {
		run := dnfRunner(t, conf+"gpgcheck=0\nrepo_gpgcheck=0\n")
		if run == nil {
			return
		}
		if out, err := run("makecache"); err != nil {
			t.Fatalf("dnf makecache with %s: %v\n%s", name, err, out)
		}
		dl := t.TempDir()
		if out, err := run("download", "--destdir="+dl, "hello"); err != nil {
			t.Fatalf("dnf download hello with %s: %v\n%s", name, err, out)
		}
		got, err := os.ReadFile(filepath.Join(dl, "hello-2.12-1.fc40.noarch.rpm"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("dnf with %s downloaded other bytes than the repository's hello", name)
		}
		t.Logf("dnf makecache and download through stowhouse with %s", name)
	}
}
