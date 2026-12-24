//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// rpmSigningKeyEnv holds the hosted repository's signing key in the
// node's environment.
const rpmSigningKeyEnv = "STOWHOUSE_E2E_RPM_SIGNING_KEY"

// rpmHostedConfig is a node with one hosted rpm repository, open to
// anonymous reads, and a token that may write to it (%[1]s is its
// sha256). The doubled verbs are boot's.
const rpmHostedConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: rpms
    format: rpm
    type: hosted
    rpm: {signing_key_env: ` + rpmSigningKeyEnv + `}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [rpms], scopes: [read, write]}
`

// repomdData matches one <data> entry of repomd.xml: type, checksum and
// location.
var repomdData = regexp.MustCompile(`(?s)<data type="(\w+)">\s*<checksum type="sha256">([0-9a-f]{64})</checksum>.*?<location href="([^"]+)"/>`)

// The advisories and groups TestRPMHosted uploads.
const (
	rpmUpdateinfo = `<?xml version="1.0" encoding="UTF-8"?>
<updates>
  <update from="security@example.com" status="stable" type="security" version="1">
    <id>STOW-2026:0001</id>
    <title>hello security update</title>
    <severity>Important</severity>
    <issued date="2026-12-01 00:00:00"/>
    <updated date="2026-12-01 00:00:00"/>
    <description>Fixes a greeting overflow.</description>
    <pkglist>
      <collection short="stowhouse">
        <name>stowhouse</name>
        <package name="hello" version="2.12" release="1.el9" epoch="1" arch="noarch">
          <filename>hello-2.12-1.el9.noarch.rpm</filename>
        </package>
      </collection>
    </pkglist>
  </update>
</updates>
`
	rpmComps = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE comps PUBLIC "-//Red Hat, Inc.//DTD Comps info//EN" "comps.dtd">
<comps>
  <group>
    <id>greeters</id>
    <name>Greeters</name>
    <description>Programs that say hello</description>
    <default>true</default>
    <uservisible>true</uservisible>
    <packagelist>
      <packagereq type="mandatory">hello</packagereq>
    </packagelist>
  </group>
</comps>
`
)

// TestRPMHosted is the hosted rpm repository's end-to-end test (ADR
// 0050): an .rpm built in the test is uploaded by PUT; the node serves a
// repomd.xml whose repomd.xml.asc verifies with the key it publishes,
// metadata files matching the checksums repomd.xml lists, a primary
// listing the package, and the package's bytes; a re-upload is refused.
// Then, when dnf is on PATH, real dnf reads the repository into a private
// installroot with repo_gpgcheck on and downloads the package, lists the
// uploaded group and, with the package installed there, lists the
// uploaded advisory for it.
func TestRPMHosted(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	setenv(t, rpmSigningKeyEnv, string(key.SecretKey(t)))
	const publisher = "stw_e2e_rpm_publisher"
	n := boot(t, fmt.Sprintf(rpmHostedConfig, auth.Hash(publisher)), 60*time.Second)
	repo := n.url + "/repository/rpms"

	rpm := fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Epoch: 1, Version: "2.12", Release: "1.el9", Arch: "noarch"})
	const file = "hello-2.12-1.el9.noarch.rpm"
	if code, body := aptPut(t, repo+"/"+file, publisher, rpm); code != http.StatusCreated {
		t.Fatalf("PUT = %d: %s", code, body)
	}
	if code, body := aptPut(t, repo+"/"+file, publisher, rpm); code != http.StatusConflict {
		t.Fatalf("re-upload = %d, want 409: %s", code, body)
	}
	if code, _ := aptPut(t, repo+"/"+file, "", rpm); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT = %d, want 401", code)
	}

	// The advisories and groups are uploaded next to the packages and
	// listed in the signed repomd.xml (ADR 0050).
	for path, doc := range map[string]string{"repodata/updateinfo.xml": rpmUpdateinfo, "repodata/comps.xml": rpmComps} {
		if code, body := aptPut(t, repo+"/"+path, publisher, []byte(doc)); code != http.StatusCreated {
			t.Fatalf("PUT %s = %d: %s", path, code, body)
		}
	}

	pub := httpGet(t, repo+"/repodata/repomd.xml.key", http.StatusOK)
	kr, err := pgp.ParseKeyring(pub)
	if err != nil {
		t.Fatal(err)
	}
	repomd := httpGet(t, repo+"/repodata/repomd.xml", http.StatusOK)
	if _, err := kr.VerifyDetached(repomd, httpGet(t, repo+"/repodata/repomd.xml.asc", http.StatusOK), time.Now()); err != nil {
		t.Fatalf("repomd.xml.asc does not verify with the published key: %v", err)
	}
	var primary string
	listed := map[string]bool{}
	for _, m := range repomdData.FindAllSubmatch(repomd, -1) {
		gz := httpGet(t, repo+"/"+string(m[3]), http.StatusOK)
		if sum := sha256.Sum256(gz); hex.EncodeToString(sum[:]) != string(m[2]) {
			t.Errorf("%s does not match its repomd.xml checksum", m[3])
		}
		listed[string(m[1])] = true
		if string(m[1]) == "primary" {
			zr, err := gzip.NewReader(bytes.NewReader(gz))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(zr)
			primary = string(b)
		}
	}
	for _, typ := range []string{"primary", "filelists", "other", "updateinfo", "group", "group_gz"} {
		if !listed[typ] {
			t.Errorf("repomd.xml lists no %s:\n%s", typ, repomd)
		}
	}
	const location = "Packages/h/" + file
	if !strings.Contains(primary, `<location href="`+location+`"/>`) || !strings.Contains(primary, `<version epoch="1" ver="2.12" rel="1.el9"/>`) {
		t.Fatalf("primary:\n%s", primary)
	}
	if got := httpGet(t, repo+"/"+location, http.StatusOK); !bytes.Equal(got, rpm) {
		t.Error("the served .rpm is not the uploaded one")
	}

	keyFile := filepath.Join(t.TempDir(), "RPM-GPG-KEY-stowhouse")
	if err := os.WriteFile(keyFile, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	// gpgcheck is off: the test package carries no rpm signature;
	// repo_gpgcheck checks repomd.xml.asc against stowhouse's key.
	run := dnfRunner(t, fmt.Sprintf("baseurl=%s/\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=file://%s\n", repo, keyFile))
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
	if got, err := os.ReadFile(filepath.Join(dl, file)); err != nil || !bytes.Equal(got, rpm) {
		t.Fatalf("dnf downloaded other bytes than the uploaded .rpm: %v", err)
	}
	// The uploaded comps reaches dnf as a group.
	out, err := run("group", "list")
	if err != nil || !strings.Contains(out, "Greeters") {
		t.Fatalf("dnf group list does not show the uploaded group: %v\n%s", err, out)
	}
	// The uploaded advisory reaches dnf too. dnf lists advisories about
	// the packages installed, so hello is installed into the private
	// installroot first, from the repository, and the advisory about
	// that very build must then be listed.
	const advisory = "STOW-2026:0001"
	if !dnfInstall(t, run, filepath.Join(dl, file), "hello") {
		return
	}
	out, err = run("updateinfo", "list", "--all")
	if err != nil || !strings.Contains(out, advisory) || !strings.Contains(out, "hello-1:2.12-1.el9.noarch") {
		t.Fatalf("dnf updateinfo list --all does not list the uploaded advisory %s for the installed hello: %v\n%s", advisory, err, out)
	}
	t.Logf("dnf makecache (repo_gpgcheck), download, group list and updateinfo list from the hosted repository verified with stowhouse's key; updateinfo list --all:\n%s", out)
}

// dnfRoots holds the installroot of each test that runs dnf.
var dnfRoots sync.Map // *testing.T to string

// dnfRoot returns the private installroot of t's dnf (dnfRunner): one
// directory per test, removed with it.
func dnfRoot(t *testing.T) string {
	t.Helper()
	if dir, ok := dnfRoots.Load(t); ok {
		return dir.(string) //nolint:forcetypeassert // Only dnfRoot stores, and it stores strings.
	}
	dir := t.TempDir()
	dnfRoots.Store(t, dir)
	t.Cleanup(func() { dnfRoots.Delete(t) })
	return dir
}

// dnfInstall installs the package name into run's installroot, so that
// dnf's advisory listing, which is about installed packages, has
// something to list. As root dnf installs it from the repository. dnf
// refuses to install without root, and CI's runner is not root: there
// the package's header is recorded in the installroot's rpm database
// alone (nothing is unpacked), from rpmFile, the file dnf downloaded, by
// rpm --justdb when rpm is on PATH and else by the rpm Python module dnf
// 4 itself runs on. It reports whether the package is installed. When
// none of the three is possible it is not: that fails the test when
// STOWHOUSE_REQUIRE_DNF=1 and is logged otherwise.
func dnfInstall(t *testing.T, run func(extra ...string) (string, error), rpmFile, name string) bool {
	t.Helper()
	rpm, rpmErr := exec.LookPath("rpm")
	python := dnfPython()
	switch {
	case os.Geteuid() == 0:
		if out, err := run("install", name); err != nil {
			t.Fatalf("dnf install %s: %v\n%s", name, err, out)
		}
	case rpmErr == nil:
		// The database dnf opens in the installroot: rpm's own path for
		// it (distributions differ), under the root.
		eval, err := exec.CommandContext(t.Context(), rpm, "--eval", "%{_dbpath}").Output() //nolint:gosec // The test's own rpm arguments.
		if err != nil {
			t.Fatalf("rpm --eval %%{_dbpath}: %v", err)
		}
		db := filepath.Join(dnfRoot(t), strings.TrimSpace(string(eval)))
		cmd := exec.CommandContext(t.Context(), rpm, "--dbpath", db, "--install", "--justdb", "--nodeps", "--noscripts", //nolint:gosec // The test's own rpm arguments.
			"--notriggers", "--nosignature", "--nodigest", "--ignoreos", "--ignorearch", rpmFile)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rpm --install --justdb %s into %s: %v\n%s", rpmFile, db, err, out)
		}
	case python != "":
		cmd := exec.CommandContext(t.Context(), python, "-c", rpmJustDB, dnfRoot(t), rpmFile) //nolint:gosec // The interpreter of the dnf on PATH and the test's own script.
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("recording %s in the rpm database of %s with %s: %v\n%s", rpmFile, dnfRoot(t), python, err, out)
		}
	default:
		msg := "not root, rpm is not on PATH and dnf is not a Python script, so " + name +
			" cannot be installed into the installroot and the advisory listing of " + t.Name() + " does not run"
		if os.Getenv(requireDNFEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireDNFEnv)
		}
		t.Logf("%s; set %s=1 to make this a failure", msg, requireDNFEnv)
		return false
	}
	if out, err := run("list", "--installed", name); err != nil || !strings.Contains(out, name) {
		t.Fatalf("dnf does not see %s installed in the installroot: %v\n%s", name, err, out)
	}
	return true
}

// dnfPython returns the Python interpreter the dnf on PATH runs on (dnf
// 4 is a Python script, and its interpreter has the rpm module), "" when
// dnf is not one.
func dnfPython() string {
	dnf, err := exec.LookPath("dnf")
	if err != nil {
		return ""
	}
	f, err := os.Open(dnf) //nolint:gosec // The dnf on PATH.
	if err != nil {
		return ""
	}
	defer f.Close()
	line := make([]byte, 256)
	n, _ := io.ReadFull(f, line)
	first, _, _ := strings.Cut(string(line[:n]), "\n")
	interp, ok := strings.CutPrefix(first, "#!")
	if interp = strings.TrimSpace(interp); !ok || !strings.Contains(filepath.Base(interp), "python") || strings.ContainsAny(interp, " \t") {
		return ""
	}
	return interp
}

// rpmJustDB is what rpm --install --justdb does, for a runner with dnf 4
// and no rpm command: it records the header of the package file argv[2]
// in the rpm database of the installroot argv[1], at rpm's own path for
// it, and unpacks nothing.
const rpmJustDB = `
import os, sys, rpm
root, path = sys.argv[1], sys.argv[2]
rpm.addMacro("_dbpath", os.path.join(root, rpm.expandMacro("%{_dbpath}").lstrip("/")))
ts = rpm.TransactionSet()
ts.setVSFlags(-1)
fd = os.open(path, os.O_RDONLY)
hdr = ts.hdrFromFdno(fd)
os.close(fd)
ts.addInstall(hdr, path, "i")
ts.setFlags(rpm.RPMTRANS_FLAG_JUSTDB | rpm.RPMTRANS_FLAG_NOSCRIPTS | rpm.RPMTRANS_FLAG_NOTRIGGERS)
ts.setProbFilter(rpm.RPMPROB_FILTER_IGNOREOS | rpm.RPMPROB_FILTER_IGNOREARCH | rpm.RPMPROB_FILTER_DISKSPACE | rpm.RPMPROB_FILTER_DISKNODES)
fds = {}
def callback(what, amount, total, key, data):
    if what == rpm.RPMCALLBACK_INST_OPEN_FILE:
        fds[key] = os.open(key, os.O_RDONLY)
        return fds[key]
    if what == rpm.RPMCALLBACK_INST_CLOSE_FILE:
        os.close(fds.pop(key))
problems = ts.run(callback, None)
if problems:
    sys.exit("rpm transaction problems: %r" % (problems,))
`
