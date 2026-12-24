//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The environment variables holding the signing keys of the groups' hosted
// members and of the groups themselves.
const (
	aptGroupHostedKeyEnv = "STOWHOUSE_E2E_APT_GROUP_HOSTED_KEY"
	aptGroupKeyEnv       = "STOWHOUSE_E2E_APT_GROUP_KEY"
	rpmGroupHostedKeyEnv = "STOWHOUSE_E2E_RPM_GROUP_HOSTED_KEY"
	rpmGroupKeyEnv       = "STOWHOUSE_E2E_RPM_GROUP_KEY"
)

// aptGroupConfig is a node with a hosted apt repository, an apt proxy of
// %[1]q verified against the keyring file %[2]q, and a group of both that
// signs with its own key. %[3]s is the sha256 of a token that writes to
// the group's writable member.
const aptRelayConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: relay
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], distributions: [bookworm], architectures: [amd64]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth: {anonymous_read: true}
`

const rpmRelayConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: relay
    format: rpm
    type: proxy
    upstream: {url: %[1]q}
    rpm: {keyring_files: [%[2]q], filter_metadata: false}
osv: {enabled: false}
audit: {output: %%[2]q}
auth: {anonymous_read: true}
`

const aptGroupConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: debs
    format: apt
    type: hosted
    apt: {distributions: [bookworm], architectures: [amd64], signing_key_env: ` + aptGroupHostedKeyEnv + `}
  - name: debian
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], distributions: [bookworm], architectures: [amd64]}
  - name: all
    format: apt
    type: group
    group: {members: [debs, debian], writable_member: debs, exclusive: ["secret-*"]}
    apt: {distributions: [bookworm], signing_key_env: ` + aptGroupKeyEnv + `}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[3]s, repositories: [debs, all], scopes: [read, write, delete]}
`

// TestAptGroup is the apt group's end-to-end test (ADR 0059): one URL
// serves an internal package from the hosted member and a public one from
// the proxy, a public package under an internal name or an exclusive name
// is neither listed nor served, and real apt-get updates from the group
// with signed-by pointing at the group's key.
func TestAptGroup(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewApt(t, fakeupstream.AptOptions{ValidFor: 24 * time.Hour})
	up.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	// The public archive has packages under the names the operator keeps
	// internal: acme-lib as published by the hosted member, and one
	// matched by an exclusive pattern.
	up.Add(t, "bookworm", "main", "acme-lib", "99.0", "amd64", nil)
	up.Add(t, "bookworm", "main", "secret-tool", "1.0", "amd64", nil)
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	setenv(t, aptGroupHostedKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	setenv(t, aptGroupKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	const publisher = "stw_e2e_apt_group_publisher"
	n := boot(t, fmt.Sprintf(aptGroupConfig, up.URL, keyring, auth.Hash(publisher)), 60*time.Second)
	group := n.url + "/repository/all"

	// A publish to the group goes to its writable member.
	acme := fakeupstream.MinimalDeb(t, "acme-lib", "1.0", "amd64")
	if code, body := aptPut(t, group+"/acme-lib_1.0_amd64.deb", publisher, acme); code != http.StatusCreated {
		t.Fatalf("PUT to the group = %d: %s", code, body)
	}

	pub := httpGet(t, group+"/archive-key.asc", http.StatusOK)
	kr, err := pgp.ParseKeyring(pub)
	if err != nil {
		t.Fatal(err)
	}
	text, _, err := kr.VerifyClearsigned(httpGet(t, group+"/dists/bookworm/InRelease", http.StatusOK), time.Now())
	if err != nil {
		t.Fatalf("the group's InRelease does not verify with its key: %v", err)
	}
	release := httpGet(t, group+"/dists/bookworm/Release", http.StatusOK)
	if !bytes.Equal(text, release) {
		t.Error("InRelease and Release differ")
	}
	if _, err := kr.VerifyDetached(release, httpGet(t, group+"/dists/bookworm/Release.gpg", http.StatusOK), time.Now()); err != nil {
		t.Fatalf("Release.gpg does not verify: %v", err)
	}
	// The members' own keys do not: the group signs with its own.
	if _, _, err := kr.VerifyClearsigned(httpGet(t, n.url+"/repository/debs/dists/bookworm/InRelease", http.StatusOK), time.Now()); err == nil {
		t.Error("the hosted member's InRelease verifies with the group's key")
	}

	packages := string(httpGet(t, group+"/dists/bookworm/main/binary-amd64/Packages", http.StatusOK))
	for _, want := range []string{"Package: hello\n", "Package: acme-lib\nVersion: 1.0\n"} {
		if !strings.Contains(packages, want) {
			t.Errorf("Packages lacks %q:\n%s", want, packages)
		}
	}
	for _, bad := range []string{"99.0", "secret-tool"} {
		if strings.Contains(packages, bad) {
			t.Errorf("Packages lists %q, a public package under an internal name:\n%s", bad, packages)
		}
	}

	hello := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	if got := httpGet(t, group+"/"+hello, http.StatusOK); !bytes.Equal(got, up.File(hello)) {
		t.Error("the public hello is not the archive's bytes")
	}
	const internal = "pool/main/a/acme-lib/acme-lib_1.0_amd64.deb"
	if got := httpGet(t, group+"/"+internal, http.StatusOK); !bytes.Equal(got, acme) {
		t.Error("the internal acme-lib is not the uploaded bytes")
	}
	httpGet(t, group+"/"+fakeupstream.DebPath("main", "acme-lib", "99.0", "amd64"), http.StatusNotFound)
	httpGet(t, group+"/"+fakeupstream.DebPath("main", "secret-tool", "1.0", "amd64"), http.StatusNotFound)
	// The proxy itself still serves what it is asked directly.
	httpGet(t, n.url+"/repository/debian/"+fakeupstream.DebPath("main", "acme-lib", "99.0", "amd64"), http.StatusOK)

	keyFile := filepath.Join(t.TempDir(), "stowhouse-group.asc")
	if err := os.WriteFile(keyFile, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	// A second stowhouse, whose apt proxy trusts only the group's key,
	// verifies the group's Release against it and every index and package
	// against what that Release lists: the group's indexes are consistent
	// with their signature.
	relay := boot(t, fmt.Sprintf(aptRelayConfig, group, keyFile), 60*time.Second).url + "/repository/relay"
	httpGet(t, relay+"/dists/bookworm/InRelease", http.StatusOK)
	httpGet(t, relay+"/dists/bookworm/main/binary-amd64/Packages.gz", http.StatusOK)
	if got := httpGet(t, relay+"/"+internal, http.StatusOK); !bytes.Equal(got, acme) {
		t.Error("the internal acme-lib through a proxy of the group is not the uploaded bytes")
	}
	if got := httpGet(t, relay+"/"+hello, http.StatusOK); !bytes.Equal(got, up.File(hello)) {
		t.Error("the public hello through a proxy of the group is not the archive's bytes")
	}
	if run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%s] %s bookworm main\n", keyFile, group)); run != nil {
		if out, err := run("", "update"); err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
			t.Fatalf("apt-get update: %v\n%s", err, out)
		}
		dl := t.TempDir()
		if out, err := run(dl, "download", "hello", "acme-lib"); err != nil {
			t.Fatalf("apt-get download hello acme-lib: %v\n%s", err, out)
		}
		for file, want := range map[string][]byte{"hello_2.10-3_amd64.deb": up.File(hello), "acme-lib_1.0_amd64.deb": acme} {
			if got, err := os.ReadFile(filepath.Join(dl, file)); err != nil || !bytes.Equal(got, want) {
				t.Errorf("apt downloaded other bytes than expected for %s (%v)", file, err)
			}
		}
		if out, err := run(dl, "download", "secret-tool"); err == nil {
			t.Errorf("apt-get download of the excluded public secret-tool succeeded:\n%s", out)
		}
	}

	// A name stays internal after its last version is deleted: the claim
	// keeps the public acme-lib out.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, group+"/"+internal, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+publisher)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE through the group = %d", resp.StatusCode)
	}
	if packages := string(httpGet(t, group+"/dists/bookworm/main/binary-amd64/Packages", http.StatusOK)); strings.Contains(packages, "acme-lib") {
		t.Errorf("Packages lists the claimed name acme-lib after its last version was deleted:\n%s", packages)
	}
	httpGet(t, group+"/"+fakeupstream.DebPath("main", "acme-lib", "99.0", "amd64"), http.StatusNotFound)
}

// rpmGroupConfig is a node with a hosted rpm repository, an rpm proxy of
// %[1]q verified against the keyring file %[2]q, and a group of both that
// signs with its own key. %[3]s is the sha256 of a token that writes to
// the group's writable member.
const rpmGroupConfig = `version: 1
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
    rpm: {signing_key_env: ` + rpmGroupHostedKeyEnv + `}
  - name: fedora
    format: rpm
    type: proxy
    upstream: {url: %[1]q}
    rpm: {keyring_files: [%[2]q]}
  - name: all
    format: rpm
    type: group
    group: {members: [rpms, fedora], writable_member: rpms, exclusive: ["secret-*"]}
    rpm: {signing_key_env: ` + rpmGroupKeyEnv + `}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[3]s, repositories: [rpms, all], scopes: [read, write, delete]}
`

// TestRPMGroup is the rpm group's end-to-end test (ADR 0059): one URL
// serves an internal package from the hosted member and a public one from
// the proxy, a public package under an internal name or an exclusive name
// is neither listed nor served, and real dnf reads the group's
// repomd.xml with repo_gpgcheck against the group's key.
func TestRPMGroup(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	up.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "noarch"})
	up.Add(fakeupstream.RPMPackage{Name: "acme", Version: "99.0", Release: "1", Arch: "noarch"})
	up.Add(fakeupstream.RPMPackage{Name: "secret-tool", Version: "1.0", Release: "1", Arch: "noarch"})
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "repo.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	setenv(t, rpmGroupHostedKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	setenv(t, rpmGroupKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	const publisher = "stw_e2e_rpm_group_publisher"
	n := boot(t, fmt.Sprintf(rpmGroupConfig, up.URL, keyring, auth.Hash(publisher)), 60*time.Second)
	group := n.url + "/repository/all"

	acme := fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "acme", Version: "1.0", Release: "1", Arch: "noarch"})
	const acmeFile = "acme-1.0-1.noarch.rpm"
	if code, body := aptPut(t, group+"/"+acmeFile, publisher, acme); code != http.StatusCreated {
		t.Fatalf("PUT to the group = %d: %s", code, body)
	}

	pub := httpGet(t, group+"/repodata/repomd.xml.key", http.StatusOK)
	kr, err := pgp.ParseKeyring(pub)
	if err != nil {
		t.Fatal(err)
	}
	repomd := httpGet(t, group+"/repodata/repomd.xml", http.StatusOK)
	if _, err := kr.VerifyDetached(repomd, httpGet(t, group+"/repodata/repomd.xml.asc", http.StatusOK), time.Now()); err != nil {
		t.Fatalf("repomd.xml.asc does not verify with the group's key: %v", err)
	}
	var primary string
	for _, m := range repomdData.FindAllSubmatch(repomd, -1) {
		gz := httpGet(t, group+"/"+string(m[3]), http.StatusOK)
		if string(m[1]) == "primary" {
			primary = string(gunzip(t, gz))
		}
	}
	for _, want := range []string{`<name>hello</name>`, `<name>acme</name>`, `<version epoch="0" ver="1.0" rel="1"/>`, `packages="2"`} {
		if !strings.Contains(primary, want) {
			t.Errorf("primary lacks %q:\n%s", want, primary)
		}
	}
	for _, bad := range []string{`ver="99.0"`, "secret-tool"} {
		if strings.Contains(primary, bad) {
			t.Errorf("primary lists %q, a public package under an internal name:\n%s", bad, primary)
		}
	}

	hello := fakeupstream.RPMPath("hello", "2.12", "1.fc40", "noarch")
	if got := httpGet(t, group+"/"+hello, http.StatusOK); !bytes.Equal(got, up.File(hello)) {
		t.Error("the public hello is not the repository's bytes")
	}
	if got := httpGet(t, group+"/Packages/a/"+acmeFile, http.StatusOK); !bytes.Equal(got, acme) {
		t.Error("the internal acme is not the uploaded bytes")
	}
	httpGet(t, group+"/"+fakeupstream.RPMPath("acme", "99.0", "1", "noarch"), http.StatusNotFound)
	httpGet(t, group+"/"+fakeupstream.RPMPath("secret-tool", "1.0", "1", "noarch"), http.StatusNotFound)

	keyFile := filepath.Join(t.TempDir(), "RPM-GPG-KEY-stowhouse-group")
	if err := os.WriteFile(keyFile, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	// A second stowhouse, whose rpm proxy trusts only the group's key,
	// verifies the group's repomd.xml against it and every metadata file
	// and package against what that repomd.xml lists, sizes and open
	// checksums included: the group's repodata is consistent with its
	// signature.
	relay := boot(t, fmt.Sprintf(rpmRelayConfig, group, keyFile), 60*time.Second).url + "/repository/relay"
	relayMD := httpGet(t, relay+"/repodata/repomd.xml", http.StatusOK)
	for _, m := range repomdData.FindAllSubmatch(relayMD, -1) {
		httpGet(t, relay+"/"+string(m[3]), http.StatusOK)
	}
	if got := httpGet(t, relay+"/Packages/a/"+acmeFile, http.StatusOK); !bytes.Equal(got, acme) {
		t.Error("the internal acme through a proxy of the group is not the uploaded bytes")
	}
	if got := httpGet(t, relay+"/"+hello, http.StatusOK); !bytes.Equal(got, up.File(hello)) {
		t.Error("the public hello through a proxy of the group is not the repository's bytes")
	}
	run := dnfRunner(t, fmt.Sprintf("baseurl=%s/\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=file://%s\n", group, keyFile))
	if run == nil {
		return
	}
	if out, err := run("makecache"); err != nil {
		t.Fatalf("dnf makecache: %v\n%s", err, out)
	}
	dl := t.TempDir()
	if out, err := run("download", "--destdir="+dl, "hello", "acme"); err != nil {
		t.Fatalf("dnf download hello acme: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(dl, acmeFile)); err != nil || !bytes.Equal(got, acme) {
		t.Errorf("dnf downloaded other bytes than the uploaded acme (%v)", err)
	}
	if got, err := os.ReadFile(filepath.Join(dl, "hello-2.12-1.fc40.noarch.rpm")); err != nil || !bytes.Equal(got, up.File(hello)) {
		t.Errorf("dnf downloaded other bytes than the repository's hello (%v)", err)
	}
	// dnf may print a metadata refresh progress line ("stowhouse 2.9 kB/s | ...")
	// before the answer; the answers themselves hold no whitespace.
	if out, err := run("repoquery", "--available", "--qf", "%{name}-%{version}", "acme"); err != nil || strings.Join(strings.Fields(onlyAnswers(out)), " ") != "acme-1.0" {
		t.Errorf("dnf repoquery acme = %q (%v), want only the internal acme-1.0", out, err)
	}
	if out, err := run("download", "--destdir="+dl, "secret-tool"); err == nil {
		t.Errorf("dnf download of the excluded public secret-tool succeeded:\n%s", out)
	}
}

func gunzip(t *testing.T, gz []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// onlyAnswers drops the lines of dnf output that hold whitespace, such as the
// progress line of a metadata refresh, and keeps the one-word answers.
func onlyAnswers(out string) string {
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && len(strings.Fields(l)) == 1 {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}
