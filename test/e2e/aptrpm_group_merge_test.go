//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The environment variables holding the signing keys of these tests'
// hosted members and groups.
const (
	aptMergeKeyEnv = "STOWHOUSE_E2E_APT_MERGE_KEY"
	rpmMergeKeyEnv = "STOWHOUSE_E2E_RPM_MERGE_KEY"
)

// aptMergeConfig is a node with a hosted apt repository, two apt proxies of
// %[1]q verified against the keyring file %[2]q (its bookworm distribution,
// and its two flat directories), and a group of the three. The proxies
// refuse the name blocked. %[3]s is the sha256 of a publisher's token.
const aptMergeConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
policy:
  rules:
    - {name: names, type: dependency-confusion, dependency_confusion: {internal_names: [blocked]}}
repositories:
  - name: debs
    format: apt
    type: hosted
    apt: {distributions: [bookworm], architectures: [amd64], signing_key_env: ` + aptMergeKeyEnv + `}
  - name: debian
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], distributions: [bookworm], architectures: [amd64]}
    policy: [names]
  - name: flat
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], flat: [".", "vendor"]}
    policy: [names]
  - name: all
    format: apt
    type: group
    group: {members: [debs, debian, flat], writable_member: debs}
    apt: {distributions: [bookworm], signing_key_env: ` + aptMergeKeyEnv + `}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[3]s, repositories: [debs, all], scopes: [read, write, delete]}
`

// TestAptGroupSourcesAndFlat is the apt half of ADR 0123's end-to-end test:
// real apt-get reads the merged Packages and Sources of a group of a hosted
// repository, a distribution and a flat repository, and downloads packages
// and source packages of each; a public source package under an internal
// name is not there, and one policy refuses is refused.
func TestAptGroupSourcesAndFlat(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewApt(t, fakeupstream.AptOptions{ValidFor: 24 * time.Hour})
	source := func(name, version string) map[string][]byte {
		return map[string][]byte{
			name + "_" + version + ".dsc":    []byte("Format: 3.0 (native)\nSource: " + name + "\nVersion: " + version + "\n"),
			name + "_" + version + ".tar.xz": []byte("the source of " + name + " " + version),
		}
	}
	hello := map[string][]byte{
		"hello_2.10-3.dsc":           []byte("Format: 3.0 (quilt)\nSource: hello\nVersion: 2.10-3\n"),
		"hello_2.10.orig.tar.gz":     []byte("the upstream tarball of hello 2.10"),
		"hello_2.10-3.debian.tar.xz": []byte("the Debian changes of hello 2.10-3"),
	}
	up.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	up.AddSource("bookworm", "main", "hello", "2.10-3", hello)
	up.AddSource("bookworm", "main", "acme", "99.0", source("acme", "99.0"))
	up.AddSource("bookworm", "main", "blocked", "1.0", source("blocked", "1.0"))
	up.AddFlat(t, ".", "greet", "1.0", "amd64", nil)
	up.AddFlatSource(".", "greet", "1.0", source("greet", "1.0"))
	up.AddFlat(t, "vendor", "vtool", "3.1", "all", nil)
	up.AddFlat(t, "vendor", "acme", "98.0", "amd64", nil)
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	setenv(t, aptMergeKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	const publisher = "stw_e2e_apt_merge_publisher"
	n := boot(t, fmt.Sprintf(aptMergeConfig, up.URL, keyring, auth.Hash(publisher)), 60*time.Second)
	group := n.url + "/repository/all"

	acmeTar := []byte("the internal source of acme")
	acme := map[string][]byte{
		"acme_1.0.dsc": fmt.Appendf(nil, "Format: 3.0 (native)\nSource: acme\nBinary: acme\nArchitecture: any\nVersion: 1.0\nMaintainer: Test <t@example.invalid>\nChecksums-Sha256:\n %x %d acme_1.0.tar.xz\n",
			sha256.Sum256(acmeTar), len(acmeTar)),
		"acme_1.0.tar.xz": acmeTar,
	}
	for _, f := range []string{"acme_1.0.dsc", "acme_1.0.tar.xz"} { // The .dsc goes first.
		if code, body := aptPut(t, group+"/"+f, publisher, acme[f]); code != http.StatusCreated {
			t.Fatalf("PUT %s to the group = %d: %s", f, code, body)
		}
	}

	sources := string(gunzip(t, httpGet(t, group+"/dists/bookworm/main/source/Sources.gz", http.StatusOK)))
	for _, want := range []string{"Package: hello\n", "Package: greet\n", "Package: acme\n"} {
		if strings.Count(sources, want) != 1 {
			t.Errorf("Sources does not list %q once:\n%s", want, sources)
		}
	}
	if strings.Contains(sources, "99.0") {
		t.Errorf("Sources lists the public acme:\n%s", sources)
	}
	httpGet(t, group+"/"+fakeupstream.SourceDir("main", "acme")+"/acme_99.0.dsc", http.StatusNotFound)
	httpGet(t, group+"/"+fakeupstream.FlatDebPath("vendor", "acme", "98.0", "amd64"), http.StatusNotFound)
	httpGet(t, group+"/"+fakeupstream.SourceDir("main", "blocked")+"/blocked_1.0.dsc", http.StatusForbidden)
	n.requireRefusal(t, "apt:blocked@1.0", "names", "internal")

	keyFile := filepath.Join(t.TempDir(), "stowhouse-group.asc")
	if err := os.WriteFile(keyFile, httpGet(t, group+"/archive-key.asc", http.StatusOK), 0o600); err != nil {
		t.Fatal(err)
	}
	run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%[1]s] %[2]s bookworm main\ndeb-src [signed-by=%[1]s] %[2]s bookworm main\n", keyFile, group))
	if run == nil {
		return
	}
	if out, err := run("", "update"); err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
		t.Fatalf("apt-get update: %v\n%s", err, out)
	}
	dl := t.TempDir()
	if out, err := run(dl, "download", "hello", "greet", "vtool"); err != nil {
		t.Fatalf("apt-get download hello greet vtool: %v\n%s", err, out)
	}
	for _, p := range []string{
		fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"),
		fakeupstream.FlatDebPath(".", "greet", "1.0", "amd64"), fakeupstream.FlatDebPath("vendor", "vtool", "3.1", "all"),
	} {
		if got, err := os.ReadFile(filepath.Join(dl, filepath.Base(p))); err != nil || !bytes.Equal(got, up.File(p)) {
			t.Errorf("apt downloaded other bytes than the archive's %s: %v", p, err)
		}
	}
	for src, files := range map[string]map[string][]byte{"hello": hello, "greet": source("greet", "1.0"), "acme": acme} {
		if out, err := run(dl, "source", "--download-only", src); err != nil || strings.Contains(out, "E: ") {
			t.Fatalf("apt-get source %s: %v\n%s", src, err, out)
		}
		for name, want := range files {
			if got, err := os.ReadFile(filepath.Join(dl, name)); err != nil || !bytes.Equal(got, want) {
				t.Errorf("apt-get source %s left other bytes for %s: %v", src, name, err)
			}
		}
	}
	if out, err := run(dl, "source", "--download-only", "acme=99.0"); err == nil {
		t.Errorf("apt-get source of the public acme succeeded:\n%s", out)
	}
	if out, err := run(dl, "source", "--download-only", "blocked"); err == nil {
		t.Errorf("apt-get source of the refused source package succeeded:\n%s", out)
	}
	t.Log("apt-get update, download and source from a group of a hosted repository, a distribution and a flat repository")
}

// rpmMergeConfig is a node with a hosted rpm repository, an rpm proxy of
// the tree %[1]q with two repositories in it, verified against the keyring
// file %[2]q, and a group of both. %[3]s is the sha256 of a publisher's
// token.
const rpmMergeConfig = `version: 1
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
    rpm: {signing_key_env: ` + rpmMergeKeyEnv + `}
  - name: rocky
    format: rpm
    type: proxy
    upstream: {url: %[1]q}
    rpm: {keyring_files: [%[2]q], paths: ["9/BaseOS/x86_64/os", "9/AppStream/x86_64/os"]}
  - name: all
    format: rpm
    type: group
    group: {members: [rpms, rocky], writable_member: rpms}
    rpm: {signing_key_env: ` + rpmMergeKeyEnv + `}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[3]s, repositories: [rpms, all], scopes: [read, write, delete]}
`

// rpmAdvisory is an updateinfo of one advisory about the packages pkgs,
// each "<name> <version> <release>", of epoch 0 and noarch.
func rpmAdvisory(id string, pkgs ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<updates><update from="s@example.com" status="stable" type="security" version="1"><id>%s</id><title>%[1]s</title><severity>Important</severity>`+
		`<issued date="2026-12-01 00:00:00"/><updated date="2026-12-01 00:00:00"/><description>Fixes.</description><pkglist><collection short="c"><name>c</name>`, id)
	for _, p := range pkgs {
		f := strings.Fields(p)
		fmt.Fprintf(&b, `<package name="%s" version="%s" release="%s" epoch="0" arch="noarch"><filename>%[1]s-%[2]s-%[3]s.noarch.rpm</filename></package>`, f[0], f[1], f[2])
	}
	return b.String() + `</collection></pkglist></update></updates>`
}

// rpmGroupOf is a comps of one group of pkgs.
func rpmGroupOf(id, name string, pkgs ...string) string {
	s := `<comps><group><id>` + id + `</id><name>` + name + `</name><description/><default>true</default><uservisible>true</uservisible><packagelist>`
	for _, p := range pkgs {
		s += `<packagereq type="mandatory">` + p + `</packagereq>`
	}
	return s + `</packagelist></group></comps>`
}

// TestRPMGroupExtrasAndPaths is the rpm half of ADR 0123's end-to-end test:
// real dnf reads the group's merged advisories and package groups, which
// name only what the group serves, and installs packages of both paths of a
// proxy with rpm.paths and of the hosted repository.
func TestRPMGroupExtrasAndPaths(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	repo := func(updateinfo, comps string, pkgs ...fakeupstream.RPMSpec) *fakeupstream.RPM {
		up := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{Extra: map[string][]byte{"updateinfo": []byte(updateinfo), "group_gz": []byte(comps)}})
		up.Key = key
		for _, s := range pkgs {
			up.Add(fakeupstream.RPMPackage{Name: s.Name, Version: s.Version, Release: s.Release, Arch: s.Arch, Body: fakeupstream.BuildRPM(t, s)})
		}
		up.Publish(t)
		return up
	}
	pkg := func(name, version string) fakeupstream.RPMSpec {
		return fakeupstream.RPMSpec{Name: name, Version: version, Release: "1", Arch: "noarch"}
	}
	baseOS := repo(rpmAdvisory("RLSA-1", "hello 2.12 1", "acme 99.0 1", "hello 9.9 1"),
		rpmGroupOf("greeters", "Greeters", "hello", "nowhere"), pkg("hello", "2.12"), pkg("acme", "99.0"))
	appStream := repo(rpmAdvisory("RLSA-1", "tools 5 1"), rpmGroupOf("greeters", "Greeters", "tools"), pkg("tools", "5"))
	tree := http.NewServeMux()
	tree.Handle("/9/BaseOS/x86_64/os/", http.StripPrefix("/9/BaseOS/x86_64/os", baseOS))
	tree.Handle("/9/AppStream/x86_64/os/", http.StripPrefix("/9/AppStream/x86_64/os", appStream))
	srv := httptest.NewServer(tree)
	t.Cleanup(srv.Close)
	keyring := filepath.Join(t.TempDir(), "repo.gpg")
	if err := os.WriteFile(keyring, key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	setenv(t, rpmMergeKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	const publisher = "stw_e2e_rpm_merge_publisher"
	n := boot(t, fmt.Sprintf(rpmMergeConfig, srv.URL, keyring, auth.Hash(publisher)), 60*time.Second)
	group := n.url + "/repository/all"
	for path, body := range map[string][]byte{
		"acme-1.0-1.noarch.rpm":   fakeupstream.BuildRPM(t, pkg("acme", "1.0")),
		"repodata/updateinfo.xml": []byte(rpmAdvisory("ACME-1", "acme 1.0 1")),
		"repodata/comps.xml":      []byte(rpmGroupOf("internal", "Internal Tools", "acme")),
	} {
		if code, out := aptPut(t, n.url+"/repository/rpms/"+path, publisher, body); code != http.StatusCreated {
			t.Fatalf("PUT %s = %d: %s", path, code, out)
		}
	}

	docs := map[string]string{}
	for _, m := range repomdData.FindAllSubmatch(httpGet(t, group+"/repodata/repomd.xml", http.StatusOK), -1) {
		b := httpGet(t, group+"/"+string(m[3]), http.StatusOK)
		if sum := fmt.Sprintf("%x", sha256.Sum256(b)); sum != string(m[2]) {
			t.Errorf("%s does not match its repomd.xml checksum", m[3])
		}
		if string(m[1]) != "group" {
			b = gunzip(t, b)
		}
		docs[string(m[1])] = string(b)
	}
	if u := docs["updateinfo"]; strings.Count(u, "RLSA-1</id>") != 1 || !strings.Contains(u, "ACME-1</id>") || strings.Contains(u, "99.0") || strings.Contains(u, "9.9") {
		t.Errorf("updateinfo:\n%s", u)
	}
	if c := docs["group_gz"]; c != docs["group"] || strings.Contains(c, "nowhere") || !strings.Contains(c, ">tools<") {
		t.Errorf("comps:\n%s", c)
	}
	httpGet(t, group+"/9/BaseOS/x86_64/os/"+fakeupstream.RPMPath("acme", "99.0", "1", "noarch"), http.StatusNotFound)

	keyFile := filepath.Join(t.TempDir(), "RPM-GPG-KEY-stowhouse-group")
	if err := os.WriteFile(keyFile, httpGet(t, group+"/repodata/repomd.xml.key", http.StatusOK), 0o600); err != nil {
		t.Fatal(err)
	}
	run := dnfRunner(t, fmt.Sprintf("baseurl=%s/\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=file://%s\n", group, keyFile))
	if run == nil {
		return
	}
	if out, err := run("group", "list"); err != nil || !strings.Contains(out, "Greeters") || !strings.Contains(out, "Internal Tools") {
		t.Fatalf("dnf group list does not show the merged groups: %v\n%s", err, out)
	}
	if out, err := run("group", "info", "greeters"); err != nil || !strings.Contains(out, "hello") || !strings.Contains(out, "tools") || strings.Contains(out, "nowhere") {
		t.Fatalf("dnf group info greeters: %v\n%s", err, out)
	}
	dl := t.TempDir()
	if out, err := run("download", "--destdir="+dl, "hello", "tools", "acme"); err != nil {
		t.Fatalf("dnf download: %v\n%s", err, out)
	}
	for file, id := range map[string]string{"acme-1.0-1.noarch": "ACME-1", "hello-2.12-1.noarch": "RLSA-1", "tools-5-1.noarch": "RLSA-1"} {
		name, _, _ := strings.Cut(file, "-")
		if !dnfInstall(t, run, filepath.Join(dl, file+".rpm"), name) {
			return
		}
		out, err := run("updateinfo", "list", "--all")
		if err != nil || !hasLineWith(out, id, file) {
			t.Fatalf("dnf updateinfo list --all does not list %s for %s: %v\n%s", id, file, err, out)
		}
	}
	t.Log("dnf group list, group info, download, install and updateinfo list from a group of a hosted repository and a proxy with two paths")
}

// hasLineWith reports whether a line of s holds every one of words.
func hasLineWith(s string, words ...string) bool {
	for line := range strings.Lines(s) {
		all := true
		for _, w := range words {
			all = all && strings.Contains(line, w)
		}
		if all {
			return true
		}
	}
	return false
}
