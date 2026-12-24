//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// promoteSigningKeyEnv holds the signing key of every apt and rpm
// repository of promoteFormatsConfig.
const promoteSigningKeyEnv = "STOWHOUSE_E2E_PROMOTE_SIGNING_KEY"

// promoteFormatsConfig is a node with a staging, a read-only prod and a
// "strict" repository for each of Maven, apt and rpm. The strict ones'
// licence rule refuses MIT and an unknown licence: every version here,
// since an rpm header declares MIT and Maven and apt uploads declare none. Reads are anonymous, as apt and dnf
// read here; "publisher" writes staging and "promoter" reads staging and
// writes the others. %[1]s and %[2]s are their sha256s; the doubled verbs
// are boot's.
const promoteFormatsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: mvn-staging, format: maven, type: hosted}
  - {name: mvn-prod, format: maven, type: hosted, hosted: {deployment: read_only}}
  - {name: mvn-strict, format: maven, type: hosted, policy: [no-mit]}
  - name: deb-staging
    format: apt
    type: hosted
    apt: {distributions: [stable], architectures: [amd64], signing_key_env: ` + promoteSigningKeyEnv + `}
  - name: deb-prod
    format: apt
    type: hosted
    hosted: {deployment: read_only}
    apt: {distributions: [stable], architectures: [amd64], signing_key_env: ` + promoteSigningKeyEnv + `}
  - name: deb-strict
    format: apt
    type: hosted
    policy: [no-mit]
    apt: {distributions: [stable], architectures: [amd64], signing_key_env: ` + promoteSigningKeyEnv + `}
  - {name: rpm-staging, format: rpm, type: hosted, rpm: {signing_key_env: ` + promoteSigningKeyEnv + `}}
  - {name: rpm-prod, format: rpm, type: hosted, hosted: {deployment: read_only}, rpm: {signing_key_env: ` + promoteSigningKeyEnv + `}}
  - {name: rpm-strict, format: rpm, type: hosted, policy: [no-mit], rpm: {signing_key_env: ` + promoteSigningKeyEnv + `}}
policy:
  rules:
    - {name: no-mit, type: licence, licence: {deny: [MIT], on_unknown: deny}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [mvn-staging, deb-staging, rpm-staging], scopes: [read, write]}
    - {name: promoter, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
`

// TestPromotionMavenAptRPM is PROMO-2's exit test (ADR 0035): for Maven,
// apt and rpm, two versions are published to staging and one is promoted
// into a read-only prod repository over the promotions API; the real mvn,
// apt-get and dnf then resolve and fetch from prod, whose metadata is
// generated from what it holds, the promoted version and not the newer
// one left in staging. A promotion into a repository whose licence rule
// refuses it names the rule, and a Maven SNAPSHOT is refused. Each real
// client step skips when its client is missing, failing instead with
// STOWHOUSE_REQUIRE_MAVEN, STOWHOUSE_REQUIRE_APT or STOWHOUSE_REQUIRE_DNF
// set to 1 (CI sets the Maven and dnf ones).
func TestPromotionMavenAptRPM(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	setenv(t, promoteSigningKeyEnv, string(key.SecretKey(t)))
	pubTok, pubDigest := newToken(t)
	promTok, promDigest := newToken(t)
	n := boot(t, fmt.Sprintf(promoteFormatsConfig, pubDigest, promDigest), 60*time.Second)
	repo := func(name string) string { return n.url + "/repository/" + name }
	promote := func(t *testing.T, from, to, pkg, version string) (int, map[string]any) {
		t.Helper()
		return promotePost(t, n.url, promTok, fmt.Sprintf(`{"from":%q,"to":%q,"package":%q,"version":%q}`, from, to, pkg, version))
	}
	refusedByLicence := func(t *testing.T, from, to, pkg, version string) {
		t.Helper()
		code, body := promote(t, from, to, pkg, version)
		if code != http.StatusUnprocessableEntity || body["rule"] != "no-mit" || body["stage"] != "promote" ||
			!strings.Contains(fmt.Sprint(body["error"]), "refused by policy rule no-mit") {
			t.Errorf("promotion into %s = %d %v, want 422 naming rule no-mit", to, code, body)
		}
	}

	t.Run("maven", func(t *testing.T) {
		for _, v := range []string{"1.0", "1.1"} {
			mavenDeploy(t, repo("mvn-staging"), pubTok, "promoted", v, map[string][]byte{"promoted-" + v + ".pom": hostedPOM("promoted", v, "pom")})
		}
		mavenDeploy(t, repo("mvn-staging"), pubTok, "promoted", "2.0-SNAPSHOT",
			map[string][]byte{"promoted-2.0-20261201.120000-1.pom": hostedPOM("promoted", "2.0-SNAPSHOT", "pom")})
		code, body := promote(t, "mvn-staging", "mvn-prod", "e2e.hosted:promoted", "1.0")
		if files, _ := body["files"].([]any); code != http.StatusCreated || len(files) != 1 {
			t.Fatalf("promote = %d %v", code, body)
		}
		code, body = promote(t, "mvn-staging", "mvn-prod", "e2e.hosted:promoted", "2.0-SNAPSHOT")
		if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(body["error"]), "SNAPSHOT") {
			t.Errorf("SNAPSHOT promotion = %d %v, want 400", code, body)
		}
		refusedByLicence(t, "mvn-staging", "mvn-strict", "e2e.hosted:promoted", "1.1")
		// prod's maven-metadata.xml is generated from what prod holds.
		code, doc := basicGet(t, repo("mvn-prod")+"/e2e/hosted/promoted/maven-metadata.xml", promTok)
		if code != http.StatusOK || !strings.Contains(doc, "<release>1.0</release>") || strings.Contains(doc, "1.1") || strings.Contains(doc, "SNAPSHOT") {
			t.Fatalf("prod metadata = %d\n%s", code, doc)
		}

		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, repo("mvn-prod"), promTok)
		dir := t.TempDir()
		pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>e2e.hosted</groupId><artifactId>promoted</artifactId><version>[1.0,2.0)</version><relativePath/></parent>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
</project>
`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatal(err)
		}
		// The range resolves through prod's metadata to the promoted 1.0,
		// not staging's newer 1.1; -C fails on a checksum mismatch.
		if out, err := e.run(t, dir, "-U", "validate"); err != nil {
			t.Fatalf("mvn validate against prod: %v\n%s", err, out)
		}
		if !e.has("e2e/hosted/promoted/1.0/promoted-1.0.pom") || e.has("e2e/hosted/promoted/1.1/promoted-1.1.pom") {
			t.Error("mvn did not resolve the promoted parent 1.0 from prod")
		}
	})

	t.Run("apt", func(t *testing.T) {
		promoted := fakeupstream.MinimalDeb(t, "hello", "1:2.10-3", "amd64")
		for name, deb := range map[string][]byte{
			"hello_2.10-3_amd64.deb": promoted,
			"hello_2.11-1_amd64.deb": fakeupstream.MinimalDeb(t, "hello", "1:2.11-1", "amd64"),
		} {
			if code, body := aptPut(t, repo("deb-staging")+"/"+name, pubTok, deb); code != http.StatusCreated {
				t.Fatalf("PUT %s = %d: %s", name, code, body)
			}
		}
		if code, body := promote(t, "deb-staging", "deb-prod", "hello", "1:2.10-3"); code != http.StatusCreated {
			t.Fatalf("promote = %d %v", code, body)
		}
		refusedByLicence(t, "deb-staging", "deb-strict", "hello", "1:2.11-1")
		packages := string(httpGet(t, repo("deb-prod")+"/dists/stable/main/binary-amd64/Packages", http.StatusOK))
		if !strings.Contains(packages, "Version: 1:2.10-3\n") || strings.Contains(packages, "2.11-1") {
			t.Fatalf("prod Packages:\n%s", packages)
		}

		keyring := filepath.Join(t.TempDir(), "stowhouse.asc")
		if err := os.WriteFile(keyring, httpGet(t, repo("deb-prod")+"/archive-key.asc", http.StatusOK), 0o600); err != nil {
			t.Fatal(err)
		}
		run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%s] %s stable main\n", keyring, repo("deb-prod")))
		if run == nil {
			return
		}
		if out, err := run("", "update"); err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
			t.Fatalf("apt-get update from prod: %v\n%s", err, out)
		}
		dl := t.TempDir()
		if out, err := run(dl, "download", "hello"); err != nil {
			t.Fatalf("apt-get download hello from prod: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(filepath.Join(dl, "hello_1%3a2.10-3_amd64.deb")); err != nil || !bytes.Equal(got, promoted) {
			t.Fatalf("apt-get fetched other bytes than the promoted .deb: %v", err)
		}
	})

	t.Run("rpm", func(t *testing.T) {
		promoted := fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Version: "2.12", Release: "1.el9", Arch: "noarch"})
		const file = "hello-2.12-1.el9.noarch.rpm"
		for name, rpm := range map[string][]byte{
			file:                          promoted,
			"hello-2.13-1.el9.noarch.rpm": fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Version: "2.13", Release: "1.el9", Arch: "noarch"}),
		} {
			if code, body := aptPut(t, repo("rpm-staging")+"/"+name, pubTok, rpm); code != http.StatusCreated {
				t.Fatalf("PUT %s = %d: %s", name, code, body)
			}
		}
		if code, body := promote(t, "rpm-staging", "rpm-prod", "hello", "2.12-1.el9.noarch"); code != http.StatusCreated {
			t.Fatalf("promote = %d %v", code, body)
		}
		refusedByLicence(t, "rpm-staging", "rpm-strict", "hello", "2.13-1.el9.noarch")

		keyFile := filepath.Join(t.TempDir(), "RPM-GPG-KEY-stowhouse")
		if err := os.WriteFile(keyFile, httpGet(t, repo("rpm-prod")+"/repodata/repomd.xml.key", http.StatusOK), 0o600); err != nil {
			t.Fatal(err)
		}
		// gpgcheck is off: the test package carries no rpm signature;
		// repo_gpgcheck checks prod's repomd.xml.asc.
		run := dnfRunner(t, fmt.Sprintf("baseurl=%s/\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=file://%s\n", repo("rpm-prod"), keyFile))
		if run == nil {
			return
		}
		if out, err := run("makecache"); err != nil {
			t.Fatalf("dnf makecache from prod: %v\n%s", err, out)
		}
		dl := t.TempDir()
		if out, err := run("download", "--destdir="+dl, "hello"); err != nil {
			t.Fatalf("dnf download hello from prod: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(filepath.Join(dl, file)); err != nil || !bytes.Equal(got, promoted) {
			t.Fatalf("dnf fetched other bytes than the promoted .rpm: %v", err)
		}
	})
}
