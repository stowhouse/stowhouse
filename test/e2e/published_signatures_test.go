//go:build e2e

package e2e

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// publishedSignaturesConfig is a node whose Maven repositories require
// OpenPGP signatures, of e2e.hosted by the key %[3]q and of
// org.apache.commons by %[4]q, and whose npm proxies require the npm
// registry's: the Maven proxy is of %[1]q, plugins is an unjudged proxy of
// the same upstream, npm-fetched takes the registry's keys from upstream and
// npm-pinned has another key pinned (%[5]q). The doubled verbs are boot's.
const publishedSignaturesConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: maven-hosted, format: maven, type: hosted, policy: [maven-signed]}
  - {name: maven-signed, format: maven, type: proxy, upstream: {url: %[1]q, timeout: 120s}, policy: [maven-signed]}
  - {name: maven-plugins, format: maven, type: proxy, upstream: {url: %[1]q, timeout: 120s}}
  - {name: maven-public, format: maven, type: group, group: {members: [maven-hosted, maven-plugins], writable_member: maven-hosted}}
  - {name: npm-fetched, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org", timeout: 120s}, policy: [npm-fetched]}
  - {name: npm-pinned, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org", timeout: 120s}, policy: [npm-pinned]}
policy:
  rules:
    - name: maven-signed
      type: signature
      on_error: fail-closed
      signature:
        pgp:
          trusted_keys:
            - {groups: ["e2e.*"], keys: [%[3]q]}
            - {groups: [org.apache.commons], keys: [%[4]q]}
    - name: npm-fetched
      type: signature
      on_error: fail-closed
      signature: {npm_registry: {fetch_keys: true}}
    - name: npm-pinned
      type: signature
      on_error: fail-closed
      signature: {npm_registry: {missing: allow, keys: [{key: %[5]q}]}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
`

// npmExpiredKey is the npm registry's signing key that expired on
// 2025-01-29.
const npmExpiredKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1Olb3zMAFFxXKHiIkQO5cJ3Yhl5i6UPp+IhuteBJbuHcA5UogKo0EWtlWwW6KSaKoTNEYL7JlCQiVnkhBktUgg=="

// TestMavenPGPSignatures requires OpenPGP signatures (ADR 0115) of files
// deployed over HTTP in mvn deploy's order, each file before its .asc, and
// of proxied ones: a file is served beside a good signature by the trusted
// key only. With mvn and a JDK on PATH, `mvn validate` then resolves a signed
// parent through the proxy and fails on an unsigned one.
func TestMavenPGPSignatures(t *testing.T) {
	t.Parallel()
	key, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	pub := string(key.ArmoredPublicKey(t))
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	addPlexusUtils(t, up, old)
	for _, v := range []string{"1.0", "2.0", "3.0"} {
		pom := fakeupstream.MavenFile("e2e.maven", "parent", v, ".pom")
		body := hostedPOM("parent", v, "pom")
		body = []byte(strings.Replace(string(body), "e2e.hosted", "e2e.maven", 1))
		up.SetFile(pom, body, old)
		switch v {
		case "1.0":
			up.SetFile(pom+".asc", key.DetachSign(t, body, true), old)
		case "2.0":
			up.SetFile(pom+".asc", other.DetachSign(t, body, true), old)
		}
	}
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(publishedSignaturesConfig, up.URL, digest, pub, pub, npmExpiredKey), 2*time.Minute)

	t.Run("hosted", func(t *testing.T) {
		dir := n.url + "/repository/maven-hosted/e2e/hosted/lib/1.0/"
		pom := hostedPOM("lib", "1.0", "pom")
		want := func(code int, reason string) {
			t.Helper()
			if got, body := basicGet(t, dir+"lib-1.0.pom", token); got != code || !strings.Contains(body, reason) {
				t.Errorf("GET = %d %s, want %d with %q", got, body, code, reason)
			}
		}
		put := func(name string, body []byte, code int) {
			t.Helper()
			if got := mavenPut(t, dir+name, token, body); got != code {
				t.Errorf("PUT %s = %d, want %d", name, got, code)
			}
		}
		put("lib-1.0.pom", pom, http.StatusCreated)
		want(http.StatusForbidden, "no OpenPGP signature")
		put("lib-1.0.pom.asc", other.DetachSign(t, pom, true), http.StatusForbidden)
		put("lib-1.0.pom.asc", key.DetachSign(t, pom, true), http.StatusCreated)
		want(http.StatusOK, "<artifactId>lib</artifactId>")
	})

	t.Run("proxy", func(t *testing.T) {
		for v, reason := range map[string]string{"1.0": "", "2.0": "by no key the rule trusts", "3.0": "no OpenPGP signature"} {
			code, body := basicGet(t, n.url+"/repository/maven-signed/"+fakeupstream.MavenFile("e2e.maven", "parent", v, ".pom"), token)
			if want := map[bool]int{true: 200, false: 403}[reason == ""]; code != want || !strings.Contains(body, reason) {
				t.Errorf("%s = %d %s, want %d with %q", v, code, body, want, reason)
			}
		}
	})

	t.Run("mvn", func(t *testing.T) {
		e := newMavenEnv(t, mavenTools(t), n.url+"/repository/maven-signed", token)
		if out, err := e.run(t, mavenProject(t, "1.0"), "validate"); err != nil {
			t.Errorf("mvn validate with a signed parent: %v\n%s", err, out)
		}
		if out, err := e.run(t, mavenProject(t, "2.0"), "validate"); err == nil || !strings.Contains(out, "403") {
			t.Errorf("mvn validate with a parent signed by another key: %v\n%s", err, out)
		}
	})
}

// commonsSigner is the fingerprint of the key that signed
// commonsParent, as Apache Commons publishes it in its KEYS file.
const (
	commonsSigner = "2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB"
	commonsKeys   = "https://downloads.apache.org/commons/KEYS"
	commonsParent = "org/apache/commons/commons-parent/65/commons-parent-65.pom"
)

// publishedKey is the armored key with fingerprint from the KEYS file at
// url.
func publishedKey(t *testing.T, url, fingerprint string) string {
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
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, %v", url, resp.StatusCode, err)
	}
	const begin, end = "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----"
	for _, part := range strings.Split(string(b), begin)[1:] {
		block, _, ok := strings.Cut(part, end)
		if !ok {
			continue
		}
		block = begin + block + end + "\n"
		ring, err := pgp.ParseKeyring([]byte(block))
		if err != nil {
			continue // Another signer's key, of a kind refused.
		}
		if slices.ContainsFunc(ring.Fingerprints(), func(f string) bool { return strings.EqualFold(f, fingerprint) }) {
			return block
		}
	}
	t.Fatalf("no key %s in %s", fingerprint, url)
	return ""
}

// TestPublishedSignaturesOnline checks real signatures (ADR 0115): a POM of
// Maven Central with its signer's published key, a deploy signed by the
// real maven-gpg-plugin, and npm installs whose versions registry.npmjs.org
// signed. It runs with STOWHOUSE_E2E_ONLINE=1.
func TestPublishedSignaturesOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	key := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 3072})
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(publishedSignaturesConfig, "https://repo.maven.apache.org/maven2", digest, key.ArmoredPublicKey(t),
		publishedKey(t, commonsKeys, commonsSigner), npmExpiredKey), 2*time.Minute)

	t.Run("Maven Central", func(t *testing.T) {
		signed := n.url + "/repository/maven-signed/"
		if code, body := basicGet(t, signed+commonsParent, token); code != http.StatusOK {
			t.Errorf("a POM signed by the trusted key = %d %s", code, body)
		}
		if code, body := basicGet(t, signed+"org/apache/apache/30/apache-30.pom", token); code != http.StatusForbidden || !strings.Contains(body, "no OpenPGP key") {
			t.Errorf("a groupId without a key = %d %s", code, body)
		}
	})

	t.Run("mvn deploy", func(t *testing.T) {
		public := n.url + "/repository/maven-public"
		e := newMavenEnv(t, mavenTools(t), public, token)
		dir := t.TempDir()
		secret := filepath.Join(dir, "signing.key")
		if err := os.WriteFile(secret, key.SecretKey(t), 0o600); err != nil {
			t.Fatal(err)
		}
		pom := fmt.Sprintf(`<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>e2e.hosted</groupId>
  <artifactId>signed</artifactId>
  <version>1.0</version>
  <packaging>pom</packaging>
  <distributionManagement><repository><id>stowhouse</id><url>%s</url></repository></distributionManagement>
  <build><plugins><plugin>
    <groupId>org.apache.maven.plugins</groupId>
    <artifactId>maven-gpg-plugin</artifactId>
    <version>3.2.7</version>
    <executions><execution><phase>verify</phase><goals><goal>sign</goal></goals></execution></executions>
  </plugin></plugins></build>
</project>
`, public)
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := e.run(t, dir, "deploy", "-Dgpg.signer=bc", "-Dgpg.keyFilePath="+secret, "-Dgpg.keyFingerprint="+hex.EncodeToString(key.Fingerprint())); err != nil {
			t.Fatalf("mvn deploy: %v\n%s", err, out)
		}
		for _, f := range []string{"signed-1.0.pom", "signed-1.0.pom.asc"} {
			if code, body := basicGet(t, n.url+"/repository/maven-hosted/e2e/hosted/signed/1.0/"+f, token); code != http.StatusOK {
				t.Errorf("%s after a signed deploy = %d %s", f, code, body)
			}
		}
	})

	t.Run("npm install", func(t *testing.T) {
		npm := testutil.LookClient(t, "npm")
		for _, tc := range []struct{ repo, pkg, refused string }{
			{"npm-fetched", "ms@2.1.3", ""},
			{"npm-pinned", "ms@2.1.3", ""},                                             // Signed by the pinned key.
			{"npm-fetched", onlineSignedName + "@" + onlineSignedVersion, ""},          // By the current key.
			{"npm-pinned", onlineSignedName + "@" + onlineSignedVersion, "npm-pinned"}, // Not by the pinned one.
		} {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "consumer", "version": "1.0.0", "private": true})
			out, err := npmRun(t, npm, dir, n.url+"/repository/"+tc.repo, token, "install", tc.pkg)
			if refused := err != nil; refused != (tc.refused != "") || !strings.Contains(out, tc.refused) {
				t.Errorf("npm install %s through %s: %v\n%s", tc.pkg, tc.repo, err, out)
			}
		}
	})
}
