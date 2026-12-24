//go:build e2e

package e2e

import (
	"archive/zip"
	"bytes"
	"crypto/md5"  //nolint:gosec // Maven's .md5 checksum files.
	"crypto/sha1" //nolint:gosec // Maven's .sha1 checksum files.
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// mavenHostedConfig is a node with a maven hosted repository, a proxy of
// %[1]q under a 7-day min-age rule, and a group of both whose writable
// member is the hosted one, closed to anonymous clients, with the token
// whose sha256 is %[2]s. The doubled verbs are boot's.
const mavenHostedConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: maven-hosted, format: maven, type: hosted}
  - name: maven-central
    format: maven
    type: proxy
    upstream: {url: %[1]q, timeout: 120s}
    policy: [min-age]
  - {name: maven-public, format: maven, type: group, group: {members: [maven-hosted, maven-central], writable_member: maven-hosted}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
`

// mavenPut uploads body to url as Maven's deployer does (HTTP Basic, the
// token as the password) and returns the status.
func mavenPut(t *testing.T, url, token string, body []byte) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// mavenDeploy emulates `mvn deploy` of files (name to content) into
// version v of e2e.hosted:a at repoURL: it reads the version's metadata
// first when v is a SNAPSHOT, then uploads every file with its .sha1 and
// .md5, then its own maven-metadata.xml, each answered 201.
func mavenDeploy(t *testing.T, repoURL, token, a, v string, files map[string][]byte) {
	t.Helper()
	dir := repoURL + "/e2e/hosted/" + a
	if strings.HasSuffix(v, "-SNAPSHOT") {
		basicGet(t, dir+"/"+v+"/maven-metadata.xml", token)
	}
	for name, body := range files {
		sha := sha1.Sum(body) //nolint:gosec // See the import.
		md := md5.Sum(body)   //nolint:gosec // See the import.
		for _, u := range []struct {
			suffix string
			body   []byte
		}{{"", body}, {".sha1", []byte(hex.EncodeToString(sha[:]))}, {".md5", []byte(hex.EncodeToString(md[:]))}} {
			if code := mavenPut(t, dir+"/"+v+"/"+name+u.suffix, token, u.body); code != http.StatusCreated {
				t.Fatalf("PUT %s%s = %d", name, u.suffix, code)
			}
		}
	}
	for _, p := range []string{dir + "/maven-metadata.xml", dir + "/maven-metadata.xml.sha1"} {
		if code := mavenPut(t, p, token, []byte("<metadata/>")); code != http.StatusCreated {
			t.Fatalf("PUT %s = %d", p, code)
		}
	}
}

// emptyJar is a valid jar with no entries: enough for a build extension.
func emptyJar(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := zip.NewWriter(&b).Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hostedPOM(a, v, packaging string) []byte {
	return []byte(fmt.Sprintf(`<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>e2e.hosted</groupId>
  <artifactId>%s</artifactId>
  <version>%s</version>
  <packaging>%s</packaging>
</project>
`, a, v, packaging))
}

// TestMavenHosted deploys to a maven hosted repository over HTTP as mvn
// deploy does (a release, then two timestamped builds of a SNAPSHOT) and
// reads it back through a group of the hosted repository and a proxy:
// generated metadata and checksums, the newest SNAPSHOT build, release
// immutability, and an internal name hiding the public artifact of the
// same name. With mvn and a JDK on PATH, `mvn validate` then resolves a
// hosted release parent and a SNAPSHOT build extension through the group;
// without them that step skips (ADR 0027, ADR 0049). Real `mvn deploy`
// needs the deploy plugin from Maven Central, so it is in the online test.
func TestMavenHosted(t *testing.T) {
	t.Parallel()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.hosted", Artifact: "parent", Version: "0.1", Packaging: "pom", Published: old})
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.public", Artifact: "dep", Version: "1.0", Published: old})
	addPlexusUtils(t, up, old)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenHostedConfig, up.URL, digest), 2*time.Minute)
	hosted := n.url + "/repository/maven-hosted"
	public := n.url + "/repository/maven-public"
	jar := emptyJar(t)

	mavenDeploy(t, hosted, token, "parent", "1.0", map[string][]byte{"parent-1.0.pom": hostedPOM("parent", "1.0", "pom")})
	for _, build := range []string{"20261127.100000-1", "20261127.110000-2"} {
		mavenDeploy(t, public, token, "ext", "1.0-SNAPSHOT", map[string][]byte{
			"ext-1.0-" + build + ".pom": hostedPOM("ext", "1.0-SNAPSHOT", "jar"),
			"ext-1.0-" + build + ".jar": jar,
		})
	}

	t.Run("protocol", func(t *testing.T) {
		code, body := basicGet(t, public+"/e2e/hosted/parent/maven-metadata.xml", token)
		if code != 200 || !strings.Contains(body, "<release>1.0</release>") || strings.Contains(body, "<version>0.1</version>") {
			t.Errorf("parent metadata through the group (the hosted name hides the proxy's): %d\n%s", code, body)
		}
		_, sum := basicGet(t, public+"/e2e/hosted/parent/maven-metadata.xml.sha1", token)
		if h := sha1.Sum([]byte(body)); sum != hex.EncodeToString(h[:]) { //nolint:gosec // See the import.
			t.Errorf("metadata .sha1 %q does not match the document", sum)
		}
		code, body = basicGet(t, public+"/e2e/hosted/ext/1.0-SNAPSHOT/maven-metadata.xml", token)
		if code != 200 || !strings.Contains(body, "<buildNumber>2</buildNumber>") || !strings.Contains(body, "<value>1.0-20261127.110000-2</value>") {
			t.Errorf("snapshot metadata: %d\n%s", code, body)
		}
		if code := mavenPut(t, hosted+"/e2e/hosted/parent/1.0/parent-1.0.pom", token, []byte("changed")); code != http.StatusConflict {
			t.Errorf("redeploying a release = %d, want 409", code)
		}
		if code, _ := basicGet(t, public+"/"+fakeupstream.MavenFile("e2e.public", "dep", "1.0", ".jar"), token); code != 200 {
			t.Errorf("proxied jar through the group: %d", code)
		}
	})

	t.Run("resolve", func(t *testing.T) {
		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, public, token)
		dir := t.TempDir()
		pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>e2e.hosted</groupId><artifactId>parent</artifactId><version>[1.0,2.0)</version><relativePath/></parent>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <build><extensions><extension><groupId>e2e.hosted</groupId><artifactId>ext</artifactId><version>1.0-SNAPSHOT</version></extension></extensions></build>
</project>
`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := e.run(t, dir, "-U", "validate")
		if err != nil {
			t.Fatalf("mvn validate: %v\n%s", err, out)
		}
		if !e.has("e2e/hosted/ext/1.0-SNAPSHOT/ext-1.0-20261127.110000-2.jar") {
			t.Errorf("the newest SNAPSHOT build was not resolved\n%s", out)
		}
	})
}

// TestMavenHostedOnline deploys with the real `mvn deploy` (a release and
// a SNAPSHOT, twice) into a hosted repository through a group whose proxy
// is Maven Central, which supplies the deploy plugin. It runs with
// STOWHOUSE_E2E_ONLINE=1 and needs mvn and a JDK.
func TestMavenHostedOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	mvn := mavenTools(t)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenHostedConfig, "https://repo.maven.apache.org/maven2", digest), 2*time.Minute)
	public := n.url + "/repository/maven-public"
	e := newMavenEnv(t, mvn, public, token)
	deploy := func(v string) string {
		dir := t.TempDir()
		pom := fmt.Sprintf(`<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>e2e.hosted</groupId>
  <artifactId>online</artifactId>
  <version>%s</version>
  <packaging>pom</packaging>
  <distributionManagement>
    <repository><id>stowhouse</id><url>%[2]s</url></repository>
    <snapshotRepository><id>stowhouse</id><url>%[2]s</url></snapshotRepository>
  </distributionManagement>
</project>
`, v, public)
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := e.run(t, dir, "deploy")
		if err != nil {
			t.Fatalf("mvn deploy %s: %v\n%s", v, err, out)
		}
		return out
	}
	deploy("1.0")
	deploy("1.1-SNAPSHOT")
	deploy("1.1-SNAPSHOT")
	code, body := basicGet(t, public+"/e2e/hosted/online/1.1-SNAPSHOT/maven-metadata.xml", token)
	if code != 200 || !strings.Contains(body, "<buildNumber>2</buildNumber>") {
		t.Errorf("snapshot metadata after two deploys: %d\n%s", code, body)
	}
	code, body = basicGet(t, public+"/e2e/hosted/online/maven-metadata.xml", token)
	if code != 200 || !strings.Contains(body, "<release>1.0</release>") || !strings.Contains(body, "<latest>1.1-SNAPSHOT</latest>") {
		t.Errorf("artifact metadata: %d\n%s", code, body)
	}
}
