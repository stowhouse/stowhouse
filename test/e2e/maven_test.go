//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The Maven real-client test (ADR 0005, ADR 0027) needs mvn and a JDK.
// Unlike the other clients a missing mvn skips the test even with
// STOWHOUSE_REQUIRE_CLIENTS=1; requireMavenEnv=1 makes it fail instead.
// CI sets it, since the CI runner carries both.
const (
	requireMavenEnv = "STOWHOUSE_REQUIRE_MAVEN"
	malMaven        = "MAL-2099-0005"
)

// mavenConfig is a node with one maven proxy of %[1]q under an enforcing
// osv-malicious rule fed from %[2]q and a 7-day min-age rule, closed to
// anonymous clients, with the token whose sha256 is %[3]s. The doubled
// verbs are boot's.
const mavenConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: maven
    format: maven
    type: proxy
    upstream: {url: %[1]q, timeout: 120s}
    policy: [osv-malicious, min-age]
policy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
osv:
  url: %[2]q
  timeout: 5m
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[3]s, repositories: ["*"]}
`

// addPlexusUtils serves org.codehaus.plexus:plexus-utils:1.1 from up.
// Maven 3 adds that version to every build extension and plugin that does
// not depend on plexus-utils itself, so mvn needs it to load an extension.
func addPlexusUtils(t *testing.T, up *fakeupstream.Maven, published time.Time) {
	t.Helper()
	up.Add(t, fakeupstream.MavenArtifact{Group: "org.codehaus.plexus", Artifact: "plexus-utils", Version: "1.1", Published: published})
}

// mavenTools returns mvn, skipping (or failing with requireMavenEnv=1)
// when it or java is not on PATH.
func mavenTools(t *testing.T) string {
	t.Helper()
	mvn, err := exec.LookPath("mvn")
	if err == nil {
		_, err = exec.LookPath("java")
	}
	if err != nil {
		msg := "mvn and a JDK (java) are needed for the Maven real-client test and are not on PATH " +
			"(the CI runner image has neither yet; see ADR 0027)"
		if os.Getenv(requireMavenEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireMavenEnv)
		}
		t.Skipf("%s; set %s=1 to make this a failure", msg, requireMavenEnv)
	}
	return mvn
}

// mavenEnv is Maven configured as docs/operations.md tells users: a
// settings.xml whose mirror of every repository is the stowhouse
// repository, with the token as the server password. e2e.hosted is a
// plugin group, so `mvn <prefix>:<goal>` looks for the prefix there.
type mavenEnv struct {
	mvn, settings, localRepo string
}

func newMavenEnv(t *testing.T, mvn, repoURL, token string) *mavenEnv {
	t.Helper()
	dir := t.TempDir()
	e := &mavenEnv{mvn: mvn, settings: filepath.Join(dir, "settings.xml"), localRepo: filepath.Join(dir, "repository")}
	settings := `<settings>
  <pluginGroups><pluginGroup>e2e.hosted</pluginGroup></pluginGroups>
  <mirrors>
    <mirror><id>stowhouse</id><mirrorOf>*</mirrorOf><url>` + repoURL + `</url></mirror>
  </mirrors>
  <servers>
    <server><id>stowhouse</id><username>token</username><password>` + token + `</password></server>
  </servers>
  <profiles>
    <profile>
      <id>snapshots</id>
      <repositories>
        <repository><id>central</id><url>http://central</url><snapshots><enabled>true</enabled></snapshots></repository>
      </repositories>
      <pluginRepositories>
        <pluginRepository><id>central</id><url>http://central</url><snapshots><enabled>true</enabled></snapshots></pluginRepository>
      </pluginRepositories>
    </profile>
  </profiles>
  <activeProfiles><activeProfile>snapshots</activeProfile></activeProfiles>
</settings>
`
	if err := os.WriteFile(e.settings, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// run runs mvn in dir in batch mode with strict checksums (a checksum
// mismatch fails the build), the settings above, a private local
// repository and no user or global settings of the developer's.
func (e *mavenEnv) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	full := append([]string{"-B", "-e", "-C", "-s", e.settings, "-gs", e.settings, "-Dmaven.repo.local=" + e.localRepo}, args...)
	cmd := exec.CommandContext(t.Context(), e.mvn, full...) //nolint:gosec // Test runs mvn found on PATH.
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"MAVEN_OPTS=",
		"MAVEN_ARGS=",
	}, testutil.LoaderEnv()...)
	if jh, ok := os.LookupEnv("JAVA_HOME"); ok {
		cmd.Env = append(cmd.Env, "JAVA_HOME="+jh)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// basicGet fetches url with token as Maven sends it (HTTP Basic, the
// token as the password) and returns the status and body.
func basicGet(t *testing.T, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// has reports whether the local repository holds the file at p (a path
// from fakeupstream.MavenFile).
func (e *mavenEnv) has(p string) bool {
	return exists(filepath.Join(e.localRepo, filepath.FromSlash(p)))
}

// mavenProject writes a pom-packaging project whose parent is
// e2e.maven:parent at parentVersion (a range is resolved through
// maven-metadata.xml) and whose build extensions are exts
// ("<artifactId>:<version>" of group e2e.maven). `mvn validate` on it runs
// no plugin, so it needs nothing from Maven Central, yet Maven resolves
// the parent POM and the extensions' jars and their dependencies through
// the mirror while it builds the project model.
func mavenProject(t *testing.T, parentVersion string, exts ...string) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>e2e.maven</groupId>
    <artifactId>parent</artifactId>
    <version>%s</version>
    <relativePath/>
  </parent>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <build>
    <extensions>
`, parentVersion)
	for _, x := range exts {
		a, v, _ := strings.Cut(x, ":")
		fmt.Fprintf(&b, "      <extension><groupId>e2e.maven</groupId><artifactId>%s</artifactId><version>%s</version></extension>\n", a, v)
	}
	b.WriteString("    </extensions>\n  </build>\n</project>\n")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestMavenOffline resolves a project through a maven proxy of a fake
// repository with the real mvn: a parent version range settles on the
// newest version old enough for min-age, a build extension and its
// dependency are downloaded and checksum-verified, and an extension
// version marked malicious fails the build with the refusal audited.
// Without mvn, the "protocol" subtest still checks the same node over
// plain HTTP (the Maven OSV feed synced, metadata rewritten, a malicious
// version refused), and the mvn subtests skip.
func TestMavenOffline(t *testing.T) {
	t.Parallel()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)

	up := fakeupstream.NewMaven(t)
	for _, v := range []struct {
		version   string
		published time.Time
	}{{"1.0", old}, {"1.1", old.Add(time.Hour)}, {"1.2", time.Now()}} {
		up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "parent", Version: v.version, Packaging: "pom", Published: v.published})
	}
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "dep", Version: "1.0", Published: old})
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "ext", Version: "1.0", Published: old,
		Deps: []fakeupstream.MavenDep{{Group: "e2e.maven", Artifact: "dep", Version: "1.0"}}})
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "bad", Version: "1.0", Published: old})
	addPlexusUtils(t, up, old)
	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "Maven", fakeupstream.MALRecord(t, malMaven, "Maven", "e2e.maven:bad", "1.0"))

	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenConfig, up.URL, feed.URL, digest), 2*time.Minute)
	repoURL := n.url + "/repository/maven"

	t.Run("protocol", func(t *testing.T) {
		code, body := basicGet(t, repoURL+"/e2e/maven/parent/maven-metadata.xml", token)
		if code != 200 || !strings.Contains(body, "<version>1.1</version>") || strings.Contains(body, "<version>1.2</version>") ||
			!strings.Contains(body, "<release>1.1</release>") {
			t.Errorf("parent metadata: %d\n%s", code, body)
		}
		code, body = basicGet(t, repoURL+"/"+fakeupstream.MavenFile("e2e.maven", "bad", "1.0", ".jar"), token)
		if code != 403 || !strings.Contains(body, malMaven) {
			t.Errorf("malicious jar: %d %s", code, body)
		}
		if code, _ := basicGet(t, repoURL+"/"+fakeupstream.MavenFile("e2e.maven", "dep", "1.0", ".jar.sha1"), token); code != 200 {
			t.Errorf("dep jar checksum: %d", code)
		}
	})

	t.Run("resolve", func(t *testing.T) {
		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, repoURL, token)
		out, err := e.run(t, mavenProject(t, "[1.0,2.0)", "ext:1.0"), "validate")
		if err != nil {
			t.Fatalf("mvn validate: %v\n%s", err, out)
		}
		for _, p := range []string{
			fakeupstream.MavenFile("e2e.maven", "parent", "1.1", ".pom"),
			fakeupstream.MavenFile("e2e.maven", "ext", "1.0", ".jar"),
			fakeupstream.MavenFile("e2e.maven", "dep", "1.0", ".jar"),
		} {
			if !e.has(p) {
				t.Errorf("local repository lacks %s\n%s", p, out)
			}
		}
		if e.has(fakeupstream.MavenFile("e2e.maven", "parent", "1.2", ".pom")) {
			t.Errorf("parent 1.2, under the minimum age, was resolved\n%s", out)
		}
		n.requireRefusal(t, "maven:e2e.maven:parent@1.2", "min-age", "")
		if !n.served(t, "maven:e2e.maven:ext@1.0") || !n.served(t, "maven:e2e.maven:dep@1.0") {
			t.Error("the extension and its dependency are not audited as served")
		}
	})

	t.Run("malicious extension", func(t *testing.T) {
		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, repoURL, token)
		// -X: from 3.9 on, Maven's error summary names the extension it could
		// not resolve but not why; only its debug output has the 403.
		out, err := e.run(t, mavenProject(t, "1.0", "bad:1.0"), "-X", "validate")
		if err == nil {
			t.Fatalf("mvn validate with a malicious extension succeeded\n%s", out)
		}
		t.Logf("mvn output for the malicious extension:\n%s", out)
		if !strings.Contains(out, "403") {
			t.Errorf("mvn does not report the 403\n%s", out)
		}
		if e.has(fakeupstream.MavenFile("e2e.maven", "bad", "1.0", ".jar")) {
			t.Error("the malicious jar reached the local repository")
		}
		n.requireRefusal(t, "maven:e2e.maven:bad@1.0", "osv-malicious", malMaven)
	})
}

// TestMavenOnline resolves a parent version range and a build extension
// from Maven Central through a maven proxy with the default upstream
// (repo.maven.apache.org). It runs with STOWHOUSE_E2E_ONLINE=1, like the
// other online tests, and needs mvn and a JDK. OSV is off: the Maven
// export is large, and the offline test covers osv-malicious.
func TestMavenOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	mvn := mavenTools(t)
	token, digest := newToken(t)
	cfg := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: `+nodeDSNEnv+`, schema: %%[3]s}
repositories:
  - {name: maven, format: maven, type: proxy, policy: [min-age]}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %s, repositories: ["*"]}
`, digest)
	n := boot(t, cfg, 2*time.Minute)
	e := newMavenEnv(t, mvn, n.url+"/repository/maven", token)
	// org.apache:apache is the ASF parent POM; slf4j-api is a plain jar,
	// which loads as an extension with no components.
	dir := t.TempDir()
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.apache</groupId><artifactId>apache</artifactId><version>[33,34)</version><relativePath/></parent>
  <groupId>e2e.online</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <build><extensions><extension><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.13</version></extension></extensions></build>
</project>
`
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := e.run(t, dir, "validate")
	if err != nil {
		t.Fatalf("mvn validate against Maven Central through stowhouse: %v\n%s", err, out)
	}
	if !e.has(fakeupstream.MavenFile("org.slf4j", "slf4j-api", "2.0.13", ".jar")) {
		t.Errorf("slf4j-api 2.0.13 not in the local repository\n%s", out)
	}
	if !n.served(t, "maven:org.slf4j:slf4j-api@2.0.13") {
		t.Error("slf4j-api is not audited as served")
	}
}
