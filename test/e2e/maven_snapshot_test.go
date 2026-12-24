//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// mavenSnapshotConfig is a node with a maven proxy of %[1]q that serves
// SNAPSHOTs under a 7-day min-age rule and asks for metadata again after a
// second, a release and a SNAPSHOT hosted repository, and a group of the
// three that deploys to the SNAPSHOT one, closed to anonymous clients,
// with the token whose sha256 is %[2]s. The doubled verbs are boot's.
const mavenSnapshotConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: maven-proxy
    format: maven
    type: proxy
    upstream: {url: %[1]q, timeout: 120s, metadata_ttl: 1s}
    maven: {version_policy: mixed}
    policy: [min-age]
  - {name: maven-releases, format: maven, type: hosted, maven: {version_policy: release}}
  - {name: maven-snapshots, format: maven, type: hosted, maven: {version_policy: snapshot}}
  - name: maven-public
    format: maven
    type: group
    group: {members: [maven-releases, maven-snapshots, maven-proxy], writable_member: maven-snapshots}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-closed}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
`

// TestMavenSnapshotProxy resolves a SNAPSHOT build extension through a
// proxy of a fake repository with the real mvn (ADR 0078): the newest
// build, then a newer one once the proxy's copy of the version's metadata
// expires, then a refusal of a build under the minimum age; and, through a
// group, an upstream SNAPSHOT beside one of a hosted repository. A deploy
// of the wrong kind of version is refused with 400. Without mvn the
// "protocol" and "refused publish" subtests still run.
func TestMavenSnapshotProxy(t *testing.T) {
	t.Parallel()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "parent", Version: "1.0", Packaging: "pom", Published: old})
	snapshot := func(a string, build int, published time.Time) string {
		return up.AddSnapshot(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: a, Version: "1.0-SNAPSHOT", Published: published}, build)
	}
	jarOf := func(a, build string) string { return "e2e/maven/" + a + "/1.0-SNAPSHOT/" + a + "-" + build + ".jar" }
	first := snapshot("ext", 1, old)
	shared := snapshot("shared", 1, old)
	addPlexusUtils(t, up, old)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenSnapshotConfig, up.URL, digest), 2*time.Minute)
	proxy, group := n.url+"/repository/maven-proxy", n.url+"/repository/maven-public"
	releases, snapshots := n.url+"/repository/maven-releases", n.url+"/repository/maven-snapshots"

	// awaitBuild polls the version's metadata until it answers code with a
	// body containing want.
	awaitBuild := func(t *testing.T, code int, want string) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			got, body := basicGet(t, proxy+"/e2e/maven/ext/1.0-SNAPSHOT/maven-metadata.xml", token)
			if got == code && strings.Contains(body, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("version metadata = %d, want %d with %q\n%s", got, code, want, body)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	t.Run("protocol", func(t *testing.T) {
		awaitBuild(t, http.StatusOK, "<value>"+first+"</value>")
		_, byBuild := basicGet(t, proxy+"/"+jarOf("ext", first), token)
		code, plain := basicGet(t, proxy+"/"+jarOf("ext", "1.0-SNAPSHOT"), token)
		if code != http.StatusOK || plain != byBuild || !strings.HasPrefix(plain, "PK") {
			t.Errorf("plain SNAPSHOT name = %d, the build's bytes %v", code, plain == byBuild)
		}
	})

	t.Run("refused publish", func(t *testing.T) {
		pom := hostedPOM("own", "1.0-SNAPSHOT", "jar")
		if code := mavenPut(t, releases+"/e2e/hosted/own/1.0-SNAPSHOT/own-1.0-20261127.100000-1.pom", token, pom); code != http.StatusBadRequest {
			t.Errorf("a SNAPSHOT into the release repository = %d, want 400", code)
		}
		release := hostedPOM("own", "1.0", "jar")
		for _, base := range []string{snapshots, group} {
			if code := mavenPut(t, base+"/e2e/hosted/own/1.0/own-1.0.pom", token, release); code != http.StatusBadRequest {
				t.Errorf("a release into %s = %d, want 400", base, code)
			}
		}
	})

	t.Run("newer build", func(t *testing.T) {
		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, proxy, token)
		project := mavenProject(t, "1.0", "ext:1.0-SNAPSHOT")
		out, err := e.run(t, project, "-U", "validate")
		if err != nil {
			t.Fatalf("mvn validate: %v\n%s", err, out)
		}
		if !e.has(jarOf("ext", first)) {
			t.Errorf("build 1 was not resolved\n%s", out)
		}
		if !n.served(t, "maven:e2e.maven:ext@"+first) {
			t.Error("the build is not audited as served")
		}

		second := snapshot("ext", 2, old.Add(time.Hour))
		awaitBuild(t, http.StatusOK, "<value>"+second+"</value>")
		if out, err = e.run(t, project, "-U", "validate"); err != nil {
			t.Fatalf("mvn validate after build 2: %v\n%s", err, out)
		}
		if !e.has(jarOf("ext", second)) {
			t.Errorf("build 2 was not resolved after the TTL\n%s", out)
		}

		// Too young: refused, not answered with build 2.
		third := snapshot("ext", 3, time.Now())
		awaitBuild(t, http.StatusForbidden, third)
		fresh := newMavenEnv(t, mvn, proxy, token)
		if out, err = fresh.run(t, project, "-U", "validate"); err == nil {
			t.Fatalf("mvn validate resolved a build under the minimum age\n%s", out)
		}
		if fresh.has(jarOf("ext", third)) {
			t.Error("the refused build reached the local repository")
		}
		n.requireRefusal(t, "maven:e2e.maven:ext@"+third, "min-age", "")
	})

	t.Run("group", func(t *testing.T) {
		mvn := mavenTools(t)
		const build = "1.0-20261127.100000-1"
		mavenDeploy(t, group, token, "own", "1.0-SNAPSHOT", map[string][]byte{
			"own-" + build + ".pom": hostedPOM("own", "1.0-SNAPSHOT", "jar"),
			"own-" + build + ".jar": emptyJar(t),
		})
		mavenDeploy(t, releases, token, "own", "0.9", map[string][]byte{"own-0.9.pom": hostedPOM("own", "0.9", "jar")})
		code, body := basicGet(t, group+"/e2e/hosted/own/maven-metadata.xml", token)
		if code != http.StatusOK || !strings.Contains(body, "<release>0.9</release>") || !strings.Contains(body, "<latest>1.0-SNAPSHOT</latest>") {
			t.Errorf("merged metadata: %d\n%s", code, body)
		}
		dir := mavenProject(t, "1.0", "shared:1.0-SNAPSHOT")
		p := filepath.Join(dir, "pom.xml")
		pom, err := os.ReadFile(p) //nolint:gosec // The test's own project.
		if err != nil {
			t.Fatal(err)
		}
		own := "<extension><groupId>e2e.hosted</groupId><artifactId>own</artifactId><version>1.0-SNAPSHOT</version></extension>\n    </extensions>"
		if err := os.WriteFile(p, []byte(strings.Replace(string(pom), "</extensions>", own, 1)), 0o600); err != nil { //nolint:gosec // The test's own project.
			t.Fatal(err)
		}
		e := newMavenEnv(t, mvn, group, token)
		out, err := e.run(t, dir, "-U", "validate")
		if err != nil {
			t.Fatalf("mvn validate through the group: %v\n%s", err, out)
		}
		if !e.has(jarOf("shared", shared)) || !e.has("e2e/hosted/own/1.0-SNAPSHOT/own-"+build+".jar") {
			t.Errorf("a member's SNAPSHOT was not resolved\n%s", out)
		}
	})
}

// TestMavenGradleVersionPolicy publishes with the real gradle into a hosted
// repository of releases: a release is taken, a SNAPSHOT fails the build
// with the 400. A second build resolves an upstream SNAPSHOT through the
// proxy. gradle needs no plugin from elsewhere for either, as mvn does to
// deploy.
func TestMavenGradleVersionPolicy(t *testing.T) {
	t.Parallel()
	gradle := gradleTools(t)
	up := fakeupstream.NewMaven(t)
	build := up.AddSnapshot(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "ext", Version: "1.0-SNAPSHOT",
		Published: time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)}, 1)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenSnapshotConfig, up.URL, digest), 2*time.Minute)
	releases := n.url + "/repository/maven-releases"
	e := newGradleEnv(t, gradle)
	publisher := gradlePublisher(t, releases, token)
	if out, err := e.run(t, publisher, ":lib10:publish"); err != nil {
		t.Fatalf("gradle publish of a release: %v\n%s", err, out)
	}
	out, err := e.run(t, publisher, ":snap:publish")
	if err == nil || !strings.Contains(out, "400") {
		t.Fatalf("gradle publish of a SNAPSHOT: %v, want a failure naming the 400\n%s", err, out)
	}
	if code, _ := basicGet(t, releases+"/e2e/gradle/snap/2.0-SNAPSHOT/maven-metadata.xml", token); code != http.StatusNotFound {
		t.Errorf("metadata of the refused SNAPSHOT = %d", code)
	}

	dir := gradleConsumer(t, n.url+"/repository/maven-proxy", token, "e2e.maven:ext:1.0-SNAPSHOT")
	if out, err := e.run(t, dir, "fetch"); err != nil {
		t.Fatalf("gradle fetch of a proxied SNAPSHOT: %v\n%s", err, out)
	}
	if !exists(filepath.Join(dir, "build", "fetched", "ext-1.0-SNAPSHOT.jar")) || !n.served(t, "maven:e2e.maven:ext@"+build) {
		t.Error("the proxied SNAPSHOT was not resolved")
	}
}

// TestMavenVersionPolicyOnline deploys with the real `mvn deploy` into a
// hosted repository of releases: a release is taken, a SNAPSHOT fails the
// build with the 400. The deploy plugin comes from Maven Central, through
// a proxy that serves SNAPSHOTs too, so it runs with
// STOWHOUSE_E2E_ONLINE=1.
func TestMavenVersionPolicyOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	mvn := mavenTools(t)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenSnapshotConfig, "https://repo.maven.apache.org/maven2", digest), 2*time.Minute)
	releases := n.url + "/repository/maven-releases"
	e := newMavenEnv(t, mvn, n.url+"/repository/maven-public", token)
	deploy := func(v string) (string, error) {
		dir := t.TempDir()
		pom := strings.Replace(string(hostedPOM("online", v, "pom")), "</project>", fmt.Sprintf(`  <distributionManagement>
    <repository><id>stowhouse</id><url>%[1]s</url></repository>
    <snapshotRepository><id>stowhouse</id><url>%[1]s</url></snapshotRepository>
  </distributionManagement>
</project>`, releases), 1)
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatal(err)
		}
		return e.run(t, dir, "deploy")
	}
	if out, err := deploy("1.0"); err != nil {
		t.Fatalf("mvn deploy of a release: %v\n%s", err, out)
	}
	out, err := deploy("1.1-SNAPSHOT")
	if err == nil || !strings.Contains(out, "400") {
		t.Fatalf("mvn deploy of a SNAPSHOT: %v, want a failure naming the 400\n%s", err, out)
	}
	if code, _ := basicGet(t, releases+"/e2e/hosted/online/1.1-SNAPSHOT/maven-metadata.xml", token); code != http.StatusNotFound {
		t.Errorf("metadata of the refused SNAPSHOT = %d", code)
	}
}
