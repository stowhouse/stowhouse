//go:build e2e

package e2e

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The Gradle real-client test (ADR 0005, ADR 0049) needs gradle and a JDK.
// Like mvn, a missing gradle skips the test even with
// STOWHOUSE_REQUIRE_CLIENTS=1; requireGradleEnv=1 makes it fail instead.
const requireGradleEnv = "STOWHOUSE_REQUIRE_GRADLE"

// gradleTools returns gradle, skipping (or failing with requireGradleEnv=1)
// when it or java is not on PATH.
func gradleTools(t *testing.T) string {
	t.Helper()
	gradle, err := exec.LookPath("gradle")
	if err == nil {
		_, err = exec.LookPath("java")
	}
	if err != nil {
		msg := "gradle and a JDK (java) are needed for the Gradle real-client test and are not on PATH (see ADR 0049)"
		if os.Getenv(requireGradleEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireGradleEnv)
		}
		t.Skipf("%s; set %s=1 to make this a failure", msg, requireGradleEnv)
	}
	return gradle
}

// gradleEnv is Gradle with a user home of its own (caches, no init
// scripts or gradle.properties of the developer's) and no daemon left
// behind.
type gradleEnv struct {
	gradle, userHome string
}

func newGradleEnv(t *testing.T, gradle string) *gradleEnv {
	t.Helper()
	return &gradleEnv{gradle: gradle, userHome: t.TempDir()}
}

// run runs gradle in dir with only the core plugins it ships, so nothing
// is asked of the Gradle Plugin Portal or Maven Central.
func (e *gradleEnv) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	full := append([]string{
		"--no-daemon", "--console=plain", "--no-build-cache", "--no-configuration-cache",
		"--gradle-user-home", e.userHome, "--project-cache-dir", filepath.Join(home, "project-cache"),
	}, args...)
	cmd := exec.CommandContext(t.Context(), e.gradle, full...) //nolint:gosec // Test runs gradle found on PATH.
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"GRADLE_OPTS=-Dorg.gradle.daemon=false -Duser.home=" + home,
		"JAVA_OPTS=",
	}, testutil.LoaderEnv()...)
	if jh, ok := os.LookupEnv("JAVA_HOME"); ok {
		cmd.Env = append(cmd.Env, "JAVA_HOME="+jh)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// gradleRepository is the repository block docs/operations.md gives
// Gradle users: the stowhouse URL with the token as the password. The
// test's node is plain HTTP on loopback, which Gradle must be told to
// allow.
func gradleRepository(repoURL, token string) string {
	return fmt.Sprintf(`maven {
            name = 'stowhouse'
            url = uri('%s')
            allowInsecureProtocol = true
            credentials { username = 'token'; password = '%s' }
        }`, repoURL, token)
}

// writeFiles writes files (slash path below dir to content).
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// gradlePublisher writes a build of three java-library projects that
// maven-publish publishes to repoURL as e2e.gradle:lib 1.0 and 1.1 and
// e2e.gradle:snap 2.0-SNAPSHOT. Each jar carries a marker.txt holding the
// marker project property; lib depends on e2e.public:dep:1.0, which only
// the proxy has. With no Java sources nothing is compiled, and no
// dependency is resolved to publish.
func gradlePublisher(t *testing.T, repoURL, token string) string {
	t.Helper()
	dir := t.TempDir()
	project := func(artifact, version, deps string) string {
		return fmt.Sprintf(`plugins {
    id 'java-library'
    id 'maven-publish'
}
group = 'e2e.gradle'
version = '%[2]s'
dependencies {
%[3]s}
def marker = providers.gradleProperty('marker').orElse('1')
def markerFile = tasks.register('marker') {
    def out = layout.buildDirectory.file('marker/marker.txt')
    def value = marker
    inputs.property('marker', value)
    outputs.file(out)
    doLast { out.get().asFile.text = value.get() }
}
tasks.named('jar') {
    archiveBaseName = '%[1]s'
    from(markerFile)
}
publishing {
    publications {
        lib(MavenPublication) {
            artifactId = '%[1]s'
            from components.java
        }
    }
    repositories {
        %[4]s
    }
}
`, artifact, version, deps, gradleRepository(repoURL, token))
	}
	writeFiles(t, dir, map[string]string{
		"settings.gradle":    "rootProject.name = 'publisher'\ninclude 'lib10', 'lib11', 'snap'\n",
		"lib10/build.gradle": project("lib", "1.0", "    api 'e2e.public:dep:1.0'\n"),
		"lib11/build.gradle": project("lib", "1.1", "    api 'e2e.public:dep:1.0'\n"),
		"snap/build.gradle":  project("snap", "2.0-SNAPSHOT", ""),
	})
	return dir
}

// gradleConsumer writes a java-library project that resolves deps
// (dependency notations) from repoURL alone; its fetch task copies the
// runtime classpath into build/fetched.
func gradleConsumer(t *testing.T, repoURL, token string, deps ...string) string {
	t.Helper()
	var b strings.Builder
	for _, d := range deps {
		fmt.Fprintf(&b, "    implementation '%s'\n", d)
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"settings.gradle": "rootProject.name = 'consumer'\n",
		"build.gradle": fmt.Sprintf(`plugins {
    id 'java-library'
}
repositories {
        %s
}
configurations.configureEach {
    resolutionStrategy.cacheChangingModulesFor 0, 'seconds'
    resolutionStrategy.cacheDynamicVersionsFor 0, 'seconds'
}
dependencies {
%s}
tasks.register('fetch', Copy) {
    from configurations.runtimeClasspath
    into layout.buildDirectory.dir('fetched')
}
`, gradleRepository(repoURL, token), b.String()),
	})
	return dir
}

// jarEntry returns the content of entry name of the jar at path.
func jarEntry(t *testing.T, path, name string) string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	f, err := zr.Open(name)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestMavenGradle drives the real gradle against a maven group of a
// hosted repository and a proxy of a fake repository (ADR 0049).
// maven-publish, a core plugin, publishes two releases and two builds of
// a SNAPSHOT through the group, with Gradle Module Metadata and every
// checksum Gradle uploads. A second build then resolves through the same
// group: a dynamic version of the hosted release (the generated
// maven-metadata.xml), its dependency from the proxy, the newest SNAPSHOT
// build, and a version range on the proxy that settles on the newest
// version old enough for min-age. A version under the minimum age fails
// the build, with the refusal audited, and redeploying a release fails.
// Only core plugins are used, so the test needs neither Maven Central nor
// the Gradle Plugin Portal. Without gradle and a JDK it skips
// (STOWHOUSE_REQUIRE_GRADLE=1 makes that a failure).
func TestMavenGradle(t *testing.T) {
	t.Parallel()
	gradle := gradleTools(t)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.public", Artifact: "dep", Version: "1.0", Published: old})
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.public", Artifact: "ranged", Version: "1.0", Published: old})
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.public", Artifact: "ranged", Version: "1.1", Published: old.Add(time.Hour)})
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.public", Artifact: "ranged", Version: "1.2", Published: time.Now()})
	// The public artifact of the hosted name, which must never be served.
	up.Add(t, fakeupstream.MavenArtifact{Group: "e2e.gradle", Artifact: "lib", Version: "1.9", Published: old})
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenHostedConfig, up.URL, digest), 2*time.Minute)
	public := n.url + "/repository/maven-public"
	e := newGradleEnv(t, gradle)
	publisher := gradlePublisher(t, public, token)

	out, err := e.run(t, publisher, "publish")
	if err != nil {
		t.Fatalf("gradle publish: %v\n%s", err, out)
	}
	if out, err = e.run(t, publisher, ":snap:publish", "-Pmarker=2"); err != nil {
		t.Fatalf("gradle publish of the second SNAPSHOT build: %v\n%s", err, out)
	}

	t.Run("published", func(t *testing.T) {
		code, body := basicGet(t, public+"/e2e/gradle/lib/maven-metadata.xml", token)
		if code != 200 || !strings.Contains(body, "<release>1.1</release>") || !strings.Contains(body, "<version>1.0</version>") ||
			strings.Contains(body, "<version>1.9</version>") {
			t.Errorf("lib metadata through the group (the hosted name hides the proxy's): %d\n%s", code, body)
		}
		code, body = basicGet(t, public+"/e2e/gradle/lib/1.1/lib-1.1.module", token)
		if code != 200 || !strings.Contains(body, `"module": "dep"`) {
			t.Errorf("Gradle Module Metadata of lib 1.1: %d\n%s", code, body)
		}
		code, body = basicGet(t, public+"/e2e/gradle/snap/2.0-SNAPSHOT/maven-metadata.xml", token)
		if code != 200 || !strings.Contains(body, "<buildNumber>2</buildNumber>") {
			t.Errorf("snapshot metadata after two builds: %d\n%s", code, body)
		}
	})

	t.Run("resolve", func(t *testing.T) {
		dir := gradleConsumer(t, public, token, "e2e.gradle:lib:1.+", "e2e.gradle:snap:2.0-SNAPSHOT", "e2e.public:ranged:[1.0,2.0)")
		out, err := e.run(t, dir, "fetch")
		if err != nil {
			t.Fatalf("gradle fetch: %v\n%s", err, out)
		}
		fetched := filepath.Join(dir, "build", "fetched")
		for _, f := range []string{"lib-1.1.jar", "dep-1.0.jar", "snap-2.0-SNAPSHOT.jar", "ranged-1.1.jar"} {
			if !exists(filepath.Join(fetched, f)) {
				t.Errorf("gradle did not resolve %s\n%s", f, out)
			}
		}
		if t.Failed() {
			return
		}
		if got := jarEntry(t, filepath.Join(fetched, "snap-2.0-SNAPSHOT.jar"), "marker.txt"); got != "2" {
			t.Errorf("the resolved SNAPSHOT is build %q, want the newest (2)", got)
		}
		if got := jarEntry(t, filepath.Join(fetched, "lib-1.1.jar"), "marker.txt"); got != "1" {
			t.Errorf("lib-1.1.jar marker = %q", got)
		}
		for _, c := range []string{"maven:e2e.gradle:lib@1.1", "maven:e2e.gradle:snap@2.0-SNAPSHOT", "maven:e2e.public:dep@1.0", "maven:e2e.public:ranged@1.1"} {
			if !n.served(t, c) {
				t.Errorf("%s is not audited as served", c)
			}
		}
	})

	t.Run("refused", func(t *testing.T) {
		// The range above already left a min-age refusal of 1.2 in the
		// audit log, so this run's own refusals are counted.
		refusals := func() int {
			count := 0
			for _, l := range n.audit(t) {
				if l.Coords == "maven:e2e.public:ranged@1.2" && l.Decision != "allow" && l.Rule == "min-age" {
					count++
				}
			}
			return count
		}
		before := refusals()
		dir := gradleConsumer(t, public, token, "e2e.public:ranged:1.2")
		out, err := e.run(t, dir, "fetch")
		if err == nil {
			t.Fatalf("gradle resolved a version under the minimum age\n%s", out)
		}
		t.Logf("gradle output for the refused version:\n%s", out)
		if !strings.Contains(out, "403") {
			t.Errorf("gradle does not report the 403\n%s", out)
		}
		if exists(filepath.Join(dir, "build", "fetched", "ranged-1.2.jar")) {
			t.Error("the refused jar was fetched")
		}
		n.requireRefusal(t, "maven:e2e.public:ranged@1.2", "min-age", "")
		if after := refusals(); after <= before {
			t.Errorf("the pinned request's 403 was not audited: %d min-age refusals of ranged 1.2 before, %d after", before, after)
		}
	})

	t.Run("release is immutable", func(t *testing.T) {
		out, err := e.run(t, publisher, ":lib10:publish", "-Pmarker=3")
		if err == nil {
			t.Fatalf("gradle published release 1.0 a second time\n%s", out)
		}
		if !strings.Contains(out, "409") {
			t.Errorf("gradle does not report the 409\n%s", out)
		}
	})
}
