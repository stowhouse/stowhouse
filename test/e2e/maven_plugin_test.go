//go:build e2e

package e2e

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" //nolint:gosec // Maven's .sha1 checksum files.
	_ "embed"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// helloMojoClass is testdata/maven-plugin/e2e/HelloMojo.java compiled
// (the command is in that file), so the test needs mvn and a JRE but no
// javac.
//
//go:embed testdata/maven-plugin/e2e/HelloMojo.class
var helloMojoClass []byte

// helloPluginDescriptor is the META-INF/maven/plugin.xml of the test
// plugin, as maven-plugin-plugin would generate it: goal prefix
// "e2ehello", one goal "hello" that needs no project.
const helloPluginDescriptor = `<?xml version="1.0" encoding="UTF-8"?>
<plugin>
  <name>Stowhouse e2e hello plugin</name>
  <description>Says hello.</description>
  <groupId>e2e.hosted</groupId>
  <artifactId>hello-maven-plugin</artifactId>
  <version>1.0</version>
  <goalPrefix>e2ehello</goalPrefix>
  <isolatedRealm>false</isolatedRealm>
  <inheritedByDefault>true</inheritedByDefault>
  <mojos>
    <mojo>
      <goal>hello</goal>
      <description>Says hello.</description>
      <requiresDirectInvocation>false</requiresDirectInvocation>
      <requiresProject>false</requiresProject>
      <requiresReports>false</requiresReports>
      <aggregator>false</aggregator>
      <requiresOnline>false</requiresOnline>
      <inheritedByDefault>true</inheritedByDefault>
      <implementation>e2e.HelloMojo</implementation>
      <language>java</language>
      <instantiationStrategy>per-lookup</instantiationStrategy>
      <executionStrategy>once-per-session</executionStrategy>
      <threadSafe>true</threadSafe>
      <parameters/>
    </mojo>
  </mojos>
  <dependencies/>
</plugin>
`

// helloPluginJar is the test plugin's jar: its descriptor and its one
// class.
func helloPluginJar(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range []struct {
		name string
		body []byte
	}{
		{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\r\n\r\n")},
		{"META-INF/maven/plugin.xml", []byte(helloPluginDescriptor)},
		{"e2e/HelloMojo.class", helloMojoClass},
	} {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestMavenHostedPlugin deploys a maven-plugin to a hosted repository as
// mvn deploy does and uses it by its goal prefix through a group of the
// hosted repository and a proxy: the groupId's maven-metadata.xml lists
// the prefix read from the jar, merged with the proxy's plugins of the
// same groupId, and with mvn and a JDK on PATH `mvn e2ehello:hello`
// resolves the prefix, the version and the jar from the group and runs
// the goal (ADR 0049; without them that step skips, see mavenTools).
func TestMavenHostedPlugin(t *testing.T) {
	t.Parallel()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	up.SetMetadata("e2e", "hosted", []byte(`<metadata><plugins>
<plugin><name>Public squatter</name><prefix>e2ehello</prefix><artifactId>squatter-maven-plugin</artifactId></plugin>
<plugin><name>Public other</name><prefix>e2eother</prefix><artifactId>other-maven-plugin</artifactId></plugin>
</plugins></metadata>`))
	addPlexusUtils(t, up, old)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenHostedConfig, up.URL, digest), 2*time.Minute)
	hosted := n.url + "/repository/maven-hosted"
	public := n.url + "/repository/maven-public"

	const prefixes = "/e2e/hosted/maven-metadata.xml"
	if code, _ := basicGet(t, hosted+prefixes, token); code != http.StatusNotFound {
		t.Errorf("plugin group metadata of an empty hosted repository = %d, want 404", code)
	}
	mavenDeploy(t, hosted, token, "hello-maven-plugin", "1.0", map[string][]byte{
		"hello-maven-plugin-1.0.pom": hostedPOM("hello-maven-plugin", "1.0", "maven-plugin"),
		"hello-maven-plugin-1.0.jar": helloPluginJar(t),
	})
	// A library of the same groupId is not a plugin.
	mavenDeploy(t, hosted, token, "lib", "1.0", map[string][]byte{
		"lib-1.0.pom": hostedPOM("lib", "1.0", "jar"),
		"lib-1.0.jar": emptyJar(t),
	})

	t.Run("protocol", func(t *testing.T) {
		code, body := basicGet(t, hosted+prefixes, token)
		if code != 200 || !strings.Contains(body, "<prefix>e2ehello</prefix>") ||
			!strings.Contains(body, "<artifactId>hello-maven-plugin</artifactId>") ||
			!strings.Contains(body, "<name>Stowhouse e2e hello plugin</name>") || strings.Contains(body, "<artifactId>lib</artifactId>") {
			t.Errorf("hosted plugin group metadata: %d\n%s", code, body)
		}
		code, body = basicGet(t, public+prefixes, token)
		if code != 200 || !strings.Contains(body, "<artifactId>hello-maven-plugin</artifactId>") ||
			strings.Contains(body, "squatter-maven-plugin") || !strings.Contains(body, "<prefix>e2eother</prefix>") {
			t.Errorf("merged plugin group metadata (the hosted prefix wins, the proxy's other prefix stays): %d\n%s", code, body)
		}
		_, sum := basicGet(t, public+prefixes+".sha1", token)
		if h := sha1.Sum([]byte(body)); sum != hex.EncodeToString(h[:]) { //nolint:gosec // See the import.
			t.Errorf("metadata .sha1 %q does not match the document", sum)
		}
	})

	t.Run("mvn prefix:goal", func(t *testing.T) {
		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, public, token)
		out, err := e.run(t, t.TempDir(), "e2ehello:hello")
		if err != nil {
			t.Fatalf("mvn e2ehello:hello: %v\n%s", err, out)
		}
		if !strings.Contains(out, "stowhouse-e2e: hello from the hosted plugin") {
			t.Errorf("the hosted plugin's goal did not run\n%s", out)
		}
		if !e.has("e2e/hosted/hello-maven-plugin/1.0/hello-maven-plugin-1.0.jar") {
			t.Errorf("the plugin jar is not in the local repository\n%s", out)
		}
		if !n.served(t, "maven:e2e.hosted:hello-maven-plugin@1.0") {
			t.Error("the plugin is not audited as served")
		}
	})
}

// mavenSnapshotRetentionConfig is mavenHostedConfig's node whose hosted
// repository keeps the newest two timestamped builds of each SNAPSHOT
// version.
var mavenSnapshotRetentionConfig = strings.Replace(mavenHostedConfig,
	"{name: maven-hosted, format: maven, type: hosted}",
	"{name: maven-hosted, format: maven, type: hosted, retention: {keep_snapshot_builds: 2}}", 1)

// TestMavenSnapshotRetention is the real-client check of
// keep_snapshot_builds (ADR 0049's amendment of 2026-12-17): after N+2
// deploys of a SNAPSHOT version and a retention run N builds remain, the
// version's metadata names the newest, and `mvn -U` resolves it. mvn
// first resolves the version before the last deploy, so the second run
// shows -U picking up a build newer than the one in the local repository
// from a version retention has trimmed. It needs the Postgres store
// (retention's floors need the builds aged in the database); the mvn
// steps skip without mvn and a JDK.
func TestMavenSnapshotRetention(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: retention's floors need the builds aged in the database, which only the Postgres store allows", dsnEnv)
	}
	if !strings.Contains(mavenSnapshotRetentionConfig, "keep_snapshot_builds") {
		t.Fatal("the retention block is not in the configuration")
	}
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	addPlexusUtils(t, up, old)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(mavenSnapshotRetentionConfig, up.URL, digest), 2*time.Minute)
	public := n.url + "/repository/maven-public"
	const dir = "/e2e/hosted/ext/1.0-SNAPSHOT/"
	builds := []string{"20261127.100000-1", "20261127.110000-2", "20261127.120000-3", "20261127.130000-4"}
	deploy := func(build string) {
		mavenDeploy(t, public, token, "ext", "1.0-SNAPSHOT", map[string][]byte{
			"ext-1.0-" + build + ".pom": hostedPOM("ext", "1.0-SNAPSHOT", "jar"),
			"ext-1.0-" + build + ".jar": emptyJar(t),
		})
	}
	jar := func(build string) string { return "e2e/hosted/ext/1.0-SNAPSHOT/ext-1.0-" + build + ".jar" }

	project := t.TempDir()
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>e2e.app</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <build><extensions><extension><groupId>e2e.hosted</groupId><artifactId>ext</artifactId><version>1.0-SNAPSHOT</version></extension></extensions></build>
</project>
`
	if err := os.WriteFile(filepath.Join(project, "pom.xml"), []byte(pom), 0o600); err != nil {
		t.Fatal(err)
	}
	// The mvn steps share one local repository; without mvn they skip and
	// the protocol checks below still run.
	for _, b := range builds[:3] {
		deploy(b)
	}
	var e *mavenEnv
	parent := t
	t.Run("mvn before", func(t *testing.T) {
		mvn := mavenTools(t)
		// The parent's directory: the next mvn step uses it too.
		e = newMavenEnv(parent, mvn, public, token)
		if out, err := e.run(t, project, "-U", "validate"); err != nil {
			t.Fatalf("mvn -U validate: %v\n%s", err, out)
		} else if !e.has(jar(builds[2])) {
			t.Fatalf("build 3, the newest, was not resolved\n%s", out)
		}
	})
	deploy(builds[3])

	cfg, err := config.Load(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ageByAMonth(t, dsn, cfg.Storage.Metadata.Postgres.Schema)
	setenv(t, nodeDSNEnv, dsn)
	ms, err := meta.Open(t.Context(), cfg.Storage.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()
	// keep_snapshot_builds counts a build only when its POM says it is
	// complete, so the run needs the blob store, as the server's and the
	// CLI's have.
	blobs, err := blob.NewFS(t.Context(), cfg.Storage.Blob.FS.Path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := retention.New(retention.Options{Config: cfg.Retention, Store: ms, Blobs: blobs,
		Repositories: func() []config.Repository { return cfg.Repositories }})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Do(t.Context(), retention.Request{Mode: meta.RetentionModeDelete, Force: true, Trigger: retention.TriggerCLI, Principal: "e2e"})
	if err != nil {
		t.Fatalf("retention: %v", err)
	}
	for _, s := range rep.Summary.Repos {
		t.Logf("%s: %+v", s.Repo, s)
	}

	t.Run("protocol", func(t *testing.T) {
		for i, b := range builds {
			want := http.StatusOK
			if i < 2 {
				want = http.StatusNotFound
			}
			for _, ext := range []string{".jar", ".pom"} {
				if code, _ := basicGet(t, public+dir+"ext-1.0-"+b+ext, token); code != want {
					t.Errorf("build %d %s after retention = %d, want %d", i+1, ext, code, want)
				}
			}
		}
		code, body := basicGet(t, public+dir+"maven-metadata.xml", token)
		if code != 200 || !strings.Contains(body, "<buildNumber>4</buildNumber>") || !strings.Contains(body, "<value>1.0-"+builds[3]+"</value>") ||
			strings.Contains(body, builds[0]) || strings.Contains(body, builds[1]) {
			t.Errorf("snapshot metadata after retention: %d\n%s", code, body)
		}
	})

	t.Run("mvn -U after", func(t *testing.T) {
		mavenTools(t)
		if e == nil {
			t.Fatal("the first mvn step did not run")
		}
		out, err := e.run(t, project, "-U", "validate")
		if err != nil {
			t.Fatalf("mvn -U validate after retention: %v\n%s", err, out)
		}
		if !e.has(jar(builds[3])) {
			t.Errorf("mvn -U did not fetch build 4, the newest, after retention trimmed the version\n%s", out)
		}
		// A fresh local repository resolves the same build and never asks
		// for a trimmed one.
		fresh := newMavenEnv(t, e.mvn, public, token)
		if out, err := fresh.run(t, project, "-U", "validate"); err != nil {
			t.Fatalf("mvn -U validate with a fresh local repository: %v\n%s", err, out)
		} else if !fresh.has(jar(builds[3])) || fresh.has(jar(builds[0])) || fresh.has(jar(builds[1])) {
			t.Errorf("a fresh local repository did not resolve build 4 alone\n%s", out)
		}
	})
}
