package maven

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const snapVersion = "1.1-SNAPSHOT"

// snapPath is a path in the directory of 1.1-SNAPSHOT of org.example:lib.
func snapPath(file string) string { return "/org/example/lib/" + snapVersion + "/" + file }

// addSnapshot publishes a build of 1.1-SNAPSHOT upstream and returns the
// version it is judged as.
func (e *env) addSnapshot(t *testing.T, build int, published time.Time) string {
	t.Helper()
	return e.up.AddSnapshot(t, fakeupstream.MavenArtifact{Group: group, Artifact: artifact, Version: snapVersion, Published: published}, build)
}

// status GETs p and fails the test unless it answers want; it returns the
// body.
func (e *env) status(t *testing.T, p string, want int) (response, string) {
	t.Helper()
	resp, body := e.get(t, p)
	if resp.StatusCode != want {
		t.Fatalf("GET %s = %d, want %d: %s", p, resp.StatusCode, want, body)
	}
	return resp, string(body)
}

func parsed(t *testing.T, body string) *metadata {
	t.Helper()
	m, err := parseMetadata(strings.NewReader(body))
	if err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
	return m
}

func TestProxySnapshot(t *testing.T) {
	e := newEnv(t, envOptions{versionPolicy: config.MavenMixed})
	e.add(t, "1.0", old)
	build := e.addSnapshot(t, 3, old)

	_, body := e.status(t, metaPath, http.StatusOK)
	if m := versionsOf(t, []byte(body)); !slices.Equal(m.versions, []string{"1.0", snapVersion}) || m.latest != snapVersion || m.release != "1.0" {
		t.Errorf("artifact metadata = %+v", m)
	}
	resp, body := e.status(t, snapPath("maven-metadata.xml"), http.StatusOK)
	m := parsed(t, body)
	if m.version != snapVersion || m.snapshotBuild != "3" || len(m.snapshotVersions) != 2 || m.snapshotVersions[0].value != build {
		t.Errorf("version metadata = %+v\n%s", m, body)
	}
	if cc := resp.Header.Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Errorf("version metadata Cache-Control = %q", cc)
	}
	for _, algo := range checksums {
		if _, sum := e.status(t, snapPath("maven-metadata.xml."+algo), http.StatusOK); sum != hexSum(algo, []byte(body)) {
			t.Errorf("version metadata .%s = %q", algo, sum)
		}
	}

	resp, jar := e.status(t, snapPath("lib-"+build+".jar"), http.StatusOK)
	if !strings.HasPrefix(jar, "PK") || resp.Header.Get("Cache-Control") != immutableCaching {
		t.Errorf("build's jar: %d bytes, %v", len(jar), resp.Header)
	}
	// The plain name is the same file for now, and says so.
	resp, plain := e.status(t, snapPath("lib-"+snapVersion+".jar"), http.StatusOK)
	if plain != jar || resp.Header.Get("Cache-Control") != revalidate {
		t.Errorf("plain name: same bytes %v, %v", plain == jar, resp.Header)
	}
	resp, sum := e.status(t, snapPath("lib-"+snapVersion+".jar.sha1"), http.StatusOK)
	if sum != hexSum("sha1", []byte(jar)) || resp.Header.Get("Cache-Control") != revalidate {
		t.Errorf("plain name's .sha1 = %q, %v", sum, resp.Header)
	}
	// Audited, indexed and cached as the build, never as the SNAPSHOT.
	c := coords(group, artifact, build)
	if n := auditCount(t, e, "serve", c.String()); n != 2 {
		t.Errorf("%d serve events of %s, want 2\n%s", n, c, e.audit.String())
	}
	if n := auditCount(t, e, "serve", coords(group, artifact, snapVersion).String()); n != 0 {
		t.Errorf("%d serve events of the SNAPSHOT version", n)
	}
	// So retention sees a unit per build (ADR 0040).
	if as, err := e.store.ListVersionArtifacts(t.Context(), testRepo, c); err != nil || len(as) != 1 || as[0].Filename != "lib-"+build+".jar" {
		t.Errorf("indexed files of %s = %+v, %v", c, as, err)
	}
	if as, err := e.store.ListPackageArtifacts(t.Context(), testRepo, c.Name, 10); err != nil || len(as) != 1 {
		t.Errorf("indexed files of the package = %+v, %v", as, err)
	}

	for _, p := range []string{
		snapPath("lib-" + snapVersion + "-sources.jar"),                        // named by no metadata
		snapPath("lib-1.1-20200101.000000-1.jar"),                              // no such build
		"/org/example/lib/9.9-SNAPSHOT/maven-metadata.xml",                     // no such version
		"/org/example/lib/" + build + "/lib-" + build + ".jar",                 // a build is not a version directory
		"/org/example/lib/1.1-20261127.120000-1/lib-1.1-20261127.120000-1.pom", // nor when upstream has none
	} {
		e.status(t, p, http.StatusNotFound)
	}
}

// A newer build is seen once the version's metadata expires, by both names
// of the file, although the older build's files stay cached for good.
func TestProxySnapshotNewerBuild(t *testing.T) {
	e := newEnv(t, envOptions{versionPolicy: config.MavenSnapshot, metadataTTL: 50 * time.Millisecond})
	first := e.addSnapshot(t, 1, old)
	_, jar1 := e.status(t, snapPath("lib-"+snapVersion+".jar"), http.StatusOK)

	second := e.up.AddSnapshot(t, fakeupstream.MavenArtifact{Group: group, Artifact: artifact, Version: snapVersion,
		Published: old.Add(time.Hour), Deps: []fakeupstream.MavenDep{{Group: "org.example", Artifact: "dep", Version: "1"}}}, 2)
	e.up.SetFile("org/example/lib/"+snapVersion+"/lib-"+second+".jar", []byte("second build"), old.Add(time.Hour))
	time.Sleep(100 * time.Millisecond)
	_, body := e.status(t, snapPath("maven-metadata.xml"), http.StatusOK)
	if m := parsed(t, body); m.snapshotBuild != "2" {
		t.Errorf("metadata after the TTL names build %s", m.snapshotBuild)
	}
	if _, jar := e.status(t, snapPath("lib-"+snapVersion+".jar"), http.StatusOK); jar != "second build" {
		t.Error("the plain name still answers the first build")
	}
	if _, jar := e.status(t, snapPath("lib-"+first+".jar"), http.StatusOK); jar != jar1 {
		t.Error("the first build's file changed")
	}
}

// The version's metadata is asked for again after a minute however long
// upstream.metadata_ttl is, and sooner when that is shorter.
func TestSnapshotTTL(t *testing.T) {
	if e := newEnv(t, envOptions{versionPolicy: config.MavenMixed}); e.handler.snapshotTTL != snapshotMetadataTTL {
		t.Errorf("TTL with metadata_ttl 1h = %v", e.handler.snapshotTTL)
	}
	if e := newEnv(t, envOptions{versionPolicy: config.MavenMixed, metadataTTL: time.Second}); e.handler.snapshotTTL != time.Second {
		t.Errorf("TTL with metadata_ttl 1s = %v", e.handler.snapshotTTL)
	}
}

func TestProxyVersionPolicy(t *testing.T) {
	for _, tc := range []struct {
		policy             string
		versions           []string
		release, snapshots int
	}{
		{"", []string{"1.0"}, 200, 404},
		{config.MavenRelease, []string{"1.0"}, 200, 404},
		{config.MavenSnapshot, []string{snapVersion}, 404, 200},
		{config.MavenMixed, []string{"1.0", snapVersion}, 200, 200},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			e := newEnv(t, envOptions{versionPolicy: tc.policy})
			e.add(t, "1.0", old)
			build := e.addSnapshot(t, 1, old)
			_, body := e.status(t, metaPath, http.StatusOK)
			if m := versionsOf(t, []byte(body)); !slices.Equal(m.versions, tc.versions) || m.latest != tc.versions[len(tc.versions)-1] {
				t.Errorf("versions %v, latest %s", m.versions, m.latest)
			}
			e.status(t, jarPath("1.0"), tc.release)
			e.status(t, snapPath("maven-metadata.xml"), tc.snapshots)
			e.status(t, snapPath("lib-"+build+".jar"), tc.snapshots)
			e.status(t, snapPath("lib-"+snapVersion+".jar"), tc.snapshots)
		})
	}
}

// min-age judges each build by its own POM: a fresh build is refused in
// the metadata and by both names, while the older one it replaced is
// served by name.
func TestProxySnapshotMinAge(t *testing.T) {
	src := &swapApprovals{}
	e := newEnv(t, envOptions{versionPolicy: config.MavenMixed, rules: []config.Rule{minAge(7 * 24 * time.Hour)}, approvals: src,
		metadataTTL: 20 * time.Millisecond})
	aged := e.addSnapshot(t, 1, old)
	e.status(t, snapPath("maven-metadata.xml"), http.StatusOK)
	e.status(t, snapPath("lib-"+snapVersion+".jar"), http.StatusOK)

	fresh := e.addSnapshot(t, 2, time.Now().Add(-time.Hour))
	time.Sleep(50 * time.Millisecond)
	_, body := e.status(t, snapPath("maven-metadata.xml"), http.StatusForbidden)
	if !strings.Contains(body, fresh) || !strings.Contains(body, "minimum age") {
		t.Errorf("refusal = %q", body)
	}
	e.status(t, snapPath("maven-metadata.xml.sha1"), http.StatusForbidden)
	e.status(t, snapPath("lib-"+snapVersion+".jar"), http.StatusForbidden)
	e.status(t, snapPath("lib-"+fresh+".jar"), http.StatusForbidden)
	e.status(t, snapPath("lib-"+aged+".jar"), http.StatusOK)
	if !auditDenied(t, e, coords(group, artifact, fresh).String(), "minimum age") {
		t.Error("the refused build is not audited")
	}

	// An approval of the SNAPSHOT version lets its builds past min-age.
	src.set(policy.Approval{ID: "apr-1", Repo: testRepo, Package: group + ":" + artifact, Versions: []string{snapVersion},
		Rules: []string{"min-age"}, Reason: "our own build", Expires: time.Now().Add(time.Hour)})
	e.status(t, snapPath("maven-metadata.xml"), http.StatusOK)
	e.status(t, snapPath("lib-"+fresh+".jar"), http.StatusOK)
}

// The artifact's version list judges a SNAPSHOT version by its newest
// build's time.
func TestProxySnapshotListingMinAge(t *testing.T) {
	for name, tc := range map[string]struct {
		published time.Time
		want      []string
	}{
		"old build":   {old, []string{"1.0", snapVersion}},
		"fresh build": {time.Now(), []string{"1.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{versionPolicy: config.MavenMixed, rules: []config.Rule{minAge(7 * 24 * time.Hour)}})
			e.add(t, "1.0", old)
			e.addSnapshot(t, 1, tc.published)
			_, body := e.status(t, metaPath, http.StatusOK)
			if m := versionsOf(t, []byte(body)); !slices.Equal(m.versions, tc.want) {
				t.Errorf("versions = %v, want %v", m.versions, tc.want)
			}
		})
	}
}

// A malicious advisory for the SNAPSHOT version refuses every build of it.
func TestProxySnapshotMalicious(t *testing.T) {
	e := newEnv(t, envOptions{versionPolicy: config.MavenMixed, rules: []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{{Ecosystem: "Maven", Name: group + ":" + artifact, ID: "MAL-1", Versions: []string{snapVersion}}}})
	build := e.addSnapshot(t, 1, old)
	e.status(t, snapPath("maven-metadata.xml"), http.StatusForbidden)
	e.status(t, snapPath("lib-"+build+".jar"), http.StatusForbidden)
	e.status(t, snapPath("lib-"+snapVersion+".jar"), http.StatusForbidden)
}

func TestProxySnapshotChecksums(t *testing.T) {
	e := newEnv(t, envOptions{versionPolicy: config.MavenMixed})
	build := e.addSnapshot(t, 1, old)
	e.up.Tamper("org/example/lib/"+snapVersion+"/lib-"+build+".jar", []byte("evil"))
	if resp, _ := e.get(t, snapPath("lib-"+snapVersion+".jar")); resp.StatusCode == http.StatusOK {
		t.Error("a file that does not match its checksum is served")
	}
	e.up.RemoveChecksums("org/example/lib/" + snapVersion + "/lib-" + build + ".pom")
	if resp, _ := e.get(t, snapPath("lib-"+build+".pom")); resp.StatusCode == http.StatusOK {
		t.Error("a file without a checksum is served")
	}
}

// versionMetadata is a SNAPSHOT version's document with versioning's
// content.
func versionMetadata(artifactID, version, versioning string) []byte {
	return []byte("<metadata><groupId>org.example</groupId><artifactId>" + artifactID + "</artifactId><version>" + version +
		"</version><versioning>" + versioning + "</versioning></metadata>")
}

func TestProxySnapshotUpstreamMetadata(t *testing.T) {
	const stamp = "20240301.120000"
	snapshot := func(n string) string {
		return "<snapshot><timestamp>" + stamp + "</timestamp><buildNumber>" + n + "</buildNumber></snapshot>"
	}
	entry := func(ext, value string) string {
		return "<snapshotVersion><extension>" + ext + "</extension><value>" + value + "</value><updated>20240301120000</updated></snapshotVersion>"
	}
	const build = "1.1-" + stamp + "-1"
	for name, tc := range map[string]struct {
		doc         []byte
		meta, plain int
		entries     int
	}{
		"before Maven 3, no snapshotVersions": {versionMetadata("lib", snapVersion, snapshot("1")), 200, 200, 0},
		"no snapshot element":                 {versionMetadata("lib", snapVersion, "<snapshotVersions>"+entry("jar", build)+"</snapshotVersions>"), 200, 200, 1},
		"entries of other versions are dropped": {versionMetadata("lib", snapVersion, snapshot("1")+"<snapshotVersions>"+
			entry("jar", build)+entry("pom", "9.9-"+stamp+"-1")+entry("war", "../../evil")+entry("zip", snapVersion)+entry("j/ar", build)+"</snapshotVersions>"), 200, 200, 1},
		"one file overwritten in place": {versionMetadata("lib", snapVersion, "<snapshot><buildNumber>4</buildNumber></snapshot>"), 404, 404, 0},
		"local copy":                    {versionMetadata("lib", snapVersion, "<snapshot><localCopy>true</localCopy></snapshot>"), 404, 404, 0},
		"another artifact":              {versionMetadata("other", snapVersion, snapshot("1")), 502, 502, 0},
		"another version":               {versionMetadata("lib", "1.2-SNAPSHOT", snapshot("1")), 502, 502, 0},
		"not XML":                       {[]byte("<html>"), 502, 502, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{versionPolicy: config.MavenMixed})
			e.addSnapshot(t, 1, old)
			e.up.SetFile("org/example/lib/"+snapVersion+"/maven-metadata.xml", tc.doc, old)
			_, body := e.status(t, snapPath("maven-metadata.xml"), tc.meta)
			e.status(t, snapPath("lib-"+snapVersion+".jar"), tc.plain)
			if tc.meta != http.StatusOK {
				return
			}
			m := parsed(t, body)
			if !m.hasSnapshot || m.snapshotTimestamp != stamp || m.snapshotBuild != "1" || len(m.snapshotVersions) != tc.entries {
				t.Errorf("rendered = %+v\n%s", m, body)
			}
		})
	}
}

// The metadata names an older build for a file kind the newest build did
// not publish: a refused one is left out without refusing the rest.
func TestProxySnapshotRefusedOlderBuild(t *testing.T) {
	const bad = "1.1-20240301.110000-1"
	e := newEnv(t, envOptions{versionPolicy: config.MavenMixed, rules: []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{{Ecosystem: "Maven", Name: group + ":" + artifact, ID: "MAL-1", Versions: []string{bad}}}})
	good := e.addSnapshot(t, 2, old)
	e.up.SetFile("org/example/lib/"+snapVersion+"/maven-metadata.xml", versionMetadata("lib", snapVersion,
		"<snapshot><timestamp>20240301.120000</timestamp><buildNumber>2</buildNumber></snapshot><snapshotVersions>"+
			"<snapshotVersion><extension>jar</extension><value>"+good+"</value></snapshotVersion>"+
			"<snapshotVersion><classifier>docs</classifier><extension>jar</extension><value>"+bad+"</value></snapshotVersion></snapshotVersions>"), old)
	_, body := e.status(t, snapPath("maven-metadata.xml"), http.StatusOK)
	if m := parsed(t, body); len(m.snapshotVersions) != 1 || m.snapshotVersions[0].value != good {
		t.Errorf("rendered = %+v", m)
	}
}

func TestHostedVersionPolicy(t *testing.T) {
	e := newHostedEnv(t)
	const (
		rel  = "/org/example/lib/1.0/lib-1.0.jar"
		snap = "/org/example/lib/1.1-SNAPSHOT/lib-1.1-20240301.120000-1.jar"
		sm   = "/org/example/lib/1.1-SNAPSHOT/maven-metadata.xml"
	)
	e.put("only-releases", rel, "r", http.StatusCreated)
	e.put("only-releases", snap, "s", http.StatusBadRequest)
	e.put("only-releases", snap+".sha1", hexSum("sha1", []byte("s")), http.StatusBadRequest)
	e.put("only-releases", sm, "x", http.StatusBadRequest)
	e.put("only-releases", metaPath, "x", http.StatusCreated)
	e.put("only-snapshots", snap, "s", http.StatusCreated)
	e.put("only-snapshots", sm, "x", http.StatusCreated)
	e.put("only-snapshots", rel, "r", http.StatusBadRequest)
	rec := e.do(http.MethodPut, "only-releases", snap, tokWriter, []byte("s"))
	if !strings.Contains(rec.Body.String(), "version_policy") {
		t.Errorf("refusal = %q", rec.Body.String())
	}
	// Authorization comes first.
	if rec := e.do(http.MethodPut, "only-releases", snap, tokReader, []byte("s")); rec.Code != http.StatusForbidden {
		t.Errorf("PUT by a reader = %d", rec.Code)
	}
	if !strings.Contains(e.audit.String(), meta.ActionHostedRefuse) {
		t.Error("the refused publish is not audited")
	}

	// A version stored some other way (a bundle, or before the policy was
	// set) is not served, but can be deleted.
	e.seed("only-releases", "2.0-SNAPSHOT", old)
	if m := versionsOf(t, []byte(e.get("only-releases", metaPath, http.StatusOK))); !slices.Equal(m.versions, []string{"1.0"}) || m.latest != "1.0" {
		t.Errorf("metadata lists %v", m.versions)
	}
	const hidden = "/org/example/lib/2.0-SNAPSHOT/lib-2.0-SNAPSHOT.pom"
	e.get("only-releases", hidden, http.StatusNotFound)
	e.get("only-releases", "/org/example/lib/2.0-SNAPSHOT/maven-metadata.xml", http.StatusNotFound)
	if rec := e.do(http.MethodGet, "only-releases", hidden, "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous read of a hidden version = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "only-releases", hidden, tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE of a hidden version = %d", rec.Code)
	}
	e.seed("only-snapshots", "3.0", old)
	if rec := e.do(http.MethodDelete, "only-snapshots", snap, tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	e.get("only-snapshots", metaPath, http.StatusNotFound)
}

func TestGroupVersionPolicy(t *testing.T) {
	e := newHostedEnv(t)
	const snap = "/org/example/lib/1.1-SNAPSHOT/lib-1.1-20240301.120000-1.pom"
	e.put("only-releases", "/org/example/lib/1.0/lib-1.0.pom", "r", http.StatusCreated)
	e.put("only-snapshots", snap, "s", http.StatusCreated)

	// Members with different policies are one artifact in the group.
	m := versionsOf(t, []byte(e.get("split", metaPath, http.StatusOK)))
	if !slices.Equal(m.versions, []string{"1.0", snapVersion}) || m.latest != snapVersion || m.release != "1.0" {
		t.Errorf("split = %+v", m)
	}
	e.get("split", "/org/example/lib/1.0/lib-1.0.pom", http.StatusOK)
	e.get("split", snap, http.StatusOK)
	if m := parsed(t, e.get("split", snapPath("maven-metadata.xml"), http.StatusOK)); m.snapshotBuild != "1" {
		t.Errorf("SNAPSHOT metadata through the group = %+v", m)
	}
	// Its writable member's policy decides a deploy.
	e.put("split", "/org/example/lib/1.2/lib-1.2.pom", "r", http.StatusBadRequest)
	e.put("split", "/org/example/lib/1.2-SNAPSHOT/lib-1.2-20240301.120000-1.pom", "s", http.StatusCreated)

	// The group's own policy filters what its members serve.
	e.get("split-releases", metaPath, http.StatusNotFound)
	e.get("split-releases", snap, http.StatusNotFound)
	e.get("split-releases", snapPath("maven-metadata.xml"), http.StatusNotFound)
	e.put("split-releases", snap, "s", http.StatusBadRequest)
	e.put("split-releases", "/org/example/lib/1.0/lib-1.0.pom", "r", http.StatusCreated)
	if m := versionsOf(t, []byte(e.get("split-releases", metaPath, http.StatusOK))); !slices.Equal(m.versions, []string{"1.0"}) || m.latest != "1.0" {
		t.Errorf("split-releases = %+v", m)
	}
	if rec := e.do(http.MethodPut, "split-releases", snap, "", []byte("s")); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT = %d", rec.Code)
	}
	e.put("split-readonly", snap, "s", http.StatusMethodNotAllowed)
}
