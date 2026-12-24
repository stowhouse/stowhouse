package maven

import (
	"bytes"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

func TestParseSnapshotFile(t *testing.T) {
	for _, tc := range []struct {
		file, version string
		want          snapshotFile
	}{
		{"lib-1.0-20261127.120000-1.jar", "1.0-SNAPSHOT", snapshotFile{"20261127.120000", 1, "", "jar"}},
		{"lib-1.0-20261127.120000-12-sources.jar", "1.0-SNAPSHOT", snapshotFile{"20261127.120000", 12, "sources", "jar"}},
		{"lib-1.0-20261127.120000-3.jar.asc", "1.0-SNAPSHOT", snapshotFile{"20261127.120000", 3, "", "jar.asc"}},
		{"lib-2.0-rc-1-20261127.120000-1-x.tar.gz", "2.0-rc-1-SNAPSHOT", snapshotFile{"20261127.120000", 1, "x", "tar.gz"}},
	} {
		got, ok := parseSnapshotFile(tc.file, "lib", tc.version)
		if !ok || got != tc.want {
			t.Errorf("parseSnapshotFile(%q, %q) = %+v, %v; want %+v", tc.file, tc.version, got, ok, tc.want)
		}
	}
	for _, tc := range []struct{ file, version string }{
		{"lib-1.0-20261127.120000-1.jar", "1.0"},           // not a SNAPSHOT
		{"lib-1.0-SNAPSHOT.jar", "1.0-SNAPSHOT"},           // non-unique
		{"lib-1.0-20261327.120000-1.jar", "1.0-SNAPSHOT"},  // month 13
		{"lib-1.0-20261127.120000-01.jar", "1.0-SNAPSHOT"}, // leading zero
		{"lib-1.0-20261127.120000-.jar", "1.0-SNAPSHOT"},   // no build
		{"lib-1.0-20261127.120000-1234567890.jar", "1.0-SNAPSHOT"},
		{"lib-1.0-20261127.120000-1.jar.sha1", "1.0-SNAPSHOT"}, // a checksum
		{"lib-1.0-20261127.120000-1", "1.0-SNAPSHOT"},          // nothing after the build
		{"lib-1.0-20261127.120000-1x.jar", "1.0-SNAPSHOT"},
		{"lib-1.0-20261127.120000-1-.jar", "1.0-SNAPSHOT"},  // empty classifier
		{"lib-1.0-20261127.120000-1-src", "1.0-SNAPSHOT"},   // classifier without extension
		{"lib-1.0-20261127.120000-1..jar", "1.0-SNAPSHOT"},  // extension starting with '.'
		{"lib-1.0-20261127.120000-1.jar.", "1.0-SNAPSHOT"},  // extension ending with '.'
		{"lib-1.0-20261127_120000-1.jar", "1.0-SNAPSHOT"},   // bad timestamp
		{"lib-1.0-20261127.120000X1.jar", "1.0-SNAPSHOT"},   // no '-' before the build
		{"lib-1.0-2026.jar", "1.0-SNAPSHOT"},                // too short
		{"other-1.0-20261127.120000-1.jar", "1.0-SNAPSHOT"}, // other artifact
		{"lib-1.0-20261127.120000-1 .jar", "1.0-SNAPSHOT"},  // space
	} {
		if got, ok := parseSnapshotFile(tc.file, "lib", tc.version); ok {
			t.Errorf("parseSnapshotFile(%q, %q) = %+v, want refused", tc.file, tc.version, got)
		}
	}
}

func TestSnapshotMetadata(t *testing.T) {
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	file := func(name string, d time.Duration) meta.HostedFile {
		return meta.HostedFile{Path: "g/a/1.0-SNAPSHOT/" + name, CreatedAt: at.Add(d)}
	}
	rt := route{kind: routeSnapshotMetadata, group: "g", artifact: "a", version: "1.0-SNAPSHOT"}
	m := snapshotMetadata(rt, []meta.HostedFile{
		file("a-1.0-20261127.110000-2.jar", time.Minute),
		file("a-1.0-20261127.100000-1.jar", 0),
		file("a-1.0-20261127.100000-1.pom", 0),
		file("a-1.0-SNAPSHOT.jar", time.Hour), // non-unique: only lastUpdated
	})
	want := `<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>g</groupId>
  <artifactId>a</artifactId>
  <version>1.0-SNAPSHOT</version>
  <versioning>
    <snapshot>
      <timestamp>20261127.110000</timestamp>
      <buildNumber>2</buildNumber>
    </snapshot>
    <lastUpdated>20261127130000</lastUpdated>
    <snapshotVersions>
      <snapshotVersion>
        <extension>jar</extension>
        <value>1.0-20261127.110000-2</value>
        <updated>20261127120100</updated>
      </snapshotVersion>
      <snapshotVersion>
        <extension>pom</extension>
        <value>1.0-20261127.100000-1</value>
        <updated>20261127120000</updated>
      </snapshotVersion>
    </snapshotVersions>
  </versioning>
</metadata>
`
	if got := string(m.render()); got != want {
		t.Errorf("render =\n%s\nwant\n%s", got, want)
	}
	again, err := parseMetadata(bytes.NewReader(m.render()))
	if err != nil || !bytes.Equal(again.render(), m.render()) {
		t.Errorf("snapshot metadata does not round-trip: %v", err)
	}
	if only := snapshotMetadata(rt, []meta.HostedFile{file("a-1.0-SNAPSHOT.jar", 0)}); only.hasSnapshot || len(only.snapshotVersions) != 0 {
		t.Errorf("non-unique files alone = %+v", only)
	}
	if !(snapshotFile{build: 2, timestamp: "a"}).newer(snapshotFile{build: 1, timestamp: "b"}) ||
		!(snapshotFile{build: 1, timestamp: "b"}).newer(snapshotFile{build: 1, timestamp: "a"}) {
		t.Error("newer orders builds wrongly")
	}
}

func TestParseRouteSnapshots(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want route
	}{
		{"/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", route{kind: routeSnapshotMetadata, group: "org.example", artifact: "lib", version: "1.0-SNAPSHOT", file: metadataFile}},
		{"/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml.md5", route{kind: routeSnapshotMetadata, group: "org.example", artifact: "lib", version: "1.0-SNAPSHOT", file: metadataFile, checksum: "md5"}},
		{"/org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0-SNAPSHOT", file: "lib-1.0-SNAPSHOT.jar"}},
		{"/org/example/lib/1.0-SNAPSHOT/lib-1.0-20261127.120000-1.jar.sha1", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0-SNAPSHOT", file: "lib-1.0-20261127.120000-1.jar", checksum: "sha1"}},
	} {
		got, err := parseRoute(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("parseRoute(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
		if got.kind == routeSnapshotMetadata && got.filePath(got.file) != strings.TrimPrefix(strings.TrimSuffix(tc.in, ".md5"), "/") {
			t.Errorf("filePath of %q = %q", tc.in, got.filePath(got.file))
		}
		if _, err := parsePath(tc.in); err == nil {
			t.Errorf("parsePath(%q) accepted a SNAPSHOT route", tc.in)
		}
	}
	for _, in := range []string{
		"/lib/1.0-SNAPSHOT/maven-metadata.xml",       // no groupId
		"/org/lib/.1-SNAPSHOT/maven-metadata.xml",    // invalid version
		"/org/lib-SNAPSHOT/1.0/lib-SNAPSHOT-1.0.jar", // artifactId ending in -SNAPSHOT
		"/org/lib/1.0-SNAPSHOT/lib-1.0-20261127.120000-1.jar.sha1.md5",
	} {
		if rt, err := parseRoute(in); err == nil {
			t.Errorf("parseRoute(%q) = %+v, want an error", in, rt)
		}
	}
}

func TestListingKeyTracksFetchTime(t *testing.T) {
	d := blob.Sum([]byte("doc"))
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	a := listingKey(&upstream.Document{Digest: d, FetchedAt: at}, "rules", "p")
	if b := listingKey(&upstream.Document{Digest: d, FetchedAt: at.Add(time.Second)}, "rules", "p"); a == b {
		t.Error("a document revalidated upstream keeps its rendering's key")
	}
	if b := listingKey(&upstream.Document{Digest: d, FetchedAt: at}, "rules", "p"); a != b {
		t.Error("the key is not stable")
	}
}

// TestStoredCorruptionIsNotAnUpstreamIntegrityFailure serves a cached
// file whose stored bytes no longer match their digest: an internal error,
// not audited or counted as upstream's integrity failure.
func TestStoredCorruptionIsNotAnUpstreamIntegrityFailure(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.add(t, "1.0", old)
	r, jar := e.get(t, jarPath("1.0"))
	if r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	root, err := os.OpenRoot(e.blobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	corrupted := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := root.ReadFile(p)
		if err == nil && bytes.Equal(b, jar) {
			corrupted++
			b[0] ^= 0xff
			return root.WriteFile(p, b, 0o600)
		}
		return err
	})
	if err != nil || corrupted == 0 {
		t.Fatalf("corrupting the stored jar: %v, %d files", err, corrupted)
	}
	if r, b := e.get(t, jarPath("1.0")+".md5"); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("checksum of a corrupt stored jar = %d %s", r.StatusCode, b)
	}
	if got := e.metric("stowhouse_integrity_failures_total"); got != "" && !strings.HasSuffix(got, " 0") {
		t.Errorf("stored corruption counted as an integrity failure: %s", got)
	}
	if auditDenied(t, e, libCoord+"@1.0", IntegrityRule) {
		t.Error("stored corruption audited as an integrity refusal")
	}
}

func TestSnapshotBuildOf(t *testing.T) {
	const name, v = "com.acme:app", "1.0-SNAPSHOT"
	dir := "com/acme/app/1.0-SNAPSHOT/"
	jar, kind, ok := SnapshotBuildOf(dir+"app-1.0-20261127.120000-3.jar", name, v)
	if !ok || jar != (SnapshotBuild{Timestamp: "20261127.120000", Number: 3}) || jar.Version(v) != "1.0-20261127.120000-3" || kind != ".jar" {
		t.Fatalf("jar = %+v, %q, %v", jar, kind, ok)
	}
	// Every file of one deploy is one build, each a kind of its own.
	for f, want := range map[string]string{"app-1.0-20261127.120000-3.pom": ".pom", "app-1.0-20261127.120000-3-sources.jar": "sources.jar",
		"app-1.0-20261127.120000-3.jar.asc": ".jar.asc"} {
		if b, kind, ok := SnapshotBuildOf(dir+f, name, v); !ok || b != jar || kind != want {
			t.Errorf("%s = %+v, %q, %v", f, b, kind, ok)
		}
	}
	// The same kind in another build.
	if b, kind, ok := SnapshotBuildOf(dir+"app-1.0-20261128.120000-4-sources.jar", name, v); !ok || b == jar || kind != "sources.jar" {
		t.Errorf("build 4 sources = %+v, %q, %v", b, kind, ok)
	}
	for _, c := range []struct{ path, name, version string }{
		{dir + "app-1.0-SNAPSHOT.jar", name, v},                       // non-unique
		{dir + "other-1.0-20261127.120000-3.jar", name, v},            // another artifact's name
		{"com/acme/app/1.0/app-1.0.jar", name, "1.0"},                 // a release
		{dir + "app-1.0-20261127.120000-3.jar", name, "2.0-SNAPSHOT"}, // another version
	} {
		if b, _, ok := SnapshotBuildOf(c.path, c.name, c.version); ok {
			t.Errorf("%s of %s = %+v, want none", c.path, c.version, b)
		}
	}
	older := SnapshotBuild{Timestamp: "20261128.120000", Number: 2}
	if !jar.Newer(older) || older.Newer(jar) || jar.Newer(jar) {
		t.Error("builds rank by number before timestamp")
	}
	if later := (SnapshotBuild{Timestamp: "20261127.120001", Number: 3}); !later.Newer(jar) {
		t.Error("equal numbers rank by timestamp")
	}
}
