package maven

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// FuzzParsePath checks that parsePath never panics and that every path it
// accepts is safe: no escape, no "." or ".." segment, no empty segment,
// and route fields that rebuild exactly the path that was parsed.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{
		"/org/example/lib/maven-metadata.xml",
		"/org/example/lib/maven-metadata.xml.sha1",
		"/org/example/lib/1.0/lib-1.0.jar",
		"/org/example/lib/1.0/lib-1.0-sources.jar.sha512",
		"/org/example/lib/1.0/lib-1.0.jar.asc.md5",
		"/org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
		"/org/../lib/1.0/lib-1.0.jar",
		"/org/%2e%2e/lib/maven-metadata.xml",
		"//lib/maven-metadata.xml",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		rt, err := parsePath(in)
		if err != nil {
			return
		}
		p := strings.TrimPrefix(in, "/")
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted %q with segment %q", in, seg)
			}
		}
		if strings.ContainsAny(in, "%\\:@ ") {
			t.Fatalf("accepted %q with an unsafe character", in)
		}
		name := rt.file
		if rt.checksum != "" {
			name += "." + rt.checksum
		}
		if got := "/" + rt.filePath(name); got != in {
			t.Fatalf("route %+v rebuilds %q, parsed from %q", rt, got, in)
		}
		if rt.kind == routeFile && !strings.HasPrefix(rt.file, rt.artifact+"-"+rt.version) {
			t.Fatalf("file %q of %s %s accepted", rt.file, rt.artifact, rt.version)
		}
		if strings.HasSuffix(rt.version, snapshotSuffix) {
			t.Fatalf("SNAPSHOT version accepted in %q", in)
		}
		if err := coords(rt.group, rt.artifact, "1").Validate(); err != nil {
			t.Fatalf("coordinates of %q invalid: %v", in, err)
		}
	})
}

// FuzzParseRoute checks that parseRoute, the hosted and group path
// parser, never panics and that every path it accepts is safe: no escape,
// no "." or ".." segment, no empty segment, route fields that rebuild
// exactly the path parsed, a SNAPSHOT version's metadata only for a
// SNAPSHOT version, and a file of a SNAPSHOT version named for it or for
// one of its timestamped builds.
func FuzzParseRoute(f *testing.F) {
	for _, s := range []string{
		"/org/example/lib/maven-metadata.xml",
		"/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml.sha1",
		"/org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
		"/org/example/lib/1.0-SNAPSHOT/lib-1.0-20261127.120000-1-sources.jar.md5",
		"/org/example/lib-SNAPSHOT/maven-metadata.xml",
		"/org/%2e%2e/lib/1.0-SNAPSHOT/maven-metadata.xml",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		rt, err := parseRoute(in)
		if err != nil {
			return
		}
		for _, seg := range strings.Split(strings.TrimPrefix(in, "/"), "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted %q with segment %q", in, seg)
			}
		}
		if strings.ContainsAny(in, "%\\:@ ") {
			t.Fatalf("accepted %q with an unsafe character", in)
		}
		name := rt.file
		if rt.checksum != "" {
			name += "." + rt.checksum
		}
		if got := "/" + rt.filePath(name); got != in {
			t.Fatalf("route %+v rebuilds %q, parsed from %q", rt, got, in)
		}
		switch rt.kind {
		case routeSnapshotMetadata:
			if !isSnapshot(rt.version) || rt.file != metadataFile {
				t.Fatalf("snapshot metadata route %+v from %q", rt, in)
			}
		case routeFile:
			if _, ok := parseSnapshotFile(rt.file, rt.artifact, rt.version); !ok && !strings.HasPrefix(rt.file, rt.artifact+"-"+rt.version) {
				t.Fatalf("file %q of %s %s accepted", rt.file, rt.artifact, rt.version)
			}
		}
		if isSnapshot(rt.artifact) {
			t.Fatalf("artifactId %q ending in -SNAPSHOT accepted", rt.artifact)
		}
		if err := coords(rt.group, rt.artifact, "1").Validate(); err != nil {
			t.Fatalf("coordinates of %q invalid: %v", in, err)
		}
	})
}

// FuzzParseSnapshotFile checks that parseSnapshotFile never panics and
// that what it accepts rebuilds the file name it parsed.
func FuzzParseSnapshotFile(f *testing.F) {
	f.Add("lib-1.0-20261127.120000-1.jar", "lib", "1.0-SNAPSHOT")
	f.Add("lib-1.0-20261127.120000-12-sources.jar.asc", "lib", "1.0-SNAPSHOT")
	f.Add("lib-1.0-SNAPSHOT.jar", "lib", "1.0-SNAPSHOT")
	f.Fuzz(func(t *testing.T, file, a, v string) {
		s, ok := parseSnapshotFile(file, a, v)
		if !ok {
			return
		}
		rebuilt := a + "-" + s.value(v)
		if s.classifier != "" {
			rebuilt += "-" + s.classifier
		}
		rebuilt += "." + s.extension
		if rebuilt != file || s.build < 1 || strings.Contains(s.classifier, ".") {
			t.Fatalf("parseSnapshotFile(%q, %q, %q) = %+v, rebuilding %q", file, a, v, s, rebuilt)
		}
	})
}

// FuzzParseMetadata checks that parseMetadata never panics, and that what
// it accepts renders to a document that parses back to the same values
// (rendering is a fixed point after one round).
func FuzzParseMetadata(f *testing.F) {
	f.Add([]byte(centralMetadata))
	f.Add([]byte(`<metadata><plugins><plugin><name>a&amp;b</name><prefix>p</prefix><artifactId>x</artifactId></plugin></plugins></metadata>`))
	f.Add([]byte(`<metadata><groupId>a</groupId><groupId>b</groupId></metadata>`))
	f.Add([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><metadata/>`))
	f.Add([]byte(`<!DOCTYPE metadata [<!ENTITY e "x">]><metadata><version>&e;</version></metadata>`))
	f.Add([]byte(`<metadata><versioning><versions><version> 1 </version><version>]]&gt;</version></versions></versioning></metadata>`))
	f.Add([]byte(`<metadata><versioning><snapshot><timestamp>20261127.120000</timestamp><buildNumber>2</buildNumber></snapshot>` +
		`<snapshotVersions><snapshotVersion><classifier>s</classifier><extension>jar</extension><value>1-20261127.120000-2</value>` +
		`<updated>20261127120000</updated></snapshotVersion></snapshotVersions></versioning></metadata>`))
	f.Add([]byte(`<metadata><versioning><snapshot/><snapshot/></versioning></metadata>`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := parseMetadata(bytes.NewReader(in))
		if err != nil {
			return
		}
		out := m.render()
		again, err := parseMetadata(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("rendered document does not parse: %v\n%s", err, out)
		}
		if again.groupID != m.groupID || again.artifactID != m.artifactID || again.version != m.version ||
			again.latest != m.latest || again.release != m.release || again.lastUpdated != m.lastUpdated ||
			again.hasVersioning != m.hasVersioning {
			t.Fatalf("round trip changed values: %+v then %+v", m, again)
		}
		if again.hasSnapshot != m.hasSnapshot || again.snapshotTimestamp != m.snapshotTimestamp || again.snapshotBuild != m.snapshotBuild ||
			!slices.Equal(again.snapshotVersions, m.snapshotVersions) {
			t.Fatalf("round trip changed snapshot values: %+v then %+v", m, again)
		}
		if !slices.Equal(nonEmpty(again.versions), nonEmpty(m.versions)) {
			t.Fatalf("round trip changed versions: %q then %q", m.versions, again.versions)
		}
		if !bytes.Equal(again.render(), out) {
			t.Fatalf("rendering is not a fixed point:\n%s\n---\n%s", out, again.render())
		}
	})
}

// nonEmpty drops empty strings (an empty <version/> renders to nothing).
func nonEmpty(vs []string) []string {
	var out []string
	for _, v := range vs {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// FuzzParseChecksum checks that parseChecksum never panics, returns a
// digest of exactly the size asked for, and that the digest's hex in the
// plain form parses back to it.
func FuzzParseChecksum(f *testing.F) {
	f.Add([]byte("da39a3ee5e6b4b0d3255bfef95601890afd80709  lib-1.0.jar\n"), uint8(20))
	f.Add([]byte("SHA1 (lib-1.0.jar) = da39a3ee5e6b4b0d3255bfef95601890afd80709"), uint8(20))
	f.Add([]byte("SHA256(x)= "+strings.Repeat("ab", 32)), uint8(32))
	f.Add([]byte("zz"), uint8(64))
	f.Fuzz(func(t *testing.T, in []byte, size uint8) {
		n := []int{20, 32, 64, 16}[int(size)%4]
		sum, ok := parseChecksum(in, n)
		if !ok {
			return
		}
		if len(sum) != n {
			t.Fatalf("parseChecksum(%q, %d) = %d bytes", in, n, len(sum))
		}
		again, ok := parseChecksum([]byte(hex.EncodeToString(sum)), n)
		if !ok || !bytes.Equal(again, sum) {
			t.Fatalf("hex of %x does not parse back", sum)
		}
	})
}
