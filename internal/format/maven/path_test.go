package maven

import (
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	tests := []struct {
		in   string
		want route
	}{
		{"/org/example/lib/maven-metadata.xml", route{kind: routeMetadata, group: "org.example", artifact: "lib", file: metadataFile}},
		{"/org/example/lib/maven-metadata.xml.sha1", route{kind: routeMetadata, group: "org.example", artifact: "lib", file: metadataFile, checksum: "sha1"}},
		{"/junit/junit/maven-metadata.xml.sha512", route{kind: routeMetadata, group: "junit", artifact: "junit", file: metadataFile, checksum: "sha512"}},
		{"/org/apache/maven/plugins/maven-metadata.xml", route{kind: routeMetadata, group: "org.apache.maven", artifact: "plugins", file: metadataFile}},
		{"/org/example/lib/1.0/lib-1.0.jar", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0", file: "lib-1.0.jar"}},
		{"/org/example/lib/1.0/lib-1.0.pom.md5", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0", file: "lib-1.0.pom", checksum: "md5"}},
		{"/org/example/lib/1.0/lib-1.0-sources.jar.sha256", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0", file: "lib-1.0-sources.jar", checksum: "sha256"}},
		{"/org/example/lib/1.0/lib-1.0.jar.asc", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0", file: "lib-1.0.jar.asc"}},
		{"/org/example/lib/1.0/lib-1.0.jar.asc.sha1", route{kind: routeFile, group: "org.example", artifact: "lib", version: "1.0", file: "lib-1.0.jar.asc", checksum: "sha1"}},
		{"/io/x/jakarta.annotation-api/2.1.1+b2/jakarta.annotation-api-2.1.1+b2.module", route{kind: routeFile, group: "io.x", artifact: "jakarta.annotation-api", version: "2.1.1+b2", file: "jakarta.annotation-api-2.1.1+b2.module"}},
		{"/g/a/1/a-1.tar.gz", route{kind: routeFile, group: "g", artifact: "a", version: "1", file: "a-1.tar.gz"}},
	}
	for _, tt := range tests {
		got, err := parsePath(tt.in)
		if err != nil {
			t.Errorf("parsePath(%q): %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("parsePath(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
}

func TestParsePathRefused(t *testing.T) {
	long := strings.Repeat("a", maxSegmentLen+1)
	for _, in := range []string{
		"",
		"org/example/lib/maven-metadata.xml", // no leading slash
		"/lib/maven-metadata.xml",            // no groupId
		"/maven-metadata.xml",
		"/org/lib/1.0",                              // too short for a file
		"/org/lib/lib-1.0.jar",                      // file with no version directory
		"/org/example/lib/1.0/other-1.0.jar",        // not this artifact's file
		"/org/example/lib/1.0/lib-1.1.jar",          // not this version's file
		"/org/example/lib/1.0/lib-1.0",              // nothing after the version
		"/org/example/lib/1.0/lib-1.0.",             // only a dot
		"/org/example/lib/1.0/lib-1.0x.jar",         // no '.' or '-' after the version
		"/org/example/lib/1.0/lib-1.0.jar.sha1.md5", // checksum of a checksum
		"/org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
		"/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml",
		"/org/example/lib/1.0/maven-metadata.xml.sha1.sha1",
		"/org/ex%41mple/lib/maven-metadata.xml",
		"/org//lib/maven-metadata.xml",
		"/org/./lib/maven-metadata.xml",
		"/org/../lib/maven-metadata.xml",
		"/org/example/../maven-metadata.xml",
		"/org/example/lib/../lib-...jar",
		"/org/example/lib/.1/lib-.1.jar",        // version starting with '.'
		"/org/example/.lib/1/.lib-1.jar",        // artifactId starting with '.'
		"/org/ex.ample/lib/maven-metadata.xml",  // '.' inside a group segment
		"/org/ex ample/lib/maven-metadata.xml",  // space
		"/org/example/lib:x/maven-metadata.xml", // ':' in an artifactId
		"/org/example/lib/1@2/lib-1@2.jar",      // '@' in a version
		"/org/" + long + "/lib/maven-metadata.xml",
		"/org/example/" + long + "/maven-metadata.xml",
		"/org/example/lib/" + long + "/lib-" + long + ".jar",
	} {
		if rt, err := parsePath(in); err == nil {
			t.Errorf("parsePath(%q) = %+v, want an error", in, rt)
		}
	}
}

func TestRoutePaths(t *testing.T) {
	rt, err := parsePath("/org/example/lib/1.0/lib-1.0.jar")
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.filePath(rt.file); got != "org/example/lib/1.0/lib-1.0.jar" {
		t.Errorf("filePath = %q", got)
	}
	rt, err = parsePath("/org/example/lib/maven-metadata.xml")
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.filePath(rt.file); got != "org/example/lib/maven-metadata.xml" {
		t.Errorf("metadata filePath = %q", got)
	}
}
