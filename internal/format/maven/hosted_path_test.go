package maven

import "testing"

// TestHostedFilePath: a hosted version's file lies in the directory of
// its coordinates and is named as the handler serves a file of that
// version; anything else would be served as another artifact, or not at
// all.
func TestHostedFilePath(t *testing.T) {
	for _, tc := range []struct {
		name, version, path string
		want                bool
	}{
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0.jar", true},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0.pom", true},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0-sources.jar", true},
		{"com.acme:lib", "1.0-SNAPSHOT", "com/acme/lib/1.0-SNAPSHOT/lib-1.0-20261127.100000-1.jar", true},
		{"com.acme:lib", "1.0-SNAPSHOT", "com/acme/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar", true},
		// Another artifact's directory.
		{"free:lib", "1.0", "com/acme/lib/1.0/lib-1.0.jar", false},
		{"com.acme:other", "1.0", "com/acme/lib/1.0/lib-1.0.jar", false},
		{"com.acme:lib", "2.0", "com/acme/lib/1.0/lib-1.0.jar", false},
		// Its own directory, another artifact's or version's file name.
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/other-1.0.jar", false},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-2.0.jar", false},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0", false},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0x.jar", false},
		// Never stored: checksums and metadata are computed.
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0.jar.sha1", false},
		{"com.acme:lib", "1.0", "com/acme/lib/maven-metadata.xml", false},
		{"com.acme:lib", "1.0-SNAPSHOT", "com/acme/lib/1.0-SNAPSHOT/maven-metadata.xml", false},
		// Coordinates that spell another directory.
		{"com/acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0.jar", false},
		{"com..acme:lib", "1.0", "com//acme/lib/1.0/lib-1.0.jar", false},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/sub/lib-1.0.jar", false},
		{"com.acme:lib", "1.0", "/com/acme/lib/1.0/lib-1.0.jar", false},
		{"com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0%2e.jar", false},
		{":lib", "1.0", "lib/1.0/lib-1.0.jar", false},
	} {
		if got := HostedFilePath(tc.name, tc.version, tc.path); got != tc.want {
			t.Errorf("HostedFilePath(%q, %q, %q) = %v, want %v", tc.name, tc.version, tc.path, got, tc.want)
		}
	}
}
