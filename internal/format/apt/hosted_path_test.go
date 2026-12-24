package apt

import "testing"

// TestHostedFilePath: a hosted package's file lies at its pool path; a
// file named for another package would be served and authorized as that
// package.
func TestHostedFilePath(t *testing.T) {
	for _, tc := range []struct {
		pkg, version, path string
		want               bool
	}{
		{"hello", "1.0-1", "pool/main/h/hello/hello_1.0-1_amd64.deb", true},
		{"hello", "2:1.0-1", "pool/main/h/hello/hello_1.0-1_all.deb", true},
		{"libfoo", "1.0", "pool/contrib/libf/libfoo/libfoo_1.0_arm64.deb", true},
		// A distribution other than the first of a repository with several.
		{"hello", "1.0-1", "pool/trixie/main/h/hello/hello_1.0-1_amd64.deb", true},
		{"libfoo", "1.0", "pool/trixie/contrib/libf/libfoo/libfoo_1.0_arm64.deb", true},
		{"hello", "1.0-1", "pool/trixie/main/f/hello/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "pool/trixie//h/hello/hello_1.0-1_amd64.deb", false},
		// Another package's file, or another package's directory.
		{"free", "1.0-1", "pool/main/h/hello/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "pool/main/f/free/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "pool/main/h/hello/free_1.0-1_amd64.deb", false},
		// Another version.
		{"hello", "1.0-1", "pool/main/h/hello/hello_2.0-1_amd64.deb", false},
		// Not the layout.
		{"hello", "1.0-1", "pool/main/hello/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "pool/main/h/hello/sub/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "pool//h/hello/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "dists/main/h/hello/hello_1.0-1_amd64.deb", false},
		{"hello", "1.0-1", "pool/main/h/hello/hello_1.0-1_amd64.udeb", false},
		{"libfoo", "1.0", "pool/main/l/libfoo/libfoo_1.0_arm64.deb", false},
		{"", "1.0", "pool/main//_1.0_amd64.deb", false},
	} {
		if got := HostedFilePath(tc.pkg, tc.version, tc.path); got != tc.want {
			t.Errorf("HostedFilePath(%q, %q, %q) = %v, want %v", tc.pkg, tc.version, tc.path, got, tc.want)
		}
	}
}
