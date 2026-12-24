package pypi

import "testing"

// TestHostedFilePath: a hosted release's file lies where the handler
// serves a distribution file of that project at that release; a file at
// another project's path would be served, authorized and judged as that
// project.
func TestHostedFilePath(t *testing.T) {
	for _, tc := range []struct {
		project, release, path string
		want                   bool
	}{
		{"lib", "1", "lib/1.0.0/lib-1.0.0.tar.gz", true},
		{"lib", "1", "lib/1.0.0/lib-1.0.0-py3-none-any.whl", true},
		{"lib", "1.post1", "lib/1.0-post1/lib-1.0-post1.tar.gz", true},
		// A release stored under a spelling that is not canonical still
		// names the same release.
		{"lib", "1.0-post1", "lib/1.0-post1/lib-1.0-post1.tar.gz", true},
		{"acme-lib", "2", "acme-lib/2.0/acme_lib-2.0-py3-none-any.whl", true},
		// Another project's path, or another project's file.
		{"free", "1", "acme/1.0.0/acme-1.0.0.tar.gz", false},
		{"free", "1", "free/1.0.0/acme-1.0.0.tar.gz", false},
		{"acme", "1", "free/1.0.0/acme-1.0.0.tar.gz", false},
		// Another release, in the directory or in the file name.
		{"lib", "1", "lib/2.0.0/lib-2.0.0.tar.gz", false},
		{"lib", "1", "lib/1.0.0/lib-2.0.0.tar.gz", false},
		// Not the layout.
		{"lib", "1", "lib/lib-1.0.0.tar.gz", false},
		{"lib", "1", "lib/1.0.0/sub/lib-1.0.0.tar.gz", false},
		{"lib", "1", "lib/1.0.0/lib-1.0.0.exe", false},
		{"Lib", "1", "Lib/1.0.0/Lib-1.0.0.tar.gz", false},
		{"a/b", "1", "a/b/1.0.0/b-1.0.0.tar.gz", false},
	} {
		if got := HostedFilePath(tc.project, tc.release, tc.path); got != tc.want {
			t.Errorf("HostedFilePath(%q, %q, %q) = %v, want %v", tc.project, tc.release, tc.path, got, tc.want)
		}
	}
}
