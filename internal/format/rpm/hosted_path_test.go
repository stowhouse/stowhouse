package rpm

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestHostedFilePath: a hosted package's file lies at its Packages path
// and is named for exactly that package; an uploaded document's is at the
// path that is its name. A file named for another package would be
// authorized and listed as that package.
func TestHostedFilePath(t *testing.T) {
	for _, tc := range []struct {
		name, version, path string
		want                bool
	}{
		{"hello", "1.0-1.noarch", "Packages/h/hello-1.0-1.noarch.rpm", true},
		{"hello", "2:1.0-1.x86_64", "Packages/h/hello-1.0-1.x86_64.rpm", true},
		{"Hello-World", "1.0-1.el9.x86_64", "Packages/h/Hello-World-1.0-1.el9.x86_64.rpm", true},
		{config.RPMUpdateinfoFile, config.RPMMetadataVersion, config.RPMUpdateinfoFile, true},
		{config.RPMCompsFile, config.RPMMetadataVersion, config.RPMCompsFile, true},
		// Another package's file.
		{"free", "1.0-1.noarch", "Packages/h/hello-1.0-1.noarch.rpm", false},
		{"hello", "1.0-1.noarch", "Packages/h/hello-world-1.0-1.noarch.rpm", false},
		// Another version, release or architecture.
		{"hello", "1.0-1.noarch", "Packages/h/hello-2.0-1.noarch.rpm", false},
		{"hello", "1.0-1.noarch", "Packages/h/hello-1.0-2.noarch.rpm", false},
		{"hello", "1.0-1.noarch", "Packages/h/hello-1.0-1.x86_64.rpm", false},
		// Not the layout.
		{"hello", "1.0-1.noarch", "Packages/x/hello-1.0-1.noarch.rpm", false},
		{"hello", "1.0-1.noarch", "Packages/h/sub/hello-1.0-1.noarch.rpm", false},
		{"hello", "1.0-1.noarch", "hello-1.0-1.noarch.rpm", false},
		{"hello", "1.0-1.src", "Packages/h/hello-1.0-1.src.rpm", true},
		{"hello", "1.0-1.nosrc", "Packages/h/hello-1.0-1.nosrc.rpm", true},
		{"hello", "1.0-1.src", "Packages/h/hello-1.0-1.nosrc.rpm", false},
		{config.RPMModulesFile, config.RPMMetadataVersion, config.RPMModulesFile, true},
		{config.RPMModulesFile, config.RPMMetadataVersion, config.RPMCompsFile, false},
		// A document carries its own file and nothing else; a package is
		// not stored at a document's path.
		{config.RPMUpdateinfoFile, config.RPMMetadataVersion, "Packages/e/evil-1.0-1.noarch.rpm", false},
		{config.RPMUpdateinfoFile, config.RPMMetadataVersion, config.RPMCompsFile, false},
		{"hello", "1.0-1.noarch", config.RPMUpdateinfoFile, false},
	} {
		if got := HostedFilePath(tc.name, tc.version, tc.path); got != tc.want {
			t.Errorf("HostedFilePath(%q, %q, %q) = %v, want %v", tc.name, tc.version, tc.path, got, tc.want)
		}
	}
}
