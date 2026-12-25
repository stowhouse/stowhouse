package sandboxsetup

import (
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/profile"
)

// TestOwnerOnly: the mode decides everywhere but on Windows, where it
// says nothing about who can read the file.
func TestOwnerOnly(t *testing.T) {
	for _, tc := range []struct {
		mode fs.FileMode
		goos string
		want bool
	}{
		{0o600, "linux", true}, {0o400, "darwin", true}, {0o644, "linux", false}, {0o660, "linux", false}, {0o604, "darwin", false},
		{0o666, "windows", true}, {0o444, "windows", true},
	} {
		if got := ownerOnly(tc.mode, tc.goos); got != tc.want {
			t.Errorf("ownerOnly(%v, %s) = %v, want %v", tc.mode, tc.goos, got, tc.want)
		}
	}
}

// TestPlatformWarnings: on Windows every file a client reads from another
// place is named, with that place; elsewhere nothing is. The files warned
// about are files this program can write.
func TestPlatformWarnings(t *testing.T) {
	for name := range windowsElsewhere {
		if name != EnvFile && !slices.Contains(clientconfig.Paths, name) {
			t.Errorf("windowsElsewhere names %q, which is not a file of clientconfig.Paths", name)
		}
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	p, err := New(root, Options{Token: "stw_abc", Config: profile.ClientConfig{URL: "https://x", Files: []clientconfig.File{
		{Path: ".npmrc", Text: "a"}, {Path: ".config/pip/pip.conf", Text: "b"}, {Path: ".netrc", Text: "c"}, {Path: ".cargo/config.toml", Text: "d"}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "darwin"} {
		if w := p.PlatformWarnings(goos); len(w) != 0 {
			t.Errorf("%s: %v", goos, w)
		}
	}
	got := strings.Join(p.PlatformWarnings("windows"), "\n")
	for _, want := range []string{`~/.config/pip/pip.conf`, `%APPDATA%\pip\pip.ini`, `~/.netrc`, `_netrc`, "~/" + EnvFile, "POSIX shell"} {
		if !strings.Contains(got, want) {
			t.Errorf("the Windows warnings lack %q:\n%s", want, got)
		}
	}
	for _, not := range []string{"~/.npmrc", "~/.cargo/config.toml"} {
		if strings.Contains(got, not) {
			t.Errorf("the Windows warnings name %s, which its client reads from the home directory there too:\n%s", not, got)
		}
	}
}
