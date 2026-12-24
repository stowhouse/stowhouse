package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestAptRepository checks the apt format's wiring: the repository loads
// its keyring file and serves a verified InRelease, an index and a .deb
// from its upstream archive.
func TestAptRepository(t *testing.T) {
	up := fakeupstream.NewApt(t, fakeupstream.AptOptions{})
	up.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: debian
    format: apt
    type: proxy
    upstream: {url: %q}
    apt: {keyring_files: [%q], distributions: [bookworm]}
`, filepath.Join(t.TempDir(), "blobs"), up.URL, keyring)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, Options{
		Config:   cfg,
		Version:  "test-build",
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
	})
	r.waitReady(t)
	for _, tc := range []struct {
		path     string
		contains string
	}{
		{"/repository/debian/dists/bookworm/InRelease", "-----BEGIN PGP SIGNED MESSAGE-----"},
		{"/repository/debian/dists/bookworm/main/binary-amd64/Packages.gz", "\x1f\x8b"},
		{"/repository/debian/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"), "!<arch>"},
	} {
		if code, body := r.get(t, tc.path); code != 200 || !strings.Contains(body, tc.contains) {
			t.Errorf("GET %s = %d, want 200 containing %q\n%.200q", tc.path, code, tc.contains, body)
		}
	}
}
