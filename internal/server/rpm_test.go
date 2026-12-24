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

// TestRPMRepository checks the rpm format's wiring: the repository loads
// its keyring file and serves a verified repomd.xml and an .rpm from its
// upstream repository.
func TestRPMRepository(t *testing.T) {
	up := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	up.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "noarch"})
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "repo.gpg")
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
  - name: fedora
    format: rpm
    type: proxy
    upstream: {url: %q}
    rpm: {keyring_files: [%q]}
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
		{"/repository/fedora/repodata/repomd.xml", "-primary.xml.gz"},
		{"/repository/fedora/" + fakeupstream.RPMPath("hello", "2.12", "1.fc40", "noarch"), "fake rpm hello"},
	} {
		if code, body := r.get(t, tc.path); code != 200 || !strings.Contains(body, tc.contains) {
			t.Errorf("GET %s = %d, want 200 containing %q\n%.200q", tc.path, code, tc.contains, body)
		}
	}
}
