package server

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestCargoRepository checks the cargo format's wiring: the repository
// serves the sparse index from its upstream behind token authentication,
// tells cargo so in config.json, and serves verified crates.
func TestCargoRepository(t *testing.T) {
	up := fakeupstream.NewCargo(t)
	token, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth:
  tokens:
    - {name: ci, sha256: %s, repositories: [cargo]}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: cargo
    format: cargo
    type: proxy
    # The fake serves crates from its own origin.
    upstream: {url: %q, artifact_hosts: []}
`, auth.Hash(token), filepath.Join(t.TempDir(), "blobs"), up.URL)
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
	if code, _ := r.get(t, "/repository/cargo/config.json"); code != 401 {
		t.Errorf("config.json without a token = %d, want 401", code)
	}
	for _, tc := range []struct {
		path     string
		want     int
		contains string
	}{
		{"/repository/cargo/config.json", 200, `"auth-required":true`},
		{"/repository/cargo/cf/g-/cfg-if", 200, `"vers":"1.0.0"`},
		{"/repository/cargo/api/v1/crates/cfg-if/1.0.0/download", 200, ""},
	} {
		// cargo sends its token as is, without a scheme.
		if code, body := r.get(t, tc.path, "Authorization", token); code != tc.want || !strings.Contains(body, tc.contains) {
			t.Errorf("GET %s = %d, want %d containing %q\n%.400s", tc.path, code, tc.want, tc.contains, body)
		}
	}
	_, body := r.get(t, "/metrics")
	if want := `stowhouse_upstream_requests_total{repo="cargo",kind="artifact",code_class="2xx"} 1`; !strings.Contains(body, want) {
		t.Errorf("/metrics lacks %s", want)
	}
}
