package server

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestGoRepository checks the go format's wiring: the repository serves
// the GOPROXY protocol from its upstream, verifies against the checksum
// database configured in its go block (a second upstream client, with its
// own breaker series) and proxies that database.
func TestGoRepository(t *testing.T) {
	up := fakeupstream.NewGo(t)
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: go
    format: go
    type: proxy
    upstream: {url: %q}
    go:
      sumdb: {name: %s, url: %q, public_key: %q}
`, filepath.Join(t.TempDir(), "blobs"), up.URL, up.SumDBName, up.SumDBURL, up.SumDBKey)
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
		want     int
		contains string
	}{
		{"/repository/go/github.com/!burnt!sushi/toml/@v/list", 200, "v0.3.1\n"},
		{"/repository/go/github.com/!burnt!sushi/toml/@v/v0.3.1.zip", 200, ""},
		{"/repository/go/sumdb/" + up.SumDBName + "/supported", 200, ""},
		{"/repository/go/sumdb/" + up.SumDBName + "/lookup/github.com/!burnt!sushi/toml@v0.3.1", 200, "h1:"},
	} {
		if code, body := r.get(t, tc.path); code != tc.want || !strings.Contains(body, tc.contains) {
			t.Errorf("GET %s = %d, want %d containing %q\n%.400s", tc.path, code, tc.want, tc.contains, body)
		}
	}
	_, body := r.get(t, "/metrics")
	for _, want := range []string{
		`stowhouse_upstream_requests_total{repo="go",kind="artifact",code_class="2xx"} 1`,
		`stowhouse_upstream_requests_total{repo="go/sumdb",kind="metadata",code_class="2xx"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
}
