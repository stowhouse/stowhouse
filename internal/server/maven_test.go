package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestMavenRepository checks the maven format's wiring: the repository
// serves an artifact's metadata and verified files from its upstream
// behind token authentication (Maven sends HTTP Basic).
func TestMavenRepository(t *testing.T) {
	up := fakeupstream.NewMaven(t)
	up.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "1.0",
		Published: time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)})
	token, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth:
  tokens:
    - {name: ci, sha256: %s, repositories: [central]}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: central
    format: maven
    type: proxy
    upstream: {url: %q}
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
	metadataPath := "/repository/central/org/example/lib/maven-metadata.xml"
	if code, _ := r.get(t, metadataPath); code != 401 {
		t.Errorf("metadata without a token = %d, want 401", code)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("token:"+token))
	for _, tc := range []struct {
		path     string
		contains string
	}{
		{metadataPath, "<version>1.0</version>"},
		{"/repository/central/org/example/lib/1.0/lib-1.0.pom", "<artifactId>lib</artifactId>"},
		{"/repository/central/org/example/lib/1.0/lib-1.0.jar", "PK"},
	} {
		if code, body := r.get(t, tc.path, "Authorization", basic); code != 200 || !strings.Contains(body, tc.contains) {
			t.Errorf("GET %s = %d, want 200 containing %q\n%.400s", tc.path, code, tc.contains, body)
		}
	}
	_, body := r.get(t, "/metrics")
	if want := `stowhouse_upstream_requests_total{repo="central",kind="artifact",code_class="2xx"} 2`; !strings.Contains(body, want) {
		t.Errorf("/metrics lacks %s", want)
	}
}
