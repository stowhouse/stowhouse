package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRuntimeRetentionVersions sets a retention block's versions through the
// API: it is validated as a file's is, and comes back when read and exported.
func TestRuntimeRetentionVersions(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	repo := func(versions ...string) map[string]any {
		return map[string]any{"name": "nightlies", "format": "npm", "type": "hosted",
			"retention": map[string]any{"keep_last": 3, "versions": versions}}
	}
	expect(t, "bad pattern", e.do(t, http.MethodPost, "/api/v1/repositories", h, repo("ok", "[")), http.StatusBadRequest, "retention.versions[1]")
	expect(t, "create", e.do(t, http.MethodPost, "/api/v1/repositories", h, repo("*-nightly*", "*-dev")), http.StatusCreated, "")
	r := e.do(t, http.MethodGet, "/api/v1/repositories/nightlies", h, nil)
	expect(t, "read", r, http.StatusOK, "")
	if b := body(r); !strings.Contains(b, `"versions":["*-nightly*","*-dev"]`) {
		t.Errorf("read back %s", b)
	}
	r = e.do(t, http.MethodGet, "/api/v1/export/repositories", h, nil)
	expect(t, "export", r, http.StatusOK, "")
	cfg, err := config.Parse(strings.NewReader(strings.Replace(baseConfig(t, e.url, e.idp.URL, true),
		"runtime_repositories: {enabled: true, poll_interval: 1h}\n", "", 1) + body(r)))
	if err != nil {
		t.Fatalf("exported YAML does not load: %v\n%s", err, body(r))
	}
	if got, _ := cfg.Repository("nightlies"); got.Retention == nil || len(got.Retention.Versions) != 2 {
		t.Errorf("exported = %+v", got.Retention)
	}
}
