package apt

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestUpstreamPatternsIndexName: a file whose name says another package
// than the verified index does is refused by the index's name, and one a
// conventional name excludes is refused before any index is asked for.
func TestUpstreamPatternsIndexName(t *testing.T) {
	e := newEnv(t, envOptions{archs: []string{"amd64", "source"}, populate: func(t *testing.T, a *fakeupstream.Apt) {
		defaultPackages(t, a)
		a.AddSource("bookworm", "main", "acme-src", "1.0", map[string][]byte{"other_1.0.orig.tar.gz": []byte("content")})
	}})
	e.handler.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatApt,
		Upstream: config.Upstream{Exclude: []string{"acme-*"}}})
	if resp, body := e.get(t, "/pool/main/a/acme-tool/acme-tool_1.0_amd64.deb"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("excluded by file name = %d %s", resp.StatusCode, body)
	}
	if got := e.up.Requests(); len(got) != 0 {
		t.Errorf("the refusal by file name asked upstream for %v", got)
	}
	p := "/" + fakeupstream.SourceDir("main", "acme-src") + "/other_1.0.orig.tar.gz"
	resp, body := e.get(t, p)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "acme-src") {
		t.Errorf("GET %s = %d %s, want 403 naming acme-src", p, resp.StatusCode, body)
	}
	if got := e.upstreamRequests("other_1.0"); len(got) != 0 {
		t.Errorf("the refused file was fetched: %v", got)
	}
}
