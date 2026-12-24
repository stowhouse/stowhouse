package maven

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

// TestUpstreamPatternsPluginGroup: a plugin group's document does not
// offer the plugins upstream.exclude keeps out.
func TestUpstreamPatternsPluginGroup(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.handler.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatMaven,
		Upstream: config.Upstream{Exclude: []string{"com.acme:secret-*"}}})
	e.up.SetMetadata("com", "acme", []byte(`<metadata><plugins>`+
		`<plugin><name>S</name><prefix>secret</prefix><artifactId>secret-maven-plugin</artifactId></plugin>`+
		`<plugin><name>P</name><prefix>public</prefix><artifactId>public-maven-plugin</artifactId></plugin></plugins></metadata>`))
	resp, body := e.get(t, "/com/acme/maven-metadata.xml")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "secret") || !strings.Contains(string(body), "public-maven-plugin") {
		t.Errorf("plugin group = %d\n%s", resp.StatusCode, body)
	}
}
