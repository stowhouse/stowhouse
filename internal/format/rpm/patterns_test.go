package rpm

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

// TestUpstreamPatternsFilteredPrimary: with rpm.filter_metadata the
// primary lists no package upstream.exclude keeps out.
func TestUpstreamPatternsFilteredPrimary(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.handler.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatRPM,
		Upstream: config.Upstream{Exclude: []string{"hello*"}}})
	primary, _ := e.servedPrimary(t)
	if strings.Contains(primary, "<name>hello") || !strings.Contains(primary, "<name>openssl</name>") || !strings.Contains(primary, `packages="2"`) {
		t.Errorf("filtered primary:\n%s", primary)
	}
}

func TestFileNamePackage(t *testing.T) {
	for p, want := range map[string]string{
		"Packages/h/hello-doc-2.12-1.fc40.noarch.rpm":         "hello-doc",
		"drpms/hello-doc-2.11-3.fc40_2.12-1.fc40.noarch.drpm": "hello-doc",
		"hello.rpm":            "",
		"drpms/a-b.drpm":       "",
		"repodata/primary.xml": "",
	} {
		if got := fileNamePackage(p); got != want {
			t.Errorf("fileNamePackage(%q) = %q, want %q", p, got, want)
		}
	}
}
