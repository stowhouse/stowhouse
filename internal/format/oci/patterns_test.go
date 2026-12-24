package oci

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

// TestUpstreamPatternsDockerHub: a pattern decides the same for both
// spellings of an official image of Docker Hub, and on another registry,
// where they are two images, for the one it names.
func TestUpstreamPatternsDockerHub(t *testing.T) {
	for _, tc := range []struct {
		hub           bool
		pattern, name string
		want          bool
	}{
		{true, "alpine", "alpine", true}, {true, "alpine", "library/alpine", true},
		{true, "library/*", "alpine", true}, {true, "library/*", "library/alpine", true},
		{true, "library/*", "acme/alpine", false}, {true, "alpine", "acme/alpine", false},
		{false, "alpine", "library/alpine", false}, {false, "library/*", "alpine", false},
	} {
		h := &ProxyHandler{library: tc.hub, patterns: format.NewUpstreamFilter(config.Repository{
			Format: config.FormatOCI, Upstream: config.Upstream{Exclude: []string{tc.pattern}}})}
		if _, refused := h.patterns.Refusal(imageNames(h.library, tc.name)...); refused != tc.want {
			t.Errorf("hub %v, exclude %q: %s refused = %v, want %v", tc.hub, tc.pattern, tc.name, refused, tc.want)
		}
	}
}
