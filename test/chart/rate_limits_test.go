//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestRateLimitsImage: server.rate_limits is refused with an image that does
// not know it, and reaches the configuration file with one that does.
func TestRateLimitsImage(t *testing.T) {
	const set = "config.server.rate_limits.anonymous.requests_per_second=5,config.server.rate_limits.anonymous.burst=500"
	if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.11.0"); err == nil ||
		!strings.Contains(stderr, "config.server.rate_limits needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "rate_limits:") || !strings.Contains(out, "requests_per_second: 5") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
}
