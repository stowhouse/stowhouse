//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestQueryImage: config.query is refused with an image that does not know
// it, and reaches the configuration file with one that does. A
// configuration without it is accepted with either.
func TestQueryImage(t *testing.T) {
	const set = "config.query.enabled=true,config.query.max_concurrent=8"
	if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.11.0"); err == nil ||
		!strings.Contains(stderr, "config.query needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("config.query with the older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "max_concurrent: 8") {
		t.Errorf("config.query with the newer image: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("without the key: %v\n%s", err, stderr)
	}
}
