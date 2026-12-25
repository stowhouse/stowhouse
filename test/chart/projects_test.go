//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestProjectsImage: config.projects is refused with an image that does
// not know it, and reaches the configuration file with one that does.
func TestProjectsImage(t *testing.T) {
	const set = "config.projects.enabled=true,config.projects.repositories.types[0]=hosted"
	if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.11.0"); err == nil ||
		!strings.Contains(stderr, "config.projects needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("config.projects with the older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "projects:") {
		t.Errorf("config.projects with the newer image: %v\n%s", err, stderr)
	}
}
