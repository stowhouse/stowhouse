//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestProfilesImage: config.profiles is refused with an image that does not
// know it, and reaches the configuration file with one that does.
func TestProfilesImage(t *testing.T) {
	set := []string{"--set-json", `config.profiles=[{"name":"agents","repositories":{"npm":"npm-all"}}]`}
	if _, stderr, err := renderBlobChart(t, append(set, "--set", "image.tag=0.11.0")...); err == nil ||
		!strings.Contains(stderr, "config.profiles needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, append(set, "--set", "image.tag=0.12.0")...)
	if err != nil || !strings.Contains(out, "npm: npm-all") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
}
