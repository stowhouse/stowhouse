//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestRetentionVersionsImage: retention.versions of a repository is refused
// with an image that does not know it, and reaches the configuration file with
// one that does. A block without it is accepted with either.
func TestRetentionVersionsImage(t *testing.T) {
	const repo = "config.repositories[0].name=n,config.repositories[0].format=npm,config.repositories[0].type=hosted,config.repositories[0].retention.keep_last=3"
	const set = repo + ",config.repositories[0].retention.versions={*-nightly*}"
	if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.11.0"); err == nil ||
		!strings.Contains(stderr, "config.repositories[].retention.versions needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "*-nightly*") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", repo, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("without the key: %v\n%s", err, stderr)
	}
}
