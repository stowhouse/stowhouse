//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestAgentRunsImage: auth.agent_runs is refused with an image that does not
// know it, and reaches the configuration file with one that does.
func TestAgentRunsImage(t *testing.T) {
	const set = "config.auth.agent_runs.enabled=true"
	if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.11.0"); err == nil ||
		!strings.Contains(stderr, "config.auth.agent_runs needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "agent_runs:") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
}
