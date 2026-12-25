//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestTrashImage: config.trash and a repository's trash block are refused
// with an image that does not know them, and reach the configuration file
// with one that does. A configuration without them is accepted with either.
func TestTrashImage(t *testing.T) {
	const repo = "config.repositories[0].name=n,config.repositories[0].format=npm,config.repositories[0].type=hosted"
	for _, c := range []struct{ set, key, want string }{
		{"config.trash.enabled=true,config.trash.retention=30d", "config.trash", "retention: 30d"},
		{repo + ",config.repositories[0].trash.retention=45d", "config.repositories[].trash", "retention: 45d"},
	} {
		if _, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.11.0"); err == nil ||
			!strings.Contains(stderr, c.key+" needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s with the older image: %v\n%s", c.key, err, stderr)
		}
		out, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.12.0")
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s with the newer image: %v\n%s", c.key, err, stderr)
		}
	}
	if _, stderr, err := renderBlobChart(t, "--set", repo, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("without the keys: %v\n%s", err, stderr)
	}
}
