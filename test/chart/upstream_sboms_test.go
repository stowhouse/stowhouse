//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestUpstreamSBOMsImage: oci.index_upstream_sboms is refused with an image
// that does not know it, and reaches the configuration file with one that does.
func TestUpstreamSBOMsImage(t *testing.T) {
	set := []string{"--set-json", `config.repositories=[{"name":"hub","format":"oci","type":"proxy","upstream":{"url":"https://registry-1.docker.io"},"oci":{"index_upstream_sboms":true}}]`}
	if _, stderr, err := renderBlobChart(t, append(set, "--set", "image.tag=0.11.0")...); err == nil ||
		!strings.Contains(stderr, "config.repositories[].oci.index_upstream_sboms needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, append(set, "--set", "image.tag=0.12.0")...)
	if err != nil || !strings.Contains(out, "index_upstream_sboms: true") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
}
