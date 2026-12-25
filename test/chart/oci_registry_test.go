//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestOCIRegistryImage: config.oci is refused with an image that does not
// know it, and reaches the configuration file with one that does. A
// configuration without it is accepted with either.
func TestOCIRegistryImage(t *testing.T) {
	for _, c := range []struct{ set, want string }{
		{"config.oci.token_auth.key_file=/etc/stowhouse/registry/key,config.oci.token_auth.challenge=both", "challenge: both"},
		{"config.oci.hosts[0].host=images.example.com,config.oci.hosts[0].repository=images", "host: images.example.com"},
	} {
		if _, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.11.0"); err == nil ||
			!strings.Contains(stderr, "config.oci needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s with the older image: %v\n%s", c.set, err, stderr)
		}
		out, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.12.0")
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s with the newer image: %v\n%s", c.set, err, stderr)
		}
	}
	if _, stderr, err := renderBlobChart(t, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("without the key: %v\n%s", err, stderr)
	}
}
