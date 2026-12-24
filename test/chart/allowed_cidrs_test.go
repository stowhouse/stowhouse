//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestAllowedCIDRsImage: the address ranges of a token and of a federation rule
// are refused with an image that does not know them, and reach the
// configuration file with one that does.
func TestAllowedCIDRsImage(t *testing.T) {
	for kind, set := range map[string]string{
		"tokens": `config.auth.tokens=[{"name":"ci","sha256":"` + strings.Repeat("a", 64) + `","repositories":["*"],"allowed_cidrs":["10.0.0.0/8"]}]`,
		"federation": `config.auth.federation=[{"name":"ci","issuer":"https://idp.example.com","audience":"stowhouse",` +
			`"claims":{"sub":["job"]},"repositories":["*"],"allowed_cidrs":["10.0.0.0/8"]}]`,
	} {
		if _, stderr, err := renderBlobChart(t, "--set-json", set, "--set", "image.tag=0.11.0"); err == nil ||
			!strings.Contains(stderr, "config.auth."+kind+"[].allowed_cidrs needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s, older image: %v\n%s", kind, err, stderr)
		}
		out, stderr, err := renderBlobChart(t, "--set-json", set, "--set", "image.tag=0.12.0")
		if err != nil || !strings.Contains(out, "allowed_cidrs:") || !strings.Contains(out, "- 10.0.0.0/8") {
			t.Errorf("%s, newer image: %v\n%s", kind, err, stderr)
		}
		without := strings.Replace(set, `,"allowed_cidrs":["10.0.0.0/8"]`, "", 1)
		if _, stderr, err := renderBlobChart(t, "--set-json", without, "--set", "image.tag=0.11.0"); err != nil {
			t.Errorf("%s without ranges, older image: %v\n%s", kind, err, stderr)
		}
	}
}
