//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestReleasesImage: the signing keys of releases and their webhook event are
// refused with an image that does not know them, and other events are not.
func TestReleasesImage(t *testing.T) {
	const old, hook = "image.tag=0.11.0", "config.webhooks.endpoints[0].name=ci,config.webhooks.endpoints[0].events[0]="
	for set, key := range map[string]string{
		"config.releases.signing_key_envs[0]=RELEASE_KEY": "releases.signing_key_envs",
		hook + "release.promoted":                         "release.promoted",
	} {
		if _, stderr, err := renderBlobChart(t, "--set", set, "--set", old); err == nil || !strings.Contains(stderr, key) || !strings.Contains(stderr, "needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s, older image: %v\n%s", key, err, stderr)
		}
		if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0"); err != nil {
			t.Errorf("%s, newer image: %v\n%s", key, err, stderr)
		}
	}
	if _, stderr, err := renderBlobChart(t, "--set", hook+"package.promoted", "--set", old); err != nil {
		t.Errorf("another event, older image: %v\n%s", err, stderr)
	}
}
