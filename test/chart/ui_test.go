//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestUITitleBannerImage: ui.title, ui.banner and the newer keys of
// ui.local_users are refused with an image that does not know the keys, and
// reach the configuration file with one that does.
func TestUITitleBannerImage(t *testing.T) {
	for key, set := range map[string]string{"ui.title": "config.ui.title=Acme", "ui.banner": "config.ui.banner.text=Hello", //nolint:gosec // Configuration keys, not credentials.
		"ui.local_users.mfa": "config.ui.local_users.mfa.required_for=none", "ui.local_users.password_max_age": "config.ui.local_users.password_max_age=90d"} {
		if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.11.0"); err == nil || !strings.Contains(stderr, "config."+key+" needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s, older image: %v\n%s", key, err, stderr)
		}
	}
	out, stderr, err := renderBlobChart(t, "--set", "config.ui.title=Acme,config.ui.banner.text=Hello,config.ui.local_users.password_max_age=90d", "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "title: Acme") || !strings.Contains(out, "text: Hello") || !strings.Contains(out, "password_max_age: 90d") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
}
