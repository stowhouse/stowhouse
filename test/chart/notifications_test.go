//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestEventsImage: config.notifications, config.webhooks.runtime, a
// webhook's body_template and config.audit.chain are refused with an image
// that does not know them, and reach the configuration file with one that
// does. A configuration without them is accepted with either.
func TestEventsImage(t *testing.T) {
	const hook = "config.webhooks.endpoints[0].name=ci,config.webhooks.endpoints[0].url=https://ci.example.com/h,config.webhooks.endpoints[0].events[0]=package.published,config.webhooks.endpoints[0].secret_env=S"
	for _, c := range []struct{ set, key, want string }{
		{"config.notifications.smtp.host=smtp.example.com,config.notifications.smtp.from=stowhouse@example.com", "config.notifications", "host: smtp.example.com"},
		{"config.webhooks.runtime.enabled=true,config.webhooks.runtime.key_envs[0]=STOWHOUSE_WEBHOOK_KEY", "config.webhooks.runtime", "STOWHOUSE_WEBHOOK_KEY"},
		{hook + ",config.webhooks.endpoints[0].body_template={}", "config.webhooks.endpoints[].body_template", "body_template:"},
		{"config.audit.chain.enabled=true,config.audit.chain.signing_key_envs[0]=STOWHOUSE_AUDIT_CHAIN_KEY", "config.audit.chain", "STOWHOUSE_AUDIT_CHAIN_KEY"},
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
	if _, stderr, err := renderBlobChart(t, "--set", hook, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("without the keys: %v\n%s", err, stderr)
	}
}
