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
		if _, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.12.1"); err == nil ||
			!strings.Contains(stderr, c.key+" needs a Stowhouse image newer than 0.12.1") {
			t.Errorf("%s with the older image: %v\n%s", c.key, err, stderr)
		}
		out, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.13.0")
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s with the newer image: %v\n%s", c.key, err, stderr)
		}
	}
	if _, stderr, err := renderBlobChart(t, "--set", hook, "--set", "image.tag=0.12.1"); err != nil {
		t.Errorf("without the keys: %v\n%s", err, stderr)
	}
}

// TestSMTPValues: with smtp.existingSecret the pods get the mail server's
// password in the variable config.notifications.smtp.password_env names, and
// with networkPolicy.egress.smtp a way to the server. Without either the
// render is as before, and a Secret with no variable to fill is refused.
func TestSMTPValues(t *testing.T) {
	t.Parallel()
	const mail = "config.notifications.smtp.host=smtp.example.com,config.notifications.smtp.from=stowhouse@example.com,config.notifications.smtp.username=stowhouse"
	const variable = "- name: STOWHOUSE_SMTP_PASSWORD\n              valueFrom:\n                secretKeyRef:\n                  name: stowhouse-smtp\n                  key: password\n"
	out, stderr, err := renderBlobChart(t, "--set", mail+",config.notifications.smtp.password_env=STOWHOUSE_SMTP_PASSWORD", "--set", "smtp.existingSecret=stowhouse-smtp")
	if err != nil || !strings.Contains(out, variable) {
		t.Fatalf("with smtp.existingSecret: %v, or the password's variable is missing\n%s\n%s", err, stderr, out)
	}
	out, stderr, err = renderBlobChart(t, "--set", mail+",config.notifications.smtp.password_env=STOWHOUSE_SMTP_PASSWORD")
	if err != nil || strings.Contains(out, "secretKeyRef:\n                  name: stowhouse-smtp") || strings.Contains(out, "port: 587") {
		t.Errorf("without smtp.existingSecret: %v, or the variable or an egress rule is rendered all the same\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", mail, "--set", "smtp.existingSecret=stowhouse-smtp"); err == nil || !strings.Contains(stderr, "config.notifications.smtp.password_env") {
		t.Errorf("a Secret without password_env: %v, want a refusal that names password_env\n%s", err, stderr)
	}

	np := onePolicy(t, "-f", productionValues, "--set", mail, "--set", "networkPolicy.egress.smtp.cidrs={10.30.0.25/32}")
	egress := summarize(np.Spec.Egress, false)
	want := []summary{{ports: []string{"587/TCP"}, peers: []string{"ipBlock 10.30.0.25/32"}}}
	if last := egress[len(egress)-1:]; !equalSummaries(last, want) {
		t.Errorf("last egress rule = %+v, want %+v", last, want)
	}
	// Without config.notifications the CIDRs add no rule.
	np = onePolicy(t, "-f", productionValues, "--set", "networkPolicy.egress.smtp.cidrs={10.30.0.25/32}")
	for _, s := range summarize(np.Spec.Egress, false) {
		if len(s.ports) == 1 && s.ports[0] == "587/TCP" {
			t.Errorf("an egress rule for mail without config.notifications: %+v", s)
		}
	}
}
