//go:build e2e

package chart_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestOIDCProvidersValues: each of config.ui.oidc_providers gets its client
// secret from the one Secret, beside ui.oidc's or alone, and the chart refuses
// values that lack a secret.
func TestOIDCProvidersValues(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	const provider = `config.ui.oidc_providers=[{"name":"partner","issuer":"https://partner.example","client_id":"s","client_secret_env":"PARTNER_SECRET","viewer_groups":["v"]}]`
	render := func(args ...string) (string, error) {
		//nolint:gosec // Test arguments.
		cmd := exec.CommandContext(t.Context(), helmBin(t, root), append([]string{"template", "stowhouse", filepath.Join("charts", "stowhouse"),
			"--namespace", "stowhouse", "-f", productionValues, "--set", "config.ui.enabled=true,oidc.existingSecret=stowhouse-oidc", "--set-json", provider}, args...)...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	variable := func(name, key string) string {
		return "- name: " + name + "\n              valueFrom:\n                secretKeyRef:\n                  name: stowhouse-oidc\n                  key: " + key + "\n"
	}
	own, theirs := variable("STOWHOUSE_OIDC_CLIENT_SECRET", "client-secret"), variable("PARTNER_SECRET", "client-secret-partner")
	const both = "charts/stowhouse/examples/ui.yaml"
	if out, err := render("-f", both); err != nil || !strings.Contains(out, own) || !strings.Contains(out, theirs) {
		t.Errorf("beside ui.oidc: %v, or a secret's variable is missing\n%s", err, out)
	}
	if out, err := render(); err != nil || strings.Contains(out, own) || !strings.Contains(out, theirs) {
		t.Errorf("alone: %v, or the variables are wrong\n%s", err, out)
	}
	//nolint:gosec // No credentials.
	dev := []string{"-f", both, "--set", "secrets.create=true,secrets.postgresDSN=x,secrets.s3AccessKeyID=x,secrets.s3SecretAccessKey=x,secrets.tokensFile=x,secrets.oidcClientSecret=own-secret"}
	if out, err := render(append(dev, "--set", "secrets.oidcProviderClientSecrets.partner=their-secret")...); err != nil ||
		!strings.Contains(out, `client-secret: "own-secret"`) || !strings.Contains(out, `client-secret-partner: "their-secret"`) {
		t.Errorf("secrets.create: %v, or a secret is missing\n%s", err, out)
	}
	for want, args := range map[string][]string{
		"oidc.existingSecret":                       {"--set", "oidc.existingSecret="},
		"secrets.oidcProviderClientSecrets.partner": dev,
		"client_secret_env":                         {"--set-json", `config.ui.oidc_providers=[{"name":"partner","issuer":"https://partner.example","client_id":"s"}]`},
	} {
		if out, err := render(args...); err == nil || !strings.Contains(out, want) {
			t.Errorf("%v: %v, want a refusal that names %s\n%.300s", args, err, want, out)
		}
	}
}
