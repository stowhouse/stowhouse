//go:build e2e

package chart_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestProxySignInValues: with config.ui.proxy_sign_in the pods get the
// proxy's secret from its Secret, and the chart refuses values without one,
// without peers, or with an image that does not know the block.
func TestProxySignInValues(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	const block = `config.ui={"enabled":true,"proxy_sign_in":{"allowed_peers":["10.42.0.0/16"],"admin_groups":["admins"]}}`
	render := func(args ...string) (string, error) {
		//nolint:gosec // Test arguments.
		cmd := exec.CommandContext(t.Context(), helmBin(t, root), append([]string{"template", "stowhouse", filepath.Join("charts", "stowhouse"),
			"--namespace", "stowhouse", "-f", productionValues, "--set-json", block,
			"--set", "proxySignIn.existingSecret=stowhouse-proxy,image.configSchema=current"}, args...)...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	variable := func(name string) string {
		return "- name: " + name + "\n              valueFrom:\n                secretKeyRef:\n                  name: stowhouse-proxy\n                  key: proxy-secret\n"
	}
	if out, err := render(); err != nil || !strings.Contains(out, variable("STOWHOUSE_PROXY_SIGN_IN_SECRET")) || strings.Contains(out, "STOWHOUSE_OIDC_CLIENT_SECRET") {
		t.Fatalf("render: %v, or the secret's variable is missing, or there is an OIDC one\n%s", err, out)
	}
	if out, err := render("--set", "config.ui.proxy_sign_in.secret_env=OTHER"); err != nil || !strings.Contains(out, variable("OTHER")) {
		t.Errorf("another variable: %v, or it is missing", err)
	}
	if out, err := render("--set", "config.ui.enabled=false"); err != nil || strings.Contains(out, "stowhouse-proxy") {
		t.Errorf("with the UI off: %v, or the Secret is used all the same", err)
	}
	//nolint:gosec // No credentials.
	dev := "secrets.create=true,secrets.postgresDSN=x,secrets.s3AccessKeyID=x,secrets.s3SecretAccessKey=x,secrets.tokensFile=x"
	if out, err := render("--set", dev+",secrets.proxySignInSecret=their-secret"); err != nil || !strings.Contains(out, `proxy-secret: "their-secret"`) {
		t.Errorf("secrets.create: %v, or the secret is missing", err)
	}
	//nolint:gosec // No credentials.
	for args, msg := range map[string]string{
		"proxySignIn.existingSecret=": "proxySignIn.existingSecret",
		dev:                           "secrets.proxySignInSecret",
		"config.ui.proxy_sign_in.allowed_peers=null":                                   "allowed_peers",
		"config.ui.proxy_sign_in.allowed_peers={::/0}":                                 "allowed_peers",
		"config.ui.proxy_sign_in.secret=hunter2":                                       "secret",
		"config.ui.proxy_sign_in.user_header=X_Remote":                                 "user_header",
		"image.configSchema=,image.digest=,image.tag=0.11.0,image.requireDigest=false": "config.ui.proxy_sign_in needs a Stowhouse image newer than 0.11.0",
	} {
		if out, err := render("--set", args); err == nil || !strings.Contains(out, msg) {
			t.Errorf("%s: %v, want a refusal that names %s\n%.300s", args, err, msg, out)
		}
	}
}
