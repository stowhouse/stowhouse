//go:build e2e

package chart_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestLDAPValues: with config.ui.ldap the pods get the service account's
// password from its Secret and a way to the servers, and the chart refuses
// values that lack either.
func TestLDAPValues(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	const ldapValues = "charts/stowhouse/examples/ldap.yaml"
	render := func(args ...string) (string, error) {
		//nolint:gosec // Test arguments.
		cmd := exec.CommandContext(t.Context(), helmBin(t, root), append([]string{"template", "stowhouse", filepath.Join("charts", "stowhouse"),
			"--namespace", "stowhouse", "-f", productionValues, "-f", ldapValues}, args...)...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	const variable = "- name: STOWHOUSE_LDAP_BIND_PASSWORD\n              valueFrom:\n                secretKeyRef:\n                  name: stowhouse-ldap\n                  key: bind-password\n"
	out, err := render()
	if err != nil || !strings.Contains(out, variable) || strings.Contains(out, "STOWHOUSE_OIDC_CLIENT_SECRET") {
		t.Fatalf("render: %v, or the password's variable is missing, or there is an OIDC one\n%s", err, out)
	}
	np := onePolicy(t, "-f", productionValues, "-f", ldapValues)
	egress := summarize(np.Spec.Egress, false)
	want := []summary{{ports: []string{"636/TCP"}, peers: []string{"ipBlock 10.20.0.10/32", "ipBlock 10.20.0.11/32"}}}
	if last := egress[len(egress)-1:]; !equalSummaries(last, want) {
		t.Errorf("last egress rule = %+v, want %+v", last, want)
	}

	out, err = render("--set", "ldap.existingSecret=", "--set", "config.ui.ldap.bind_password_file=/etc/ldap/password")
	if err != nil || strings.Contains(out, "STOWHOUSE_LDAP_BIND_PASSWORD") {
		t.Errorf("with a password file: %v, or the variable is set all the same", err)
	}
	//nolint:gosec // No credentials.
	for args, msg := range map[string]string{
		"ldap.existingSecret=":                   "ldap.existingSecret",
		"networkPolicy.egress.ldap.cidrs=null":   "networkPolicy.egress.ldap",
		"config.ui.ldap.bind_password=hunter2":   "bind_password",
		"config.ui.ldap.urls={https://dc1.corp}": "urls",
	} {
		if out, err := render("--set", args); err == nil || !strings.Contains(out, msg) {
			t.Errorf("%s: %v, want a refusal that names %s\n%.300s", args, err, msg, out)
		}
	}
}
