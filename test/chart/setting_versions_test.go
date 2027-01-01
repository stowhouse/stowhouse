//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestSettingsAfter012: every setting that 0.13.0 has and 0.12.1 refuses to
// start with is refused with an image up to 0.12.1, also beside a setting that
// 0.12.1 knows, and accepted with 0.13.0. What 0.12.1 knows is accepted with
// it.
func TestSettingsAfter012(t *testing.T) {
	t.Parallel()
	const repo = "config.repositories[0].name=r,config.repositories[0].type=hosted,config.repositories[0].format="
	const hook = "config.webhooks.endpoints[0].name=ci,config.webhooks.endpoints[0].url=https://ci.example.com/h,config.webhooks.endpoints[0].secret_env=S,"
	settings := map[string]string{
		"config.trash":                                        "config.trash.enabled=true",
		"config.oci":                                          "config.oci.token_auth.challenge=both",
		"config.query":                                        "config.query.enabled=true",
		"config.projects":                                     "config.projects.enabled=true",
		"config.notifications":                                "config.notifications.smtp.host=smtp.example.com",
		"config.inspect":                                      "config.inspect.enabled=true",
		"config.scim":                                         "config.scim.enabled=true",
		"config.server.tls.client_auth":                       "config.server.tls.client_auth.mode=request",
		"config.auth.client_certificates":                     "config.auth.client_certificates[0].name=ci",
		"config.ui.certificate_sign_in":                       "config.ui.certificate_sign_in.name=corp",
		"config.ui.local_users.mfa.security_keys":             "config.ui.local_users.mfa.security_keys.enabled=true",
		"config.webhooks.runtime":                             "config.webhooks.runtime.enabled=true",
		"config.audit.chain":                                  "config.audit.chain.enabled=true",
		"config.signing_keys[].vault":                         "config.signing_keys[0].name=k,config.signing_keys[0].vault.key=apt",
		"config.webhooks.endpoints[].body_template":           hook + "config.webhooks.endpoints[0].events[0]=package.published,config.webhooks.endpoints[0].body_template=x",
		"config.webhooks.endpoints[].events with trash.moved": hook + "config.webhooks.endpoints[0].events[0]=package.published,config.webhooks.endpoints[0].events[1]=trash.moved",
		"config.repositories[].trash":                         repo + "npm,config.repositories[0].trash.enabled=true",
		"config.repositories[].replication.notify_secret_env": repo + "npm,config.repositories[0].replication.notify_secret_file=/s",
	}
	for _, f := range []string{"huggingface", "gitlfs", "pub", "swift", "ansible", "hex", "cran"} {
		settings["config.repositories[].format "+f] = repo + f
	}
	const known = ",config.ui.title=Acme"
	for key, set := range settings {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			for _, tag := range []string{"0.11.0", "0.12.0", "v0.12.1"} {
				if _, stderr, err := renderBlobChart(t, "--set", set+known, "--set", "image.tag="+tag); err == nil ||
					!strings.Contains(stderr, key+" needs a Stowhouse image newer than 0.12.1") {
					t.Errorf("%s with %s: %v\n%s", key, tag, err, stderr)
				}
			}
			if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.13.0"); err != nil {
				t.Errorf("%s with 0.13.0: %v\n%s", key, err, stderr)
			}
		})
	}
	for _, set := range []string{
		"config.ui.title=Acme", "config.replication.source=true", "config.ui.local_users.mfa.key_envs[0]=K", repo + "nuget",
		hook + "config.webhooks.endpoints[0].events={package.published,package.deleted,package.promoted,release.promoted,package.refused,finding.detected}",
	} {
		if _, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.1"); err != nil {
			t.Errorf("%s with 0.12.1: %v\n%s", set, err, stderr)
		}
	}
}

// TestSettingsAfter013: a setting that 0.14.0 has and 0.13.1 refuses to start
// with is refused with an image up to 0.13.1, whatever its value, and accepted
// with 0.14.0.
func TestSettingsAfter013(t *testing.T) {
	t.Parallel()
	const key = "config.server.metadata_cache_memory"
	for _, value := range []string{"0", "1048576"} {
		for _, tag := range []string{"0.12.1", "0.13.0", "v0.13.1"} {
			if _, stderr, err := renderBlobChart(t, "--set", key+"="+value, "--set", "image.tag="+tag); err == nil ||
				!strings.Contains(stderr, key+" needs a Stowhouse image newer than 0.13.1") {
				t.Errorf("%s=%s with %s: %v\n%s", key, value, tag, err, stderr)
			}
		}
		if _, stderr, err := renderBlobChart(t, "--set", key+"="+value, "--set", "image.tag=0.14.0"); err != nil {
			t.Errorf("%s=%s with 0.14.0: %v\n%s", key, value, err, stderr)
		}
	}
	if _, stderr, err := renderBlobChart(t, "--set", "image.tag=0.13.1"); err != nil {
		t.Errorf("without the key, with 0.13.1: %v\n%s", err, stderr)
	}
}
