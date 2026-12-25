//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestSigningKeyVaultImage: a signing key that Vault holds (ADR 0155) is
// refused with an image that does not know the key and reaches the
// configuration file with one that does; a key of environment variables
// is accepted with either.
func TestSigningKeyVaultImage(t *testing.T) {
	const key = "config.signing_keys[0].name=packages,config.signing_keys[0].repositories[0]=*,"
	const vault = key + "config.signing_keys[0].vault.address=https://vault.example.com:8200,config.signing_keys[0].vault.key=apt," +
		"config.signing_keys[0].vault.versions[0]=1,config.signing_keys[0].vault.token_env=VAULT_TOKEN"
	if _, stderr, err := renderBlobChart(t, "--set", vault, "--set", "image.tag=0.11.0"); err == nil ||
		!strings.Contains(stderr, "config.signing_keys[].vault needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("with the older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, "--set", vault, "--set", "image.tag=0.12.0")
	if err != nil || !strings.Contains(out, "address: https://vault.example.com:8200") || !strings.Contains(out, "token_env: VAULT_TOKEN") {
		t.Errorf("with the newer image: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", key+"config.signing_keys[0].key_envs[0]=PACKAGES_KEY", "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("a key of environment variables, older image: %v\n%s", err, stderr)
	}
}
