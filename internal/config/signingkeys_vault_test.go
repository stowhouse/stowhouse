package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSigningKeyVault checks signing_keys[].vault (ADR 0155): what is
// accepted, its defaults, and each refusal at its key.
func TestSigningKeyVault(t *testing.T) {
	const base = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
auth: {anonymous_read: true}
repositories:
  - {name: debs, format: apt, type: hosted, apt: {distributions: [stable], signing_key: packages}}
signing_keys:
  - name: packages
    repositories: [debs]
`
	const good = `{address: "https://vault.example.com:8200", key: apt, versions: [1], token_env: VAULT_TOKEN, openpgp: {user_id: "Example <a@example.com>", created: "2026-01-01T00:00:00Z"}}`
	cfg, err := Parse(strings.NewReader(base + "    vault: " + good + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	k, ok := cfg.SigningKeys.VaultFor(cfg.Repositories[0])
	if !ok || k.Vault.MountPath() != "transit" || k.Vault.RequestTimeout() != DefaultVaultTimeout ||
		!k.Vault.OpenPGP.CreatedTime().Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("VaultFor = %+v, %v", k, ok)
	}
	if envs := cfg.SigningKeys.EnvsFor(cfg.Repositories[0]); len(envs) != 0 {
		t.Errorf("a key in Vault has variables: %v", envs)
	}
	if _, ok := cfg.SigningKeys.VaultFor(Repository{Name: "other", Format: FormatApt, Apt: &AptSettings{SigningKey: "packages"}}); ok {
		t.Error("a repository the key does not list may use it")
	}
	// A runtime repository cannot name the token as an upstream credential.
	if what, ok := cfg.reservedSecretEnv()["VAULT_TOKEN"]; !ok || !strings.Contains(what, "Vault token") {
		t.Errorf("the token variable is not reserved: %q", what)
	}
	for _, ok := range []string{
		`{address: "http://127.0.0.1:8200", key: apk, versions: [3, 4], token_file: /run/secrets/vault-token, mount: "pki/transit", namespace: team-a, ca_file: /etc/ssl/vault.pem, timeout: 30s}`,
		`{address: "http://localhost:8200", key: apk, versions: [1], token_env: T}`,
	} {
		if _, err := Parse(strings.NewReader(base + "    vault: " + ok + "\n")); err != nil && !strings.Contains(err.Error(), "signing_key") {
			t.Errorf("%s: %v", ok, err)
		}
	}
	set := func(old, repl string) string { return strings.Replace(good, old, repl, 1) }
	for src, path := range map[string]string{
		set(`address: "https://vault.example.com:8200", `, ""):                    "address",
		set("https://vault.example.com:8200", "http://vault.example.com"):         "address",
		set("https://vault.example.com:8200", "https://u:p@vault.example.com"):    "address",
		set("https://vault.example.com:8200", "https://vault.example.com/v1"):     "address",
		set("https://vault.example.com:8200", "https://vault.example.com?x=1"):    "address",
		set("https://vault.example.com:8200", "vault.example.com:8200"):           "address",
		set("key: apt", "key: a/b"):                                               "key",
		set("key: apt, ", ""):                                                     "key",
		set("key: apt", "key: apt, mount: '../sys'"):                              "mount",
		set("key: apt", "key: apt, namespace: 'a b'"):                             "namespace",
		set("versions: [1]", "versions: []"):                                      "versions",
		set("versions: [1]", "versions: [1, 2, 3]"):                               "versions",
		set("versions: [1]", "versions: [0]"):                                     "versions[0]",
		set("versions: [1]", "versions: [2, 2]"):                                  "versions[1]",
		set("token_env: VAULT_TOKEN, ", ""):                                       "token_env",
		set("token_env: VAULT_TOKEN", "token_env: VAULT_TOKEN, token_file: /t"):   "token_env",
		set("token_env: VAULT_TOKEN", "token_env: 'a b'"):                         "token_env",
		set("token_env: VAULT_TOKEN", "token_file: relative/token"):               "token_file",
		set("key: apt", "key: apt, ca_file: ca.pem"):                              "ca_file",
		set("key: apt", "key: apt, timeout: 10ms"):                                "timeout",
		set("key: apt", "key: apt, timeout: 1h"):                                  "timeout",
		set(`user_id: "Example <a@example.com>"`, `user_id: "a@example.com"`):     "openpgp.user_id",
		set(`created: "2026-01-01T00:00:00Z"`, `created: "yesterday"`):            "openpgp.created",
		set(`created: "2026-01-01T00:00:00Z"`, `created: "1960-01-01T00:00:00Z"`): "openpgp.created",
		set(`created: "2026-01-01T00:00:00Z"`, `created: "2200-01-01T00:00:00Z"`): "openpgp.created",
	} {
		_, err := Parse(strings.NewReader(base + "    vault: " + src + "\n"))
		if got := fieldPaths(err); !slices.Equal(got, []string{"signing_keys[0].vault." + path}) {
			t.Errorf("%s: errors at %v (%v), want vault.%s", src, got, err, path)
		}
	}
	// Not both, and one of them.
	_, err = Parse(strings.NewReader(base + "    key_envs: [K]\n    vault: " + good + "\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"signing_keys[0].vault"}) {
		t.Errorf("key_envs with vault: %v", err)
	}
	_, err = Parse(strings.NewReader(base))
	if got := fieldPaths(err); !slices.Contains(got, "signing_keys[0].key_envs") {
		t.Errorf("neither: %v", err)
	}
	// An unknown key in the block is refused as anywhere else.
	if _, err := Parse(strings.NewReader(base + "    vault: " + set("key: apt", "key: apt, token: abc") + "\n")); err == nil {
		t.Error("an inline token was accepted")
	}
}
