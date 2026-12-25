package admin

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/kms/kmstest"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestSigningKeysInVault: a key of signing_keys that Vault holds (ADR
// 0155) is listed with its kind and fingerprint, a runtime repository is
// made with it, and a replica that could not open it says why and takes
// no repository for it.
func TestSigningKeysInVault(t *testing.T) {
	vault := kmstest.New(t)
	vault.AddKey(t, "rpm", "rsa-2048")
	cfg, err := config.Parse(strings.NewReader(base + `signing_keys:
  - name: vaulted
    repositories: ["*"]
    vault: {address: "` + vault.URL + `", key: rpm, versions: [1], token_env: VAULT_TOKEN, openpgp: {user_id: "Example <rpms@example.invalid>", created: "2026-01-02T03:04:05Z"}}
  - name: gone
    repositories: ["*"]
    vault: {address: "` + vault.URL + `", key: nope, versions: [1], token_env: VAULT_TOKEN, openpgp: {user_id: "Example <rpms@example.invalid>", created: "2026-01-02T03:04:05Z"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	getenv := func(string) string { return kmstest.Token }
	remote := format.OpenRemoteKeys(t.Context(), cfg.SigningKeys, format.RemoteKeyOptions{Getenv: getenv})
	rpm := func(name, key string) config.Repository {
		r := config.DefaultRPM()
		r.SigningKey = key
		return config.Repository{Name: name, Format: config.FormatRPM, Type: config.TypeHosted, RPM: &r}
	}
	s, err := New(Options{Config: cfg, Store: testutil.NewStore(), Resolver: resolver, Getenv: getenv, RemoteKeys: remote})
	if err != nil {
		t.Fatal(err)
	}
	keys := s.SigningKeys()
	if len(keys) != 2 || keys[0].Kind != format.KeyOpenPGP || len(keys[0].Fingerprints) != 1 || keys[0].Problem != "" {
		t.Errorf("the key in Vault: %+v", keys)
	}
	if keys[1].Kind != format.KeyOpenPGP || len(keys[1].Fingerprints) != 0 || !strings.Contains(keys[1].Problem, "unusable key") {
		t.Errorf("the key Vault does not have: %+v", keys[1])
	}
	if _, err := s.Create(t.Context(), "alice", rpm("rpms", "vaulted")); err != nil {
		t.Errorf("a repository with the key in Vault: %v", err)
	}
	if _, err := s.Create(t.Context(), "alice", rpm("others", "gone")); fieldPath(t, err) != "rpm.signing_key" {
		t.Errorf("a repository with a key Vault does not have: %v", err)
	}
	apk := config.DefaultAPK()
	apk.SigningKey = "vaulted"
	if _, err := s.Create(t.Context(), "alice", config.Repository{Name: "apks", Format: config.FormatAPK, Type: config.TypeHosted, APK: &apk}); fieldPath(t, err) != "apk.signing_key" {
		t.Errorf("an apk repository with an OpenPGP key in Vault: %v", err)
	}

	// A process that opened nothing.
	bare, err := New(Options{Config: cfg, Store: testutil.NewStore(), Resolver: resolver, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	if k := bare.SigningKeys()[0]; !strings.Contains(k.Problem, "did not open it") || len(k.Fingerprints) != 0 {
		t.Errorf("without the opened keys: %+v", k)
	}
	if _, err := bare.Create(t.Context(), "alice", rpm("rpms", "vaulted")); fieldPath(t, err) != "rpm.signing_key" {
		t.Errorf("a repository with a key that was not opened: %v", err)
	}
}
