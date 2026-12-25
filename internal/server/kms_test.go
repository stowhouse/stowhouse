package server

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/kms/kmstest"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/pgp"
)

// TestSigningKeyInVault checks the wiring of a signing key that Vault
// holds (ADR 0155): the server opens it at its start and the repository
// that names it serves an InRelease signed there, with the request counted
// at /metrics; and a server whose Vault cannot be reached does not start
// with a repository that would have nothing to sign with.
func TestSigningKeyInVault(t *testing.T) {
	vault := kmstest.New(t)
	vault.AddKey(t, "apt", "rsa-2048")
	t.Setenv("STOWHOUSE_SERVER_TEST_VAULT_TOKEN", kmstest.Token)
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: debs
    format: apt
    type: hosted
    apt: {distributions: [stable], signing_key: packages}
signing_keys:
  - name: packages
    repositories: [debs]
    vault:
      address: %q
      key: apt
      versions: [1]
      token_env: STOWHOUSE_SERVER_TEST_VAULT_TOKEN
      openpgp: {user_id: "Example Packages <packages@example.invalid>", created: "2026-01-02T03:04:05Z"}
`, filepath.Join(t.TempDir(), "blobs"), vault.URL)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	open := func(context.Context, config.Metadata) (meta.Store, error) { return newFakeStore(), nil }

	vault.SetFailure(http.StatusServiceUnavailable)
	if s, err := New(t.Context(), Options{Config: cfg, OpenMeta: open}); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("the server started with a signing key it could not open")
	} else if !strings.Contains(err.Error(), "debs") || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("the start failed with %v, want the repository and that Vault is unavailable", err)
	}
	vault.SetFailure(0)

	r := start(t, Options{Config: cfg, Version: "test-build", OpenMeta: open})
	r.waitReady(t)
	code, key := r.get(t, "/repository/debs/archive-key.asc")
	if code != http.StatusOK {
		t.Fatalf("GET the public key = %d: %s", code, key)
	}
	ring, err := pgp.ParseKeyring([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	code, in := r.get(t, "/repository/debs/dists/stable/InRelease")
	if code != http.StatusOK {
		t.Fatalf("GET InRelease = %d: %s", code, in)
	}
	if _, _, err := ring.VerifyClearsigned([]byte(in), time.Now()); err != nil {
		t.Errorf("the InRelease signed in Vault does not verify with the served key: %v", err)
	}
	if _, m := r.get(t, "/metrics"); !strings.Contains(m, `stowhouse_kms_requests_total{key="packages",operation="sign",outcome="ok"}`) {
		t.Errorf("/metrics lacks the requests to Vault:\n%s", m)
	}
	if strings.Contains(r.logs.String(), kmstest.Token) {
		t.Error("the log holds the Vault token")
	}
}
