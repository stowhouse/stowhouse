package rpm

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/kms/kmstest"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// A hosted rpm repository signs repomd.xml with both versions of a key
// that stays in Vault while one replaces the other (ADR 0155), keeps the
// metadata it signed last while Vault cannot serve, and never answers
// unsigned metadata.
func TestHostedRemoteKey(t *testing.T) {
	const tokenEnv = "STOWHOUSE_TEST_RPM_VAULT_TOKEN"
	vault := kmstest.New(t)
	vault.AddKey(t, "rpm", "rsa-2048")
	vault.AddKey(t, "rpm", "rsa-2048") // version 2
	e := newHostedEnv(t)
	t.Setenv(tokenEnv, kmstest.Token)
	keys := config.SigningKeys{{Name: "vaulted", Repositories: []string{"*"}, Vault: &config.VaultKey{
		Address: vault.URL, Key: "rpm", Versions: []int{1, 2}, TokenEnv: tokenEnv,
		OpenPGP: &config.VaultOpenPGP{UserID: "Example RPMs <rpms@example.invalid>", Created: "2026-01-02T03:04:05Z"},
	}}}
	repo, _ := e.cfg.Repository("rpms")
	settings := *repo.RPM
	settings.SigningKeyEnv, settings.SigningKey = "", "vaulted"
	repo.RPM = &settings
	eng, err := policy.New(policy.Options{Repo: repo.Name, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	reg := metrics.NewRegistry()
	m := metrics.New(reg)
	deps := format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Auth: e.authn, Usage: e.store, Metrics: m, SigningKeys: keys,
		RemoteKeys: format.OpenRemoteKeys(t.Context(), keys, format.RemoteKeyOptions{Observe: m.ObserveKMS})}
	mount := func() *HostedHandler {
		t.Helper()
		h, err := Format{}.NewHostedHandler(repo, deps)
		if err != nil {
			t.Fatal(err)
		}
		e.raw["rpms"] = h.(*HostedHandler)
		e.handlers["rpms"] = e.authn.WritableMiddleware("rpms", h)
		return h.(*HostedHandler)
	}
	h := mount()

	wantCode(t, "PUT hello", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	// e.metadata verifies repomd.xml.asc with the served keys.
	if _, primary := e.metadata("rpms"); !strings.Contains(primary, "hello") {
		t.Errorf("primary = %s", primary)
	}
	first, firstSig := e.get("rpms", repomdFile), e.get("rpms", signatureFile)
	// Each of the two keys alone verifies it: a client with either
	// installed keeps working through the replacement.
	served, err := pgp.ParseKeyring(e.get("rpms", PublicKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(served.Fingerprints()); n != 2 {
		t.Errorf("the served key file has %d keys, want 2", n)
	}
	if strings.Count(string(firstSig), "BEGIN PGP SIGNATURE") != 2 {
		t.Errorf("repomd.xml.asc does not hold a signature of each version:\n%s", firstSig)
	}

	vault.SetFailure(http.StatusServiceUnavailable)
	nextSecond()
	wantCode(t, "PUT other", e.put("rpms", "other-1.0-1.noarch.rpm", simple(t, "other", -1)), http.StatusCreated)
	if stale := e.get("rpms", repomdFile); !bytes.Equal(stale, first) {
		t.Error("with Vault unavailable repomd.xml is not the one signed last")
	}
	if sig := e.get("rpms", signatureFile); !bytes.Equal(sig, firstSig) {
		t.Error("with Vault unavailable repomd.xml.asc is not the one made last")
	}
	var b bytes.Buffer
	reg.WriteTo(&b)
	if !strings.Contains(b.String(), `stowhouse_signed_index_stale{repo="rpms"} 1`) {
		t.Errorf("the stale gauge is not 1:\n%s", b.String())
	}
	// A replica without signed metadata answers an error.
	mount()
	wantCode(t, "GET repomd.xml from a replica without signed metadata", e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil), http.StatusInternalServerError)
	e.raw["rpms"], e.handlers["rpms"] = h, e.authn.WritableMiddleware("rpms", h)

	vault.SetFailure(0)
	later := time.Now().Add(2 * format.SignRetryInterval)
	h.now = func() time.Time { return later }
	fresh := e.get("rpms", repomdFile)
	if bytes.Equal(fresh, first) {
		t.Error("with Vault back repomd.xml is still the stale one")
	}
	if _, err := served.VerifyDetached(fresh, e.get("rpms", signatureFile), later); err != nil {
		t.Errorf("the new repomd.xml.asc does not verify: %v", err)
	}
}
