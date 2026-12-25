package apt

import (
	"bytes"
	"context"
	"fmt"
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
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const remoteTokenEnv = "STOWHOUSE_TEST_APT_VAULT_TOKEN"

// remoteKeyEnv is newHostedEnv with the repository "debs" signing with a
// key that a fake Vault holds (ADR 0155).
func remoteKeyEnv(t *testing.T, vault *kmstest.Vault) (*hostedEnv, *metrics.Registry, config.Repository, format.Deps) {
	t.Helper()
	e := newHostedEnv(t)
	t.Setenv(remoteTokenEnv, kmstest.Token)
	keys := config.SigningKeys{{Name: "vaulted", Repositories: []string{"debs"}, Vault: &config.VaultKey{
		Address: vault.URL, Key: "apt", Versions: []int{1}, TokenEnv: remoteTokenEnv,
		OpenPGP: &config.VaultOpenPGP{UserID: "Example Debs <debs@example.invalid>", Created: "2026-01-02T03:04:05Z"},
	}}}
	repo := debsRepo(t, e.cfg)
	apt := *repo.Apt
	apt.SigningKeyEnv, apt.SigningKey = "", "vaulted"
	repo.Apt = &apt
	reg := metrics.NewRegistry()
	m := metrics.New(reg)
	eng, err := policy.New(policy.Options{Repo: repo.Name, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	deps := format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Auth: e.authn, Usage: e.store, Metrics: m, SigningKeys: keys,
		RemoteKeys: format.OpenRemoteKeys(t.Context(), keys, format.RemoteKeyOptions{Observe: m.ObserveKMS})}
	return e, reg, repo, deps
}

func (e *hostedEnv) remoteMount(repo config.Repository, deps format.Deps) {
	e.t.Helper()
	h, err := Format{}.NewHostedHandler(repo, deps)
	if err != nil {
		e.t.Fatal(err)
	}
	e.raw[repo.Name] = h.(*HostedHandler)
	e.handlers[repo.Name] = e.authn.WritableMiddleware(repo.Name, h)
}

func remoteMetrics(reg *metrics.Registry) string {
	var b bytes.Buffer
	reg.WriteTo(&b)
	return b.String()
}

// A hosted apt repository signs its Release with a key that stays in
// Vault; while Vault cannot serve it keeps the Release it signed last,
// says so in a metric, and signs the current one once Vault is back. A
// signature that is not the key's is never served, stale index or not.
func TestHostedRemoteKey(t *testing.T) {
	vault := kmstest.New(t)
	vault.AddKey(t, "apt", "rsa-2048")
	e, reg, repo, deps := remoteKeyEnv(t, vault)
	e.remoteMount(repo, deps)
	h := e.raw["debs"]

	wantCode(t, "PUT hello", e.put("debs", "hello_2.10-3_amd64.deb", testDeb(t, testControl)), http.StatusCreated)
	// e.release verifies InRelease and Release.gpg with the served key.
	rel := e.release("debs", "stable")
	if len(rel.files) == 0 {
		t.Fatal("the Release lists nothing")
	}
	kr, err := pgp.ParseKeyring(e.get("debs", PublicKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	first := e.get("debs", "dists/stable/InRelease")
	if n := vault.Count("POST /v1/transit/sign/apt"); n < 3 {
		t.Errorf("Vault signed %d times, want the check, the certification and the Release", n)
	}
	if m := remoteMetrics(reg); !strings.Contains(m, `stowhouse_kms_requests_total{key="vaulted",operation="sign",outcome="ok"}`) {
		t.Errorf("no count of the signatures in the metrics:\n%s", m)
	}

	// Vault is sealed; the repository changes.
	vault.SetFailure(http.StatusServiceUnavailable)
	wantCode(t, "PUT docs", e.do(http.MethodPut, "debs", "docs_1.0-1_all.deb", tokWrite, fakeupstream.MinimalDeb(t, "docs", "1.0-1", "all")), http.StatusCreated)
	stale := e.get("debs", "dists/stable/InRelease")
	if !bytes.Equal(stale, first) {
		t.Error("with Vault unavailable the InRelease is not the one signed last")
	}
	if _, _, err := kr.VerifyClearsigned(stale, time.Now()); err != nil {
		t.Errorf("the stale InRelease does not verify: %v", err)
	}
	m := remoteMetrics(reg)
	for _, want := range []string{`stowhouse_signed_index_stale{repo="debs"} 1`, `stowhouse_kms_requests_total{key="vaulted",operation="sign",outcome="unavailable"}`} {
		if !strings.Contains(m, want) {
			t.Errorf("the metrics lack %s:\n%s", want, m)
		}
	}
	// Within the retry interval Vault is not asked again.
	asked := vault.Count("POST /v1/transit/sign/apt")
	e.get("debs", "dists/stable/InRelease")
	if n := vault.Count("POST /v1/transit/sign/apt"); n != asked {
		t.Errorf("Vault was asked %d more times within the retry interval", n-asked)
	}

	// A replica that starts now has no signed index: it answers an error,
	// not an unsigned one.
	e.remoteMount(repo, deps)
	for _, p := range []string{"dists/stable/InRelease", "dists/stable/Release", "dists/stable/Release.gpg"} {
		wantCode(t, "GET "+p+" from a replica without a signed index", e.do(http.MethodGet, "debs", p, tokRead, nil), http.StatusInternalServerError)
	}
	e.raw["debs"], e.handlers["debs"] = h, e.authn.WritableMiddleware("debs", h)

	// Vault answers again: after the retry interval the Release is the
	// current one.
	vault.SetFailure(0)
	later := time.Now().Add(2 * format.SignRetryInterval)
	h.now = func() time.Time { return later }
	fresh := e.get("debs", "dists/stable/InRelease")
	if bytes.Equal(fresh, first) {
		t.Error("with Vault back the InRelease is still the stale one")
	}
	if _, _, err := kr.VerifyClearsigned(fresh, later); err != nil {
		t.Errorf("the new InRelease does not verify: %v", err)
	}
	if m := remoteMetrics(reg); !strings.Contains(m, `stowhouse_signed_index_stale{repo="debs"} 0`) {
		t.Errorf("the stale gauge did not go back to 0:\n%s", m)
	}

	// A Vault that answers wrong signatures, or refuses the token, is not
	// an outage: nothing stale is served in its place, and nothing with
	// the wrong signature.
	for _, tc := range []struct {
		name    string
		breakIt func()
	}{
		{"wrong signatures", func() { vault.SetCorrupt(true) }},
		{"forbidden", func() { vault.SetCorrupt(false); vault.SetFailure(http.StatusForbidden) }},
	} {
		name, breakIt := tc.name, tc.breakIt
		breakIt()
		wantCode(t, "PUT", e.do(http.MethodPut, "debs", fmt.Sprintf("extra%d_1.0-1_all.deb", len(name)), tokWrite,
			fakeupstream.MinimalDeb(t, fmt.Sprintf("extra%d", len(name)), "1.0-1", "all")), http.StatusCreated)
		wantCode(t, name+": GET InRelease", e.do(http.MethodGet, "debs", "dists/stable/InRelease", tokRead, nil), http.StatusInternalServerError)
	}
}

// A repository whose key Vault cannot open is not built, as one whose
// variable is not set; nor is one that names a key of the other kind.
func TestHostedRemoteKeyRefusals(t *testing.T) {
	vault := kmstest.New(t)
	vault.AddKey(t, "apt", "rsa-2048")
	vault.SetFailure(http.StatusServiceUnavailable)
	e, _, repo, deps := remoteKeyEnv(t, vault)
	if _, err := (Format{}).NewHostedHandler(repo, deps); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("Vault down at start: err = %v", err)
	}
	vault.SetFailure(0)
	// Without the openpgp block the key is an RSA key for apk.
	deps.SigningKeys[0].Vault.OpenPGP = nil
	deps.RemoteKeys = format.OpenRemoteKeys(t.Context(), deps.SigningKeys, format.RemoteKeyOptions{})
	if _, err := (Format{}).NewHostedHandler(repo, deps); err == nil || !strings.Contains(err.Error(), "OpenPGP") {
		t.Errorf("an RSA key for an apt repository: err = %v", err)
	}
	// A process that opened no key (check-config, the import) does not
	// take the name for a variable.
	deps.RemoteKeys = nil
	if _, err := (Format{}).NewHostedHandler(repo, deps); err == nil {
		t.Error("a key in Vault that was not opened built a handler")
	}
	_ = e
}
