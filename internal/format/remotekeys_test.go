package format_test

import (
	"crypto"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/kms"
	"github.com/stowhouse/stowhouse/internal/kms/kmstest"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func vaultKey(vault *kmstest.Vault, name, key string, pgpKey bool, versions ...int) config.SigningKey {
	k := config.SigningKey{Name: name, Repositories: []string{"*"}, Vault: &config.VaultKey{
		Address: vault.URL, Key: key, Versions: versions, TokenEnv: "VAULT_TOKEN"}}
	if pgpKey {
		k.Vault.OpenPGP = &config.VaultOpenPGP{UserID: "Example <packages@example.invalid>", Created: "2026-01-02T03:04:05Z"}
	}
	return k
}

// TestOpenRemoteKeys: each key of signing_keys that Vault holds is opened
// as the kind its block says, with the token of its variable or its file,
// and one that cannot be used is kept with the reason.
func TestOpenRemoteKeys(t *testing.T) {
	vault := kmstest.New(t)
	for name, kind := range map[string]string{"rsa": "rsa-2048", "ec": "ecdsa-p256", "ed": "ed25519", "sym": "aes256-gcm96"} {
		vault.AddKey(t, name, kind)
	}
	vault.AddKey(t, "rsa", "rsa-2048") // version 2
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(kmstest.Token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile := vaultKey(vault, "from-file", "rsa", false, 2)
	fromFile.Vault.TokenEnv, fromFile.Vault.TokenFile = "", tokenFile
	badCA := vaultKey(vault, "bad-ca", "rsa", true, 1)
	badCA.Vault.CAFile = tokenFile
	noToken := vaultKey(vault, "no-token", "rsa", true, 1)
	noToken.Vault.TokenEnv = "UNSET"
	keys := config.SigningKeys{
		vaultKey(vault, "pgp", "rsa", true, 1),
		vaultKey(vault, "pgp-both", "rsa", true, 1, 2),
		vaultKey(vault, "alpine", "rsa", false, 1),
		fromFile,
		vaultKey(vault, "pgp-ec", "ec", true, 1),
		vaultKey(vault, "pgp-ed", "ed", true, 1),
		vaultKey(vault, "alpine-ec", "ec", false, 1),
		vaultKey(vault, "sym", "sym", false, 1),
		vaultKey(vault, "absent", "nope", true, 1),
		vaultKey(vault, "no-version", "rsa", true, 7),
		badCA, noToken,
		{Name: "local", KeyEnvs: []string{"LOCAL"}, Repositories: []string{"*"}},
	}
	logs := &testutil.SyncBuffer{}
	var observed int
	rk := format.OpenRemoteKeys(t.Context(), keys, format.RemoteKeyOptions{
		Getenv:  func(k string) string { return map[string]string{"VAULT_TOKEN": kmstest.Token}[k] },
		Observe: func(string, string, string, time.Duration) { observed++ },
		Logger:  slog.New(slog.NewTextHandler(logs, nil)),
	})
	if observed == 0 {
		t.Error("no request was observed")
	}
	now := time.Now()
	for name, want := range map[string]struct {
		kind string
		n    int
		err  string
	}{
		"pgp":        {format.KeyOpenPGP, 1, ""},
		"pgp-both":   {format.KeyOpenPGP, 2, ""},
		"alpine":     {format.KeyRSA, 1, ""},
		"from-file":  {format.KeyRSA, 1, ""},
		"pgp-ec":     {format.KeyOpenPGP, 0, "need an RSA key"},
		"pgp-ed":     {format.KeyOpenPGP, 0, "need an RSA key"},
		"alpine-ec":  {format.KeyRSA, 0, "RSA key"},
		"sym":        {format.KeyRSA, 0, "aes256-gcm96"},
		"absent":     {format.KeyOpenPGP, 0, "unusable key"},
		"no-version": {format.KeyOpenPGP, 0, "version 7"},
		"bad-ca":     {format.KeyOpenPGP, 0, "holds no PEM certificate"},
		"no-token":   {format.KeyOpenPGP, 0, "UNSET is not set"},
	} {
		got, kind, ok, err := rk.Keys(name)
		switch {
		case !ok || kind != want.kind:
			t.Errorf("%s: ok %v, kind %q, want %q", name, ok, kind, want.kind)
		case want.err != "":
			if err == nil || !strings.Contains(err.Error(), want.err) || !strings.Contains(err.Error(), `signing key "`+name+`"`) {
				t.Errorf("%s: err = %v, want one with %q", name, err, want.err)
			}
			if !strings.Contains(logs.String(), "key="+name+" ") {
				t.Errorf("%s: nothing logged about it", name)
			}
		case err != nil:
			t.Errorf("%s: %v", name, err)
		default:
			if signing, _ := got.Fingerprints(now); len(signing) != want.n {
				t.Errorf("%s: %d keys, want %d", name, len(signing), want.n)
			}
		}
	}
	if strings.Contains(logs.String(), kmstest.Token) {
		t.Error("the log holds the Vault token")
	}
	if _, _, ok, _ := rk.Keys("local"); ok {
		t.Error("a key of environment variables is listed as one Vault holds")
	}
	if _, _, ok, _ := (*format.RemoteKeys)(nil).Keys("pgp"); ok {
		t.Error("no RemoteKeys holds a key")
	}

	// Deps hands the signers to the repositories that may use them, of
	// the right kind only.
	d := format.Deps{SigningKeys: keys, RemoteKeys: rk}
	apk := config.Repository{Name: "alpine-internal", Format: config.FormatAPK, Type: config.TypeHosted, APK: &config.APKSettings{SigningKey: "alpine"}}
	signers, err := d.RSASigners(apk)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("index"))
	sig, err := signers.All()[0].Sign(sum)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := apksign.ParsePublicKeys(signers.All()[0].PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	// An index is signed over its SHA-256; Verify takes the data.
	if err := ring.Verify([]byte("index"), []apksign.Signature{{Hash: crypto.SHA256, Sig: sig}}); err != nil {
		t.Errorf("the apk signature made in Vault does not verify: %v", err)
	}
	apk.APK = &config.APKSettings{SigningKey: "pgp"}
	if _, err := d.RSASigners(apk); err == nil {
		t.Error("an OpenPGP key signs an apk repository")
	}
	// Vault down: the signature fails as unavailable; wrong: as a bad key.
	vault.SetFailure(http.StatusServiceUnavailable)
	if _, err := signers.All()[0].Sign(sum); !format.IsUnavailable(err) {
		t.Errorf("signing with Vault sealed: %v", err)
	}
	vault.SetFailure(0)
	vault.SetCorrupt(true)
	if out, err := signers.All()[0].Sign(sum); err == nil || out != nil || format.IsUnavailable(err) || !errors.Is(err, kms.ErrKey) {
		t.Errorf("a wrong signature: %x, %v", out, err)
	}
}
