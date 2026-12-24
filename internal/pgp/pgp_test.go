package pgp_test

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const releaseText = "Origin: Debian\nSuite: stable\nCodename: bookworm\n" +
	"- a line with a leading dash\nSHA256:\n e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 0 main/binary-amd64/Packages\n"

func keyring(t *testing.T, keys ...*testutil.PGPKey) *pgp.Keyring {
	t.Helper()
	var b bytes.Buffer
	for _, k := range keys {
		b.Write(k.PublicKey(t))
	}
	kr, err := pgp.ParseKeyring(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestParseKeyring(t *testing.T) {
	a, b := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	fp := func(k *testutil.PGPKey) string { return strings.ToUpper(hex.EncodeToString(k.Fingerprint())) }

	t.Run("binary", func(t *testing.T) {
		kr, err := pgp.ParseKeyring(append(a.PublicKey(t), b.PublicKey(t)...))
		if err != nil {
			t.Fatal(err)
		}
		if got := kr.Fingerprints(); len(got) != 2 || got[0] != fp(a) || got[1] != fp(b) {
			t.Errorf("fingerprints %v, want [%s %s]", got, fp(a), fp(b))
		}
	})
	t.Run("armored blocks", func(t *testing.T) {
		data := append(append([]byte("\n"), a.ArmoredPublicKey(t)...), b.ArmoredPublicKey(t)...)
		kr, err := pgp.ParseKeyring(data)
		if err != nil {
			t.Fatal(err)
		}
		if got := kr.Fingerprints(); len(got) != 2 || got[1] != fp(b) {
			t.Errorf("fingerprints %v", got)
		}
	})
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, "keyring"},
		{"garbage", []byte("not a key"), "keyring"},
		{"bad armor", []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!\n-----END PGP PUBLIC KEY BLOCK-----\n"), "armored key block 1"},
		{"signature armor", a.DetachSign(t, []byte("x"), true), "armored key block 1"},
		{"secret key", a.SecretKey(t), "secret key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pgp.ParseKeyring(tc.data)
			if !errors.Is(err, pgp.ErrMalformed) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ParseKeyring = %v, want ErrMalformed mentioning %q", err, tc.want)
			}
		})
	}
	t.Run("signature packets only", func(t *testing.T) {
		if _, err := pgp.ParseKeyring(a.DetachSign(t, []byte("x"), false)); !errors.Is(err, pgp.ErrMalformed) {
			t.Errorf("ParseKeyring = %v, want ErrMalformed", err)
		}
	})
}

func TestReadKeyringFiles(t *testing.T) {
	a, b := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	dir := t.TempDir()
	pa, pb, bad := filepath.Join(dir, "a.gpg"), filepath.Join(dir, "b.asc"), filepath.Join(dir, "bad.gpg")
	for p, data := range map[string][]byte{pa: a.PublicKey(t), pb: b.ArmoredPublicKey(t), bad: []byte("junk")} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kr, err := pgp.ReadKeyringFiles(pa, pb)
	if err != nil {
		t.Fatal(err)
	}
	if len(kr.Fingerprints()) != 2 {
		t.Errorf("fingerprints %v, want two", kr.Fingerprints())
	}
	signed := []byte("data")
	if _, err := kr.VerifyDetached(signed, b.DetachSign(t, signed, true), time.Now()); err != nil {
		t.Errorf("merged keyring does not verify the second file's key: %v", err)
	}
	if _, err := pgp.ReadKeyringFiles(); err == nil {
		t.Error("no paths: want an error")
	}
	if _, err := pgp.ReadKeyringFiles(filepath.Join(dir, "missing.gpg")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v, want ErrNotExist", err)
	}
	if _, err := pgp.ReadKeyringFiles(pa, bad); !errors.Is(err, pgp.ErrMalformed) || !strings.Contains(err.Error(), bad) {
		t.Errorf("bad file: %v, want ErrMalformed naming it", err)
	}
}

func TestMergeAndNil(t *testing.T) {
	a := testutil.NewPGPKey(t)
	kr := pgp.Merge(nil, keyring(t, a))
	if len(kr.Fingerprints()) != 1 {
		t.Errorf("Merge kept %d keys, want 1", len(kr.Fingerprints()))
	}
	var none *pgp.Keyring
	if none.Fingerprints() != nil {
		t.Error("nil keyring has fingerprints")
	}
	signed := []byte("x")
	if _, err := none.VerifyDetached(signed, a.DetachSign(t, signed, false), time.Now()); !errors.Is(err, pgp.ErrUnknownKey) {
		t.Errorf("nil keyring verify = %v, want ErrUnknownKey", err)
	}
	if _, err := pgp.Merge().VerifyDetached(signed, a.DetachSign(t, signed, false), time.Now()); !errors.Is(err, pgp.ErrUnknownKey) {
		t.Errorf("empty keyring verify = %v, want ErrUnknownKey", err)
	}
}

func TestVerifyDetached(t *testing.T) {
	key, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	kr := keyring(t, key)
	signed := []byte(releaseText)
	now := time.Now()

	for _, armored := range []bool{false, true} {
		s, err := kr.VerifyDetached(signed, key.DetachSign(t, signed, armored), now)
		if err != nil {
			t.Fatalf("armored=%v: %v", armored, err)
		}
		if s.Fingerprint != strings.ToUpper(hex.EncodeToString(key.Fingerprint())) || len(s.KeyID) != 16 || s.Created.IsZero() {
			t.Errorf("signature %+v", s)
		}
	}

	// A rollover: signed by an unknown key and by the trusted one.
	both := append(other.DetachSign(t, signed, false), key.DetachSign(t, signed, false)...)
	if _, err := kr.VerifyDetached(signed, both, now); err != nil {
		t.Errorf("two signatures, one trusted: %v", err)
	}

	for _, tc := range []struct {
		name   string
		signed []byte
		sig    []byte
		want   error
	}{
		{"empty signature", signed, nil, pgp.ErrUnsigned},
		{"blank signature", signed, []byte(" \n"), pgp.ErrUnsigned},
		{"tampered", append([]byte("X"), signed...), key.DetachSign(t, signed, false), pgp.ErrBadSignature},
		{"unknown key", signed, other.DetachSign(t, signed, true), pgp.ErrUnknownKey},
		{"garbage", signed, []byte{0xff, 0x00, 0x01}, pgp.ErrMalformed},
		{"bad armor", signed, []byte("-----BEGIN PGP SIGNATURE-----\n\n!!\n-----END PGP SIGNATURE-----\n"), pgp.ErrMalformed},
		{"key armor", signed, key.ArmoredPublicKey(t), pgp.ErrMalformed},
		{"truncated armor", signed, []byte("-----BEGIN PGP SIGNATURE-----\n\nwsBcBAABCAAQ"), pgp.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := kr.VerifyDetached(tc.signed, tc.sig, now); !errors.Is(err, tc.want) {
				t.Errorf("VerifyDetached = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyPolicy(t *testing.T) {
	signed := []byte(releaseText)
	now := time.Now()
	t.Run("sha1 refused", func(t *testing.T) {
		k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Hash: crypto.SHA1})
		if _, err := keyring(t, k).VerifyDetached(signed, k.DetachSign(t, signed, false), now); !errors.Is(err, pgp.ErrBadSignature) {
			t.Errorf("SHA-1 signature: %v, want ErrBadSignature", err)
		}
	})
	t.Run("weak rsa refused", func(t *testing.T) {
		k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 1024})
		_, err := keyring(t, k).VerifyDetached(signed, k.DetachSign(t, signed, false), now)
		if err == nil {
			t.Error("1024-bit RSA signature verified")
		}
	})
	t.Run("rsa 2048", func(t *testing.T) {
		k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 2048, Hash: crypto.SHA512})
		if _, err := keyring(t, k).VerifyDetached(signed, k.DetachSign(t, signed, true), now); err != nil {
			t.Errorf("RSA-2048 SHA-512 signature: %v", err)
		}
	})
	t.Run("expired key", func(t *testing.T) {
		created := now.Add(-48 * time.Hour)
		k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: created, Lifetime: time.Hour})
		sig := k.DetachSign(t, signed, false)
		// The signature was made while the key was valid.
		if _, err := keyring(t, k).VerifyDetached(signed, sig, now); err != nil {
			t.Errorf("signature made before the key expired: %v", err)
		}
		late := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: created, Lifetime: time.Hour})
		lateSig := late.DetachSignAt(t, signed, created.Add(2*time.Hour))
		if _, err := keyring(t, late).VerifyDetached(signed, lateSig, now); !errors.Is(err, pgp.ErrBadSignature) {
			t.Errorf("signature made after the key expired: %v, want ErrBadSignature", err)
		}
	})
}

func TestCheckUsable(t *testing.T) {
	now := time.Now()
	good := testutil.NewPGPKey(t)
	expired := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: now.Add(-48 * time.Hour), Lifetime: time.Hour})
	weak := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 1024})
	if err := keyring(t, good).CheckUsable(now); err != nil {
		t.Errorf("good key: %v", err)
	}
	if err := keyring(t, expired, good).CheckUsable(now); err != nil {
		t.Errorf("an expired key beside a good one: %v", err)
	}
	for name, kr := range map[string]*pgp.Keyring{"expired": keyring(t, expired), "weak rsa": keyring(t, weak), "empty": pgp.Merge(), "nil": nil} {
		if err := kr.CheckUsable(now); !errors.Is(err, pgp.ErrNoUsableKey) {
			t.Errorf("%s: %v, want ErrNoUsableKey", name, err)
		}
	}
}

func TestVerifyClearsigned(t *testing.T) {
	key, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	kr := keyring(t, key)
	now := time.Now()
	msg := key.Clearsign(t, []byte(releaseText))

	text, s, err := kr.VerifyClearsigned(msg, now)
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != strings.TrimSuffix(releaseText, "\n") && string(text) != releaseText {
		t.Errorf("text %q, want %q", text, releaseText)
	}
	if s.Fingerprint == "" {
		t.Error("no signer fingerprint")
	}

	tampered := bytes.Replace(msg, []byte("bookworm"), []byte("bullseye"), 1)
	for _, tc := range []struct {
		name string
		msg  []byte
		want error
	}{
		{"unsigned", []byte(releaseText), pgp.ErrUnsigned},
		{"prefix", append([]byte("Injected: yes\n"), msg...), pgp.ErrMalformed},
		{"suffix", append(append([]byte{}, msg...), []byte("Injected: yes\n")...), pgp.ErrMalformed},
		{"two messages", append(append([]byte{}, msg...), msg...), pgp.ErrMalformed},
		{"header only", []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n"), pgp.ErrMalformed},
		{"tampered", tampered, pgp.ErrBadSignature},
		{"unknown key", other.Clearsign(t, []byte(releaseText)), pgp.ErrUnknownKey},
		{"empty signature", emptySigBlock(), pgp.ErrUnsigned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := kr.VerifyClearsigned(tc.msg, now); !errors.Is(err, tc.want) {
				t.Errorf("VerifyClearsigned = %v, want %v", err, tc.want)
			}
		})
	}
	if _, _, err := kr.VerifyClearsigned(append(msg, "\n\n  \n"...), now); err != nil {
		t.Errorf("trailing whitespace refused: %v", err)
	}
}

func emptySigBlock() []byte {
	return []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n")
}
