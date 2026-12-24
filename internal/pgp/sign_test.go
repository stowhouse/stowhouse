package pgp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func TestSignerSignaturesVerify(t *testing.T) {
	k := testutil.NewPGPKey(t)
	now := time.Now()
	for name, data := range map[string][]byte{"armored": k.SecretKey(t), "binary": dearmor(t, k.SecretKey(t))} {
		t.Run(name, func(t *testing.T) {
			s, err := pgp.ParseSigningKey(data, now)
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.ToUpper(hexOf(k.Fingerprint())); s.Fingerprint() != want {
				t.Errorf("Fingerprint = %s, want %s", s.Fingerprint(), want)
			}
			// The public key a client installs verifies both signatures.
			kr, err := pgp.ParseKeyring(s.ArmoredPublicKey())
			if err != nil {
				t.Fatal(err)
			}
			in, err := s.Clearsign([]byte(releaseText), now)
			if err != nil {
				t.Fatal(err)
			}
			text, sig, err := kr.VerifyClearsigned(in, now)
			if err != nil {
				t.Fatal(err)
			}
			if string(text) != releaseText {
				t.Errorf("clearsigned text = %q", text)
			}
			if sig.Fingerprint != s.Fingerprint() {
				t.Errorf("signed by %s", sig.Fingerprint)
			}
			det, err := s.DetachSign([]byte(releaseText), now)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(det, []byte("-----BEGIN PGP SIGNATURE-----")) {
				t.Errorf("detached signature is not armored: %.40q", det)
			}
			if _, err := s.Keyring().VerifyDetached([]byte(releaseText), det, now); err != nil {
				t.Fatal(err)
			}
			if _, err := kr.VerifyDetached([]byte(releaseText+"x"), det, now); !errors.Is(err, pgp.ErrBadSignature) {
				t.Errorf("tampered text: %v, want ErrBadSignature", err)
			}
		})
	}
}

func TestParseSigningKeyRefuses(t *testing.T) {
	now := time.Now()
	k := testutil.NewPGPKey(t)
	expired := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: now.Add(-48 * time.Hour), Lifetime: time.Hour})
	weak := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 1024})
	two := append(append([]byte{}, dearmor(t, k.SecretKey(t))...), dearmor(t, testutil.NewPGPKey(t).SecretKey(t))...)
	cases := map[string]struct {
		data []byte
		want string
	}{
		"garbage":   {[]byte("not a key"), "not an OpenPGP secret key"},
		"empty":     {nil, "exactly one key, got 0"},
		"public":    {k.ArmoredPublicKey(t), "is a public key"},
		"two keys":  {two, "exactly one key, got 2"},
		"expired":   {expired.SecretKey(t), "no secret key that can sign now"},
		"weak RSA":  {weak.SecretKey(t), "no secret key that can sign now"},
		"encrypted": {encrypted(t, k), "passphrase"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := pgp.ParseSigningKey(c.data, now)
			if !errors.Is(err, pgp.ErrSigningKey) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want ErrSigningKey with %q", err, c.want)
			}
		})
	}
}

func TestSignerRefusesSigningWhenKeyExpired(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: created, Lifetime: 2 * time.Hour})
	s, err := pgp.ParseSigningKey(k.SecretKey(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	later := created.Add(3 * time.Hour)
	if _, err := s.Clearsign([]byte("x"), later); !errors.Is(err, pgp.ErrSigningKey) {
		t.Errorf("Clearsign after expiry: %v", err)
	}
	if _, err := s.DetachSign([]byte("x"), later); !errors.Is(err, pgp.ErrSigningKey) {
		t.Errorf("DetachSign after expiry: %v", err)
	}
}

func dearmor(t *testing.T, b []byte) []byte {
	t.Helper()
	blk, err := armor.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := out.ReadFrom(blk.Body); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func encrypted(t *testing.T, k *testutil.PGPKey) []byte {
	t.Helper()
	el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(k.SecretKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := el[0].EncryptPrivateKeys([]byte("pass"), nil); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := el[0].SerializePrivateWithoutSigning(&b, nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

func TestSignerFromEnv(t *testing.T) {
	const env = "STOWHOUSE_TEST_PGP_SIGNER_FROM_ENV"
	k := testutil.NewPGPKey(t)
	t.Setenv(env, string(k.SecretKey(t)))
	if s, err := pgp.SignerFromEnv(env, time.Now()); err != nil || s.Fingerprint() == "" {
		t.Fatalf("SignerFromEnv = %v", err)
	}
	t.Setenv(env, "  ")
	if _, err := pgp.SignerFromEnv(env, time.Now()); !errors.Is(err, pgp.ErrSigningKey) || !strings.Contains(err.Error(), "holds no signing key") {
		t.Errorf("blank variable: %v", err)
	}
	if _, err := pgp.SignerFromEnv("", time.Now()); !errors.Is(err, pgp.ErrSigningKey) {
		t.Errorf("no variable named: %v", err)
	}
	const secret = "secret-material-not-a-key"
	t.Setenv(env, secret)
	if _, err := pgp.SignerFromEnv(env, time.Now()); !errors.Is(err, pgp.ErrSigningKey) || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), env) {
		t.Errorf("garbage key: %v", err)
	}
}
