package pgp_test

import (
	"errors"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// knownErr reports whether err is one of the package's documented errors.
func knownErr(err error) bool {
	return errors.Is(err, pgp.ErrMalformed) || errors.Is(err, pgp.ErrUnsigned) ||
		errors.Is(err, pgp.ErrUnknownKey) || errors.Is(err, pgp.ErrBadSignature)
}

// FuzzParseKeyring checks that keyring parsing never panics and fails
// only with ErrMalformed.
func FuzzParseKeyring(f *testing.F) {
	k := testutil.NewPGPKey(f)
	f.Add(k.PublicKey(f))
	f.Add(k.ArmoredPublicKey(f))
	f.Add(append(k.ArmoredPublicKey(f), k.ArmoredPublicKey(f)...))
	f.Add([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\n"))
	f.Add([]byte{0x99, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		kr, err := pgp.ParseKeyring(data)
		if err != nil {
			if !errors.Is(err, pgp.ErrMalformed) {
				t.Fatalf("error %v does not wrap ErrMalformed", err)
			}
			return
		}
		if len(kr.Fingerprints()) == 0 {
			t.Fatal("a parsed keyring holds no key")
		}
	})
}

// FuzzVerifyClearsigned checks that a clearsigned message either verifies
// against the keyring, with its text returned, or fails with a documented
// error; and that nothing but the one key's signature ever verifies.
func FuzzVerifyClearsigned(f *testing.F) {
	k := testutil.NewPGPKey(f)
	kr, err := pgp.ParseKeyring(k.PublicKey(f))
	if err != nil {
		f.Fatal(err)
	}
	signed := k.Clearsign(f, []byte(releaseText))
	f.Add(signed)
	f.Add(testutil.NewPGPKey(f).Clearsign(f, []byte(releaseText)))
	f.Add([]byte(releaseText))
	f.Add(emptySigBlock())
	now := time.Now()
	f.Fuzz(func(t *testing.T, msg []byte) {
		text, s, err := kr.VerifyClearsigned(msg, now)
		if err != nil {
			if !knownErr(err) {
				t.Fatalf("undocumented error %v", err)
			}
			return
		}
		if s.Fingerprint != kr.Fingerprints()[0] {
			t.Fatalf("verified by %q, not the keyring's key", s.Fingerprint)
		}
		_ = text
	})
}

// FuzzVerifyDetached is FuzzVerifyClearsigned for detached signatures,
// fuzzing the signed bytes and the signature together.
func FuzzVerifyDetached(f *testing.F) {
	k := testutil.NewPGPKey(f)
	kr, err := pgp.ParseKeyring(k.PublicKey(f))
	if err != nil {
		f.Fatal(err)
	}
	data := []byte(releaseText)
	f.Add(data, k.DetachSign(f, data, false))
	f.Add(data, k.DetachSign(f, data, true))
	f.Add(data, []byte{})
	f.Add([]byte{}, []byte("-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"))
	now := time.Now()
	f.Fuzz(func(t *testing.T, signed, sig []byte) {
		s, err := kr.VerifyDetached(signed, sig, now)
		if err != nil {
			if !knownErr(err) {
				t.Fatalf("undocumented error %v", err)
			}
			return
		}
		if s.Fingerprint != kr.Fingerprints()[0] {
			t.Fatalf("verified by %q, not the keyring's key", s.Fingerprint)
		}
	})
}
