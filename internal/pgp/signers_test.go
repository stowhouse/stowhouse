package pgp_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const sigBegin = "-----BEGIN PGP SIGNATURE-----"

// envOf is a getenv over vars.
func envOf(vars map[string]string) func(string) string {
	return func(name string) string { return vars[name] }
}

// hasChecksum reports whether every armored block of b ends with the CRC
// line that GnuPG before 2.4 needs.
func hasChecksum(b []byte) bool {
	n := 0
	for block := range strings.SplitSeq(string(b), "-----END PGP SIGNATURE-----") {
		lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
		if last := lines[len(lines)-1]; len(last) == 5 && last[0] == '=' {
			n++
		}
	}
	return n > 0 && n == strings.Count(string(b), sigBegin)
}

// TestSignersTwoKeys checks that what two keys sign verifies with either
// alone, in the forms apt and rpm read (ADR 0111).
func TestSignersTwoKeys(t *testing.T) {
	now := time.Now()
	for name, o := range map[string]testutil.PGPKeyOptions{"ed25519": {}, "rsa3072": {RSABits: 3072}} {
		t.Run(name, func(t *testing.T) {
			cur, next := testutil.NewPGPKeyWith(t, o), testutil.NewPGPKeyWith(t, o)
			s, err := pgp.ReadSigners([]string{"CUR", "NEXT"}, envOf(map[string]string{"CUR": string(cur.SecretKey(t)), "NEXT": string(next.SecretKey(t))}), now)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{strings.ToUpper(hexOf(cur.Fingerprint())), strings.ToUpper(hexOf(next.Fingerprint()))}
			if signing, expired := s.Fingerprints(now); !slices.Equal(signing, want) || len(expired) != 0 {
				t.Errorf("Fingerprints = %v, %v, want %v in the order given", signing, expired, want)
			}
			text := []byte(releaseText)
			in, err := s.Clearsign(text, now)
			if err != nil {
				t.Fatal(err)
			}
			det, err := s.DetachSign(text, now)
			if err != nil {
				t.Fatal(err)
			}
			each, err := s.DetachSignEach(text, now)
			if err != nil {
				t.Fatal(err)
			}
			for what, b := range map[string][]byte{"clearsigned": in, "detached": det, "one each": each} {
				if !hasChecksum(b) {
					t.Errorf("%s: a block has no checksum:\n%s", what, b)
				}
			}
			if a, b, c := bytes.Count(in, []byte(sigBegin)), bytes.Count(det, []byte(sigBegin)), bytes.Count(each, []byte(sigBegin)); a != 1 || b != 1 || c != 2 {
				t.Errorf("signature blocks = %d, %d, %d, want 1, 1, 2", a, b, c)
			}
			second := each[bytes.LastIndex(each, []byte(sigBegin)):]
			for i, k := range []*testutil.PGPKey{cur, next} {
				kr, err := pgp.ParseKeyring(k.ArmoredPublicKey(t))
				if err != nil {
					t.Fatal(err)
				}
				if got, sig, err := kr.VerifyClearsigned(in, now); err != nil || string(got) != releaseText || sig.Fingerprint != want[i] {
					t.Errorf("clearsigned, key %d alone: %v, by %s", i, err, sig.Fingerprint)
				}
				if _, err := kr.VerifyDetached(text, det, now); err != nil {
					t.Errorf("detached, key %d alone: %v", i, err)
				}
				// The first block is the first key's: dnf5 reads no other.
				if _, err := kr.VerifyDetached(text, [][]byte{each, second}[i], now); err != nil {
					t.Errorf("block %d of one each: %v", i, err)
				}
			}
			for what, c := range map[string]struct {
				b      []byte
				blocks int
			}{"one block": {s.PublicKeyBlock(now), 1}, "two blocks": {s.PublicKeyBlocks(now), 2}} {
				if n := bytes.Count(c.b, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")); n != c.blocks || bytes.Contains(c.b, []byte("PRIVATE")) {
					t.Errorf("%s: %d blocks:\n%s", what, n, c.b)
				}
			}
			kr, err := pgp.ParseKeyring(s.PublicKeyBlock(now))
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range []*testutil.PGPKey{cur, next} {
				if _, err := kr.VerifyDetached(text, k.DetachSign(t, text, true), now); err != nil {
					t.Errorf("the public key file lacks a key: %v", err)
				}
			}
		})
	}
}

// TestSignersOneKey checks that one key gives what a Signer gives, in
// the same form: a configuration without a second key changes nothing.
func TestSignersOneKey(t *testing.T) {
	now := time.Now()
	k := testutil.NewPGPKey(t)
	s, err := pgp.ReadSigners([]string{"K"}, envOf(map[string]string{"K": string(k.SecretKey(t))}), now)
	if err != nil {
		t.Fatal(err)
	}
	one, err := pgp.ParseSigningKey(k.SecretKey(t), now)
	if err != nil {
		t.Fatal(err)
	}
	pub := one.ArmoredPublicKey()
	if !bytes.Equal(s.PublicKeyBlock(now), pub) || !bytes.Equal(s.PublicKeyBlocks(now), pub) {
		t.Error("the public key file of one key changed")
	}
	want, err := one.DetachSign([]byte(releaseText), now)
	if err != nil {
		t.Fatal(err)
	}
	for what, sign := range map[string]func([]byte, time.Time) ([]byte, error){"DetachSign": s.DetachSign, "DetachSignEach": s.DetachSignEach} {
		got, err := sign([]byte(releaseText), now)
		if err != nil {
			t.Fatal(err)
		}
		if hasChecksum(got) != hasChecksum(want) || bytes.Count(got, []byte("\n")) != bytes.Count(want, []byte("\n")) {
			t.Errorf("%s of one key has another form than before:\n%s\nwas\n%s", what, got, want)
		}
	}
}

func TestReadSignersRefuses(t *testing.T) {
	now := time.Now()
	old := testutil.PGPKeyOptions{Created: now.Add(-48 * time.Hour), Lifetime: time.Hour}
	cur, gone, gone2 := testutil.NewPGPKey(t), testutil.NewPGPKeyWith(t, old), testutil.NewPGPKeyWith(t, old)
	const material = "secret-material"
	env := envOf(map[string]string{"CUR": string(cur.SecretKey(t)), "SAME": "\n" + string(cur.SecretKey(t)), "GONE": string(gone.SecretKey(t)),
		"GONE2": string(gone2.SecretKey(t)), "BAD": material})
	for _, c := range []struct {
		names []string
		want  string
	}{
		{nil, "no environment variable is named"},
		{[]string{"CUR", "SAME"}, "CUR and SAME hold the same key"},
		{[]string{"CUR", "UNSET"}, `"UNSET" holds no signing key`},
		{[]string{"BAD", "CUR"}, "BAD: "},
		{[]string{"GONE"}, "no secret key that can sign now"},
		{[]string{"GONE", "GONE2"}, "GONE2: "},
	} {
		_, err := pgp.ReadSigners(c.names, env, now)
		if !errors.Is(err, pgp.ErrSigningKey) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want ErrSigningKey with %q", c.names, err, c.want)
		} else if strings.Contains(err.Error(), material) || strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Errorf("%v: the error holds key material: %v", c.names, err)
		}
	}

	// Beside a key that signs, an expired one is left out of everything.
	s, err := pgp.ReadSigners([]string{"GONE", "CUR"}, env, now)
	if err != nil {
		t.Fatal(err)
	}
	if signing, expired := s.Fingerprints(now); len(signing) != 1 || len(expired) != 1 || expired[0] != strings.ToUpper(hexOf(gone.Fingerprint())) {
		t.Errorf("Fingerprints = %v, %v", signing, expired)
	}
	one, err := pgp.ParseSigningKey(cur.SecretKey(t), now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKeyBlocks(now), one.ArmoredPublicKey()) {
		t.Error("the expired key is still published")
	}
	sig, err := s.DetachSignEach([]byte(releaseText), now)
	if err != nil || bytes.Count(sig, []byte(sigBegin)) != 1 {
		t.Errorf("signatures = %s, %v, want one", sig, err)
	}
	if _, err := one.Keyring().VerifyDetached([]byte(releaseText), sig, now); err != nil {
		t.Error(err)
	}
}
