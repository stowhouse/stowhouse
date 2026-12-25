package pgp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// remoteKey hides a local key behind crypto.Signer alone, as a key
// management service's signer is, and counts or spoils its signatures.
type remoteKey struct {
	key     crypto.Signer
	calls   int
	fail    error
	corrupt bool
}

func (r *remoteKey) Public() crypto.PublicKey { return r.key.Public() }

func (r *remoteKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.calls++
	if r.fail != nil {
		return nil, r.fail
	}
	sig, err := r.key.Sign(rand.Reader, digest, opts)
	if err == nil && r.corrupt {
		sig[len(sig)-1] ^= 1
	}
	return sig, err
}

var remoteCreated = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func newRemoteRSA(t *testing.T) *remoteKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &remoteKey{key: k}
}

// TestRemoteSignerSignsAsALocalKey: what a remote RSA key signs
// verifies with the public key it publishes, under the same policy
// upstream signatures are verified by.
func TestRemoteSignerSignsAsALocalKey(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for name, key := range map[string]*remoteKey{"rsa": newRemoteRSA(t)} {
		s, err := NewRemoteSigner(key, "Example Repository <repo@example.com>", remoteCreated)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if key.calls != 1 {
			t.Errorf("%s: building the key took %d signatures, want one (the self-certification)", name, key.calls)
		}
		ring, err := ParseKeyring(s.ArmoredPublicKey())
		if err != nil {
			t.Fatalf("%s: the published key does not parse: %v", name, err)
		}
		signers, err := NewSigners(s)
		if err != nil {
			t.Fatal(err)
		}
		text := []byte("Origin: stowhouse\nSuite: stable\n")
		in, err := signers.Clearsign(text, now)
		if err != nil {
			t.Fatalf("%s: clearsign: %v", name, err)
		}
		got, sig, err := ring.VerifyClearsigned(in, now)
		if err != nil || !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(text)) {
			t.Errorf("%s: the clearsigned text does not verify: %v", name, err)
		}
		if !strings.EqualFold(sig.Fingerprint, s.Fingerprint()) {
			t.Errorf("%s: signed by %s, not %s", name, sig.Fingerprint, s.Fingerprint())
		}
		det, err := signers.DetachSign(text, now)
		if err != nil {
			t.Fatalf("%s: detach sign: %v", name, err)
		}
		if _, err := ring.VerifyDetached(text, det, now); err != nil {
			t.Errorf("%s: the detached signature does not verify: %v", name, err)
		}
		each, err := signers.DetachSignEach(text, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ring.VerifyDetached(text, each, now); err != nil {
			t.Errorf("%s: DetachSignEach does not verify: %v", name, err)
		}
		if _, err := ring.VerifyDetached([]byte("another text"), det, now); err == nil {
			t.Errorf("%s: a signature verified over another text", name)
		}
		if signing, expired := signers.Fingerprints(now); len(signing) != 1 || len(expired) != 0 {
			t.Errorf("%s: fingerprints %v, expired %v", name, signing, expired)
		}
	}
}

// TestRemoteSignerIsTheSameKeyEverywhere: the fingerprint follows from the
// public key and the creation time, and an RSA key's published form is the
// same bytes on every replica.
func TestRemoteSignerIsTheSameKeyEverywhere(t *testing.T) {
	key := newRemoteRSA(t)
	a, err := NewRemoteSigner(key, "Example <repo@example.com>", remoteCreated)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRemoteSigner(key, "Example <repo@example.com>", remoteCreated)
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() != b.Fingerprint() || !bytes.Equal(a.ArmoredPublicKey(), b.ArmoredPublicKey()) {
		t.Error("two replicas state different keys")
	}
	c, err := NewRemoteSigner(key, "Example <repo@example.com>", remoteCreated.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if c.Fingerprint() == a.Fingerprint() {
		t.Error("another creation time gave the same fingerprint")
	}
	if _, err := NewSigners(a, b); !errors.Is(err, ErrSigningKey) {
		t.Errorf("the same key twice: %v", err)
	}
	if _, err := NewSigners(); !errors.Is(err, ErrSigningKey) {
		t.Errorf("no key: %v", err)
	}
}

// TestRemoteSignerRefusals: a key that cannot make OpenPGP signatures, a
// signer that fails, and one whose signatures are not its key's.
func TestRemoteSignerRefusals(t *testing.T) {
	good := newRemoteRSA(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // The key that must be refused.
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	down := newRemoteRSA(t)
	down.fail = errors.New("vault is sealed")
	liar := newRemoteRSA(t)
	liar.corrupt = true
	const uid = "Example <repo@example.com>"
	for name, tc := range map[string]struct {
		key     crypto.Signer
		uid     string
		created time.Time
		text    string
	}{
		"small rsa":         {&remoteKey{key: small}, uid, remoteCreated, "1024 bits"},
		"ed25519":           {&remoteKey{key: ed}, uid, remoteCreated, "need an RSA key"},
		"ecdsa":             {&remoteKey{key: p256}, uid, remoteCreated, "need an RSA key"},
		"no name":           {good, "repo@example.com", remoteCreated, "user ID"},
		"not an address":    {good, "Example Repository", remoteCreated, "user ID"},
		"no creation time":  {good, uid, time.Time{}, "creation time"},
		"before 1970":       {good, uid, time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC), "creation time"},
		"after 2106":        {good, uid, time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC), "creation time"},
		"signer fails":      {down, uid, remoteCreated, "vault is sealed"},
		"signer lies":       {liar, uid, remoteCreated, "does not verify"},
		"user id with a nl": {good, "Example\nX <repo@example.com>", remoteCreated, "user ID"},
	} {
		_, err := NewRemoteSigner(tc.key, tc.uid, tc.created)
		if err == nil || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: err = %v, want one with %q", name, err, tc.text)
		}
	}
	// A signer that fails later fails the signature, and nothing unsigned
	// comes back.
	s, err := NewRemoteSigner(good, uid, remoteCreated)
	if err != nil {
		t.Fatal(err)
	}
	good.fail = errors.New("vault is sealed")
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	if out, err := s.Clearsign([]byte("text\n"), now); err == nil || out != nil || !errors.Is(err, good.fail) {
		t.Errorf("clearsign with a failing signer: %q, %v", out, err)
	}
	if out, err := s.DetachSign([]byte("text\n"), now); err == nil || out != nil {
		t.Errorf("detach sign with a failing signer: %q, %v", out, err)
	}
}
