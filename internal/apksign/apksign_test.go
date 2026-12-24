package apksign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // What Alpine signs with.
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T, bits int) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k, pemOf(t, k)
}

func pemOf(t *testing.T, k any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// TestSignVerify: what a Signer signs verifies with the public key it
// publishes, a changed byte does not, and SHA-1 is taken from an upstream.
func TestSignVerify(t *testing.T) {
	k, text := newKey(t, 2048)
	s, err := ParseSigningKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if again, err := ParseSigningKey(pkcs1); err != nil || again.KeyName() != s.KeyName() {
		t.Fatalf("the same key as PKCS#1: %v, %v", again, err)
	}
	if n := s.KeyName(); !strings.HasPrefix(n, "stowhouse-") || !strings.HasSuffix(n, ".rsa.pub") || !strings.Contains(n, s.Fingerprint()[:16]) {
		t.Errorf("key name %q of %s", n, s.Fingerprint())
	}
	_, other := newKey(t, 2048)
	o, err := ParseSigningKey([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := ParsePublicKeys(append(append([]byte("\n"), o.PublicKey()...), s.PublicKey()...))
	if err != nil || ring.Len() != 2 {
		t.Fatalf("two keys: %v", err)
	}
	data := []byte("index")
	sig, err := s.Sign(sha256.Sum256(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Verify(data, []Signature{{crypto.SHA512, sig}, {crypto.SHA256, sig}}); err != nil {
		t.Errorf("a good signature: %v", err)
	}
	sum := sha1.Sum(data) //nolint:gosec // What Alpine signs with.
	old, err := rsa.SignPKCS1v15(nil, k, crypto.SHA1, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Verify(data, []Signature{{crypto.SHA1, old}}); err != nil {
		t.Errorf("a SHA-1 signature: %v", err)
	}
	only, err := ParsePublicKeys(o.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"other data":     ring.Verify([]byte("indey"), []Signature{{crypto.SHA256, sig}}),
		"other hash":     ring.Verify(data, []Signature{{crypto.SHA512, sig}, {crypto.MD5, sig}}),
		"short":          ring.Verify(data, []Signature{{crypto.SHA256, sig[1:]}}),
		"no signature":   ring.Verify(data, nil),
		"an unknown key": only.Verify(data, []Signature{{crypto.SHA256, sig}}),
	} {
		if !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v, want ErrSignature", name, err)
		}
	}
	if m, err := Merge(ring, only); err != nil || m.Len() != 2 {
		t.Errorf("merged: %d keys, %v", m.Len(), err)
	}
}

func TestParsePublicKeysRefuses(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := func(k any) string {
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	_, private := newKey(t, 2048)
	small, _ := newKey(t, 1024)
	for name, in := range map[string]string{
		"empty": " \n", "text": "hello", "text before": "x\n" + pub(&ec.PublicKey), "a private key": private,
		"an EC key": pub(&ec.PublicKey), "a small key": pub(&small.PublicKey), "a large file": strings.Repeat("\n", maxKeyBytes+1),
	} {
		if _, err := ParsePublicKeys([]byte(in)); !errors.Is(err, ErrPublicKey) {
			t.Errorf("%s: %v, want ErrPublicKey", name, err)
		}
	}
}

// TestReadSigners: errors name the variable and never hold the key.
func TestReadSigners(t *testing.T) {
	_, a := newKey(t, 2048)
	_, b := newKey(t, 2048)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, small := newKey(t, 1024)
	env := map[string]string{ //nolint:gosec // The OpenPGP one is no key.
		"A": a, "B": b, "A2": a, "EC": pemOf(t, ec), "SMALL": small, "TWO": a + b, "BAD": strings.Replace(a, "M", "N", 1),
		"PGP":  "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxyz\n-----END PGP PRIVATE KEY BLOCK-----\n",
		"PASS": string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")})),
	}
	getenv := func(n string) string { return env[n] }
	s, err := ReadSigners([]string{"A", "B"}, getenv)
	if err != nil {
		t.Fatal(err)
	}
	signing, expired := s.Fingerprints(time.Now())
	if len(signing) != 2 || signing[0] == signing[1] || len(expired) != 0 || s.All()[0].Fingerprint() != signing[0] {
		t.Errorf("fingerprints %v, %v", signing, expired)
	}
	for _, names := range [][]string{nil, {"UNSET"}, {"A", "A2"}, {"EC"}, {"SMALL"}, {"TWO"}, {"BAD"}, {"PGP"}, {"PASS"}} {
		_, err := ReadSigners(names, getenv)
		if !errors.Is(err, ErrSigningKey) {
			t.Errorf("%v: %v, want ErrSigningKey", names, err)
			continue
		}
		if len(names) > 0 && !strings.Contains(err.Error(), names[len(names)-1]) {
			t.Errorf("%v: %v does not name the variable", names, err)
		}
		for _, line := range strings.Split(a, "\n")[1:4] {
			if strings.Contains(err.Error(), line) {
				t.Errorf("%v: the error holds key material", names)
			}
		}
	}
	if !IsPrivateKey(a) || IsPrivateKey(env["PGP"]) || IsPrivateKey("x") || bytes.Contains(s.All()[0].PublicKey(), []byte("PRIVATE")) {
		t.Error("a key's kind")
	}
}
