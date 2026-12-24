package testutil

import (
	"bytes"
	"crypto"
	"math"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// PGPKey is an OpenPGP signing key made for a test, standing in for a
// package repository's archive signing key (internal/pgp, apt).
type PGPKey struct {
	entity *openpgp.Entity
	hash   crypto.Hash
	now    time.Time
}

// PGPKeyOptions shape NewPGPKeyWith's key. The zero value is an Ed25519
// key signing with SHA-256 now.
type PGPKeyOptions struct {
	// RSABits, when positive, makes an RSA key of that size instead.
	RSABits int
	// Hash is the hash signatures use; zero means SHA-256.
	Hash crypto.Hash
	// Created is the key's creation time and the time of every signature
	// it makes; zero means now. Lifetime, when positive, makes the key
	// expire that long after Created.
	Created  time.Time
	Lifetime time.Duration
}

// NewPGPKey returns a fresh Ed25519 signing key (legacy EdDSA, which gpgv
// and sqv verify) named after the test.
func NewPGPKey(t testing.TB) *PGPKey { return NewPGPKeyWith(t, PGPKeyOptions{}) }

// NewPGPKeyWith returns a fresh signing key shaped by o.
func NewPGPKeyWith(t testing.TB, o PGPKeyOptions) *PGPKey {
	t.Helper()
	if o.Hash == 0 {
		o.Hash = crypto.SHA256
	}
	if o.Created.IsZero() {
		o.Created = time.Now().Add(-time.Minute)
	}
	cfg := &packet.Config{
		Algorithm:   packet.PubKeyAlgoEdDSA,
		Curve:       packet.Curve25519,
		DefaultHash: crypto.SHA256, // the self-signatures; o.Hash signs data
		Time:        func() time.Time { return o.Created },
	}
	if o.RSABits > 0 {
		cfg.Algorithm, cfg.RSABits = packet.PubKeyAlgoRSA, o.RSABits
	}
	if o.Lifetime > 0 {
		cfg.KeyLifetimeSecs = uint32(min(o.Lifetime/time.Second, math.MaxUint32)) //nolint:gosec // Bounded by min.
	}
	e, err := openpgp.NewEntity("stowhouse test archive key", "", "archive@example.invalid", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &PGPKey{entity: e, hash: o.Hash, now: o.Created}
}

// Renew makes the key say of itself, as of at, that it expires after
// lifetime, counted from its creation, and forget what it said before, as
// the copy of a renewed key that a registry hands out.
func (k *PGPKey) Renew(t testing.TB, at time.Time, lifetime time.Duration) {
	t.Helper()
	cfg := k.configAt(at)
	secs := uint32(min(lifetime/time.Second, math.MaxUint32)) //nolint:gosec // Bounded by min.
	for _, id := range k.entity.Identities {
		// The library's ReSign keeps the time of the old statement.
		sig := id.SelfCertifications[len(id.SelfCertifications)-1].Packet
		sig.CreationTime, sig.KeyLifetimeSecs = at, &secs
		if err := id.ReSign(cfg); err != nil {
			t.Fatal(err)
		}
	}
}

// Revoke makes the key revoke itself as of at, for reason.
func (k *PGPKey) Revoke(t testing.TB, at time.Time, reason packet.ReasonForRevocation) {
	t.Helper()
	if err := k.entity.Revoke(reason, "", k.configAt(at)); err != nil {
		t.Fatal(err)
	}
}

func (k *PGPKey) config() *packet.Config { return k.configAt(k.now) }

func (k *PGPKey) configAt(at time.Time) *packet.Config {
	deterministic := false // the salt notation has no length for SHA-1
	return &packet.Config{DefaultHash: k.hash, Time: func() time.Time { return at }, NonDeterministicSignaturesViaNotation: &deterministic}
}

// PublicKey returns the public key as binary packets, the form of a .gpg
// keyring file apt's signed-by option takes.
func (k *PGPKey) PublicKey(t testing.TB) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := k.entity.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// ArmoredPublicKey returns the public key ASCII-armored, as in an .asc
// file.
func (k *PGPKey) ArmoredPublicKey(t testing.TB) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.entity.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return append(b.Bytes(), '\n')
}

// SecretKey returns the key with its secret part, armored: a keyring an
// operator must not configure.
func (k *PGPKey) SecretKey(t testing.TB) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.entity.SerializePrivateWithoutSigning(w, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Fingerprint returns the primary key's fingerprint as raw bytes.
func (k *PGPKey) Fingerprint() []byte { return k.entity.PrimaryKey.Fingerprint }

// Clearsign returns text clearsigned by the key, as in an InRelease file.
func (k *PGPKey) Clearsign(t testing.TB, text []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := clearsign.Encode(&b, k.entity.PrivateKey, k.config())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(text); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return append(b.Bytes(), '\n')
}

// DetachSignAt returns a binary detached signature by the key over data
// dated at. It signs at the packet level, bypassing the library's signing
// policy, so a test can make the signatures a verifier must refuse: a
// SHA-1 one, one by a weak RSA key, one made after the key expired.
func (k *PGPKey) DetachSignAt(t testing.TB, data []byte, at time.Time) []byte {
	t.Helper()
	priv := k.entity.PrivateKey
	sig := &packet.Signature{
		SigType:      packet.SigTypeBinary,
		PubKeyAlgo:   priv.PubKeyAlgo,
		Hash:         k.hash,
		CreationTime: at,
		IssuerKeyId:  &priv.KeyId,
	}
	cfg := k.configAt(at)
	h, err := sig.PrepareSign(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.Write(data)
	if err := sig.Sign(h, priv, cfg); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := sig.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// DetachSign returns a detached signature by the key over data, binary,
// or armored as in a Release.gpg file.
func (k *PGPKey) DetachSign(t testing.TB, data []byte, armored bool) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write(k.DetachSignAt(t, data, k.now))
	if !armored {
		return b.Bytes()
	}
	var out bytes.Buffer
	w, err := armor.Encode(&out, openpgp.SignatureType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return append(out.Bytes(), '\n')
}
