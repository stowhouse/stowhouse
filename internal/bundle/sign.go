package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Signing (ADR 0039 section 3). bundle.sig holds a list of Ed25519
// signatures over the exact bytes of bundle.json, so a bundle can be
// signed with an old and a new key while trusted keys rotate. The chain
// from a signature to every byte is: signature, manifest, the part digests
// and blob list digest it lists, the blob entry names, the blob content.

// Signature algorithms of format version 1. An Ed25519 entry is a
// signature by a long-lived key; a sigstore entry is a keyless signature,
// a sigstore bundle (Fulcio certificate, Rekor entry) over the manifest
// (ADR 0039, amendment of #167).
const (
	AlgEd25519  = "ed25519"
	AlgSigstore = "sigstore"
)

// ErrUnsigned is wrapped by Verify's error for a bundle with no signature,
// which only VerifyOptions.AllowUnsigned accepts.
var ErrUnsigned = errors.New("bundle is not signed")

// Signatures is bundle.sig.
type Signatures struct {
	Signatures []Signature `json:"signatures"`
}

// Signature is one signature over bundle.json.
type Signature struct {
	Alg string `json:"alg"`
	// KeyID is the lowercase hex SHA-256 of the signing key's PKIX
	// public key (ed25519 only).
	KeyID string `json:"key_id,omitempty"`
	// Sig is the signature, base64 in JSON (ed25519 only).
	Sig []byte `json:"sig,omitempty"`
	// Bundle is the sigstore bundle, a message signature over the SHA-256
	// of bundle.json (sigstore only).
	Bundle json.RawMessage `json:"bundle,omitempty"`
}

// KeyID returns the key id of pub: the hex SHA-256 of its PKIX encoding.
func KeyID(pub ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// Only a key of the wrong length fails, which the parsers never
		// return.
		panic(fmt.Sprintf("bundle: marshal ed25519 public key: %v", err))
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ParsePrivateKey decodes a PKCS#8 PEM Ed25519 private key ("PRIVATE
// KEY"), as `openssl genpkey -algorithm ed25519` writes it. Errors never
// contain key material.
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("bundle: signing key is not one PEM block of type PRIVATE KEY (PKCS#8)")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("bundle: signing key is not a valid PKCS#8 key")
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("bundle: signing key is not an Ed25519 key")
	}
	return ek, nil
}

// PrivateKeysFromEnv returns the keys (ParsePrivateKey) that the environment
// variables names hold.
func PrivateKeysFromEnv(names []string, getenv func(string) string) ([]ed25519.PrivateKey, error) {
	keys := make([]ed25519.PrivateKey, 0, len(names))
	for _, name := range names {
		v := getenv(name)
		if v == "" {
			return nil, fmt.Errorf("environment variable %s, which should hold a signing key, is unset or empty", name)
		}
		k, err := ParsePrivateKey([]byte(v))
		if err != nil {
			return nil, fmt.Errorf("environment variable %s: %w", name, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// ParsePublicKey decodes a PKIX PEM Ed25519 public key ("PUBLIC KEY"), as
// `openssl pkey -pubout` writes it.
func ParsePublicKey(b []byte) (ed25519.PublicKey, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("bundle: trusted key is not one PEM block of type PUBLIC KEY (PKIX)")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("bundle: trusted key: %w", err)
	}
	ek, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("bundle: trusted key is not an Ed25519 key")
	}
	return ek, nil
}

// sign returns bundle.sig for manifest, signed by every key in order.
func sign(manifest []byte, keys []ed25519.PrivateKey) ([]byte, error) {
	return signWith(context.Background(), manifest, keys, nil)
}

// signWith returns bundle.sig for manifest, signed by every key in order and,
// when keyless is set, by the sigstore bundle it returns.
func signWith(ctx context.Context, manifest []byte, keys []ed25519.PrivateKey, keyless KeylessSigner) ([]byte, error) {
	s := Signatures{Signatures: []Signature{}}
	for _, k := range keys {
		pub := k.Public().(ed25519.PublicKey) //nolint:forcetypeassert // An Ed25519 private key's public key is always one.
		s.Signatures = append(s.Signatures, Signature{Alg: AlgEd25519, KeyID: KeyID(pub), Sig: ed25519.Sign(k, manifest)})
	}
	if keyless != nil {
		b, err := keyless(ctx, manifest)
		if err != nil {
			return nil, fmt.Errorf("bundle: keyless signature: %w", err)
		}
		if _, err := sigstore.ParseBundle(b); err != nil {
			return nil, fmt.Errorf("bundle: keyless signature: %w", err)
		}
		s.Signatures = append(s.Signatures, Signature{Alg: AlgSigstore, Bundle: b})
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("bundle: signatures: %w", err)
	}
	return append(b, '\n'), nil
}

// SignDetached returns signatures over b, as bundle.sig has them, by every key
// in order. context, such as "stowhouse-release-v1\n", precedes b in the bytes
// signed, so a key used for several things never signs one that could be read
// as another. It must not be empty: a bundle's manifest is signed without.
func SignDetached(context string, b []byte, keys []ed25519.PrivateKey) ([]byte, error) {
	return sign(append([]byte(context), b...), keys)
}

// VerifyDetached returns the id of the trusted key that made one of
// signatures, as SignDetached returns them, over b under context.
func VerifyDetached(context string, b, signatures []byte, trusted []ed25519.PublicKey) (keyID string, err error) {
	s, err := ParseSignatures(signatures)
	if err != nil {
		return "", err
	}
	return checkSignatures(append([]byte(context), b...), s, trusted)
}

// ParseSignatures decodes bundle.sig strictly. Every entry must be a
// well-formed Ed25519 signature: a bundle carries no signature this build
// cannot check.
func ParseSignatures(b []byte) (Signatures, error) {
	if len(b) > MaxSignatures {
		return Signatures{}, fmt.Errorf("%w: signatures of %d bytes are over %d", ErrInvalid, len(b), MaxSignatures)
	}
	var s Signatures
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Signatures{}, fmt.Errorf("%w: signatures: %w", ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Signatures{}, fmt.Errorf("%w: signatures: trailing data", ErrInvalid)
	}
	if s.Signatures == nil {
		return Signatures{}, fmt.Errorf("%w: signatures: the signatures list is missing", ErrInvalid)
	}
	for i, sig := range s.Signatures {
		if sig.Alg == AlgSigstore {
			if sig.KeyID != "" || len(sig.Sig) != 0 {
				return Signatures{}, fmt.Errorf("%w: signature %d: a sigstore signature has a bundle, not a key id or signature", ErrInvalid, i+1)
			}
			if _, err := sigstore.ParseBundle(sig.Bundle); err != nil {
				return Signatures{}, fmt.Errorf("%w: signature %d: %w", ErrInvalid, i+1, err)
			}
			continue
		}
		id, err := hex.DecodeString(sig.KeyID)
		switch {
		case sig.Alg != AlgEd25519:
			return Signatures{}, fmt.Errorf("%w: signature %d: algorithm %q is not %q or %q", ErrInvalid, i+1, sig.Alg, AlgEd25519, AlgSigstore)
		case len(sig.Bundle) != 0:
			return Signatures{}, fmt.Errorf("%w: signature %d: an ed25519 signature carries no bundle", ErrInvalid, i+1)
		case err != nil || len(id) != sha256.Size || hex.EncodeToString(id) != sig.KeyID:
			return Signatures{}, fmt.Errorf("%w: signature %d: key id is not 64 lowercase hex digits", ErrInvalid, i+1)
		case len(sig.Sig) != ed25519.SignatureSize:
			return Signatures{}, fmt.Errorf("%w: signature %d: has %d bytes, not %d", ErrInvalid, i+1, len(sig.Sig), ed25519.SignatureSize)
		}
	}
	return s, nil
}

// KeylessSigner returns a sigstore bundle (JSON) holding a message
// signature over manifest by the signer's identity. Export calls it with
// the manifest's exact bytes; internal/sigstore.SignBlob is the real one.
type KeylessSigner func(ctx context.Context, manifest []byte) ([]byte, error)

// SigstoreTrust is how a reader accepts keyless signatures: the trusted
// root they verify against and who may have signed. A reader with none
// accepts no sigstore signature.
type SigstoreTrust struct {
	Verifier *sigstore.Verifier
	Policy   sigstore.Policy
}

func (t *SigstoreTrust) usable() bool {
	return t != nil && t.Verifier != nil && (len(t.Policy.Identities) > 0 || len(t.Policy.Keys) > 0)
}

// checkSignatures returns the id of the first signature in sigs that
// verifies manifest under a trusted Ed25519 key or, for a sigstore
// signature, under the trusted root and one of the accepted identities. A
// bundle with no signatures is ErrUnsigned; one whose signatures all fail
// is refused whatever allowUnsigned says, because it was meant to be
// signed.
func checkSignatures(manifest []byte, sigs Signatures, trusted []ed25519.PublicKey) (string, error) {
	return checkSignaturesWith(manifest, sigs, trusted, nil)
}

// checkSignaturesWith is checkSignatures with a keyless trust.
func checkSignaturesWith(manifest []byte, sigs Signatures, trusted []ed25519.PublicKey, ss *SigstoreTrust) (string, error) {
	if len(sigs.Signatures) == 0 {
		return "", fmt.Errorf("%w: %w", ErrInvalid, ErrUnsigned)
	}
	byID := make(map[string]ed25519.PublicKey, len(trusted))
	for _, k := range trusted {
		byID[KeyID(k)] = k
	}
	sum := sha256.Sum256(manifest)
	var keylessErrs []error
	for _, s := range sigs.Signatures {
		switch s.Alg {
		case AlgEd25519:
			if k, ok := byID[s.KeyID]; ok && ed25519.Verify(k, manifest, s.Sig) {
				return s.KeyID, nil
			}
		case AlgSigstore:
			if !ss.usable() {
				continue
			}
			res, err := ss.Verifier.Verify(s.Bundle, sigstore.Digest{Algorithm: "sha256", Value: sum[:]}, ss.Policy)
			if err != nil {
				keylessErrs = append(keylessErrs, err)
				continue
			}
			return KeylessKeyID(res.Signer), nil
		}
	}
	err := fmt.Errorf("%w: no signature verifies under a trusted key or identity (%d signatures, %d trusted keys, keyless trusted: %t)",
		ErrInvalid, len(sigs.Signatures), len(trusted), ss.usable())
	return "", errors.Join(append([]error{err}, keylessErrs...)...)
}

// KeylessKeyID is the id recorded for a verified keyless signer:
// "sigstore:" and the certificate's subject, with its OIDC issuer.
func KeylessKeyID(s sigstore.Signer) string {
	return "sigstore:" + s.Subject + " (" + s.Issuer + ")"
}
