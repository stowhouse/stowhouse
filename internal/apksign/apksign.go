// Package apksign holds the RSA keys and raw PKCS#1 v1.5 signatures of
// Alpine's apk v2 indexes (ADR 0118). They are not OpenPGP: a signature is
// a file in the index's archive, whose name gives the hash and the file
// name of the public key under the client's /etc/apk/keys.
package apksign

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Alpine signs its indexes over SHA-1.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The bounds of a key's modulus. Alpine's own keys have 2048 and 4096 bits.
// The upper one bounds what a signature costs to make and to check.
const (
	MinBits = 2048
	MaxBits = 8192
)

// MaxKeys bounds the keys a Keyring holds, and so the work of a signature
// that none of them made.
const MaxKeys = 64

// maxKeyBytes bounds the text of one or more PEM keys.
const maxKeyBytes = 256 << 10

var (
	// ErrPublicKey is wrapped by the error of a public key that cannot be
	// used.
	ErrPublicKey = errors.New("apksign: unusable public key")
	// ErrSigningKey is wrapped by the error of a private key that cannot be
	// used. Its messages never quote the input, which is secret.
	ErrSigningKey = errors.New("apksign: unusable signing key")
	// ErrSignature is wrapped by the error of data that none of the keys
	// signed.
	ErrSignature = errors.New("apksign: no valid signature by a trusted key")
)

// Keyring is a set of trusted public keys. It is immutable and safe for
// concurrent use.
type Keyring struct {
	keys []*rsa.PublicKey
}

// ParsePublicKeys parses the PEM blocks of data, each an RSA public key as
// /etc/apk/keys holds them ("BEGIN PUBLIC KEY"). At least one is required,
// and nothing but white space may stand outside them.
func ParsePublicKeys(data []byte) (*Keyring, error) {
	if len(data) > maxKeyBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrPublicKey, maxKeyBytes)
	}
	k := &Keyring{}
	for rest := bytes.TrimSpace(data); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		block, after := pem.Decode(rest)
		// Decode skips what is before a block.
		if block == nil || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("%w: not a PEM public key, as the .rsa.pub files of /etc/apk/keys", ErrPublicKey)
		}
		rest = after
		pub, err := parsePublic(block)
		if err != nil {
			return nil, err
		}
		if k.has(pub) {
			continue
		}
		if len(k.keys) == MaxKeys {
			return nil, fmt.Errorf("%w: more than %d keys", ErrPublicKey, MaxKeys)
		}
		k.keys = append(k.keys, pub)
	}
	if len(k.keys) == 0 {
		return nil, fmt.Errorf("%w: no PEM public key", ErrPublicKey)
	}
	return k, nil
}

func parsePublic(block *pem.Block) (*rsa.PublicKey, error) {
	var key any
	var err error
	switch block.Type {
	case "PUBLIC KEY":
		key, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		key, err = x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%w: a PEM block %q, not a PUBLIC KEY", ErrPublicKey, block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: apk indexes are signed with RSA keys, this is another kind", ErrPublicKey)
	}
	if n := pub.N.BitLen(); n < MinBits || n > MaxBits {
		return nil, fmt.Errorf("%w: %d bits, not %d to %d", ErrPublicKey, n, MinBits, MaxBits)
	}
	return pub, nil
}

// Merge returns the keys of all of rings.
func Merge(rings ...*Keyring) (*Keyring, error) {
	out := &Keyring{}
	for _, r := range rings {
		for _, k := range r.keys {
			if !out.has(k) {
				out.keys = append(out.keys, k)
			}
		}
	}
	if len(out.keys) > MaxKeys {
		return nil, fmt.Errorf("%w: more than %d keys", ErrPublicKey, MaxKeys)
	}
	return out, nil
}

func (k *Keyring) has(pub *rsa.PublicKey) bool {
	for _, o := range k.keys {
		if o.Equal(pub) {
			return true
		}
	}
	return false
}

// Len returns the number of keys.
func (k *Keyring) Len() int { return len(k.keys) }

// Signature is one signature of an index: the hash it is over and its
// bytes.
type Signature struct {
	Hash crypto.Hash
	Sig  []byte
}

// Verify returns nil if one of sigs is a signature of data by one of the
// keys, and otherwise an error wrapping ErrSignature. The key's file name
// in the signature is not looked at: it is only a hint, which a mirror that
// signs again may well have changed.
func (k *Keyring) Verify(data []byte, sigs []Signature) error {
	sums := map[crypto.Hash][]byte{}
	for _, s := range sigs {
		sum, ok := sums[s.Hash]
		if !ok {
			switch s.Hash {
			case crypto.SHA1:
				// What Alpine signs with (ADR 0118 says what it is worth).
				h := sha1.Sum(data) //nolint:gosec // As above.
				sum = h[:]
			case crypto.SHA256:
				h := sha256.Sum256(data)
				sum = h[:]
			case crypto.SHA512:
				h := sha512.Sum512(data)
				sum = h[:]
			default:
				continue
			}
			sums[s.Hash] = sum
		}
		for _, pub := range k.keys {
			if len(s.Sig) == pub.Size() && rsa.VerifyPKCS1v15(pub, s.Hash, sum, s.Sig) == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("%w (%d signatures, %d keys)", ErrSignature, len(sigs), len(k.keys))
}

// Signer signs with one RSA key. It is immutable and safe for concurrent
// use.
type Signer struct {
	// key is an *rsa.PrivateKey, or the signer of a key that is held
	// elsewhere (NewRemoteSigner).
	key         crypto.Signer
	pub         *rsa.PublicKey
	fingerprint string
	public      []byte
}

// IsPrivateKey reports whether data looks like a PEM private key rather
// than an OpenPGP one: signing_keys holds keys of both kinds.
func IsPrivateKey(data string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(data), "\n")
	return strings.HasPrefix(first, "-----BEGIN ") && !strings.Contains(first, "PGP")
}

// ParseSigningKey parses data, one RSA private key without a passphrase in
// PEM (PKCS#8 or PKCS#1), as abuild-keygen and openssl genrsa write it.
func ParseSigningKey(data []byte) (*Signer, error) {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	switch {
	case block == nil:
		return nil, fmt.Errorf("%w: not a PEM private key", ErrSigningKey)
	case len(bytes.TrimSpace(rest)) > 0:
		return nil, fmt.Errorf("%w: more than one PEM block", ErrSigningKey)
	case block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["DEK-Info"] != "":
		return nil, fmt.Errorf("%w: it is protected by a passphrase; write it without one", ErrSigningKey)
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%w: a PEM block that is not a private key", ErrSigningKey)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: not a valid private key", ErrSigningKey)
	}
	priv, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: apk indexes are signed with an RSA key, this is another kind", ErrSigningKey)
	}
	return newSigner(priv, &priv.PublicKey)
}

// NewRemoteSigner returns a Signer whose RSA private key stays behind
// signer, a key management service (ADR 0155): it must sign PKCS#1 v1.5
// over a SHA-256 digest. Nothing is signed here; a signer that later
// fails, or answers a signature that is not its key's, fails Sign.
func NewRemoteSigner(signer crypto.Signer) (*Signer, error) {
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: apk indexes are signed with an RSA key, this is another kind", ErrSigningKey)
	}
	return newSigner(signer, pub)
}

func newSigner(key crypto.Signer, pub *rsa.PublicKey) (*Signer, error) {
	if n := pub.N.BitLen(); n < MinBits || n > MaxBits {
		return nil, fmt.Errorf("%w: %d bits, not %d to %d", ErrSigningKey, n, MinBits, MaxBits)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: its public key cannot be written", ErrSigningKey)
	}
	sum := sha256.Sum256(der)
	return &Signer{key: key, pub: pub, fingerprint: hex.EncodeToString(sum[:]), public: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}, nil
}

// NewSigners returns the Signers of keys, the one in use first, as
// ReadSigners returns those it read: the same key twice is refused.
func NewSigners(keys ...*Signer) (*Signers, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no key", ErrSigningKey)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k.fingerprint] {
			return nil, fmt.Errorf("%w: the key %s is listed twice", ErrSigningKey, k.fingerprint)
		}
		seen[k.fingerprint] = true
	}
	return &Signers{keys: keys}, nil
}

// Fingerprint is the SHA-256 of the public key (its DER SubjectPublicKeyInfo)
// in lower-case hex.
func (s *Signer) Fingerprint() string { return s.fingerprint }

// KeyName is the file name of the public key under /etc/apk/keys. It
// follows from the key alone, so that every replica and every repository
// that signs with one key names it alike, and a new key never takes the
// name of an old one.
func (s *Signer) KeyName() string { return "stowhouse-" + s.fingerprint[:16] + ".rsa.pub" }

// PublicKey is the content of that file.
func (s *Signer) PublicKey() []byte { return s.public }

// Sign returns the signature of the SHA-256 sum.
func (s *Signer) Sign(sum [sha256.Size]byte) ([]byte, error) {
	// PKCS#1 v1.5 needs no randomness, and gives the same signature on
	// every replica.
	sig, err := s.key.Sign(nil, sum[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("apksign: signing: %w", err)
	}
	// Free for a local key and the only check of a remote one: an index
	// whose signature is not the key's never leaves.
	if rsa.VerifyPKCS1v15(s.pub, crypto.SHA256, sum[:], sig) != nil {
		return nil, fmt.Errorf("apksign: signing: %w: the signature made does not verify with the key", ErrSigningKey)
	}
	return sig, nil
}

// Signers are the keys a repository signs with: one, or two while the
// second replaces the first (ADR 0111). An index then has a signature by
// each, and a client uses the one whose key it has.
type Signers struct {
	keys []*Signer
}

// ReadSigners reads one signing key from each of the environment variables
// names with getenv, in the order given. The same key twice is refused.
// Errors name the variables and never contain key material.
func ReadSigners(names []string, getenv func(string) string) (*Signers, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: no environment variable is named", ErrSigningKey)
	}
	out := &Signers{}
	from := map[string]string{}
	for _, name := range names {
		v := getenv(name)
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%w: the environment variable %q holds no signing key", ErrSigningKey, name)
		}
		if strings.Contains(v, "BEGIN PGP") {
			return nil, fmt.Errorf("environment variable %s: %w: it holds an OpenPGP key; an apk repository signs with an RSA key in PEM", name, ErrSigningKey)
		}
		s, err := ParseSigningKey([]byte(v))
		if err != nil {
			return nil, fmt.Errorf("environment variable %s: %w", name, err)
		}
		if other, ok := from[s.fingerprint]; ok {
			return nil, fmt.Errorf("%w: the environment variables %s and %s hold the same key, %s", ErrSigningKey, other, name, s.fingerprint)
		}
		from[s.fingerprint] = name
		out.keys = append(out.keys, s)
	}
	return out, nil
}

// All returns the keys, the one in use first.
func (s *Signers) All() []*Signer { return s.keys }

// Fingerprints returns the keys' fingerprints, in order. An RSA key has no
// date to expire at, so expired is always empty.
func (s *Signers) Fingerprints(time.Time) (signing, expired []string) {
	for _, k := range s.keys {
		signing = append(signing, k.fingerprint)
	}
	return signing, nil
}

// VerifySHA512 reports whether sig is a PKCS#1 v1.5 signature of the
// SHA-512 of data by one of the keys, as a Hex registry resource has it.
func (k *Keyring) VerifySHA512(data, sig []byte) error {
	sum := sha512.Sum512(data)
	for _, pub := range k.keys {
		if len(sig) == pub.Size() && rsa.VerifyPKCS1v15(pub, crypto.SHA512, sum[:], sig) == nil {
			return nil
		}
	}
	return fmt.Errorf("%w (%d keys)", ErrSignature, len(k.keys))
}

// SignSHA512 returns the PKCS#1 v1.5 signature of the SHA-512 of data.
func (s *Signer) SignSHA512(data []byte) ([]byte, error) {
	sum := sha512.Sum512(data)
	sig, err := s.key.Sign(nil, sum[:], crypto.SHA512)
	if err != nil {
		return nil, fmt.Errorf("apksign: signing: %w", err)
	}
	// As in Sign: the only check of a key held elsewhere.
	if rsa.VerifyPKCS1v15(s.pub, crypto.SHA512, sum[:], sig) != nil {
		return nil, fmt.Errorf("apksign: signing: %w: the signature made does not verify with the key", ErrSigningKey)
	}
	return sig, nil
}
