// Package pgp verifies OpenPGP signatures against a keyring of trusted
// public keys: the detached and clearsigned signatures package
// repositories put on their indexes (an apt InRelease or Release.gpg, an
// rpm repomd.xml.asc) and Maven publishers beside their files (.asc).
//
// It is a thin, strict layer over github.com/ProtonMail/go-crypto's
// openpgp/v2 API (ADR 0037), which enforces an algorithm policy the v1 API
// does not: no SHA-1, MD5 or RIPEMD-160 message signatures, no DSA or
// ElGamal keys, RSA keys of at least 2048 bits, and a signing key that was
// valid (not expired, not revoked) when it made the signature. On top of
// that this package:
//
//   - accepts only public keys in a keyring, so a secret key put there by
//     mistake is refused instead of loaded;
//   - refuses a clearsigned message with anything but whitespace before
//     its header or after its signature, so no unsigned text can travel
//     with signed text to a parser that reads the whole file;
//   - succeeds when at least one signature in the message verifies against
//     the keyring (repositories sign with the current and the previous
//     archive key during a key rollover), and fails when none does.
//
// Errors wrap ErrMalformed (not an OpenPGP message or keyring at all),
// ErrUnsigned (no signature in it), ErrUnknownKey (signed only by keys the
// keyring does not hold) or ErrBadSignature (a signature by a trusted key
// that does not verify, or a key or algorithm the policy refuses).
package pgp

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// Errors returned, wrapped, by the functions of this package.
var (
	// ErrMalformed: the input is not a parseable OpenPGP keyring,
	// signature or clearsigned message.
	ErrMalformed = errors.New("pgp: malformed input")
	// ErrUnsigned: the input carries no signature.
	ErrUnsigned = errors.New("pgp: not signed")
	// ErrUnknownKey: every signature was made by a key the keyring does
	// not hold.
	ErrUnknownKey = errors.New("pgp: signed by no key in the keyring")
	// ErrBadSignature: a signature by a key in the keyring does not verify
	// or is refused by the algorithm and key-validity policy.
	ErrBadSignature = errors.New("pgp: signature does not verify")
	// ErrNoUsableKey: no key in the keyring can verify a signature now.
	ErrNoUsableKey = errors.New("pgp: no usable verification key in the keyring (all expired, revoked, not signing-capable or refused by the algorithm policy)")
)

// MinRSABits is the smallest RSA key accepted.
const MinRSABits = 2048

// Armor block types and the clearsigned message header.
const (
	publicKeyBlock = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	armorPrefix    = "-----BEGIN PGP "
	clearsignBegin = "-----BEGIN PGP SIGNED MESSAGE-----"
)

// Keyring is a set of trusted public keys. Its zero value holds none. It
// is immutable once built and safe for concurrent use.
type Keyring struct {
	entities openpgp.EntityList
}

// ParseKeyring parses data as a keyring: binary OpenPGP packets (a .gpg
// keyring such as debian-archive-keyring.gpg) or one or more ASCII-armored
// public key blocks (an .asc file). A keyring holding no usable public
// key, or any secret key, is refused.
func ParseKeyring(data []byte) (_ *Keyring, err error) {
	defer recoverMalformed(&err)
	var el openpgp.EntityList
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte(armorPrefix)) {
		blocks := splitArmor(trimmed)
		for i, b := range blocks {
			got, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(b))
			if err != nil {
				return nil, fmt.Errorf("%w: armored key block %d: %w", ErrMalformed, i+1, err)
			}
			el = append(el, got...)
		}
	} else {
		got, err := openpgp.ReadKeyRing(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%w: keyring: %w", ErrMalformed, err)
		}
		el = got
	}
	if len(el) == 0 {
		return nil, fmt.Errorf("%w: keyring holds no public key", ErrMalformed)
	}
	for _, e := range el {
		if e.PrivateKey != nil {
			return nil, fmt.Errorf("%w: keyring holds the secret key %s; configure only public keys", ErrMalformed, fingerprint(e))
		}
	}
	return &Keyring{entities: el}, nil
}

// splitArmor cuts text holding one or more armored blocks at each block's
// BEGIN line, so each can be decoded on its own: the armor decoder reads
// one block and may buffer past its end.
func splitArmor(text []byte) [][]byte {
	var out [][]byte
	marker := []byte(publicKeyBlock)
	for {
		next := bytes.Index(text[1:], marker)
		if next < 0 {
			return append(out, text)
		}
		out = append(out, text[:next+1])
		text = text[next+1:]
	}
}

// ReadKeyringFiles reads and merges the keyrings in paths (see
// ParseKeyring). At least one path is required.
func ReadKeyringFiles(paths ...string) (*Keyring, error) {
	if len(paths) == 0 {
		return nil, errors.New("pgp: no keyring file")
	}
	rings := make([]*Keyring, 0, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // The operator names the keyring files in the configuration.
		if err != nil {
			return nil, fmt.Errorf("pgp: read keyring: %w", err)
		}
		k, err := ParseKeyring(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		rings = append(rings, k)
	}
	return Merge(rings...), nil
}

// Merge returns a keyring holding the keys of every ring. Nil rings are
// skipped.
func Merge(rings ...*Keyring) *Keyring {
	out := &Keyring{}
	for _, r := range rings {
		if r != nil {
			out.entities = append(out.entities, r.entities...)
		}
	}
	return out
}

// Fingerprints returns the primary key fingerprint of every key in the
// keyring, upper-case hex, in keyring order: what an operator compares
// with a distribution's published key fingerprints.
func (k *Keyring) Fingerprints() []string {
	if k == nil {
		return nil
	}
	out := make([]string, 0, len(k.entities))
	for _, e := range k.entities {
		out = append(out, fingerprint(e))
	}
	return out
}

// CheckUsable reports ErrNoUsableKey when no key in the keyring could
// verify a signature made at now: every one expired, revoked, without a
// signing-capable (sub)key, or refused by the algorithm policy (DSA,
// ElGamal, RSA under MinRSABits). A keyring that cannot verify anything
// fails here, at load, instead of on every request.
func (k *Keyring) CheckUsable(now time.Time) error {
	if k != nil {
		cfg := config(now)
		for _, e := range k.entities {
			if _, ok := e.SigningKey(now, cfg); ok {
				return nil
			}
		}
	}
	return ErrNoUsableKey
}

func fingerprint(e *openpgp.Entity) string {
	return strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
}

// Signature describes the signature that verified.
type Signature struct {
	// KeyID is the signing key's (or subkey's) 64-bit key ID, upper-case
	// hex.
	KeyID string
	// Fingerprint is the fingerprint of the primary key it belongs to.
	Fingerprint string
	// Created is when the signature was made.
	Created time.Time
}

// config is the verification policy: the openpgp/v2 defaults (no SHA-1,
// MD5 or RIPEMD-160 message hashes; no DSA or ElGamal keys) plus a 2048
// bit RSA floor and the given clock.
func config(now time.Time) *packet.Config {
	return &packet.Config{
		MinRSABits: MinRSABits,
		Time:       func() time.Time { return now },
		RejectMessageHashAlgorithms: map[crypto.Hash]bool{
			crypto.SHA1: true, crypto.MD5: true, crypto.RIPEMD160: true,
		},
	}
}

// VerifyDetached verifies signature, a detached signature (binary, or
// armored as in a Release.gpg), over signed at time now. It succeeds when
// at least one signature in it was made by a key in the keyring and
// verifies.
func (k *Keyring) VerifyDetached(signed, signature []byte, now time.Time) (Signature, error) {
	return k.VerifyDetachedReader(bytes.NewReader(signed), signature, now)
}

// VerifyDetachedReader is VerifyDetached for signed content that is read
// as a stream, such as an artifact too large to hold in memory. An error
// reading signed is returned as it is, wrapped, and wraps none of this
// package's errors: it says nothing about the signature.
func (k *Keyring) VerifyDetachedReader(signed io.Reader, signature []byte, now time.Time) (_ Signature, err error) {
	defer recoverMalformed(&err)
	sig, err := dearmor(signature)
	if err != nil {
		return Signature{}, err
	}
	src := &sourceReader{r: signed}
	s, err := k.verify(src, sig, now)
	if src.err != nil {
		return Signature{}, fmt.Errorf("pgp: reading the signed content: %w", src.err)
	}
	return s, err
}

// sourceReader keeps the error that ended reading r, other than io.EOF.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// dearmor returns the packets of a detached signature, binary or armored.
func dearmor(signature []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(signature)
	if len(trimmed) == 0 {
		return nil, ErrUnsigned
	}
	if !bytes.HasPrefix(trimmed, []byte(armorPrefix)) {
		return signature, nil
	}
	block, err := armor.Decode(bytes.NewReader(trimmed))
	if err != nil {
		return nil, fmt.Errorf("%w: armored signature: %w", ErrMalformed, err)
	}
	if block.Type != openpgp.SignatureType {
		return nil, fmt.Errorf("%w: armored block is a %q, not a signature", ErrMalformed, block.Type)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(block.Body); err != nil {
		return nil, fmt.Errorf("%w: armored signature: %w", ErrMalformed, err)
	}
	return buf.Bytes(), nil
}

// VerifyClearsigned verifies msg, a clearsigned message such as an apt
// InRelease file, at time now, and returns its signed text with the
// dash-escaping undone. msg must start with the clearsigned header and
// carry nothing but whitespace after the signature.
func (k *Keyring) VerifyClearsigned(msg []byte, now time.Time) (_ []byte, _ Signature, err error) {
	defer recoverMalformed(&err)
	if !bytes.HasPrefix(msg, []byte(clearsignBegin)) {
		if bytes.Contains(msg, []byte(clearsignBegin)) {
			return nil, Signature{}, fmt.Errorf("%w: text before the clearsigned message header", ErrMalformed)
		}
		return nil, Signature{}, ErrUnsigned
	}
	block, rest := clearsign.Decode(msg)
	if block == nil {
		return nil, Signature{}, fmt.Errorf("%w: unparseable clearsigned message", ErrMalformed)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, Signature{}, fmt.Errorf("%w: text after the clearsigned message's signature", ErrMalformed)
	}
	if block.ArmoredSignature == nil || block.ArmoredSignature.Type != openpgp.SignatureType {
		return nil, Signature{}, fmt.Errorf("%w: clearsigned message has no signature block", ErrMalformed)
	}
	var sig bytes.Buffer
	if _, err := sig.ReadFrom(block.ArmoredSignature.Body); err != nil {
		return nil, Signature{}, fmt.Errorf("%w: clearsigned signature: %w", ErrMalformed, err)
	}
	s, err := k.verify(bytes.NewReader(block.Bytes), sig.Bytes(), now)
	if err != nil {
		return nil, Signature{}, err
	}
	return block.Plaintext, s, nil
}

// verify checks sig, binary signature packets, over signed.
func (k *Keyring) verify(signed io.Reader, sig []byte, now time.Time) (Signature, error) {
	if len(sig) == 0 {
		return Signature{}, ErrUnsigned
	}
	if k == nil || len(k.entities) == 0 {
		return Signature{}, ErrUnknownKey
	}
	s, signer, err := openpgp.VerifyDetachedSignature(k.entities, signed, bytes.NewReader(sig), config(now))
	if err != nil {
		return Signature{}, classify(err)
	}
	out := Signature{Fingerprint: fingerprint(signer), Created: s.CreationTime}
	if s.IssuerKeyId != nil {
		out.KeyID = fmt.Sprintf("%016X", *s.IssuerKeyId)
	}
	return out, nil
}

// recoverMalformed turns a panic in the OpenPGP parser into ErrMalformed.
// Everything this package parses comes from an upstream, and go-crypto
// has panicked on malformed packets before (v1.4.1 indexed an empty
// exportable-certification subpacket); a panic must not take a request,
// or a startup, down with it.
func recoverMalformed(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("%w: OpenPGP parser panic: %v", ErrMalformed, r)
	}
}

// classify maps a go-crypto verification error to this package's errors.
func classify(err error) error {
	var structural pgperrors.StructuralError
	var unsupported pgperrors.UnsupportedError
	switch {
	case errors.Is(err, pgperrors.ErrUnknownIssuer):
		return fmt.Errorf("%w: %w", ErrUnknownKey, err)
	case errors.As(err, &structural), errors.As(err, &unsupported),
		errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	default:
		return fmt.Errorf("%w: %w", ErrBadSignature, err)
	}
}
