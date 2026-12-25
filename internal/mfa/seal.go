package mfa

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// KeyBytes is the length of a key that seals: AES-256.
const KeyBytes = 32

const (
	sealVersion = 1
	keyIDBytes  = 8
	headerBytes = 1 + keyIDBytes
)

// Errors.
var (
	// ErrKey: a key is not the base64 of 32 bytes. It never quotes the value.
	ErrKey = errors.New("mfa: not the base64 of 32 bytes; make one with: openssl rand -base64 32")
	// ErrSealed: a sealed value has no key here, or is not what was sealed
	// for this use.
	ErrSealed = errors.New("mfa: cannot be opened with the keys of this server")
)

// Keyring seals what the server must read again, a TOTP secret, with
// AES-256-GCM. The first key seals; every key opens, so that one can be
// replaced. A nil Keyring opens nothing.
type Keyring struct{ keys []sealKey }

type sealKey struct {
	id   [keyIDBytes]byte
	aead cipher.AEAD
}

// NewKeyring returns a Keyring of base64 keys, the first of which seals.
func NewKeyring(encoded ...string) (*Keyring, error) {
	if len(encoded) == 0 {
		return nil, errors.New("mfa: a keyring needs a key")
	}
	k := &Keyring{}
	for _, e := range encoded {
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(e), "="))
		if err != nil || len(raw) != KeyBytes {
			return nil, ErrKey
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, fmt.Errorf("mfa: key: %w", err)
		}
		// It draws the nonce itself and puts it before the ciphertext: what
		// FIPS 140-3 asks of GCM (ADR 0124).
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, fmt.Errorf("mfa: key: %w", err)
		}
		sum := sha256.Sum256(append([]byte("stowhouse mfa key id\x00"), raw...))
		n := sealKey{aead: aead}
		copy(n.id[:], sum[:])
		for _, o := range k.keys {
			if o.id == n.id {
				return nil, errors.New("mfa: the same key is listed twice")
			}
		}
		k.keys = append(k.keys, n)
	}
	return k, nil
}

// seal returns the version, the key's ID, the nonce and the ciphertext. use
// is authenticated with it: what is sealed for one use opens for no other.
func (k *Keyring) seal(plain, use []byte) ([]byte, error) {
	if k == nil {
		return nil, errors.New("mfa: no key to seal with")
	}
	seal := k.keys[0]
	out := make([]byte, headerBytes, headerBytes+len(plain)+seal.aead.Overhead())
	out[0] = sealVersion
	copy(out[1:], seal.id[:])
	return seal.aead.Seal(out, nil, plain, use), nil //nolint:gosec // It draws the nonce, see NewKeyring.
}

func (k *Keyring) open(sealed, use []byte) ([]byte, error) {
	if k == nil || len(sealed) < headerBytes || sealed[0] != sealVersion {
		return nil, ErrSealed
	}
	for _, key := range k.keys {
		if !bytes.Equal(key.id[:], sealed[1:headerBytes]) {
			continue
		}
		plain, err := key.aead.Open(nil, nil, sealed[headerBytes:], use)
		if err != nil {
			return nil, ErrSealed
		}
		return plain, nil
	}
	return nil, ErrSealed
}

// Current reports whether sealed is under the key that seals now.
func (k *Keyring) Current(sealed []byte) bool {
	return k != nil && len(sealed) >= headerBytes && sealed[0] == sealVersion && bytes.Equal(sealed[1:headerBytes], k.keys[0].id[:])
}

func secretUse(userID int64) []byte { return fmt.Appendf(nil, "totp secret\x00%d", userID) }

// SealSecret seals the TOTP secret of the user userID for the database. A
// row copied to another user does not open.
func (k *Keyring) SealSecret(userID int64, secret []byte) ([]byte, error) {
	return k.seal(secret, secretUse(userID))
}

// OpenSecret returns the secret SealSecret sealed, or ErrSealed.
func (k *Keyring) OpenSecret(userID int64, sealed []byte) ([]byte, error) {
	return k.open(sealed, secretUse(userID))
}

func enrolmentUse(userID int64, session string) []byte {
	return fmt.Appendf(nil, "totp enrolment\x00%d\x00%s", userID, session)
}

// SealEnrolment seals a secret that is not in use yet into the form that asks
// for its first code. It holds until expires, for this user and session.
func (k *Keyring) SealEnrolment(userID int64, session string, secret []byte, expires time.Time) (string, error) {
	plain := binary.BigEndian.AppendUint64(nil, uint64(expires.Unix())) //nolint:gosec // A time after 1970.
	b, err := k.seal(append(plain, secret...), enrolmentUse(userID, session))
	return base64.RawURLEncoding.EncodeToString(b), err
}

// OpenEnrolment returns the secret SealEnrolment sealed, or ErrSealed, also
// once it has expired.
func (k *Keyring) OpenEnrolment(userID int64, session, sealed string, now time.Time) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, ErrSealed
	}
	plain, err := k.open(b, enrolmentUse(userID, session))
	if err != nil || len(plain) != 8+SecretBytes || now.Unix() >= int64(binary.BigEndian.Uint64(plain)) { //nolint:gosec // As sealed.
		return nil, ErrSealed
	}
	return plain[8:], nil
}

func challengeUse(purpose string, userID int64, binding string) []byte {
	return fmt.Appendf(nil, "webauthn %s\x00%d\x00%s", purpose, userID, binding)
}

// SealChallenge seals the challenge of a security key's ceremony (ADR 0142)
// into the form that asks for it, so that any replica can check the answer
// and nothing is stored for who does not finish. It holds until expires, for
// this purpose, user and binding (the session, or the sign-in that waits).
func (k *Keyring) SealChallenge(purpose string, userID int64, binding string, challenge []byte, expires time.Time) (string, error) {
	plain := binary.BigEndian.AppendUint64(nil, uint64(expires.Unix())) //nolint:gosec // A time after 1970.
	b, err := k.seal(append(plain, challenge...), challengeUse(purpose, userID, binding))
	return base64.RawURLEncoding.EncodeToString(b), err
}

// OpenChallenge returns the challenge SealChallenge sealed, or ErrSealed,
// also once it has expired.
func (k *Keyring) OpenChallenge(purpose string, userID int64, binding, sealed string, now time.Time) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, ErrSealed
	}
	plain, err := k.open(b, challengeUse(purpose, userID, binding))
	if err != nil || len(plain) <= 8 || now.Unix() >= int64(binary.BigEndian.Uint64(plain)) { //nolint:gosec // As sealed.
		return nil, ErrSealed
	}
	return plain[8:], nil
}

func webhookUse(name string) []byte { return fmt.Appendf(nil, "webhook secret\x00%s", name) }

// SealWebhookSecret seals the signing secret of the webhook name, made at
// runtime (ADR 0146). What it returns opens for that name only, so a
// sealed secret moved to another webhook's row signs nothing.
func (k *Keyring) SealWebhookSecret(name string, secret []byte) ([]byte, error) {
	return k.seal(secret, webhookUse(name))
}

// OpenWebhookSecret opens what SealWebhookSecret sealed for name.
func (k *Keyring) OpenWebhookSecret(name string, sealed []byte) ([]byte, error) {
	return k.open(sealed, webhookUse(name))
}
