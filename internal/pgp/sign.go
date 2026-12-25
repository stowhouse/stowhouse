package pgp

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// ErrSigningKey is wrapped by every error from ParseSigningKey. Its
// messages never quote the input, which is secret.
var ErrSigningKey = errors.New("pgp: unusable signing key")

// Signer signs with one secret key: the clearsigned and detached
// signatures a hosted package repository puts on its indexes (an apt
// InRelease and Release.gpg). It is immutable and safe for concurrent use.
type Signer struct {
	entity *openpgp.Entity
	public *Keyring
	// remote is set for a key behind a remote signer (NewRemoteSigner),
	// whose errors the library does not pass on.
	remote *recordingSigner
}

// ParseSigningKey parses data, one ASCII-armored or binary OpenPGP secret
// key (gpg --export-secret-keys --armor), into a Signer. The key must be
// unencrypted (no passphrase), must have a key that can sign now, and must
// pass the verification policy (no DSA or ElGamal, RSA of at least
// MinRSABits), so that what it signs verifies under the same rules
// stowhouse verifies upstream signatures by. Errors wrap ErrSigningKey and
// never contain key material.
func ParseSigningKey(data []byte, now time.Time) (*Signer, error) {
	s, err := parseSigningKey(data, now)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// errExpired is wrapped by the error of a key that could sign once and has
// expired since.
var errExpired = fmt.Errorf("%w: no secret key that can sign now (expired)", ErrSigningKey)

// parseSigningKey is ParseSigningKey, which returns the Signer beside the
// error of an expired key (errExpired): one of several keys may expire
// (Signers).
func parseSigningKey(data []byte, now time.Time) (_ *Signer, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: OpenPGP parser panic", ErrSigningKey)
		}
	}()
	var el openpgp.EntityList
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte(armorPrefix)) {
		el, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(trimmed))
	} else {
		el, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: not an OpenPGP secret key", ErrSigningKey)
	case len(el) != 1:
		return nil, fmt.Errorf("%w: want exactly one key, got %d", ErrSigningKey, len(el))
	}
	e := el[0]
	if e.PrivateKey == nil {
		return nil, fmt.Errorf("%w: %s is a public key; give the secret key", ErrSigningKey, fingerprint(e))
	}
	k, ok := e.SigningKey(now, config(now))
	switch {
	case !ok && expired(e, now):
		// Verification reads only the public parts of the entity.
		return &Signer{entity: e, public: &Keyring{entities: el}}, fmt.Errorf("%w: %s", errExpired, fingerprint(e))
	case !ok || k.PrivateKey == nil:
		return nil, fmt.Errorf("%w: %s has no secret key that can sign now (expired, revoked, or refused by the algorithm policy)", ErrSigningKey, fingerprint(e))
	case k.PrivateKey.Encrypted:
		return nil, fmt.Errorf("%w: %s is protected by a passphrase; export it without one", ErrSigningKey, fingerprint(e))
	}
	// Verification reads only the public parts of the entity.
	return &Signer{entity: e, public: &Keyring{entities: el}}, nil
}

// expired reports whether e, which cannot sign now, could at an earlier
// time and only time has passed since: it, or its signing subkey, has
// expired. A revoked key has not.
func expired(e *openpgp.Entity, now time.Time) bool {
	if e.Revoked(now) {
		return false
	}
	// A key can sign from the moment a statement about it was made.
	var from []time.Time
	add := func(sigs []*packet.VerifiableSignature) {
		for _, s := range sigs {
			from = append(from, s.Packet.CreationTime)
		}
	}
	add(e.DirectSignatures)
	for _, id := range e.Identities {
		if !id.Revoked(nil, now, config(now)) {
			add(id.SelfCertifications)
		}
	}
	for i := range e.Subkeys {
		add(e.Subkeys[i].Bindings)
	}
	for _, t := range from {
		k, ok := e.SigningKey(t, config(t))
		if !ok || k.PrivateKey == nil || k.PrivateKey.Encrypted || !t.Before(now) {
			continue
		}
		if !slices.ContainsFunc(e.Subkeys, func(s openpgp.Subkey) bool {
			return s.PublicKey.KeyId == k.PublicKey.KeyId && s.Revoked(k.SelfSignature, now)
		}) {
			return true
		}
	}
	return false
}

// Fingerprint is the primary key's fingerprint, upper-case hex.
func (s *Signer) Fingerprint() string { return fingerprint(s.entity) }

// Keyring returns the public half as a Keyring, which verifies what s
// signs.
func (s *Signer) Keyring() *Keyring { return s.public }

// ArmoredPublicKey returns the public key ASCII-armored, as clients
// install it (an .asc file apt's signed-by takes).
func (s *Signer) ArmoredPublicKey() []byte { return armorPublic(s) }

// signConfig signs with SHA-256 at now.
func signConfig(now time.Time) *packet.Config {
	return &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return now }}
}

// Clearsign returns text clearsigned at now, as an apt InRelease file.
func (s *Signer) Clearsign(text []byte, now time.Time) ([]byte, error) {
	return clearsignWith([]*Signer{s}, text, now)
}

// DetachSign returns an armored detached signature over data made at now,
// as an apt Release.gpg file.
func (s *Signer) DetachSign(data []byte, now time.Time) ([]byte, error) {
	return detachSignWith([]*Signer{s}, data, now)
}

// canSign returns the error of a key that cannot sign at now.
func (s *Signer) canSign(now time.Time) error {
	if _, ok := s.entity.SigningKey(now, config(now)); !ok {
		return fmt.Errorf("%w: %s cannot sign at %s", ErrSigningKey, s.Fingerprint(), now.UTC().Format(time.RFC3339))
	}
	return nil
}

// clearsignWith returns text clearsigned at now with one signature by each
// of keys, in one signature block.
func clearsignWith(keys []*Signer, text []byte, now time.Time) ([]byte, error) {
	private := make([]*packet.PrivateKey, len(keys))
	for i, s := range keys {
		if err := s.canSign(now); err != nil {
			return nil, err
		}
		k, _ := s.entity.SigningKey(now, config(now))
		private[i] = k.PrivateKey
	}
	var b bytes.Buffer
	marks := remoteMarks(keys)
	w, err := clearsign.EncodeMulti(&b, private, signConfig(now))
	if err == nil {
		// Writes go to b, which does not fail; Close signs.
		_, _ = w.Write(text)
		err = w.Close()
	}
	if err = remoteFailure(keys, marks, err); err != nil {
		return nil, fmt.Errorf("pgp: clearsign: %w", err)
	}
	out := b.Bytes()
	i := bytes.LastIndex(out, []byte(signatureBlock))
	sig, err := withChecksum(out[i:])
	if err != nil {
		return nil, err
	}
	return append(append(out[:i:i], sig...), '\n'), nil
}

// detachSignWith returns one armored block holding a detached signature
// over data by each of keys, made at now.
func detachSignWith(keys []*Signer, data []byte, now time.Time) ([]byte, error) {
	entities := make([]*openpgp.Entity, len(keys))
	for i, s := range keys {
		if err := s.canSign(now); err != nil {
			return nil, err
		}
		entities[i] = s.entity
	}
	var b bytes.Buffer
	marks := remoteMarks(keys)
	err := openpgp.ArmoredDetachSign(&b, entities, bytes.NewReader(data), &openpgp.SignParams{Config: signConfig(now)})
	if err = remoteFailure(keys, marks, err); err != nil {
		return nil, fmt.Errorf("pgp: detach sign: %w", err)
	}
	out, err := withChecksum(b.Bytes())
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// remoteMarks notes where the remote signers among keys stand before a
// signature, for remoteFailure.
func remoteMarks(keys []*Signer) []int {
	marks := make([]int, len(keys))
	for i, k := range keys {
		if k.remote != nil {
			marks[i] = k.remote.mark()
		}
	}
	return marks
}

// remoteFailure returns err, the library's, with the error of a remote
// signer among keys that failed since marks; and that error alone when
// the library reported none, so that a failed remote signature is never
// taken for a made one.
func remoteFailure(keys []*Signer, marks []int, err error) error {
	for i, k := range keys {
		if k.remote != nil {
			err = k.remote.since(marks[i], err)
		}
	}
	return err
}

// signatureBlock starts an armored signature.
const signatureBlock = "-----BEGIN PGP SIGNATURE-----"

// withChecksum returns the armored signature b with the CRC line that
// go-crypto leaves out. GnuPG before 2.4 (Debian 11, EL 8 and 9) refuses a
// block without one when its base64 ends without padding, as that of a
// signature by an RSA 3072 key does.
func withChecksum(b []byte) ([]byte, error) {
	sig, err := dearmor(b)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := armor.EncodeWithChecksumOption(&out, openpgp.SignatureType, nil, true)
	if err == nil {
		// Writes go to out, which does not fail.
		_, _ = w.Write(sig)
		err = w.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("pgp: armor a signature: %w", err)
	}
	return out.Bytes(), nil
}

// DetachSignBinary is DetachSign without the ASCII armor, as the .sig file
// beside a Terraform provider's checksums.
func (s *Signer) DetachSignBinary(data []byte, now time.Time) ([]byte, error) {
	if err := s.canSign(now); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	marks := remoteMarks([]*Signer{s})
	err := openpgp.DetachSign(&b, []*openpgp.Entity{s.entity}, bytes.NewReader(data), signConfig(now))
	if err = remoteFailure([]*Signer{s}, marks, err); err != nil {
		return nil, fmt.Errorf("pgp: detach sign: %w", err)
	}
	return b.Bytes(), nil
}

// SignerFromEnv reads the signing key from the environment variable name
// and parses it with ParseSigningKey: a hosted repository's key, which
// its configuration names but never holds. Errors name the variable and
// never contain key material.
func SignerFromEnv(name string, now time.Time) (*Signer, error) {
	s, err := signerFromEnv(name, os.Getenv, now)
	if err != nil {
		return nil, err
	}
	return s, nil
}
