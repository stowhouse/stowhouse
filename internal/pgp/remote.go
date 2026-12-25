package pgp

import (
	"crypto"
	"crypto/rsa"
	"fmt"
	"io"
	"net/mail"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// NewRemoteSigner returns a Signer whose secret key stays behind signer: a
// key management service (ADR 0155). The OpenPGP key is made here around
// its public key: a version 4 primary key created at created, with the
// one user ID userID ("Name <address>") and a self-certification, dated
// created too, that signer makes during this call. The key's fingerprint
// follows from the public key and created alone, so every replica and
// every restart states the same key as long as both stay as they are;
// change created and clients see another key.
//
// signer must hold an RSA key of at least MinRSABits and sign PKCS#1 v1.5
// over the digest it is given. No other algorithm can be used this way:
// the OpenPGP library makes an ECDSA key packet only from a curve type of
// its own that it does not export, and signs Ed25519 only from a key it
// holds itself. A signer that fails or answers a signature that is not
// its key's is an error: the self-certification is verified before it is
// believed.
func NewRemoteSigner(signer crypto.Signer, userID string, created time.Time) (_ *Signer, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: OpenPGP library panic while building the key", ErrSigningKey)
		}
	}()
	addr, err := mail.ParseAddress(userID)
	if err != nil || addr.Name == "" {
		return nil, fmt.Errorf("%w: the user ID must be of the form \"Name <address>\"", ErrSigningKey)
	}
	if created.IsZero() || created.Unix() <= 0 || created.Unix() > 1<<32-1 {
		return nil, fmt.Errorf("%w: the creation time is not one an OpenPGP key can state", ErrSigningKey)
	}
	created = created.UTC().Truncate(time.Second)
	var pub *packet.PublicKey
	switch k := signer.Public().(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("%w: an RSA key of %d bits, fewer than %d", ErrSigningKey, k.N.BitLen(), MinRSABits)
		}
		pub = packet.NewRSAPublicKey(created, k)
	default:
		return nil, fmt.Errorf("%w: OpenPGP signatures by a remote key need an RSA key, not %T", ErrSigningKey, k)
	}
	rec := &recordingSigner{Signer: signer}
	priv := &packet.PrivateKey{PublicKey: *pub, PrivateKey: rec}
	e := &openpgp.Entity{PrimaryKey: &priv.PublicKey, PrivateKey: priv, Identities: map[string]*openpgp.Identity{}}
	// Dated at the key's creation, so that the certification, and with it
	// the public key clients install, is the same from every replica (an
	// RSA PKCS#1 v1.5 signature is a function of its input).
	// Without the library's random notation, for the same reason.
	unsalted := false
	cfg := &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return created }, NonDeterministicSignaturesViaNotation: &unsalted}
	mark := rec.mark()
	if err := e.AddUserId(addr.Name, "", addr.Address, cfg); err != nil {
		return nil, fmt.Errorf("pgp: certifying the remote key: %w", rec.since(mark, err))
	}
	if err := rec.since(mark, nil); err != nil {
		return nil, fmt.Errorf("pgp: certifying the remote key: %w", err)
	}
	// What the signer answered is believed only once it verifies as the
	// key's own: parse the public key back and check it as any other.
	now := created.Add(time.Second)
	s := &Signer{entity: e, public: &Keyring{entities: openpgp.EntityList{e}}, remote: rec}
	ring, err := ParseKeyring(s.ArmoredPublicKey())
	if err != nil {
		return nil, fmt.Errorf("%w: the remote key's certification does not verify: the signer did not sign with the key it states", ErrSigningKey)
	}
	if err := ring.CheckUsable(now); err != nil {
		return nil, fmt.Errorf("%w: the remote key's certification does not verify: the signer did not sign with the key it states", ErrSigningKey)
	}
	if err := s.canSign(now); err != nil {
		return nil, err
	}
	return s, nil
}

// recordingSigner remembers the last error of the signer it wraps. The
// OpenPGP library drops the error of an RSA signer and fails later with
// one of its own, which says nothing of the cause; a caller needs the
// cause, to tell a key management service that is down from a key that
// is wrong.
type recordingSigner struct {
	crypto.Signer

	mu    sync.Mutex
	fails int
	last  error
}

func (r *recordingSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := r.Signer.Sign(rand, digest, opts)
	if err != nil {
		r.mu.Lock()
		r.fails++
		r.last = err
		r.mu.Unlock()
	}
	return sig, err
}

// mark returns a point in time to pass to since.
func (r *recordingSigner) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fails
}

// since returns err joined with the signer's last error when it failed
// after mark: with concurrent signatures that may be another call's
// failure of the same signer, which is as true a cause.
func (r *recordingSigner) since(mark int, err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fails == mark {
		return err
	}
	if err == nil {
		return r.last
	}
	return fmt.Errorf("%w: %w", r.last, err)
}

// NewSigners returns the Signers of keys, the one in use first, as
// ReadSigners returns those it read: the same key twice is refused.
func NewSigners(keys ...*Signer) (*Signers, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no key", ErrSigningKey)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k.Fingerprint()] {
			return nil, fmt.Errorf("%w: the key %s is listed twice", ErrSigningKey, k.Fingerprint())
		}
		seen[k.Fingerprint()] = true
	}
	return &Signers{keys: keys}, nil
}
