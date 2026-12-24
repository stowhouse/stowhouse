package pgp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// VerifyDetachedRenewed is VerifyDetached for old files signed by a key that
// has been renewed since. Moving a key's expiry replaces what the key says of
// itself, and a copy without the older statement shows no valid key at the
// time of a signature made before the renewal. Here the newest statement
// counts for that time too: the key must have existed then, not have expired
// by it, and not be revoked. A package index is signed again and again, so
// VerifyDetached has no need of this; a registry's checksums are signed once.
func (k *Keyring) VerifyDetachedRenewed(signed, signature []byte, now time.Time) (_ Signature, err error) {
	defer recoverMalformed(&err)
	s, err := k.VerifyDetached(signed, signature, now)
	if !errors.Is(err, ErrBadSignature) {
		return s, err
	}
	sig, derr := dearmor(signature)
	if derr != nil {
		return Signature{}, derr
	}
	for packets := packet.NewReader(bytes.NewReader(sig)); ; {
		p, perr := packets.Next()
		if errors.Is(perr, io.EOF) {
			return Signature{}, err
		}
		if perr != nil {
			return Signature{}, classify(perr)
		}
		if sp, ok := p.(*packet.Signature); ok {
			if e := k.signedRenewed(signed, sp, now); e != nil {
				return Signature{KeyID: fmt.Sprintf("%016X", *sp.IssuerKeyId), Fingerprint: fingerprint(e), Created: sp.CreationTime}, nil
			}
		}
	}
}

// signedRenewed returns the key that made s over signed, or nil.
func (k *Keyring) signedRenewed(signed []byte, s *packet.Signature, now time.Time) *openpgp.Entity {
	cfg := config(now)
	if s.IssuerKeyId == nil || s.SigType != packet.SigTypeBinary || cfg.RejectHashAlgorithm(s.Hash) || cfg.RejectMessageHashAlgorithm(s.Hash) ||
		s.CreationTime.After(now) || s.SigExpired(now) {
		return nil
	}
	for _, n := range s.Notations {
		if n.IsCritical {
			return nil
		}
	}
	for _, e := range k.entities.EntitiesById(*s.IssuerKeyId) {
		// At the zero time below, the library does not see that a primary
		// key was retired or superseded.
		if e.Revoked(now) {
			continue
		}
		// The zero time asks for the newest statement, whatever its date,
		// and leaves expiry to be checked here.
		key, ok := e.SigningKeyById(time.Time{}, *s.IssuerKeyId, cfg)
		if !ok || s.CreationTime.Before(key.PublicKey.CreationTime) ||
			e.PrimaryKey.KeyExpired(key.PrimarySelfSignature, s.CreationTime) || key.PublicKey.KeyExpired(key.SelfSignature, s.CreationTime) {
			continue
		}
		h, err := s.PrepareVerify()
		if err != nil {
			continue
		}
		_, _ = h.Write(signed) // A hash takes everything.
		if key.PublicKey.VerifySignature(h, s) == nil {
			return e
		}
	}
	return nil
}
