package pgp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// Signers signs with every one of a repository's signing keys, so that a
// client which trusts any of them accepts the result (ADR 0111). It holds
// one key, or two while one replaces the other. It is immutable and safe
// for concurrent use.
//
// Of several keys, one that has expired is left out of what is signed and
// published while another can sign: an old key that runs out before it is
// taken from the configuration stops nothing.
type Signers struct {
	keys []*Signer
}

// ReadSigners reads one signing key from each of the environment variables
// names with getenv, as SignerFromEnv does, in the order given. The same key
// twice is refused, and so are keys none of which can sign now; one that
// has expired is accepted beside one that has not. Errors name the
// variables and never contain key material.
func ReadSigners(names []string, getenv func(string) string, now time.Time) (*Signers, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: no environment variable is named", ErrSigningKey)
	}
	out := &Signers{}
	var expired []error
	from := map[string]string{}
	for _, name := range names {
		s, err := signerFromEnv(name, getenv, now)
		switch {
		case errors.Is(err, errExpired):
			expired = append(expired, err)
		case err != nil:
			return nil, err
		}
		if other, ok := from[s.Fingerprint()]; ok {
			return nil, fmt.Errorf("%w: the environment variables %s and %s hold the same key, %s", ErrSigningKey, other, name, s.Fingerprint())
		}
		from[s.Fingerprint()] = name
		out.keys = append(out.keys, s)
	}
	if len(expired) == len(names) {
		return nil, errors.Join(expired...)
	}
	return out, nil
}

// signerFromEnv is SignerFromEnv, which returns the Signer beside
// errExpired as parseSigningKey does.
func signerFromEnv(name string, getenv func(string) string, now time.Time) (*Signer, error) {
	key := ""
	if name != "" {
		key = getenv(name)
	}
	if strings.TrimSpace(key) == "" {
		return nil, fmt.Errorf("%w: the environment variable %q holds no signing key", ErrSigningKey, name)
	}
	s, err := parseSigningKey([]byte(key), now)
	if err != nil {
		return s, fmt.Errorf("environment variable %s: %w", name, err)
	}
	return s, nil
}

// usable returns the keys that can sign at now, or every key when none
// can, for the caller's error to name.
func (s *Signers) usable(now time.Time) []*Signer {
	var out []*Signer
	for _, k := range s.keys {
		if k.canSign(now) == nil {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return s.keys
	}
	return out
}

// Fingerprints returns the fingerprints of the keys that sign at now and of
// those that no longer can, in the order they were given.
func (s *Signers) Fingerprints(now time.Time) (signing, expired []string) {
	for _, k := range s.keys {
		if k.canSign(now) == nil {
			signing = append(signing, k.Fingerprint())
		} else {
			expired = append(expired, k.Fingerprint())
		}
	}
	return signing, expired
}

// Clearsign is Signer.Clearsign with one signature by each key.
func (s *Signers) Clearsign(text []byte, now time.Time) ([]byte, error) {
	return clearsignWith(s.usable(now), text, now)
}

// DetachSign is Signer.DetachSign with one signature by each key, all in
// one armored block.
func (s *Signers) DetachSign(data []byte, now time.Time) ([]byte, error) {
	return detachSignWith(s.usable(now), data, now)
}

// DetachSignEach is DetachSign with each signature in an armored block of
// its own, as a repomd.xml.asc: the rpm library of dnf5 refuses a block of
// two signatures, and reads only the first of two blocks. The key every
// client has must therefore come first.
func (s *Signers) DetachSignEach(data []byte, now time.Time) ([]byte, error) {
	keys := s.usable(now)
	var out []byte
	for _, k := range keys {
		sig, err := detachSignWith([]*Signer{k}, data, now)
		if err != nil {
			return nil, err
		}
		out = append(out, sig...)
	}
	return out, nil
}

// PublicKeyBlock returns the public keys in one ASCII-armored block, as a
// file for apt's signed-by.
func (s *Signers) PublicKeyBlock(now time.Time) []byte {
	return armorPublic(s.usable(now)...)
}

// PublicKeyBlocks returns the public keys each in an ASCII-armored block of
// its own: rpm --import of rpm 4.11 (EL 7) reads one key of a block.
func (s *Signers) PublicKeyBlocks(now time.Time) []byte {
	var out []byte
	for _, k := range s.usable(now) {
		out = append(out, armorPublic(k)...)
	}
	return out
}

func armorPublic(keys ...*Signer) []byte {
	var b bytes.Buffer
	w, _ := armor.Encode(&b, openpgp.PublicKeyType, nil)
	for _, k := range keys {
		_ = k.entity.Serialize(w)
	}
	_ = w.Close()
	return append(b.Bytes(), '\n')
}
