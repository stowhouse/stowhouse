package admin

import (
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/pgp"
)

// SigningKeyInfo is a key of signing_keys (ADR 0111) as this replica has
// it, without the key and without the names of the variables that hold it.
type SigningKeyInfo struct {
	Name string
	// Kind is format.KeyOpenPGP or format.KeyRSA, "" while it cannot be read.
	Kind string
	// Repositories may sign with it; "*" alone is every one.
	Repositories []string
	// Fingerprints are those of the keys that sign now, the one in use
	// first, and Expired those of the keys that no longer can.
	Fingerprints, Expired []string
	// Problem is why no repository can sign with it here, or "".
	Problem string
}

// signingKey is a key of signing_keys as it was read at start: the
// environment does not change while the process runs.
type signingKey struct {
	signers format.SigningKeys
	kind    string
	err     error
}

// readSigningKeys reads the keys of signing_keys, and logs those that
// cannot be used: a repository of the file that names one has kept the
// server from starting, but one created at runtime is only not served.
func (s *Service) readSigningKeys() {
	s.signing = make(map[string]signingKey, len(s.cfg.SigningKeys))
	for _, k := range s.cfg.SigningKeys {
		var (
			signers format.SigningKeys
			kind    string
			err     error
		)
		if k.Vault != nil {
			// Opened at the server's start, which logged what failed.
			var ok bool
			if signers, kind, ok, err = s.remoteKeys.Keys(k.Name); !ok {
				kind, err = format.RemoteKeyKind(k), fmt.Errorf("signing key %q: Vault holds it and this process did not open it", k.Name)
			}
			s.signing[k.Name] = signingKey{signers, kind, err}
			continue
		}
		signers, kind, err = format.ReadSigningKeys(k.KeyEnvs, s.getenv, s.now())
		if err != nil {
			s.log.Error("signing_keys: a signing key cannot be used; runtime repositories that name it are not served", "key", k.Name, "err", err)
		}
		s.signing[k.Name] = signingKey{signers, kind, err}
	}
}

// SigningKeys lists the keys of signing_keys, in the file's order.
func (s *Service) SigningKeys() []SigningKeyInfo {
	out := make([]SigningKeyInfo, 0, len(s.cfg.SigningKeys))
	for _, k := range s.cfg.SigningKeys {
		sk := s.signing[k.Name]
		info := SigningKeyInfo{Name: k.Name, Kind: sk.kind, Repositories: k.Repositories}
		if sk.err == nil {
			info.Fingerprints, info.Expired = sk.signers.Fingerprints(s.now())
		}
		if err := s.signingKeyProblem(k.Name); err != nil {
			info.Problem = err.Error()
		}
		out = append(out, info)
	}
	return out
}

// signingKeyProblem is why the key name of signing_keys cannot sign on this
// replica now, or nil.
func (s *Service) signingKeyProblem(name string) error {
	sk := s.signing[name]
	if sk.err != nil {
		return sk.err
	}
	if sk.signers == nil {
		return fmt.Errorf("signing_keys has no key named %q", name)
	}
	if signing, expired := sk.signers.Fingerprints(s.now()); len(signing) == 0 {
		return fmt.Errorf("%w: expired: %s", pgp.ErrSigningKey, strings.Join(expired, ", "))
	}
	return nil
}

// checkSigningKey refuses a repository that names a key of signing_keys
// that is not of the kind its format signs with, or that this replica
// cannot sign with: it would be stored but not served. That
// the key exists and is for the repository is config's to check.
func (s *Service) checkSigningKey(r config.Repository) error {
	name := r.SigningKeyName()
	if name == "" {
		return nil
	}
	if sk, ok := s.signing[name]; ok && sk.err == nil {
		if err := format.CheckSigningKeyKind(r.Format, sk.kind); err != nil {
			return &config.FieldError{Path: r.SigningKeyField(), Msg: err.Error()}
		}
	}
	if err := s.signingKeyProblem(name); err != nil {
		return &config.FieldError{Path: r.SigningKeyField(), Msg: err.Error() + " on this replica; set it on every replica and restart them"}
	}
	return nil
}
