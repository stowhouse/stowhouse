package format

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/pgp"
)

// The kinds of key a repository signs its indexes with.
const (
	KeyOpenPGP = "openpgp" // apt and rpm
	KeyRSA     = "rsa"     // apk and hex
)

// SigningKeys are the keys that environment variables hold, all of one
// kind: *pgp.Signers or *apksign.Signers.
type SigningKeys interface {
	// Fingerprints returns those of the keys that sign at now, the one in
	// use first, and those of the keys that have expired.
	Fingerprints(now time.Time) (signing, expired []string)
}

// ReadSigningKeys reads the keys in the environment variables names. Their
// kind is that of what the first one holds. A missing or unusable key is an
// error, which names the variable and never holds key material.
func ReadSigningKeys(names []string, getenv func(string) string, now time.Time) (keys SigningKeys, kind string, err error) {
	if len(names) > 0 && apksign.IsPrivateKey(getenv(names[0])) {
		s, err := apksign.ReadSigners(names, getenv)
		if err != nil {
			return nil, "", err
		}
		return s, KeyRSA, nil
	}
	s, err := pgp.ReadSigners(names, getenv, now)
	if err != nil {
		return nil, "", err
	}
	return s, KeyOpenPGP, nil
}

// SigningKeyKind is the kind of key a repository of format signs with.
func SigningKeyKind(format string) string {
	if format == config.FormatAPK || format == config.FormatHex {
		return KeyRSA
	}
	return KeyOpenPGP
}

// ErrSigningKeyKind is wrapped by the error of a repository that names a
// key of the other kind.
var ErrSigningKeyKind = errors.New("the key is of another kind")

// CheckSigningKeyKind refuses a key of kind for a repository of format.
func CheckSigningKeyKind(format, kind string) error {
	want := SigningKeyKind(format)
	switch {
	case kind == want:
		return nil
	case want == KeyRSA:
		return fmt.Errorf("%w: it is an OpenPGP key, and an %s repository signs with an RSA key in PEM form", ErrSigningKeyKind, format)
	}
	return fmt.Errorf("%w: it is an RSA key in PEM form, and an %s repository signs with an OpenPGP key", ErrSigningKeyKind, format)
}

// Signers reads the keys that repo, an apt or rpm repository which passed
// config validation, signs its indexes with, from the environment variables
// its settings name, themselves or through d.SigningKeys. A missing or
// unusable key is an error, which names the variable and never holds key
// material. It logs the fingerprints of the keys, and warns of one that has
// expired and is therefore left out.
func (d Deps) Signers(repo config.Repository) (*pgp.Signers, error) {
	now := time.Now()
	if k, ok := d.SigningKeys.VaultFor(repo); ok {
		rk, err := d.RemoteKeys.lookup(k.Name)
		if err == nil {
			err = CheckSigningKeyKind(repo.Format, rk.kind)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: repository %s: %s: %w", repo.Format, repo.Name, repo.SigningKeyField(), err)
		}
		d.logSigners(repo, rk.pgp, now)
		return rk.pgp, nil
	}
	s, err := pgp.ReadSigners(d.SigningKeys.EnvsFor(repo), os.Getenv, now)
	if err != nil {
		return nil, fmt.Errorf("%s: repository %s: %s: %w", repo.Format, repo.Name, repo.SigningKeyField(), err)
	}
	d.logSigners(repo, s, now)
	return s, nil
}

// RSASigners is Signers for an apk repository.
func (d Deps) RSASigners(repo config.Repository) (*apksign.Signers, error) {
	if k, ok := d.SigningKeys.VaultFor(repo); ok {
		rk, err := d.RemoteKeys.lookup(k.Name)
		if err == nil {
			err = CheckSigningKeyKind(repo.Format, rk.kind)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: repository %s: %s: %w", repo.Format, repo.Name, repo.SigningKeyField(), err)
		}
		d.logSigners(repo, rk.rsa, time.Now())
		return rk.rsa, nil
	}
	s, err := apksign.ReadSigners(d.SigningKeys.EnvsFor(repo), os.Getenv)
	if err != nil {
		return nil, fmt.Errorf("%s: repository %s: %s: %w", repo.Format, repo.Name, repo.SigningKeyField(), err)
	}
	d.logSigners(repo, s, time.Now())
	return s, nil
}

func (d Deps) logSigners(repo config.Repository, s SigningKeys, now time.Time) {
	log := d.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	signing, expired := s.Fingerprints(now)
	for _, fp := range signing {
		log.Info(repo.Format+": "+repo.Type+" repository signing key loaded", "repo", repo.Name, "fingerprint", fp)
	}
	for _, fp := range expired {
		log.Warn(repo.Format+": a signing key of the repository has expired; it signs with the other one alone", "repo", repo.Name, "fingerprint", fp)
	}
}
