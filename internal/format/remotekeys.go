package format

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/kms"
	"github.com/stowhouse/stowhouse/internal/pgp"
)

// RemoteKeyOptions configure OpenRemoteKeys.
type RemoteKeyOptions struct {
	// Getenv reads the token variables; nil means os.Getenv. ReadFile
	// reads the token and CA files; nil means os.ReadFile.
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
	// Observe, when set, is told of every request to a key management
	// service: the name of the key of signing_keys, the operation, the
	// outcome and how long it took (metrics.Metrics.ObserveKMS).
	Observe func(key, operation, outcome string, d time.Duration)
	// Logger receives one line for each key opened; nil discards.
	Logger *slog.Logger
}

// remoteKey is a key of signing_keys that a key management service holds,
// as it was opened at start: its signers, of the one kind, or why it
// cannot be used.
type remoteKey struct {
	kind string
	pgp  *pgp.Signers
	rsa  *apksign.Signers
	err  error
}

// RemoteKeys are the keys of signing_keys that a key management service
// holds (ADR 0155), opened once at start: their public keys are read, the
// OpenPGP ones are certified, and each has signed something that verified.
// A nil *RemoteKeys holds none.
type RemoteKeys struct {
	keys map[string]remoteKey
}

// RemoteKeyKind is the kind of key k, which Vault holds, is: KeyOpenPGP
// with an openpgp block and KeyRSA without.
func RemoteKeyKind(k config.SigningKey) string {
	if k.Vault != nil && k.Vault.OpenPGP != nil {
		return KeyOpenPGP
	}
	return KeyRSA
}

// OpenRemoteKeys opens every key of keys that names a Vault. It always
// returns the keys: one that cannot be opened is kept with its error,
// which the repositories that name it then fail with (a repository of the
// file keeps the server from starting, one made at runtime is not served),
// as a key in an environment variable that cannot be read.
func OpenRemoteKeys(ctx context.Context, keys config.SigningKeys, o RemoteKeyOptions) *RemoteKeys {
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	out := &RemoteKeys{keys: map[string]remoteKey{}}
	for _, k := range keys {
		if k.Vault == nil {
			continue
		}
		rk := openRemoteKey(ctx, k, o)
		if rk.err != nil {
			rk.err = fmt.Errorf("signing key %q: %w", k.Name, rk.err)
			o.Logger.Error("signing_keys: a key in Vault cannot be used; repositories that name it are not served", "key", k.Name, "err", rk.err)
		} else {
			var s SigningKeys = rk.rsa
			if rk.kind == KeyOpenPGP {
				s = rk.pgp
			}
			fps, _ := s.Fingerprints(time.Now())
			o.Logger.Info("signing_keys: a key in Vault is ready", "key", k.Name, "kind", rk.kind, "fingerprints", fps)
		}
		out.keys[k.Name] = rk
	}
	return out
}

func openRemoteKey(ctx context.Context, k config.SigningKey, o RemoteKeyOptions) remoteKey {
	v := k.Vault
	rk := remoteKey{kind: RemoteKeyKind(k)}
	hc, err := vaultHTTPClient(v, o.ReadFile)
	if err != nil {
		rk.err = err
		return rk
	}
	token := func() (string, error) {
		if v.TokenEnv != "" {
			if t := o.Getenv(v.TokenEnv); t != "" {
				return t, nil
			}
			return "", fmt.Errorf("the environment variable %s is not set", v.TokenEnv)
		}
		b, err := o.ReadFile(v.TokenFile)
		if err != nil {
			// The error names the path, never the content.
			return "", err
		}
		return string(b), nil
	}
	var observe func(op, outcome string, d time.Duration)
	if o.Observe != nil {
		observe = func(op, outcome string, d time.Duration) { o.Observe(k.Name, op, outcome, d) }
	}
	var pgpKeys []*pgp.Signer
	var rsaKeys []*apksign.Signer
	for _, version := range v.Versions {
		s, err := kms.OpenVault(ctx, kms.VaultOptions{Address: v.Address, Namespace: v.Namespace, Mount: v.MountPath(), Key: v.Key, Version: version,
			Token: token, HTTPClient: hc, Timeout: v.RequestTimeout(), Observe: observe})
		if err == nil {
			err = s.Check(ctx)
		}
		if err != nil {
			rk.err = err
			return rk
		}
		if rk.kind == KeyOpenPGP {
			ps, err := pgp.NewRemoteSigner(s, v.OpenPGP.UserID, v.OpenPGP.CreatedTime())
			if err != nil {
				rk.err = fmt.Errorf("%s: %w", s.Name(), err)
				return rk
			}
			pgpKeys = append(pgpKeys, ps)
			continue
		}
		rs, err := apksign.NewRemoteSigner(s)
		if err != nil {
			rk.err = fmt.Errorf("%s: %w", s.Name(), err)
			return rk
		}
		rsaKeys = append(rsaKeys, rs)
	}
	if rk.kind == KeyOpenPGP {
		rk.pgp, rk.err = pgp.NewSigners(pgpKeys...)
	} else {
		rk.rsa, rk.err = apksign.NewSigners(rsaKeys...)
	}
	return rk
}

// vaultHTTPClient returns a client of its own for one key. It honours the
// proxy variables of the environment as other outbound requests do, does
// not follow redirects (the token header would go with them), and trusts
// ca_file alone when that is set.
func vaultHTTPClient(v *config.VaultKey, readFile func(string) ([]byte, error)) (*http.Client, error) {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: v.RequestTimeout(),
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if v.CAFile != "" {
		pemBytes, err := readFile(v.CAFile)
		if err != nil {
			return nil, fmt.Errorf("vault.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("vault.ca_file: %s holds no PEM certificate", v.CAFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// errNotRemote is the error of asking RemoteKeys for a key it does not hold.
var errNotRemote = errors.New("no key management service holds the key")

// lookup returns the key called name.
func (r *RemoteKeys) lookup(name string) (remoteKey, error) {
	if r == nil {
		return remoteKey{}, fmt.Errorf("signing key %q: %w: this process did not open it", name, errNotRemote)
	}
	rk, ok := r.keys[name]
	if !ok {
		return remoteKey{}, fmt.Errorf("signing key %q: %w", name, errNotRemote)
	}
	return rk, rk.err
}

// Keys returns the signers of the key called name and their kind, as
// ReadSigningKeys returns those of environment variables; ok is false
// when no key management service holds a key of that name.
func (r *RemoteKeys) Keys(name string) (keys SigningKeys, kind string, ok bool, err error) {
	if r == nil {
		return nil, "", false, nil
	}
	rk, ok := r.keys[name]
	switch {
	case !ok:
		return nil, "", false, nil
	case rk.err != nil:
		return nil, rk.kind, true, rk.err
	case rk.kind == KeyOpenPGP:
		return rk.pgp, rk.kind, true, nil
	}
	return rk.rsa, rk.kind, true, nil
}

// IsUnavailable reports whether err, of signing an index, says that the
// key management service did not answer or cannot serve now: the key is
// not at fault, and the same signature can succeed later.
func IsUnavailable(err error) bool { return errors.Is(err, kms.ErrUnavailable) }

// SignRetryInterval is how long a repository whose key management service
// was unavailable serves the index it signed last before it asks again.
const SignRetryInterval = 15 * time.Second

// SignOutage is a hosted repository's memory of a key management service
// that could not sign its index (ADR 0155): the repository then serves
// the index it signed last, which is still a signed one, and says so in
// the log and in stowhouse_signed_index_stale. The zero value is ready;
// the handler's own lock guards it.
type SignOutage struct {
	retry time.Time
	stale bool
}

// Hold reports whether the last signed index is to be served without
// asking the service again: it failed less than SignRetryInterval ago.
func (o *SignOutage) Hold(now time.Time) bool { return o.stale && now.Before(o.retry) }

// Failed is told that building or signing repo's index failed with err,
// and whether an index signed earlier is at hand. It reports whether that
// one is to be served: only for a service that is unavailable, never for
// a key that is refused or a signature that does not verify.
func (o *SignOutage) Failed(ctx context.Context, d Deps, repo string, err error, previous bool, now time.Time) bool {
	if !previous || !IsUnavailable(err) {
		return false
	}
	if !o.stale && d.Logger != nil {
		d.Logger.ErrorContext(ctx, "the key management service cannot sign the index: serving the one signed last until it can", "repo", repo, "err", err)
	}
	o.stale, o.retry = true, now.Add(SignRetryInterval)
	d.Metrics.SetSignedIndexStale(repo, true)
	return true
}

// Signed is told that repo's index is the one its content calls for.
func (o *SignOutage) Signed(ctx context.Context, d Deps, repo string) {
	if !o.stale {
		return
	}
	o.stale = false
	d.Metrics.SetSignedIndexStale(repo, false)
	if d.Logger != nil {
		d.Logger.InfoContext(ctx, "the key management service signs again: the index is current", "repo", repo)
	}
}
