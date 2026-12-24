// Package cloudauth gets the registry credentials of cloud providers from
// the identity the server runs with (ADR 0079): Amazon ECR, Google
// Artifact Registry and Azure Container Registry, without their SDKs (ADR
// 0010).
//
// Each provider ends in a username and a short-lived password for HTTP
// Basic, which the upstream client sends to the registry's own origin as it
// sends any username and password (ADR 0022). A Provider is built for one
// registry and refuses a URL whose host is not exactly one of its cloud's
// registries, so the identity cannot be aimed at another host. The other
// endpoints asked are derived from that host (the ECR API of its region,
// the Entra authority of its cloud) or are the metadata service. The
// identities' access tokens come from internal/cloudtoken.
//
// Nothing here formats a credential, a token or what an endpoint answered
// into an error: at most a status and an error code of a known shape.
package cloudauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/credcache"
)

// minRefusedAge is how old a credential must be for its refusal by the
// registry to have it replaced.
const minRefusedAge = cloudtoken.MinRefusedAge

// Credential is a username and password for HTTP Basic.
type Credential struct{ Username, Password string }

// String hides the password.
func (c Credential) String() string {
	return "Credential{Username: " + c.Username + ", Password: <redacted>}"
}

// GoString implements fmt.GoStringer for %#v with the same redaction.
func (c Credential) GoString() string { return c.String() }

// Error is a failure to get a registry credential.
type Error struct {
	// Registry is the kind of registry: "ecr", "google" or "acr".
	Registry string
	Err      error
}

func (e *Error) Error() string { return e.Registry + " credentials: " + e.Err.Error() }

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

// Options configure a Provider.
type Options struct {
	// Repo is the repository's name, for the log.
	Repo string
	// URL is the repository's upstream URL.
	URL string
	// Credentials has exactly one cloud block set.
	Credentials *config.UpstreamCredentials
	// Getenv reads the environment.
	Getenv func(string) string
	// Client sends the requests to the cloud's public endpoints (ECR, STS,
	// Entra, the registry's token exchange). It must follow no redirect.
	Client *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// source gets a new credential and its expiry.
type source interface {
	registry() string
	fetch(ctx context.Context) (Credential, time.Time, error)
}

// Provider supplies the credential of one registry, replaced before it
// expires. It is safe for concurrent use.
type Provider struct{ cache *credcache.Cache[Credential] }

// New returns the Provider o describes. It sends no request. It refuses a
// URL that is not a registry of the block's cloud, whatever validation the
// configuration went through.
func New(o Options) (*Provider, error) {
	c := o.Credentials
	var (
		src source
		err error
	)
	switch {
	case c != nil && c.AWSECR != nil:
		src, err = newECR(o, c.AWSECR)
	case c != nil && c.GoogleArtifactRegistry != nil:
		src, err = newGoogle(o, c.GoogleArtifactRegistry)
	case c != nil && c.AzureACR != nil:
		src, err = newACR(o, c.AzureACR)
	default:
		return nil, errors.New("cloud credentials: no cloud block is set")
	}
	if err != nil {
		return nil, fmt.Errorf("cloud credentials: %w", err)
	}
	return newProvider(o, src), nil
}

func newProvider(o Options, src source) *Provider {
	return &Provider{cache: credcache.New(credcache.Options[Credential]{
		Now: o.Now,
		Fetch: func(ctx context.Context) (Credential, time.Time, error) {
			cred, expires, err := src.fetch(ctx)
			if err == nil && !cloudtoken.Valid(cred.Password) {
				err = errors.New("the response holds no usable password")
			}
			return cred, expires, err
		},
		Wrap: func(err error) error { return &Error{Registry: src.registry(), Err: err} },
		// A refresh that fails while the current credential is valid is
		// survived, so it is logged here or nobody would know until it
		// expires.
		OnError: warnSurvived(o.Repo),
	})}
}

func warnSurvived(repo string) func(error) {
	return func(err error) {
		slog.Warn("upstream cloud credentials refresh failed; the current credentials stay in use until they expire",
			"repo", repo, "error", err.Error())
	}
}

// Get returns the current credential. Its error is an *Error.
func (p *Provider) Get(ctx context.Context) (Credential, error) { return p.cache.Get(ctx) }

// Refused says the registry refused password with a 401, which a
// credential inside its stated lifetime should not get (the identity or
// its permission changed). If it is the current one and not brand new, the
// next Get fetches another.
func (p *Provider) Refused(password string) {
	p.cache.Drop(func(held Credential, age time.Duration) bool {
		return held.Password == password && age >= minRefusedAge
	})
}
