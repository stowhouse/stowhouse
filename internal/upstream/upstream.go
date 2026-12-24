// Package upstream fetches metadata documents and artifacts from the
// registry behind a proxy repository, and caches them in the blob and
// metadata stores.
//
// A proxy is only as available as its cache. Registries have outages, rate
// limits and slow mirrors, and a build that cannot resolve a package it
// resolved an hour ago fails for a reason that has nothing to do with the
// build. This package therefore treats upstream as an unreliable dependency:
//
//   - Metadata documents (an npm packument, a PyPI simple page) change, so
//     they are cached for metadata_ttl, then revalidated with a conditional
//     GET (ETag / Last-Modified). When upstream fails, times out or its
//     circuit breaker is open, a cached document up to max_stale past its TTL
//     is served instead, marked stale. An upstream 404 is cached for
//     negative_ttl so a missing package does not cost an upstream request on
//     every lookup.
//   - Artifacts (an npm tarball, a PyPI wheel) are immutable, so they are
//     fetched once, verified, stored by content and served from the store
//     ever after without asking upstream again.
//   - Each Client has a circuit breaker: after a run of consecutive upstream
//     failures it stops sending requests for a while, so a dead registry
//     costs a fast stale answer rather than a timeout per request.
//   - Redirects are never followed blindly. A metadata document may only
//     redirect within the upstream URL's origin; an artifact may only
//     redirect to a URL ArtifactURLAllowed accepts. No redirect from https
//     to http is followed, and at most MaxRedirects are followed per
//     request. This holds for a caller-supplied http.Client too: New copies
//     it and installs its own redirect check (see internal/urlguard).
//   - With upstream.offline (ADR 0076) nothing is asked of the upstream:
//     a cached document is served whatever its age, a cached artifact as
//     always, and anything else fails with ErrOffline. Offline is not an
//     answer of the upstream's, so it is never cached.
//   - Credentials, from the environment or the credentials directory (ADR
//     0088), go to the upstream's origin only, and a bearer challenge is
//     answered with a token fetched from the realm the upstream names,
//     within the same URL rules (see auth.go, ADR 0022).
//   - Concurrent requests for the same document or artifact share one
//     upstream fetch. The fetch runs detached from the requesting client's
//     context, bounded by the upstream timeout, so a client that disconnects
//     does not waste a download other clients, or the next request, need.
//     Coalescing is per process: several replicas sharing one metadata
//     store and blob store may fetch the same item at once, and that is
//     safe, because blob writes are idempotent and every metadata write is
//     an upsert of a complete, valid record (the last writer wins).
//
// The circuit breaker is per process too: each replica judges upstream by
// its own requests.
//
// The package never interprets document bodies: format handlers read the
// returned stream and rewrite it. It reports what it does through an
// Observer, so metrics attach without this package knowing about them.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/cloudauth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/requestid"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

var (
	// ErrNotFound is wrapped by errors for a document or artifact upstream
	// answered 404 or 410 for, including a cached (negative) 404.
	ErrNotFound = errors.New("upstream: not found")
	// ErrUnavailable is wrapped by errors for an upstream that could not
	// answer: a transport error, a timeout, a 5xx or 429 status, a body cut
	// short, or an open circuit breaker. A document is served stale instead
	// of this error when the cache allows it.
	ErrUnavailable = errors.New("upstream: unavailable")
	// ErrBreakerOpen is wrapped, together with ErrUnavailable, by errors for
	// a request the circuit breaker refused to send.
	ErrBreakerOpen = errors.New("upstream: circuit breaker open")
	// ErrOffline is wrapped, together with ErrUnavailable, by errors for
	// content a repository with upstream.offline does not have cached.
	// Nothing was asked of the upstream.
	ErrOffline = errors.New("upstream: the repository is offline")
	// ErrTooLarge is wrapped by errors for a response larger than the
	// operator's max_metadata_bytes or max_artifact_bytes. Nothing is
	// stored.
	ErrTooLarge = errors.New("upstream: response too large")
	// ErrIntegrity is wrapped by errors for artifact bytes that do not match
	// the digest the caller expected. Nothing is indexed.
	ErrIntegrity = errors.New("upstream: integrity check failed")
	// ErrURLRefused is wrapped by errors for a request or redirect to a URL
	// the repository may not fetch from: a document outside the upstream
	// origin, an artifact outside the upstream origin and
	// upstream.artifact_hosts, an https-to-http redirect, or more than
	// MaxRedirects redirects. Nothing is sent to the refused URL.
	ErrURLRefused = errors.New("upstream: URL refused")
)

// MaxRedirects is how many redirects one upstream request may follow.
const MaxRedirects = 5

// StatusError reports an upstream response status this package does not
// handle as success, not-found or not-modified. For 5xx and 429 it also
// matches ErrUnavailable under errors.Is.
type StatusError struct {
	// URL is the upstream URL requested.
	URL string
	// Code is the HTTP status code.
	Code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("upstream: %s: unexpected status %d %s", e.URL, e.Code, http.StatusText(e.Code))
}

// Unwrap returns ErrUnavailable for a status that means upstream could not
// answer (5xx, 429) and nil otherwise.
func (e *StatusError) Unwrap() error {
	if unavailableStatus(e.Code) {
		return ErrUnavailable
	}
	return nil
}

func unavailableStatus(code int) bool {
	return code >= 500 || code == http.StatusTooManyRequests
}

// MetaStore is the part of the metadata store this package uses. meta.Store
// satisfies it.
type MetaStore interface {
	meta.Documents
	meta.Artifacts
	meta.PathDates
	// ListPackageArtifacts is meta.Packages' method of that name.
	ListPackageArtifacts(ctx context.Context, repo, name string, limit int) ([]meta.Artifact, error)
}

// Options configure a Client.
type Options struct {
	// Repo is the repository name. It scopes cached documents and artifacts
	// in the metadata store and labels Observer events. Required.
	Repo string
	// Config is the repository's upstream block, which must have passed
	// config.Validate: URL is an absolute http(s) URL, Timeout is positive,
	// the breaker threshold is at least 1 and OpenFor is positive. New
	// re-checks these, so a hand-built Config fails early.
	Config config.Upstream
	// Blobs holds document bodies and artifact bytes. Required.
	Blobs blob.Store
	// Meta holds the document cache and artifact index. Required.
	Meta MetaStore
	// HTTPClient sends upstream requests. Its Timeout should be zero: the
	// Client bounds each fetch with Config.Timeout through the request
	// context. Nil means a client with a private clone of
	// http.DefaultTransport. New uses a copy of it whose CheckRedirect
	// enforces the redirect rule (see the package documentation) before
	// calling the original CheckRedirect, if any. When Config names a
	// proxy, a CA bundle or a client certificate, the copy's transport is
	// built from this one's (see network), which must be an *http.Transport.
	HTTPClient *http.Client
	// Logger receives failures to read a renewed CA bundle or client
	// certificate and, at debug level, every request sent. Nil discards.
	Logger *slog.Logger
	// Now is the clock for freshness, staleness, negative caching and the
	// circuit breaker. Nil means time.Now. Request latency reported to the
	// Observer is measured with the monotonic clock regardless.
	Now func() time.Time
	// Version is the stowhouse version sent in the User-Agent header
	// "stowhouse/<Version>". Empty means "dev".
	Version string
	// Observer receives request, cache and breaker events. Nil means
	// NopObserver.
	Observer Observer
	// Getenv reads the environment variables Config.Credentials names,
	// once, in New. Nil means os.Getenv.
	Getenv func(string) string
	// Credentials is the directory Config.Credentials.Name names a
	// credential of (ADR 0088). Required with one, whether or not the
	// credential is there: until it is, requests fail with ErrCredential.
	Credentials *CredentialDir
	// OnStored, when set, is called with each document body fetched from
	// upstream (200) once it is stored and recorded: not for a cache hit,
	// a revalidation (304) or a 404. It runs in the fetch that stored the
	// document, with that fetch's context, so it must be quick and must
	// not fail the fetch: package search indexes the document with it,
	// logging its own failures.
	OnStored func(ctx context.Context, key string, d meta.Document)
	// OnRevalidated, when set, is called with the cached record of a
	// document upstream answered 304 for, once the revalidation is
	// recorded: the body is unchanged, so OnStored is not called for it.
	// Package search retries with it an indexing OnStored's work was
	// dropped from. It has OnStored's constraints: it runs in the fetch,
	// so it must be quick and must not fail it.
	OnRevalidated func(ctx context.Context, key string, d meta.Document)
	// OnCached, when set, is called once an artifact fetched from
	// upstream is stored and indexed (a cache fill, not a hit). It runs
	// in the fetch, so it must be quick and must not block: eviction on
	// its own schedule (ADR 0044) notes with it that the cache grew.
	OnCached func(a meta.Artifact)
}

// Client fetches and caches documents and artifacts from one upstream
// registry on behalf of one repository. It is safe for concurrent use.
type Client struct {
	repo      string
	base      string
	cfg       config.Upstream
	blobs     blob.Store
	meta      MetaStore
	http      *http.Client
	now       func() time.Time
	userAgent string
	obs       Observer
	log       *slog.Logger
	onStored  func(ctx context.Context, key string, d meta.Document)
	breaker   *breaker
	auth      *authorizer
	// onCached is Options.OnCached.
	onCached func(a meta.Artifact)
	// onRevalidated is Options.OnRevalidated.
	onRevalidated func(ctx context.Context, key string, d meta.Document)
	// nextRedirect is the caller's own CheckRedirect, consulted after
	// checkRedirect allows a hop.
	nextRedirect func(*http.Request, []*http.Request) error

	docs group[docResult]
	// rewrites counts, by document key, the callers holding Rewriting.
	rewriteMu sync.Mutex
	rewrites  map[string]int
	arts      group[artResult]
}

// New returns a Client for opts.
func New(opts Options) (*Client, error) {
	switch {
	case opts.Repo == "":
		return nil, errors.New("upstream: repository name is required")
	case opts.Blobs == nil:
		return nil, errors.New("upstream: blob store is required")
	case opts.Meta == nil:
		return nil, errors.New("upstream: metadata store is required")
	case opts.Config.Timeout <= 0:
		return nil, fmt.Errorf("upstream: %s: timeout must be positive", opts.Repo)
	case opts.Config.Breaker.FailureThreshold < 1:
		return nil, fmt.Errorf("upstream: %s: breaker failure threshold must be at least 1", opts.Repo)
	case opts.Config.Breaker.OpenFor <= 0:
		return nil, fmt.Errorf("upstream: %s: breaker open_for must be positive", opts.Repo)
	case opts.Config.MetadataTTL < 0 || opts.Config.MaxStale < 0 || opts.Config.NegativeTTL < 0:
		return nil, fmt.Errorf("upstream: %s: cache durations must not be negative", opts.Repo)
	}
	if err := checkURL(opts.Config.URL); err != nil {
		return nil, fmt.Errorf("upstream: %s: base URL: %w", opts.Repo, err)
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	creds, err := readCredentials(opts.Config.Credentials, getenv)
	if err != nil {
		return nil, fmt.Errorf("upstream: %s: %w", opts.Repo, err)
	}
	if base, _ := url.Parse(opts.Config.URL); (creds != (credentials{}) || opts.Config.CredentialName() != "") && !secureFor(base) {
		return nil, fmt.Errorf("upstream: %s: credentials are sent only over https; the upstream URL is plain http to a host other than loopback", opts.Repo)
	}
	if opts.Config.CredentialName() != "" && opts.Credentials == nil {
		return nil, fmt.Errorf("upstream: %s: credentials.name needs upstream_credentials.dir", opts.Repo)
	}
	c := &Client{
		repo:      opts.Repo,
		base:      strings.TrimSuffix(opts.Config.URL, "/"),
		cfg:       opts.Config,
		blobs:     opts.Blobs,
		meta:      opts.Meta,
		http:      opts.HTTPClient,
		now:       opts.Now,
		userAgent: "stowhouse/" + opts.Version,
		obs:       opts.Observer,
		log:       opts.Logger,
		onStored:  opts.OnStored,
	}
	c.onRevalidated = opts.OnRevalidated
	c.onCached = opts.OnCached
	if c.now == nil {
		c.now = time.Now
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	if c.http == nil {
		c.http = defaultHTTPClient()
	}
	hc := *c.http
	if hc.Transport, err = networkTransport(opts, hc.Transport, getenv, c.now); err != nil {
		return nil, fmt.Errorf("upstream: %s: %w", opts.Repo, err)
	}
	c.nextRedirect = hc.CheckRedirect
	hc.CheckRedirect = c.checkRedirect
	c.http = &hc
	if opts.Version == "" {
		c.userAgent = "stowhouse/dev"
	}
	if c.obs == nil {
		c.obs = NopObserver{}
	}
	c.breaker = newBreaker(opts.Config.Breaker.FailureThreshold, opts.Config.Breaker.OpenFor.Std(), c.now,
		func(from, to BreakerState) { c.obs.ObserveBreaker(c.repo, from, to) })
	tc := *c.http
	tc.CheckRedirect = refuseRedirect
	var cloud *cloudauth.Provider
	if opts.Config.Credentials.Cloud() {
		if len(opts.Config.TokenRealmHosts) > 0 {
			return nil, fmt.Errorf("upstream: %s: cloud credentials cannot be combined with token_realm_hosts", opts.Repo)
		}
		if cloud, err = cloudauth.New(cloudauth.Options{
			Repo: opts.Repo, URL: opts.Config.URL, Credentials: opts.Config.Credentials, Getenv: getenv, Client: &tc, Now: opts.Now,
		}); err != nil {
			return nil, fmt.Errorf("upstream: %s: %w", opts.Repo, err)
		}
	}
	c.auth = (&authorizer{
		repo: c.repo, base: c.base, realmHosts: c.cfg.TokenRealmHosts, creds: creds, cloud: cloud, http: &tc,
		credential: c.cfg.CredentialName(), dir: opts.Credentials,
		now: c.now, timeout: c.cfg.Timeout.Std(), userAgent: c.userAgent, obs: c.obs,
	}).init()
	if err := c.auth.usable(); err != nil && opts.Logger != nil {
		opts.Logger.Warn("upstream: the repository's credential cannot be used: it serves what is cached and does not contact its upstream until it can",
			"repo", c.repo, "credential", c.cfg.CredentialName(), "error", err.Error())
	}
	return c, nil
}

// IdleConnsPerHost is how many idle keep-alive connections an upstream
// transport keeps to each host. net/http's default of 2 means a burst of
// concurrent pulls from one upstream (a CI fan-out) opens, and then
// discards, a new TLS connection for every request past the second.
const IdleConnsPerHost = 64

// Transport returns a private clone of http.DefaultTransport tuned for
// upstream fetches (MaxIdleConnsPerHost is IdleConnsPerHost), or nil if
// http.DefaultTransport has been replaced by something other than an
// *http.Transport.
func Transport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil
	}
	c := t.Clone()
	c.MaxIdleConnsPerHost = IdleConnsPerHost
	return c
}

func defaultHTTPClient() *http.Client {
	if t := Transport(); t != nil {
		return &http.Client{Transport: t}
	}
	return &http.Client{}
}

// Repo returns the repository name the Client was built for.
func (c *Client) Repo() string { return c.repo }

// BreakerState returns the circuit breaker's current state, for a gauge
// that samples it rather than following ObserveBreaker transitions.
func (c *Client) BreakerState() BreakerState { return c.breaker.State() }

// ResolveURL returns the absolute upstream URL for ref. An absolute ref
// (with a scheme) is returned as given after checking it; anything else is a
// path joined to the upstream base URL with exactly one '/' between them,
// keeping its escaping, so "/@types%2fnode" stays one path segment.
//
// The result is always an http or https URL with a host and no user info.
// Absolute refs usually come from upstream metadata (a tarball or wheel URL),
// so the user-info rule keeps a hostile document from making stowhouse send
// credentials it chose.
func (c *Client) ResolveURL(ref string) (string, error) {
	return resolveURL(c.base, ref)
}

// ArtifactURLAllowed reports whether the Client may fetch an artifact from
// abs, an absolute URL: one on the upstream URL's own origin, or an https
// URL on the default port whose host is in upstream.artifact_hosts. Artifact
// refuses any other URL, for the first request and every redirect, and
// format handlers use it to decide whether a URL from upstream metadata is
// worth requesting at all.
func (c *Client) ArtifactURLAllowed(abs string) bool {
	return urlguard.ArtifactAllowed(abs, c.base, c.cfg.ArtifactHosts)
}

// allowed reports whether a request of kind may go to abs.
func (c *Client) allowed(kind Kind, abs string) bool {
	if kind == KindArtifact {
		return c.ArtifactURLAllowed(abs)
	}
	return urlguard.SameOrigin(abs, c.base)
}

// kindKey is the request context key carrying the Kind of the request, so
// checkRedirect applies the rule for that kind.
type kindKey struct{}

// secretHeaderKey is the request context key carrying the name of the
// header a credential was sent in, for checkRedirect to take off.
type secretHeaderKey struct{}

// checkRedirect is the http.Client CheckRedirect of every Client. It
// refuses more than MaxRedirects hops, any https-to-http hop, and any target
// the request's kind may not fetch from (see allowed); a request with no
// kind in its context gets the stricter metadata rule.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > MaxRedirects {
		return fmt.Errorf("%w: more than %d redirects", ErrURLRefused, MaxRedirects)
	}
	prev := via[len(via)-1].URL
	if urlguard.Downgrade(prev, req.URL) {
		return fmt.Errorf("%w: redirect from %s downgrades to %s", ErrURLRefused, withoutQuery(prev), withoutQuery(req.URL))
	}
	kind, _ := req.Context().Value(kindKey{}).(Kind)
	if rule, ok := req.Context().Value(redirectKey{}).(Kind); ok {
		kind = rule
	}
	if !c.allowed(kind, req.URL.String()) {
		return fmt.Errorf("%w: %s redirect from %s to %s is outside the allowed hosts",
			ErrURLRefused, kindName(kind), withoutQuery(prev), withoutQuery(req.URL))
	}
	if !urlguard.SameOrigin(req.URL.String(), c.base) {
		// Credentials and tokens are for the upstream's origin alone
		// (net/http would keep them on a redirect to a subdomain), and a
		// presigned blob URL on a CDN refuses a request that carries them.
		req.Header.Del("Authorization")
		if h, ok := req.Context().Value(secretHeaderKey{}).(string); ok {
			req.Header.Del(h)
		}
		// The trace, too, is for the upstream alone (ADR 0117).
		req.Header.Del(requestid.TraceparentHeader)
	}
	if c.nextRedirect != nil {
		return c.nextRedirect(req, via)
	}
	return nil
}

// withoutQuery returns u for an error message. The query of a URL that an
// upstream redirects to may be a signature, with which anyone can read the
// file.
func withoutQuery(u *url.URL) string {
	c := *u
	if c.RawQuery != "" {
		c.RawQuery = "..."
	}
	return c.Redacted()
}

func kindName(k Kind) Kind {
	if k == "" {
		return KindMetadata
	}
	return k
}

func resolveURL(base, ref string) (string, error) {
	if ref == "" {
		return "", errors.New("upstream: empty URL")
	}
	s := ref
	if !hasScheme(ref) {
		s = base + "/" + strings.TrimPrefix(ref, "/")
	}
	if err := checkURL(s); err != nil {
		return "", fmt.Errorf("upstream: %q: %w", ref, err)
	}
	return s, nil
}

// hasScheme reports whether s starts with an RFC 3986 scheme followed by
// ':'. A relative path whose first segment contains ':' does not count.
func hasScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		case c == ':':
			return i > 0
		default:
			return false
		}
	}
	return false
}

func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("scheme %q is not http or https", u.Scheme)
	case u.Host == "":
		return errors.New("no host")
	case u.User != nil:
		return errors.New("user info is not allowed")
	}
	return nil
}

// redact returns s with any password replaced, for error messages.
func redact(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Redacted()
	}
	return s
}
