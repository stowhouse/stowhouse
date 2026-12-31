// Package auth decides who may do what to a repository: anonymous
// clients, when the configuration allows it, and clients presenting a
// token, either one declared in the configuration (ADR 0012) or a robot
// token created at runtime through the admin API.
//
// M2's exit is serving a real cluster's installs, and a proxy reachable
// from a cluster is reachable by everything in it, so stowhouse is closed
// by default (config.Auth.AnonymousRead is false) and opened per token, or
// for anonymous reads per repository (config.Repository.AnonymousRead,
// ADR 0070). "Anonymous read on" below means on for the repository asked.
// Tokens are bearer secrets the operator generates (`stowhouse token new`)
// and declares by name and SHA-256 digest only, inline or in a tokens file
// mounted from a Kubernetes Secret; plaintext tokens never appear in
// configuration, logs or the audit log. A token names the repositories it
// covers, or "*" for all, its scopes and optionally path patterns; see
// Authorize for what they grant. Robot tokens (meta.RobotTokens) have the
// same fields and are loaded from the metadata store by every replica (see
// robots.go). A workload (a CI job, a pod) may instead present the OIDC
// token its platform issued it, which auth.federation rules map to the
// same grants (see federation.go, ADR 0023), or trade that token for a
// short stowhouse token with those grants (see exchange.go).
//
// Every package client has its own way of sending a credential (see
// Extract), but all of them end up in the Authorization header, so one
// Middleware wrapped around each repository's format handler serves them
// all. It answers:
//
//   - no credentials and anonymous read on: the request proceeds as the
//     principal "anonymous";
//   - no credentials and anonymous read off: 401 with
//     WWW-Authenticate: Basic realm="stowhouse", which npm, pip, uv and go
//     all understand (cargo is told to send its token by its registry
//     config, see Required);
//   - credentials that are malformed, match no token, or match an expired
//     robot token or a personal token suspended because its owner has not
//     signed in for auth.personal_token_owner_idle_timeout: 401, even
//     with anonymous read on, so a misconfigured client fails loudly;
//   - a valid token from an address outside its allowed_cidrs: the same 401
//     (see ranges.go);
//   - a valid token that may not read the repository: 403, or with
//     anonymous read on, the request proceeds under the token's name;
//   - no credentials, but a download link this server signed for the very
//     file: the request proceeds as whom the link was given to (links.go);
//   - a client that has failed too often: 429 (see limiter);
//   - with server.rate_limits, a request past the limit of its principal, or
//     of its address when it is served without credentials: 429 (see
//     ratelimit.go).
//
// A hosted repository is guarded by WritableMiddleware instead: reads
// (GET, HEAD, OPTIONS) are decided as above, while any other method needs
// credentials (401 without) of a token that may write or delete something
// in the repository (403 otherwise), checked before the handler reads a
// byte of the body. A token that could never write therefore cannot make
// the server read and store an upload just to refuse it. The handler,
// which knows what the request writes, then calls AuthorizeRequest with
// ActionWrite or ActionDelete and the package path. A group is guarded by
// GroupMiddleware: the same, except that a write only needs credentials
// there, as the group hands it to its writable member, whose own guard
// checks the token against the member before the member reads the body.
//
// The request context of an allowed request carries the Identity (see
// IdentityFrom) and the principal (the token name, or "anonymous"), which
// format handlers put on every audit event through format.AuditRequest.
//
// Invariants: a token's digest is looked up in a map keyed by digest
// (digests are not secret; the map only finds the candidate), and the
// candidate's digest is compared with subtle.ConstantTimeCompare. The
// active token sets (the configuration's and the robot tokens) are
// immutable once built and each replaced whole through an atomic pointer,
// so a reload never exposes a half-built set to a request.
package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Anonymous is the principal of a request that presented no credentials.
const Anonymous = "anonymous"

// Realm is the realm of the WWW-Authenticate challenge.
const Realm = "stowhouse"

// Failure reasons, the reason label of Observer.ObserveAuthFailure.
const (
	ReasonMissing     = "missing"      // no credentials, anonymous read off
	ReasonMalformed   = "malformed"    // an Authorization header Extract refuses
	ReasonInvalid     = "invalid"      // a token matching no active token (or an expired robot token)
	ReasonForbidden   = "forbidden"    // a valid token not granted the repository, scope or path
	ReasonRateLimited = "rate_limited" // the client failed too often
	ReasonAddress     = "address"      // a valid token from outside its allowed_cidrs; answered as ReasonInvalid
)

// Reload outcomes, the outcome argument of Observer.ObserveTokensReload.
const (
	ReloadOK    = "ok"
	ReloadError = "error"
)

// Observer receives authentication events, so that metrics attach without
// this package depending on them. Methods are called concurrently and must
// be fast. repo is a configured repository name, or "" for the metrics
// endpoint and the admin API.
type Observer interface {
	// ObserveAuthFailure is called once per refused request.
	ObserveAuthFailure(repo, reason string)
	// ObserveTokensReload is called after each attempt to load a changed
	// tokens file.
	ObserveTokensReload(outcome string)
	// ObserveRateLimited is called once per request refused by
	// server.rate_limits; kind is LimitPrincipal, LimitAnonymous or
	// LimitAgentRun. Such a
	// request is no authentication failure.
	ObserveRateLimited(repo, kind string)
}

// NopObserver ignores every event.
type NopObserver struct{}

// ObserveAuthFailure implements Observer.
func (NopObserver) ObserveAuthFailure(string, string) {}

// ObserveTokensReload implements Observer.
func (NopObserver) ObserveTokensReload(string) {}

// ObserveRateLimited implements Observer.
func (NopObserver) ObserveRateLimited(string, string) {}

type principalKey struct{}

// WithPrincipal returns ctx carrying principal name.
func WithPrincipal(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, principalKey{}, name)
}

// Principal returns the principal Middleware stored in ctx: a token name,
// or Anonymous. A context that never passed through Middleware (a handler
// mounted without authentication, as in format tests) is Anonymous.
func Principal(ctx context.Context) string {
	if name, ok := ctx.Value(principalKey{}).(string); ok {
		return name
	}
	return Anonymous
}

// withIdentity returns ctx carrying id and its principal name, and for a
// token with an owner that owner, and for the token of an agent run that run,
// for the audit events of the request (audit.WithOwner, audit.WithRun).
func withIdentity(ctx context.Context, id Identity) context.Context {
	ctx = audit.WithRun(ctx, id.Name(), id.AgentRun())
	if o := id.OwnerUserID(); o != 0 {
		ctx = audit.WithOwner(ctx, id.Name(), o)
	}
	return WithPrincipal(context.WithValue(ctx, identityKey{}, id), id.Name())
}

// WithIdentity returns ctx as a guard leaves it for a request id made, so
// that a guard the request then passes authorizes id and asks for no
// credentials: for a caller that authenticated id itself (Authenticate)
// and asks a repository's handler in process (ADR 0091).
func WithIdentity(ctx context.Context, id Identity) context.Context { return withIdentity(ctx, id) }

// Options configure an Authenticator.
type Options struct {
	// Config is a validated configuration; its Auth block and repository
	// names are used. Required.
	Config *config.Config
	// TrustedProxies are the peers whose X-Forwarded-For is believed when
	// the failure limiter identifies a client (see audit.ClientIP).
	TrustedProxies []netip.Prefix
	// Logger receives refusals worth an operator's attention (never a
	// credential) and tokens file reloads. Nil discards.
	Logger *slog.Logger
	// Observer receives failures and reloads. Nil means NopObserver.
	Observer Observer
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// FailureBurst, FailureRefill and MaxClients tune the failure limiter.
	// Zero means DefaultFailureBurst, DefaultFailureRefill and
	// DefaultMaxClients.
	FailureBurst  int
	FailureRefill time.Duration
	MaxClients    int
	// RobotTokens is the store of robot tokens. Nil accepts the
	// configuration's tokens only.
	RobotTokens meta.RobotTokens
	// AgentRuns is the store of agent runs (ADR 0134). Nil, or
	// auth.agent_runs off, refuses their tokens.
	AgentRuns meta.AgentRuns
	// RobotPollInterval is how often Run checks RobotTokens for tokens
	// created or revoked on another replica, and FederationRules for rules
	// written on another replica. Zero means
	// runtime_repositories.poll_interval, or DefaultRobotPollInterval
	// when that is unset (a Config built in code).
	RobotPollInterval time.Duration
	// FederationRules is the store of runtime federation rules (ADR
	// 0023). Nil trusts the configuration's auth.federation rules only.
	FederationRules meta.FederationRules
	// OnRateLimited, when set, is called for each request refused by
	// server.rate_limits with its principal.
	OnRateLimited func(r *http.Request, principal string)
	// OnAddressRefused, when set, is called when a token is refused for the
	// address it is used from, at most once a minute for a token and address.
	OnAddressRefused func(ctx context.Context, ref AddressRefusal)
	// ClientCertificates verifies TLS client certificates (ADR 0142).
	// Required with auth.client_certificates.
	ClientCertificates *clientcert.Authority
	// OnCertificate, when set, is told of a client certificate that
	// authenticated or was refused, at most once per clientcert.CacheTTL
	// for a certificate and result.
	OnCertificate func(ctx context.Context, use CertificateUse)
	// RateLimitBody, when set, returns the body, and its content type, with
	// which a request to repository repo is refused by server.rate_limits; an
	// empty type means msg as plain text.
	RateLimitBody func(repo, msg string) (contentType, body string)
}

// entry is one token in a tokenSet or robotSet. Immutable once built.
type entry struct {
	name   string
	digest [sha256.Size]byte
	// rights are the scopes per repository; see grants.go, which holds
	// every method that reads them or paths.
	rights rights
	// paths are the token's path patterns, which limit every grant; empty
	// grants every path.
	paths []string
	// ceiling are the path patterns of the token that made an agent run,
	// which limit it beside its own.
	ceiling []string
	// run is the agent run whose token this is; see runs.go.
	run audit.Run
	// workload is whose exchanged token this is, nil for any other.
	workload *workload
	// platform is the rule that admitted a workload's platform token, and
	// when that token expires, nil for any other credential.
	platform *platformToken
	// from are the address ranges the token is accepted from; see ranges.go.
	from sources
	// robot marks a robot token; expires is when it stops working (zero:
	// never).
	robot   bool
	expires time.Time
	// cert marks the identity of a TLS client certificate; see certs.go.
	cert bool
	// user marks a signed-in person's own identity (WithUser), which is no
	// token: refusals say "you".
	user bool
	// owner is the user who owns a robot token (ADR 0062); 0 for a
	// service token, a configuration token and a federated workload.
	owner int64
	// ownerActive is when that user last showed up (tokenOwner.active), and
	// refused what the token was given beyond the user's current rights
	// (rights.beyond), which is left out of rights; "" for nothing.
	ownerActive time.Time
	refused     string
}

// tokenSet is an immutable set of the configuration's tokens keyed by
// digest, with their names.
type tokenSet struct {
	byDigest map[[sha256.Size]byte]*entry
	names    map[string]bool
}

// Authenticator checks credentials against the configured tokens. It is
// safe for concurrent use. Build it with New.
type Authenticator struct {
	cfg     *config.Config
	trusted []netip.Prefix
	log     *slog.Logger
	obs     Observer
	limit   *limiter
	// requests are server.rate_limits; nil without them. See ratelimit.go.
	requests *requestLimits
	// addressNotes bounds how often noteAddress tells onAddressRefused, which
	// may be nil, and the log. See ranges.go.
	addressNotes     *tokenBuckets[addressNote]
	onAddressRefused func(ctx context.Context, ref AddressRefusal)

	// open holds the repositories readable without credentials; see
	// SetAnonymousRead. The map is never modified once stored.
	open atomic.Pointer[map[string]bool]

	now func() time.Time

	set atomic.Pointer[tokenSet]

	// reloadMu serialises reloads; fileSum (the SHA-256 of the tokens file
	// content last loaded) and lastErr belong to it.
	reloadMu sync.Mutex
	fileSum  [sha256.Size]byte
	lastErr  string

	// robots is nil without a robot token store; see robots.go.
	robots *robotTokens
	// fed holds the verifier of the file's and the runtime federation
	// rules, nil while there are none; see federation.go. It is replaced
	// whole when the runtime rules change.
	fed atomic.Pointer[federation]
	// fileKeys are the key sets of the file's federation issuers, by
	// issuer; immutable after New.
	fileKeys map[string]*oidc.KeySet
	// fedRules is nil without a federation rule store; see
	// federation_runtime.go.
	fedRules *runtimeFederation
	// exchange is nil unless auth.token_exchange.key_file is set; see
	// exchange.go. Immutable after New.
	exchange *exchanger
	// runs is nil unless auth.agent_runs is on; see runs.go.
	runs *agentRuns
	// certs are the rules of auth.client_certificates, nil without them;
	// see certs.go. Immutable after New.
	certs *certRules
	// registry is nil unless oci.token_auth.key_file is set; see
	// registry.go. Immutable after New.
	registry *registryTokens
	// linkKey signs download links; nil without auth.download_links; see
	// links.go. Immutable after New.
	linkKey []byte
}

// New builds an Authenticator from o.Config and, when auth.tokens_file is
// set, reads that file: a missing, unreadable or invalid file is an error,
// so a node never starts with fewer tokens than intended.
func New(o Options) (*Authenticator, error) {
	if o.Config == nil {
		return nil, errors.New("auth: Options.Config is required")
	}
	a := &Authenticator{
		cfg:     o.Config,
		trusted: o.TrustedProxies,
		log:     o.Logger,
		obs:     o.Observer,
	}
	open := make(map[string]bool, len(o.Config.Repositories))
	for _, r := range o.Config.Repositories {
		open[r.Name] = o.Config.AnonymousReadFor(r)
	}
	a.SetAnonymousRead(open)
	if a.log == nil {
		a.log = slog.New(slog.DiscardHandler)
	}
	if a.obs == nil {
		a.obs = NopObserver{}
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	a.now = now
	burst, refill, maxClients := o.FailureBurst, o.FailureRefill, o.MaxClients
	if burst <= 0 {
		burst = DefaultFailureBurst
	}
	if refill <= 0 {
		refill = DefaultFailureRefill
	}
	if maxClients <= 0 {
		maxClients = DefaultMaxClients
	}
	a.limit = newLimiter(burst, refill, maxClients, now)
	a.requests = newRequestLimits(o, now)
	a.addressNotes = newTokenBuckets[addressNote](1, addressNoteInterval, maxAddressNotes, now)
	a.onAddressRefused = o.OnAddressRefused
	var err error
	if a.certs, err = newCertRules(o, now); err != nil {
		return nil, err
	}
	a.fileKeys = map[string]*oidc.KeySet{}
	fed, err := newFederation(a, o.Config.Auth.Federation, a.fileKeySet)
	if err != nil {
		return nil, err
	}
	a.fed.Store(fed)
	if a.exchange, err = newExchanger(o.Config.Auth.TokenExchange); err != nil {
		return nil, err
	}
	if a.registry, err = newRegistryTokens(o.Config.OCI.TokenAuth); err != nil {
		return nil, err
	}
	if f := o.Config.Auth.DownloadLinks.KeyFile; f != "" {
		if a.linkKey, err = readKeyFile("download links", f); err != nil {
			return nil, err
		}
	}

	if o.Config.Auth.TokensFile == "" {
		set, err := buildSet(o.Config.Auth.Tokens)
		if err != nil {
			return nil, err
		}
		a.set.Store(set)
	} else if _, err := a.reload(true); err != nil {
		return nil, err
	}
	if o.RobotTokens != nil {
		a.robots = newRobotTokens(a, o)
		// A store failure only delays the robot tokens to the next poll;
		// it must not keep the configuration's tokens from working. load
		// has logged it.
		_ = a.robots.load(context.Background())
	}
	if o.AgentRuns != nil && o.Config.Auth.AgentRuns.Enabled {
		a.runs = newAgentRuns(a, o)
	}
	if o.FederationRules != nil {
		a.fedRules = newRuntimeFederation(a, o, pollInterval(o))
		// As for robot tokens: the file's rules work meanwhile.
		_ = a.fedRules.load(context.Background())
	}
	a.warnUnknownPrincipals()
	return a, nil
}

// buildSet compiles validated tokens.
func buildSet(tokens []config.Token) (*tokenSet, error) {
	s := &tokenSet{byDigest: make(map[[sha256.Size]byte]*entry, len(tokens)), names: make(map[string]bool, len(tokens))}
	for _, t := range tokens {
		e := newEntry(t.Name, t.Repositories, t.Scopes, t.Paths)
		e.from = newSources(t.AllowedCIDRs)
		if !decodeDigest(e, t.SHA256) {
			return nil, fmt.Errorf("auth: token %q: sha256 is not a hex SHA-256", t.Name)
		}
		if _, dup := s.byDigest[e.digest]; dup {
			return nil, fmt.Errorf("auth: token %q: digest is used by another token", t.Name)
		}
		s.byDigest[e.digest] = e
		s.names[t.Name] = true
	}
	return s, nil
}

// decodeDigest sets e's digest from hex and reports whether it is one.
func decodeDigest(e *entry, hexDigest string) bool {
	n, err := hex.Decode(e.digest[:], []byte(hexDigest))
	return err == nil && n == sha256.Size
}

// FileTokenNamed reports whether a token in the configuration (inline or
// in the tokens file as last loaded) is named name. A robot token may not
// take such a name.
func (a *Authenticator) FileTokenNamed(name string) bool { return a.set.Load().names[name] }

// SetAnonymousRead replaces the set of repositories that may be read
// without credentials with those open maps to true, the effective setting
// of each (config.AnonymousReadFor). New sets it from the configuration
// file; the server calls it again before it serves a changed set of runtime
// repositories. A repository open does not name is closed. The caller must
// not modify open afterwards.
func (a *Authenticator) SetAnonymousRead(open map[string]bool) { a.open.Store(&open) }

// anonymousRead reports whether repo may be read without credentials.
func (a *Authenticator) anonymousRead(repo string) bool { return a.openRepositories()[repo] }

// openRepositories is the map SetAnonymousRead stored; nil, which opens
// nothing, before that.
func (a *Authenticator) openRepositories() map[string]bool {
	if m := a.open.Load(); m != nil {
		return *m
	}
	return nil
}

// Repositories returns the names of the repositories served now, sorted:
// those SetAnonymousRead was last told of.
func (a *Authenticator) Repositories() []string {
	if a == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(a.openRepositories()))
}

// Required reports whether reading repo needs credentials, that is whether
// anonymous read of it is off. Format handlers whose clients only send
// credentials when told to (cargo's config.json "auth-required") use it.
// A nil Authenticator (no authentication) requires none.
func (a *Authenticator) Required(repo string) bool { return a != nil && !a.anonymousRead(repo) }

// lookup returns the active token whose digest matches tok, or nil: a
// configuration token first, then a robot token that has not expired and
// whose name no configuration token has taken since it was created. A
// personal token whose owner has not signed in for
// auth.personal_token_owner_idle_timeout is refused as an expired one is;
// the log says why, as neither the token nor its record shows it.
//
// The caller checks the token's ranges against ip, the client's address; here
// it only decides whether this is a use of the token to record.
func (a *Authenticator) lookup(ctx context.Context, tok, ip string) *entry {
	return a.lookupDigest(ctx, sha256.Sum256([]byte(tok)), ip)
}

// lookupDigest is lookup for the token with digest d.
func (a *Authenticator) lookupDigest(ctx context.Context, d [sha256.Size]byte, ip string) *entry {
	set := a.set.Load()
	if e, ok := set.byDigest[d]; ok && subtle.ConstantTimeCompare(e.digest[:], d[:]) == 1 {
		return e
	}
	if a.robots == nil {
		return nil
	}
	e := a.robots.lookup(d)
	if e == nil || set.names[e.name] || (!e.expires.IsZero() && !a.now().Before(e.expires)) {
		return nil
	}
	if a.robots.suspended(e, a.now()) {
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: personal token refused: its owner has not signed in within auth.personal_token_owner_idle_timeout",
			slog.String("token", e.name), slog.Int64("owner_user_id", e.owner),
			slog.Time("owner_last_active", e.ownerActive), slog.String("idle_timeout", a.robots.ownerIdle.String()))
		return nil
	}
	if e.from.allow(ip) {
		a.robots.touch(e)
	}
	return e
}

// guard modes.
const (
	guardRead     = iota // every request reads (a proxy repository)
	guardWritable        // safe methods read; others need a token that may write here, then are the handler's to authorize
	guardGroup           // safe methods read; others need credentials and go to the writable member's guard
	guardAll             // the metrics endpoint: read on every repository
)

// Middleware returns next guarded for repository repo, a repository that
// is only read (a proxy), with the decisions the package documentation
// lists: every request needs ActionRead on repo. Allowed requests reach
// next with the Identity in their context.
func (a *Authenticator) Middleware(repo string, next http.Handler) http.Handler {
	return a.guard(repo, guardRead, next)
}

// WritableMiddleware returns next guarded for repository repo, a hosted
// repository. A GET, HEAD or OPTIONS request is decided as Middleware
// decides it. Any other request needs credentials (401 without, whatever
// anonymous read says: anonymous clients never write) of a token that may
// write or delete in repo, with any path (MayWrite; 403 otherwise), and
// then reaches next, which must call AuthorizeRequest with the action and
// path the request writes before changing anything. The check is the same
// for a request a group hands repo, its writable member: the token must
// be able to write the member, not the group.
func (a *Authenticator) WritableMiddleware(repo string, next http.Handler) http.Handler {
	return a.guard(repo, guardWritable, next)
}

// GroupMiddleware returns next guarded for repository repo, a group. It
// decides reads as Middleware does. Any other request needs credentials
// (401 without) and reaches next, the group, which reads none of the body
// and hands the request to its writable member (or answers 405 without
// one): the member's WritableMiddleware decides whether the token may
// write there before the member reads the body. A token's grants on the
// group itself say nothing about writes, which the group does not take.
func (a *Authenticator) GroupMiddleware(repo string, next http.Handler) http.Handler {
	return a.guard(repo, guardGroup, next)
}

// RequireAll returns next guarded so that only a token that may read every
// repository (read or admin scope, repositories "*") passes, whatever
// anonymous read says: the guard of the metrics endpoint when
// metrics.require_token is set. Its failures are observed under repo "".
func (a *Authenticator) RequireAll(next http.Handler) http.Handler {
	return a.guard("", guardAll, next)
}

// safeMethod reports whether a request with method m only reads.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// guard implements Middleware, WritableMiddleware and RequireAll.
func (a *Authenticator) guard(repo string, mode int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writes := (mode == guardWritable || mode == guardGroup) && !safeMethod(r.Method)
		if id, ok := identityFrom(r.Context()); ok && mode != guardAll {
			// An outer guard (a group's) authenticated this request, which
			// the group handed to repo, one of its members: do not
			// authenticate again, read as the group allowed, and write
			// only with a token that may write repo itself.
			var err error
			switch {
			case !writes:
				err = a.AuthorizeRequest(r, repo, ActionRead, "")
			case mode == guardWritable:
				err = a.mayWrite(id, repo, r.Method)
			}
			if err != nil {
				a.Deny(w, r, repo, err)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		e, reason, wait, limited := a.check(r, repo)
		if reason == ReasonMissing && mode != guardAll && !writes {
			le, misplaced := a.linked(r, repo)
			if misplaced && !a.anonymousRead(repo) {
				// Answered as a link that was not signed here.
				a.refuseAs(w, r, repo, ReasonAddress, ReasonMissing)
				return
			}
			if le != nil {
				e, reason = le, ""
				if err := a.countPrincipal(r, repo, le); err != nil {
					a.refuseLimited(w, repo, err)
					return
				}
			}
		}
		switch {
		case reason == ReasonMissing && mode != guardAll && !writes && a.anonymousRead(repo):
			if err := a.countAnonymous(r, repo); err != nil {
				a.refuseLimited(w, repo, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(withIdentity(r.Context(), Identity{})))
			return
		case reason == ReasonMissing:
			a.refuse(w, r, repo, ReasonMissing, http.StatusUnauthorized, "")
			return
		case limited != nil:
			a.refuseLimited(w, repo, limited)
			return
		case reason == ReasonRateLimited:
			w.Header().Set("Retry-After", retryAfter(wait))
			a.refuse(w, r, repo, ReasonRateLimited, http.StatusTooManyRequests, "")
			return
		case e == nil:
			a.refuse(w, r, repo, reason, http.StatusUnauthorized, "")
			return
		}
		id := Identity{e: e}
		switch {
		case mode == guardAll && !e.readsAll():
			a.Deny(w, r, "", &DeniedError{Principal: e.name, Action: ActionRead, err: ErrForbidden})
			return
		case mode != guardAll && !writes:
			if err := a.Authorize(id, repo, ActionRead, ""); err != nil {
				a.Deny(w, r, repo, err)
				return
			}
		case mode == guardWritable:
			if err := a.mayWrite(id, repo, r.Method); err != nil {
				a.Deny(w, r, repo, err)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(withIdentity(r.Context(), id)))
	})
}

// mayWrite is the path-agnostic pre-check of a request with an unsafe
// method to repo: nil when id is an admin token or a token with the write
// or delete scope that covers repo (whatever its path patterns, which the
// handler checks against the path it writes), otherwise a *DeniedError
// (ErrForbidden) for the action the method most likely is. Which of write
// and delete a request needs is only known to the handler (an npm PUT of
// a packument may unpublish), so either scope passes.
func (a *Authenticator) mayWrite(id Identity, repo, method string) error {
	e := id.e
	if e != nil && e.mayChange(repo) {
		return nil
	}
	action := ActionWrite
	if method == http.MethodDelete {
		action = ActionDelete
	}
	return &DeniedError{Principal: id.Name(), Repo: repo, Action: action, user: id.isUser(), err: ErrForbidden}
}

// check is authenticated for a request that then counts against the limit
// of its principal: past it, it returns no token, no reason and limited.
// Counting comes after authentication, so that only who holds a token can
// use up its limit.
func (a *Authenticator) check(r *http.Request, repo string) (_ *entry, reason string, wait time.Duration, limited *RateLimitedError) {
	e, reason, wait := a.authenticated(r, repo)
	if e != nil {
		if limited = a.countPrincipal(r, repo, e); limited != nil {
			return nil, "", 0, limited
		}
	}
	return e, reason, wait, nil
}

// authenticated finds the token r presents. It returns the token, or nil and the
// reason: ReasonMissing (no credentials, which is not a failure),
// ReasonRateLimited with the time to wait, or ReasonMalformed,
// ReasonInvalid or ReasonAddress, which count against the client's failure
// budget and are logged under repo.
func (a *Authenticator) authenticated(r *http.Request, repo string) (_ *entry, reason string, wait time.Duration) {
	tok, err := Extract(r.Header)
	if errors.Is(err, ErrNoCredentials) {
		// The client certificate of the connection, if rules are for it.
		return a.certified(r, repo)
	}
	ip := audit.ClientIP(r, a.trusted)
	if blocked, wait := a.limit.Blocked(ip); blocked {
		return nil, ReasonRateLimited, wait
	}
	reason = ReasonMalformed
	if err == nil {
		e, unmatched := a.resolve(r.Context(), tok, repo, ip)
		if e != nil {
			audit.NoteRun(r.Context(), e.name, e.run)
		}
		switch {
		case e == nil:
			reason = ReasonInvalid
		case !e.from.allow(ip):
			reason = ReasonAddress
			a.noteAddress(r, repo, ip, e)
		default:
			if unmatched && a.limit.Fail(ip) {
				a.log.LogAttrs(r.Context(), slog.LevelWarn, "auth: client rate-limited after repeated failures",
					slog.String("client_ip", ip), slog.String("repo", repo))
			}
			return e, "", 0
		}
	}
	if a.limit.Fail(ip) {
		a.log.LogAttrs(r.Context(), slog.LevelWarn, "auth: client rate-limited after repeated failures",
			slog.String("client_ip", ip), slog.String("repo", repo))
	}
	a.log.LogAttrs(r.Context(), slog.LevelInfo, "auth: refused",
		slog.String("repo", repo), slog.String("client_ip", ip), slog.String("reason", reason))
	return nil, reason, 0
}

// resolve returns the entry tok authenticates, whatever address it comes
// from, or nil. unmatched is as for federation.verify. ip and repo are for the
// log.
func (a *Authenticator) resolve(ctx context.Context, tok, repo, ip string) (_ *entry, unmatched bool) {
	if e := a.lookup(ctx, tok, ip); e != nil {
		return e, false
	}
	if e, err := a.runToken(ctx, tok, ip); e != nil {
		return e, false
	} else if err != nil {
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: agent run token refused",
			slog.String("repo", repo), slog.String("client_ip", ip), slog.String("error", err.Error()))
		return nil, false
	}
	if e, err := a.exchanged(tok); e != nil {
		return e, false
	} else if err != nil {
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: exchanged token refused",
			slog.String("repo", repo), slog.String("client_ip", ip), slog.String("error", err.Error()))
	}
	fed := a.fed.Load()
	if fed == nil || !oidc.LooksLikeJWT(tok) {
		return nil, false
	}
	e, unmatched, err := fed.verify(ctx, tok)
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: workload token refused",
			slog.String("repo", repo), slog.String("client_ip", ip), slog.String("error", err.Error()))
		return nil, false
	}
	return e, unmatched
}

// retryAfter is the Retry-After value for a wait: whole seconds, at least 1.
func retryAfter(wait time.Duration) string {
	return strconv.Itoa(max(1, int(wait.Round(time.Second)/time.Second)))
}

// TokenIdentity is the token a request presents, as Identify resolves it.
type TokenIdentity struct {
	// Name is the token's name, the principal.
	Name string
	// Read, Write, Delete, Admin and Viewer are its scopes, as declared
	// (Admin implies the others in Authorize, not here). Viewer grants
	// only the admin API's reads; it grants no repository action. A token
	// may hold Read, Write and Delete on different repositories: these say
	// it holds them somewhere, and only Authorize says where.
	Read, Write, Delete, Admin, Viewer bool
	// AllRepositories is whether it is granted every repository ("*") with
	// all of those scopes: false for one that reads "*" and writes one.
	AllRepositories bool
	// Robot is whether it is a robot token rather than one in the
	// configuration.
	Robot bool
	// OwnerUserID is the user who owns a robot token (ADR 0062); 0 for a
	// service token, a configuration token and a federated workload.
	OwnerUserID int64
}

// ErrInvalidToken is returned by Identify for credentials that are
// malformed or match no active token, or one used from an address outside its
// ranges, which only the log, the metric and the audit log tell apart.
var ErrInvalidToken = errors.New("auth: invalid credentials")

// Identify resolves the token r presents, for endpoints other than the
// repositories (the admin API), which decide for themselves what its scopes
// allow. It returns ErrNoCredentials when r presents none, a
// *RateLimitedError for a client that has failed too often or a token past its
// request limit, and ErrInvalidToken for credentials that are malformed or
// match no token; the last counts against the client's failure budget, like a refused
// repository request, and every refusal is observed under repo "".
func (a *Authenticator) Identify(r *http.Request) (TokenIdentity, error) {
	e, reason, wait, limited := a.check(r, "")
	switch {
	case limited != nil:
		return TokenIdentity{}, limited
	case reason == ReasonMissing:
		return TokenIdentity{}, ErrNoCredentials
	case reason == ReasonRateLimited:
		a.obs.ObserveAuthFailure("", reason)
		return TokenIdentity{}, &RateLimitedError{Wait: wait}
	case e == nil:
		a.obs.ObserveAuthFailure("", reason)
		return TokenIdentity{}, ErrInvalidToken
	}
	return e.identity(), nil
}

// ObserveForbidden records a refusal of a valid token by a caller of
// Identify (a token without the scope an endpoint needs), so that it shows
// in the same metric as refusals made here.
func (a *Authenticator) ObserveForbidden() { a.obs.ObserveAuthFailure("", ReasonForbidden) }

// refuseAs answers a request refused for reason as a 401 for answer, and
// observes reason.
func (a *Authenticator) refuseAs(w http.ResponseWriter, r *http.Request, repo, reason, answer string) {
	if !inquiry.Active(r.Context()) {
		a.obs.ObserveAuthFailure(repo, reason)
	}
	writeRefusal(w, answer, http.StatusUnauthorized, "")
}

// refuse answers a refused request and observes it; msg is the body of a
// 403 (Deny writes those), the other statuses have their own. The body
// never echoes the credential. A question about policy (package inquiry) is
// no client's request, and is not observed.
func (a *Authenticator) refuse(w http.ResponseWriter, r *http.Request, repo, reason string, status int, msg string) {
	if !inquiry.Active(r.Context()) {
		a.obs.ObserveAuthFailure(repo, reason)
	}
	writeRefusal(w, reason, status, msg)
}

func writeRefusal(w http.ResponseWriter, reason string, status int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	switch status {
	case http.StatusUnauthorized:
		h.Set("WWW-Authenticate", `Basic realm="`+Realm+`"`)
		msg = "authentication required: present a stowhouse token"
		if reason != ReasonMissing {
			msg = "invalid credentials"
		}
	case http.StatusTooManyRequests:
		msg = "too many failed authentication attempts; retry later"
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(msg + "\n"))
}

// Run re-reads the tokens file every auth.tokens_file_check_interval,
// installing it when its content changed, and checks the robot token and
// federation rule stores every poll interval, until ctx ends; then it
// waits for the last-used updates in flight (see robots.go). It returns at
// once when there is neither a tokens file nor a store. A failed reload or
// load keeps the last good set and is logged once per distinct error; a
// failed tokens file reload is observed every time.
func (a *Authenticator) Run(ctx context.Context) {
	var fileC, robotC, runC, fedC <-chan time.Time
	if a.cfg.Auth.TokensFile != "" {
		t := time.NewTicker(a.cfg.Auth.TokensFileCheckInterval.Std())
		defer t.Stop()
		fileC = t.C
	}
	if a.robots != nil {
		t := time.NewTicker(a.robots.interval)
		defer t.Stop()
		robotC = t.C
		defer a.robots.touches.Wait()
	}
	if a.runs != nil {
		t := time.NewTicker(a.runs.interval)
		defer t.Stop()
		runC = t.C
	}
	if a.fedRules != nil {
		t := time.NewTicker(a.fedRules.interval)
		defer t.Stop()
		fedC = t.C
	}
	if fileC == nil && robotC == nil && runC == nil && fedC == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-fileC:
			_, _ = a.Reload(ctx)
		case <-robotC:
			_ = a.robots.load(ctx)
		case <-runC:
			_ = a.runs.load(ctx)
		case <-fedC:
			_ = a.fedRules.load(ctx)
		}
	}
}

// Reload re-reads the tokens file and, if its content changed since the
// last successful load, installs the new token set and reports true. On error the last good set stays active.
// It is safe to call concurrently with requests and with itself.
func (a *Authenticator) Reload(ctx context.Context) (bool, error) {
	changed, err := a.reload(false)
	switch {
	case err != nil:
		a.obs.ObserveTokensReload(ReloadError)
		a.reloadMu.Lock()
		repeat := a.lastErr == err.Error()
		a.lastErr = err.Error()
		a.reloadMu.Unlock()
		if !repeat {
			a.log.LogAttrs(ctx, slog.LevelError, "auth: tokens file reload failed; keeping the previous tokens",
				slog.String("path", a.cfg.Auth.TokensFile), slog.String("error", err.Error()))
		}
	case changed:
		a.obs.ObserveTokensReload(ReloadOK)
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: tokens file reloaded",
			slog.String("path", a.cfg.Auth.TokensFile), slog.Int("tokens", len(a.set.Load().byDigest)))
	}
	return changed, err
}

// reload reads the tokens file and, when its content changed since the
// last successful load (always when force), installs inline plus file
// tokens as the new set. The content is compared rather than the
// modification time, which can miss a rewrite within the filesystem's
// timestamp granularity; the file is small, so reading it each interval
// costs little.
func (a *Authenticator) reload(force bool) (bool, error) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	path := a.cfg.Auth.TokensFile
	data, err := readBounded(path)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(data)
	if !force && sum == a.fileSum {
		return false, nil
	}
	tokens, err := config.ParseTokens(bytes.NewReader(data), a.cfg)
	if err != nil {
		return false, fmt.Errorf("auth: %s: %w", path, err)
	}
	set, err := buildSet(append(append([]config.Token(nil), a.cfg.Auth.Tokens...), tokens...))
	if err != nil {
		return false, fmt.Errorf("auth: %s: %w", path, err)
	}
	a.set.Store(set)
	a.fileSum = sum
	a.lastErr = ""
	return true, nil
}

// readBounded reads the tokens file, refusing one over config.MaxFileSize.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // The operator names the tokens file.
	if err != nil {
		return nil, fmt.Errorf("auth: tokens file: %w", err)
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, config.MaxFileSize+1)); err != nil {
		return nil, fmt.Errorf("auth: tokens file: %w", err)
	}
	if buf.Len() > config.MaxFileSize {
		return nil, fmt.Errorf("auth: tokens file %s is larger than %d bytes", path, config.MaxFileSize)
	}
	return buf.Bytes(), nil
}

// Tokens returns the number of the configuration's active tokens, for
// diagnostics. Robot tokens are not counted.
func (a *Authenticator) Tokens() int { return len(a.set.Load().byDigest) }
