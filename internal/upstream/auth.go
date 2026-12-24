package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudauth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

// Authentication to upstreams (ADR 0022).
//
// A Client may hold credentials read from the environment: a username and
// password, or a static bearer token. They are sent only to the upstream
// URL's own origin and to the token realms the operator listed, never over
// plain http to a host other than loopback, and never along a redirect that
// leaves the origin.
//
// For the registries of cloud providers the username and password are not
// configured but fetched with the server's own cloud identity and replaced
// before they expire (internal/cloudauth, ADR 0079). They follow the same
// rules, and token_realm_hosts is empty then: they go to the registry's
// origin only.
//
// The credentials may also come from the directory of ADR 0088, named by
// upstream.credentials.name (credentialdir.go). They are then looked up for
// each request, so a change to the file reaches the next one, and they go
// only to hosts the file lists, besides the rules above. When there are
// none to be had, nothing is sent: a request is never made anonymous
// instead. A change drops every token and conclusion the ones before it
// led to.
//
// Independently of credentials, a Client answers a bearer challenge from
// its upstream (RFC 6750, in the form of the Docker registry token
// specification: WWW-Authenticate: Bearer realm="...",service="...",
// scope="..."). It fetches a token from the realm, with the username and
// password if it has them and anonymously otherwise, caches it per realm,
// service and scope until it expires, and retries the request once with
// it. The realm is upstream-controlled data, so it must be the upstream's
// own origin, or https on port 443 to a host in upstream.token_realm_hosts.
// For a runtime repository the dial-time private-address guard applies to
// it as well, because token requests use the Client's transport.
//
// One upstream may use bearer tokens on some paths and Basic on others (a
// registry that serves /v2/ through a token service and the rest behind
// Basic). What the Client learns is therefore kept per path: which token a
// directory needed last, and whether a top-level path segment answered a
// bearer challenge, so Basic stops being sent there unasked. A 401 that
// offers Basic is retried once with Basic when no bearer token succeeded,
// so a wrong guess, or an upstream lying about its scheme, costs a round
// trip, not the request.
//
// What the Client concludes about a token, and about which scheme a path
// wants, follows from one rule: only the upstream's own answer to the
// request that carried the credentials counts, and a HEAD often is not
// one.
//
//   - A response that is the upstream answering the request proves what it
//     carried (see proves), and acceptance is permanent for that token
//     issuance: a later response that settles nothing cannot take it back.
//   - Only a GET disproves a token. Its 401 drops the token from the
//     cache, and a 401 to one freshly issued starts the realm's refusal
//     window (tokenRefused), so a realm handing out tokens the upstream
//     will not take is not asked again at once.
//   - A HEAD proves a token only where the upstream answered the HEAD
//     itself, which a 405, 501, 403, 404 or 503 need not be: those can
//     come from an upstream without the method, or from middleware ahead
//     of the authenticator that never read the Authorization header. A
//     HEAD never disproves anything either: it is
//     only ever a probe before a GET (see headThenGet), and an upstream
//     that refuses every HEAD must not cost the GET its token. An
//     inconclusive HEAD that fetched the token marks it unproven instead
//     (headInconclusive), so the GET meets it as freshly issued and its
//     refusal there starts the window.

const (
	// maxTokenResponse bounds a token endpoint's response body.
	maxTokenResponse = 1 << 20
	// maxTokenLen bounds a token's length.
	maxTokenLen = 16 << 10
	// defaultTokenLifetime is the lifetime of a token whose response has no
	// usable expires_in, as the Docker token specification prescribes.
	defaultTokenLifetime = 60 * time.Second
	// maxTokenLifetime caps a token's cached lifetime, whatever expires_in
	// says.
	maxTokenLifetime = 24 * time.Hour
	// maxCacheEntries bounds each of the authorizer's caches. When one is
	// full, expired entries are dropped first, then the least recently used.
	maxCacheEntries = 1024
	// refusedFor is how long a realm, service and scope whose freshly issued
	// token the upstream refused is not asked again: the 401 is answered
	// as is meanwhile, rather than with a token request each time.
	refusedFor = 30 * time.Second
)

// credentials are what New read from the environment variables
// config.UpstreamCredentials names, or what a file of the credentials
// directory holds. The zero value is anonymous.
type credentials struct {
	username, password string // HTTP Basic, also used at a token realm
	token              string // a static bearer token
	header, value      string // a header of the upstream's own and its value
}

// readCredentials reads the credentials c names through getenv. Errors
// name the variable, never its value.
func readCredentials(c *config.UpstreamCredentials, getenv func(string) string) (credentials, error) {
	// A named one is looked up (see current), a cloud identity's are fetched
	// (see setBasic).
	if c == nil || c.Name != "" || c.Cloud() {
		return credentials{}, nil
	}
	if c.TokenEnv != "" {
		if c.UsernameEnv != "" || c.PasswordEnv != "" {
			return credentials{}, errors.New("credentials: set either username_env and password_env, or token_env, not both")
		}
		tok, err := secretVar("upstream token", c.TokenEnv, getenv)
		if err != nil {
			return credentials{}, err
		}
		if !validToken(tok) {
			return credentials{}, fmt.Errorf("credentials: environment variable %s holds no valid bearer token (visible ASCII without spaces, at most %d bytes)", c.TokenEnv, maxTokenLen)
		}
		return credentials{token: tok}, nil
	}
	user, pass, err := readBasic("upstream", c.UsernameEnv, c.PasswordEnv, getenv)
	return credentials{username: user, password: pass}, err
}

// secretVar reads the environment variable name, which should hold what.
func secretVar(what, name string, getenv func(string) string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("credentials: %s variable name is empty", what)
	}
	v := getenv(name)
	if v == "" {
		return "", fmt.Errorf("credentials: environment variable %s, which should hold the %s, is unset or empty", name, what)
	}
	return v, nil
}

// readBasic reads a username and password for whom ("upstream", "proxy")
// from the variables userEnv and passEnv.
func readBasic(whom, userEnv, passEnv string, getenv func(string) string) (user, pass string, err error) {
	if user, err = secretVar(whom+" username", userEnv, getenv); err != nil {
		return "", "", err
	}
	if pass, err = secretVar(whom+" password", passEnv, getenv); err != nil {
		return "", "", err
	}
	if strings.ContainsRune(user, ':') || hasControl(user) {
		return "", "", fmt.Errorf("credentials: environment variable %s holds a username with ':' or a control character", userEnv)
	}
	if hasControl(pass) {
		return "", "", fmt.Errorf("credentials: environment variable %s holds a password with a control character", passEnv)
	}
	return user, pass, nil
}

// CheckCredentials reports whether New would accept the credentials c
// names, read through getenv: every variable set, and its value usable (a
// bearer token of visible ASCII, a username without ':', no control
// characters). The admin service uses it for runtime repositories (ADR
// 0022), so a repository New would refuse is refused when it is written.
// Errors name the variable, never its value.
func CheckCredentials(c *config.UpstreamCredentials, getenv func(string) string) error {
	_, err := readCredentials(c, getenv)
	return err
}

// CheckRuntimeCredentials reports whether a runtime repository's
// credentials c are usable where getenv reads (ADR 0022): each variable c
// names is set, and the values are ones New accepts. Only the variables in
// rc.CredentialEnv are read; config.MergeRuntimeRepository has refused any
// other name before. where ends the message of an unset variable, saying
// whose environment was read ("on this replica; ..."). The error joins one
// *config.FieldError per problem, with paths relative to the repository,
// and names variables, never values. The admin service and the bundle
// import share it, so neither stores a proxy the server would not serve.
func CheckRuntimeCredentials(rc config.RuntimeRepositories, c *config.UpstreamCredentials, getenv func(string) string, where string) error {
	if c == nil || c.Name != "" { // a named one is CredentialDir.Check's
		return nil
	}
	if c.Cloud() {
		// config.MergeRuntimeRepository has refused it before.
		return &config.FieldError{Path: "upstream.credentials", Msg: "a runtime repository cannot use the server's cloud identity"}
	}
	listed := func(name string) string {
		if !rc.AllowsCredentialEnv(name) {
			return ""
		}
		return getenv(name)
	}
	var errs []error
	for _, f := range []struct{ field, name string }{
		{"username_env", c.UsernameEnv}, {"password_env", c.PasswordEnv}, {"token_env", c.TokenEnv},
	} {
		if rc.AllowsCredentialEnv(f.name) && listed(f.name) == "" {
			errs = append(errs, &config.FieldError{Path: "upstream.credentials." + f.field,
				Msg: fmt.Sprintf("environment variable %s is unset or empty %s", f.name, where)})
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	// The values must also be ones the client accepts (a token with a
	// trailing newline is not).
	if err := CheckCredentials(c, listed); err != nil {
		return &config.FieldError{Path: "upstream.credentials", Msg: strings.TrimPrefix(err.Error(), "credentials: ")}
	}
	return nil
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// validToken reports whether s can be sent as a bearer token: 1 to
// maxTokenLen bytes of visible ASCII.
func validToken(s string) bool {
	if s == "" || len(s) > maxTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// secureFor reports whether credentials may be sent to u: over https, or
// over http to a loopback host (tests).
func secureFor(u *url.URL) bool {
	return u.Scheme == "https" || u.Scheme == "http" && config.IsLoopbackHost(u.Hostname())
}

// bearerChallenge is a bearer challenge that names a realm.
type bearerChallenge struct {
	realm, service string
	scopes         []string
}

// key identifies the token the challenge asks for in the cache.
func (b bearerChallenge) key() string {
	return b.realm + "\x00" + b.service + "\x00" + strings.Join(b.scopes, " ")
}

// offer is what a 401 offers: a bearer challenge with a realm, and whether
// it offers Basic.
type offer struct {
	bearer    bearerChallenge
	hasBearer bool
	basic     bool
}

// readOffer reads the challenges of h. The first bearer challenge naming a
// realm is the one answered.
func readOffer(h http.Header) offer {
	var o offer
	for _, ch := range parseChallenges(h.Values("WWW-Authenticate")) {
		switch {
		case ch.scheme == "basic":
			o.basic = true
		case ch.scheme == "bearer" && ch.params["realm"] != "" && !o.hasBearer:
			scopes := strings.Fields(ch.params["scope"])
			slices.Sort(scopes)
			o.bearer = bearerChallenge{realm: ch.params["realm"], service: ch.params["service"], scopes: slices.Compact(scopes)}
			o.hasBearer = true
		}
	}
	return o
}

// sentAuth says what Authorization a request carried.
type sentAuth struct {
	scheme string // "", "basic", "bearer" or "header"
	token  string // the cached or fetched bearer token, if any
	// password is the Basic password, for basicRefused.
	password string
	// key is the challenge key the authorizer read token from, when it
	// added the token unasked.
	key string
	// header is the header a credential of scheme "header" went in.
	header string
}

// static reports whether the request carried a configured token or header,
// which a challenge gives no replacement for.
func (s sentAuth) static() bool {
	return s.scheme == "header" || s.scheme == "bearer" && s.token == ""
}

// tokenProof is what the upstream has so far said about a cached token.
// Only a GET, or a HEAD the upstream answered itself, says anything at all
// (see proves).
type tokenProof uint8

const (
	// proofNone: no request carrying the token has come back with an
	// answer that says whether the upstream accepts it.
	proofNone tokenProof = iota
	// proofUnproven: the realm issued the token for a HEAD that did not
	// settle whether it is good, so the GET that follows meets it as
	// freshly fetched (see headInconclusive).
	proofUnproven
	// proofAccepted: the upstream answered a request carrying the token,
	// so it accepted it. This is permanent for the issuance: a HEAD that
	// settles nothing afterwards cannot take it back (see provedLocked).
	proofAccepted
)

type cachedToken struct {
	value   string
	expires time.Time
	proof   tokenProof
}

// lru is a map bounded to max entries. When it is full, put drops the
// entries expired reports first, then the least recently used one. It is
// not safe for concurrent use.
type lru[V any] struct {
	max int
	seq uint64
	m   map[string]*lruEntry[V]
}

type lruEntry[V any] struct {
	v   V
	seq uint64
}

func newLRU[V any](maxEntries int) *lru[V] {
	return &lru[V]{max: maxEntries, m: make(map[string]*lruEntry[V])}
}

// get returns the value under k and marks it used.
func (l *lru[V]) get(k string) (V, bool) {
	e, ok := l.m[k]
	if !ok {
		var zero V
		return zero, false
	}
	l.seq++
	e.seq = l.seq
	return e.v, true
}

func (l *lru[V]) put(k string, v V, expired func(V) bool) {
	l.seq++
	if e, ok := l.m[k]; ok {
		e.v, e.seq = v, l.seq
		return
	}
	if len(l.m) >= l.max && expired != nil {
		for key, e := range l.m {
			if expired(e.v) {
				delete(l.m, key)
			}
		}
	}
	if len(l.m) >= l.max {
		oldest, least := "", uint64(math.MaxUint64)
		for key, e := range l.m {
			if e.seq < least {
				oldest, least = key, e.seq
			}
		}
		delete(l.m, oldest)
	}
	l.m[k] = &lruEntry[V]{v: v, seq: l.seq}
}

func (l *lru[V]) del(k string) { delete(l.m, k) }

// authorizer adds credentials and bearer tokens to a Client's requests.
type authorizer struct {
	repo       string
	base       string
	basePath   string // the upstream URL's escaped path, without a trailing '/'
	realmHosts []string
	creds      credentials
	cloud      *cloudauth.Provider // supplies creds' username and password; may be nil
	// credential, when set, names the credential of dir used instead of
	// creds (see current).
	credential string
	dir        *CredentialDir
	http       *http.Client // for token requests: follows no redirect
	now        func() time.Time
	timeout    time.Duration
	userAgent  string
	obs        Observer

	mu sync.Mutex
	// loaded is the credential of dir the caches below were filled with,
	// nil when it could not be used; looked is whether current has run,
	// gen counts the changes since and changed is when the last one was
	// noticed.
	loaded  *dirCredential
	looked  bool
	gen     uint64
	changed time.Time
	// tokens maps a challenge key to its token.
	tokens *lru[cachedToken]
	// scopes maps a request directory to the challenge key its last
	// request needed, so the next request there carries that token up
	// front instead of meeting a 401 first. Alternating requests for two
	// images keep two entries rather than replacing one token with the
	// other.
	scopes *lru[string]
	// hints maps a bearer scope ("repository:library/alpine:pull") to the
	// challenge key of the last token that succeeded for it, so a request
	// whose caller names its scope in advance (DocumentRequest.Scope,
	// ArtifactRequest.Scope) carries that token even in a directory that
	// has not met a 401 yet: an image's blobs after its manifests.
	hints *lru[string]
	// bearerPaths holds the top-level path segments where a bearer token
	// has succeeded: Basic credentials are not sent there unasked.
	bearerPaths *lru[struct{}]
	// refused maps a challenge key whose freshly issued token the upstream
	// refused to when it may be asked again.
	refused *lru[time.Time]

	// fetches coalesces token lookups per challenge key and refused token
	// (see token).
	fetches group[tokenResult]
}

// init makes a's caches and returns a.
func (a *authorizer) init() *authorizer {
	a.forget()
	if u, err := url.Parse(a.base); err == nil {
		a.basePath = strings.TrimSuffix(u.EscapedPath(), "/")
	}
	return a
}

// forget empties a's caches; a.mu is held, or a is not in use yet.
func (a *authorizer) forget() {
	a.tokens = newLRU[cachedToken](maxCacheEntries)
	a.scopes = newLRU[string](maxCacheEntries)
	a.hints = newLRU[string](maxCacheEntries)
	a.bearerPaths = newLRU[struct{}](maxCacheEntries)
	a.refused = newLRU[time.Time](maxCacheEntries)
}

// current returns the credentials to use now, with the directory's
// credential they come from and the generation they belong to (nil and 0
// for the environment's, which never change). The error, which wraps
// ErrUnavailable and ErrCredential, is that of a named credential that
// cannot be used: the upstream has refused nothing, it cannot be asked.
//
// The credential is looked up under a.mu, so that two requests never see
// a change in opposite orders.
func (a *authorizer) current() (credentials, *dirCredential, uint64, error) {
	if a.credential == "" {
		return a.creds, nil, 0, nil
	}
	base, err := url.Parse(a.base)
	if err != nil {
		return credentials{}, nil, 0, err // New has parsed it
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.dir.get(a.credential, a.repo, base)
	if a.looked && c != a.loaded {
		a.forget()
		a.gen++
		a.changed = a.now()
	}
	a.loaded, a.looked = c, true
	if err != nil {
		return credentials{}, nil, a.gen, fmt.Errorf("%w: %w: %s: %w", ErrUnavailable, ErrCredential, a.repo, err)
	}
	return c.creds, c, a.gen, nil
}

// usable reports whether requests can be made with the credentials there
// are now, before one is counted by the circuit breaker: a missing
// credential says nothing about the upstream.
func (a *authorizer) usable() error {
	_, _, _, err := a.current()
	return err
}

// outdated reports whether a 404 of the time t was answered to other
// credentials than the present ones: some upstreams answer 404 for what
// the credentials may not see.
func (a *authorizer) outdated(t time.Time) bool {
	if a.credential == "" || a.usable() != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return t.Before(a.changed)
}

// dirKey is the directory of u's path: requests in one directory (the
// manifests or blobs of one image) usually need the same token.
func dirKey(u *url.URL) string {
	p := u.EscapedPath()
	return p[:strings.LastIndexByte(p, '/')+1]
}

// pathKey is the first path segment of u below the upstream URL's path,
// the granularity at which an upstream switches authentication schemes.
func (a *authorizer) pathKey(u *url.URL) string {
	rel := strings.TrimPrefix(strings.TrimPrefix(u.EscapedPath(), a.basePath), "/")
	seg, _, _ := strings.Cut(rel, "/")
	return seg
}

// hasBasic reports whether there is a username and password to send, creds
// being the current credentials.
func (a *authorizer) hasBasic(creds credentials) bool { return creds.username != "" || a.cloud != nil }

// setBasic sets the username and password on req, whose URL the caller has
// checked, and returns the password: that of creds, or the current one of the
// cloud identity (ADR 0079). Not getting any from the cloud wraps
// ErrUnavailable: the upstream cannot be asked, and has refused nothing.
func (a *authorizer) setBasic(req *http.Request, creds credentials) (string, error) {
	if a.cloud != nil {
		cred, err := a.cloud.Get(req.Context())
		if err != nil {
			return "", fmt.Errorf("%w: %s: %w", ErrUnavailable, a.repo, err)
		}
		creds.username, creds.password = cred.Username, cred.Password
	}
	req.SetBasicAuth(creds.username, creds.password)
	return creds.password, nil
}

// basicRefused records that password was answered 401 by the upstream or
// its token realm: a cloud identity's is replaced.
func (a *authorizer) basicRefused(password string) {
	if a.cloud != nil && password != "" {
		a.cloud.Refused(password)
	}
}

// authorize sets the Authorization header of req, a request about to go
// out, and says what it set. A request to another origin than the
// upstream's gets nothing. (New has checked that the origin is https, or
// loopback, when there are credentials.) The error is current's.
func (a *authorizer) authorize(req *http.Request) (sentAuth, error) {
	if !urlguard.SameOrigin(req.URL.String(), a.base) {
		return sentAuth{}, nil
	}
	creds, _, _, err := a.current()
	switch {
	case err != nil:
		return sentAuth{}, err
	case creds.token != "":
		req.Header.Set("Authorization", "Bearer "+creds.token)
		return sentAuth{scheme: "bearer"}, nil
	case creds.header != "":
		req.Header.Set(creds.header, creds.value)
		return sentAuth{scheme: "header", header: creds.header}, nil
	}
	a.mu.Lock()
	var tok, tokKey string
	cached := func(key string) {
		if t, ok := a.tokens.get(key); ok && a.now().Before(t.expires) {
			tok, tokKey = t.value, key
		}
	}
	if key, ok := a.scopes.get(dirKey(req.URL)); ok {
		cached(key)
	}
	if scope := scopeFrom(req.Context()); tok == "" && scope != "" {
		if key, ok := a.hints.get(scope); ok {
			cached(key)
		}
	}
	_, bearerPath := a.bearerPaths.get(a.pathKey(req.URL))
	a.mu.Unlock()
	switch {
	case tok != "":
		req.Header.Set("Authorization", "Bearer "+tok)
		return sentAuth{scheme: "bearer", token: tok, key: tokKey}, nil
	case a.hasBasic(creds) && !bearerPath:
		password, err := a.setBasic(req, creds)
		return sentAuth{scheme: "basic", password: password}, err
	}
	return sentAuth{}, nil
}

// basic is setBasic with the current credentials: a 401 to a request without
// them offered Basic. It fails when a named one has gone since.
func (a *authorizer) basic(req *http.Request) (string, error) {
	creds, _, _, err := a.current()
	if err == nil && !a.hasBasic(creds) {
		err = fmt.Errorf("%w: %w: %s: it is no longer a username and password", ErrUnavailable, ErrCredential, a.repo)
	}
	if err != nil {
		return "", err
	}
	return a.setBasic(req, creds)
}

// challenge reports what resp, a 401 to a request for rawURL that carried
// sent, offers, if the Client should answer it: the request and the
// response are both on the upstream's origin (a retry goes to rawURL, so a
// redirect from elsewhere to the upstream must not pull credentials along),
// and the request carried no static token or header (which the upstream has just
// refused).
func (a *authorizer) challenge(rawURL string, resp *http.Response, sent sentAuth) (offer, bool) {
	if a.creds.token != "" || sent.static() || resp.Request == nil ||
		!urlguard.SameOrigin(rawURL, a.base) || !urlguard.SameOrigin(resp.Request.URL.String(), a.base) {
		return offer{}, false
	}
	return readOffer(resp.Header), true
}

// canBasic reports whether a 401 to a request that carried sent and
// offered o may be retried with Basic credentials.
func (a *authorizer) canBasic(o offer, sent sentAuth) bool {
	if !o.basic || sent.scheme == "basic" {
		return false
	}
	creds, _, _, err := a.current()
	return err == nil && a.hasBasic(creds)
}

// refusalKey is the refusal window's key for bc at u: per directory too,
// because a challenge without a scope shares one token key across every
// path, and one path the credentials cannot read must not deny the others.
func refusalKey(bc bearerChallenge, u *url.URL) string {
	return bc.key() + "\x00" + dirKey(u)
}

// refusing reports whether bc's realm is in its refusal window for u.
func (a *authorizer) refusing(bc bearerChallenge, u *url.URL) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	until, ok := a.refused.get(refusalKey(bc, u))
	return ok && a.now().Before(until)
}

// tokenResult is the outcome of one token lookup: the token, and whether
// the lookup fetched it from the realm rather than reading the cache.
type tokenResult struct {
	t       cachedToken
	fetched bool
}

// token returns a token for bc and whether it was just fetched: a cached
// one unless it is sent, the token the upstream has just refused, else a
// new one from the realm.
//
// Concurrent challenges for one key cost one token request. The cache is
// read and written inside the coalesced execution, so the token is cached
// before the execution ends: a caller either joins the execution that is
// running or starts one that finds the token the last one cached. (Reading
// the cache before joining and caching after the execution ended left a
// window in which a caller missed both and fetched again.) The execution's
// key carries sent, because whether a cached token will do depends on the
// token the caller was refused.
func (a *authorizer) token(ctx context.Context, bc bearerChallenge, sent string) (string, bool, error) {
	realm, err := a.checkRealm(bc.realm)
	if err != nil {
		return "", false, err
	}
	creds, from, gen, err := a.current()
	if err != nil {
		return "", false, err
	}
	if from != nil && !from.allows(realm) {
		return "", false, fmt.Errorf("%w: %s: bearer realm: %w", ErrURLRefused, a.repo, notAllowed(from.name, realm))
	}
	key := bc.key()
	r, _, err := a.fetches.do(ctx, fmt.Sprintf("%s\x00%s\x00%d", key, sent, gen), func(ctx context.Context) (tokenResult, error) {
		a.mu.Lock()
		t, ok := a.tokens.get(key)
		a.mu.Unlock()
		if ok && t.value != sent && a.now().Before(t.expires) {
			return tokenResult{t: t}, nil
		}
		t, err := a.fetch(ctx, realm, bc, creds)
		if err != nil {
			return tokenResult{}, err
		}
		a.mu.Lock()
		if a.gen == gen { // not a token for credentials replaced meanwhile
			a.tokens.put(key, t, a.expired)
		}
		a.mu.Unlock()
		return tokenResult{t: t, fetched: true}, nil
	})
	if err != nil {
		return "", false, err
	}
	return r.t.value, r.fetched, nil
}

func (a *authorizer) expired(t cachedToken) bool { return !a.now().Before(t.expires) }

// headInconclusive records that a HEAD carrying tok, just issued for bc,
// did not settle whether tok is good: the upstream refused it, answered
// something it can answer without reading the Authorization header, or the
// request failed. None of these says anything about the token (the
// upstream may refuse every HEAD), so tok stays cached and no refusal
// window starts; it is marked unproven, so the GET that follows treats it
// as freshly fetched and its refusal there starts the window.
//
// A token the upstream has already accepted keeps that: a HEAD that
// settles nothing says no more about it than it did before, and a GET may
// have succeeded with the token while this HEAD was still in flight.
func (a *authorizer) headInconclusive(bc bearerChallenge, tok string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t, ok := a.tokens.get(bc.key()); ok && t.value == tok && t.proof == proofNone {
		t.proof = proofUnproven
		a.tokens.put(bc.key(), t, a.expired)
	}
}

// unproven reports whether tok is bc's cached token and marked unproven.
func (a *authorizer) unproven(bc bearerChallenge, tok string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.tokens.get(bc.key())
	return ok && t.value == tok && t.proof == proofUnproven
}

// proved records that the upstream accepted tok, the token cached under
// key: it is no longer unproven, and nothing marks it unproven again while
// the cache holds this issuance. A token cached there since, which this
// request did not carry, keeps its mark.
func (a *authorizer) proved(key, tok string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.provedLocked(key, tok)
}

func (a *authorizer) provedLocked(key, tok string) {
	if t, ok := a.tokens.get(key); ok && t.value == tok && t.proof != proofAccepted {
		t.proof = proofAccepted
		a.tokens.put(key, t, a.expired)
	}
}

// proves reports whether the status of a response to a request that
// carried credentials says the upstream accepted them.
//
// A GET is answered by the upstream itself, so anything but a 401 says the
// credentials passed. A HEAD says that only when the upstream answered the
// HEAD: a 405 or 501 is an upstream without the method, and a 403, 404 or
// 503 can come from a proxy or middleware ahead of the authenticator that
// never read the Authorization header. Only a success or a 304 is the
// upstream answering the request that carried the credentials.
func proves(method string, status int) bool {
	if method == http.MethodHead {
		return status >= 200 && status < 300 || status == http.StatusNotModified
	}
	return status != http.StatusUnauthorized
}

// bearerWorked records that a request for u was answered by the upstream
// with tok, a token for bc (the caller has checked that with proves).
func (a *authorizer) bearerWorked(u *url.URL, bc bearerChallenge, tok string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.provedLocked(bc.key(), tok)
	a.scopes.put(dirKey(u), bc.key(), nil)
	for _, s := range bc.scopes {
		a.hints.put(s, bc.key(), nil)
	}
	a.bearerPaths.put(a.pathKey(u), struct{}{}, nil)
}

// scopeKey is the request context key carrying the bearer scope a
// caller named for the request (see authorizer.hints).
type scopeKey struct{}

// withScope returns ctx carrying scope, or ctx itself when scope is "".
func withScope(ctx context.Context, scope string) context.Context {
	if scope == "" {
		return ctx
	}
	return context.WithValue(ctx, scopeKey{}, scope)
}

// scopeFrom returns the bearer scope ctx carries, or "".
func scopeFrom(ctx context.Context) string {
	s, _ := ctx.Value(scopeKey{}).(string)
	return s
}

// basicWorked records that a request for u was answered by the upstream
// with Basic credentials (the caller has checked that with proves): Basic
// goes there up front again. Only a conclusive answer unlearns a bearer
// path, so a HEAD the upstream does not implement, or one a middleware
// answered, does not send Basic back to a path that wants a token.
func (a *authorizer) basicWorked(u *url.URL) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.bearerPaths.del(a.pathKey(u))
}

// tokenRefused records that the upstream refused tok, issued for bc, on a
// request for u. The token leaves the cache only if it is still the cached
// one, so a newer token another request cached meanwhile survives; the
// next request then fetches a fresh one. A fresh tok puts bc's realm in its
// refusal window for u's directory.
func (a *authorizer) tokenRefused(bc bearerChallenge, u *url.URL, tok string, fresh bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.tokens.get(bc.key())
	held := ok && t.value == tok
	if held {
		a.tokens.del(bc.key())
	}
	// Not cached any more, it may be a token for credentials that have been
	// replaced, whose refusal says nothing about the present ones.
	if fresh && (held || a.credential == "") {
		now := a.now()
		a.refused.put(refusalKey(bc, u), now.Add(refusedFor), func(until time.Time) bool { return !now.Before(until) })
	}
}

// checkRealm parses realm and checks the Client may fetch a token from it
// and send it its credentials: the upstream's own origin, or https on port
// 443 to a host in upstream.token_realm_hosts. The rule also keeps
// credentials off plain http: a realm on another host must be https, and
// New refuses credentials for an upstream that is plain http to anything
// but loopback.
func (a *authorizer) checkRealm(realm string) (*url.URL, error) {
	u, err := url.Parse(realm)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: %s: bearer realm %q is not an absolute http(s) URL without user info", ErrURLRefused, a.repo, realm)
	}
	if !urlguard.ArtifactAllowed(realm, a.base, a.realmHosts) {
		return nil, fmt.Errorf("%w: %s: bearer realm %s is neither on the upstream's origin nor an https host in upstream.token_realm_hosts",
			ErrURLRefused, a.repo, u.Redacted())
	}
	return u, nil
}

// expiresIn is a token response's expires_in in seconds. A number, a
// fraction or a numeric string is accepted; anything else (missing,
// malformed, zero, negative, not finite) decodes to 0, meaning absent.
type expiresIn float64

// UnmarshalJSON implements json.Unmarshaler. It never fails: a malformed
// lifetime is absent, not a reason to refuse the token.
func (e *expiresIn) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		f = 0
	}
	*e = expiresIn(f)
	return nil
}

// lifetime is how long a token with expires_in e lives.
func (e expiresIn) lifetime() time.Duration {
	switch {
	case e <= 0:
		return defaultTokenLifetime
	case float64(e) >= maxTokenLifetime.Seconds():
		return maxTokenLifetime
	}
	return time.Duration(float64(e) * float64(time.Second))
}

// tokenResponse is the body of a token endpoint's answer. The Docker
// token specification names the token "token"; OAuth 2 names it
// "access_token". Either is accepted.
type tokenResponse struct {
	Token       string    `json:"token"`
	AccessToken string    `json:"access_token"`
	ExpiresIn   expiresIn `json:"expires_in"`
}

// fetch asks realm for a token for bc with creds. It runs detached from the request
// that needed it (see group) and bounds itself with the upstream timeout.
func (a *authorizer) fetch(ctx context.Context, realm *url.URL, bc bearerChallenge, creds credentials) (cachedToken, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	u := *realm
	q := u.Query()
	if bc.service != "" {
		q.Set("service", bc.service)
	}
	for _, s := range bc.scopes {
		q.Add("scope", s)
	}
	u.RawQuery = q.Encode()
	where := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()

	req, err := http.NewRequestWithContext(context.WithValue(ctx, kindKey{}, KindToken), http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return cachedToken{}, fmt.Errorf("upstream: %s: build token request: %w", a.repo, err)
	}
	req.Header.Set("User-Agent", a.userAgent)
	req.Header.Set("Accept", "application/json")
	var password string
	if a.hasBasic(creds) {
		if password, err = a.setBasic(req, creds); err != nil {
			return cachedToken{}, err
		}
	}

	start := time.Now()
	resp, err := a.http.Do(req) //nolint:gosec // The realm passed checkRealm.
	ev := RequestEvent{Repo: a.repo, Kind: KindToken, Duration: time.Since(start)}
	if err != nil {
		ev.Err = err
		a.obs.ObserveRequest(ev)
		if errors.Is(err, ErrURLRefused) {
			return cachedToken{}, fmt.Errorf("upstream: %s: token request: %w", a.repo, err)
		}
		return cachedToken{}, fmt.Errorf("%w: %s: token request to %s: %w", ErrUnavailable, a.repo, where, err)
	}
	ev.Status = resp.StatusCode
	a.obs.ObserveRequest(ev)
	defer closeBody(resp)
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			a.basicRefused(password)
		}
		return cachedToken{}, fmt.Errorf("upstream: %s: token request: %w", a.repo, &StatusError{URL: where, Code: resp.StatusCode})
	}

	var tr tokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponse)).Decode(&tr); err != nil {
		return cachedToken{}, fmt.Errorf("upstream: %s: token response from %s is not a JSON token object", a.repo, where)
	}
	tok := tr.Token
	if tok == "" {
		tok = tr.AccessToken
	}
	if !validToken(tok) {
		return cachedToken{}, fmt.Errorf("upstream: %s: token response from %s has no valid token", a.repo, where)
	}
	life := tr.ExpiresIn.lifetime()
	// Renew a little early, so a token does not expire in flight.
	return cachedToken{value: tok, expires: a.now().Add(life - life/10)}, nil
}

// refuseRedirect is the CheckRedirect of token requests: a token endpoint
// answers directly, and following it elsewhere would carry the
// credentials along.
func refuseRedirect(req *http.Request, via []*http.Request) error {
	return fmt.Errorf("%w: token endpoint %s redirected to %s", ErrURLRefused, via[len(via)-1].URL.Redacted(), req.URL.Redacted())
}
