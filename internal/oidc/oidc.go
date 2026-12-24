// Package oidc is the OpenID Connect relying party behind web UI sign-in
// (ADR 0016): discovery, the authorization request with PKCE, the code
// exchange as a confidential client, the ID token checks and the mapping of
// a groups claim to a role.
//
// It is hand-written on net/http, as ADR 0010 chose for the other small
// protocol surfaces, because a confidential web client needs little of OIDC
// and the usual libraries bring JOSE and OAuth2 modules with them.
//
// The ID token is received directly from the token endpoint over TLS, so by
// OpenID Connect Core 1.0 section 3.1.3.7 item 6 the TLS server certificate
// would be enough to authenticate the issuer. As defence in depth its JWS
// signature is verified all the same, against the issuer's JWKS (the
// jwks_uri of the discovery document), with the code that verifies workload
// tokens (ADR 0023): ParseJWT's allowlist of asymmetric algorithms,
// JWT.Verify and a KeySet. A token whose signature cannot be verified, for
// whatever reason (an unknown kid, an algorithm outside the allowlist, a key
// of another type, a key set that cannot be fetched), is refused. Every
// other check of section 3.1.3.7 that applies is made too, see
// ValidateIDToken. The issuer, and the endpoints discovery names, must be
// https; plain http is accepted only for a loopback host, for tests.
//
// Invariants: a Client is safe for concurrent use; the discovery document
// is cached for DiscoveryTTL and replaced whole; no error or log line
// carries the client secret, an authorization code, a PKCE verifier or a
// token.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Role is what a signed-in person may do in the web UI and admin API.
type Role string

// Roles. Admin may change runtime repositories; viewer may only read.
const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
	// RoleNone is no role on the registry as a whole: the person has only
	// roles on named repositories (ADR 0063). MapRole never returns it. A
	// check of a Role must refuse it like an unknown one.
	RoleNone Role = "none"
)

const (
	// DiscoveryTTL is how long a discovery document is used before it is
	// fetched again.
	DiscoveryTTL = time.Hour
	// discoveryRetry is how long a failed refresh keeps the previous
	// document before trying again, so that an identity provider outage
	// does not turn every sign-in into a discovery request.
	discoveryRetry = time.Minute
	// Skew is the clock skew allowed in the exp and iat checks.
	Skew = 60 * time.Second
	// requestTimeout bounds one discovery or token request.
	requestTimeout = 15 * time.Second
	// maxResponse bounds a discovery or token response body.
	maxResponse = 1 << 20
	// maxIDToken bounds an ID token: the token response that carries it is
	// already bounded by maxResponse, and a person in many groups has a
	// token well over the MaxJWTLength of a workload token.
	maxIDToken = maxResponse
	// randomBytes is the entropy of a state, nonce or PKCE verifier.
	randomBytes = 32
)

// Token endpoint client authentication methods (RFC 6749 section 2.3.1,
// OIDC Core section 9).
const (
	AuthBasic = "client_secret_basic"
	AuthPost  = "client_secret_post"
)

var (
	// ErrIDToken is wrapped by every error from an ID token check, so that
	// callers can tell a token the provider should not have issued from a
	// provider they could not reach.
	ErrIDToken = errors.New("oidc: ID token rejected")
	// ErrProvider is wrapped by errors from discovery and the token
	// endpoint: the provider is unreachable, misconfigured or refused.
	ErrProvider = errors.New("oidc: identity provider")
	// ErrResponseIssuer is wrapped by CheckResponseIssuer's error for an
	// authorization response that is not the provider's.
	ErrResponseIssuer = errors.New("oidc: authorization response refused")
)

// Options configure a Client.
type Options struct {
	// Issuer is the issuer URL, compared exactly with the discovery
	// document's issuer and the ID token's iss. Required.
	Issuer string
	// ClientID and ClientSecret are the confidential client's credentials.
	// Required.
	ClientID     string
	ClientSecret string
	// RedirectURI is the callback URL registered with the provider:
	// <server.base_url>/ui/auth/callback, with /<name> for a provider of
	// ui.oidc_providers. Required.
	RedirectURI string
	// Scopes are requested; they must include "openid". Nil means
	// config.DefaultOIDCScopes.
	Scopes []string
	// HTTPClient sends discovery, token and JWKS requests. Nil means a client of
	// its own. Redirects are never followed, whatever the client says, so
	// a redirect cannot move a request off https.
	HTTPClient *http.Client
	// Now is the clock of the ID token checks. Nil means time.Now.
	Now func() time.Time
	// Logger receives discovery and key set refresh failures. Nil discards.
	Logger *slog.Logger
}

// Client is an OpenID Connect relying party for one provider. Build it with
// New.
type Client struct {
	issuer, clientID, secret, redirect string
	scopes                             []string
	hc                                 *http.Client
	now                                func() time.Time
	log                                *slog.Logger
	// keys are the issuer's signing keys, found through its discovery
	// document; ID token signatures are verified with them.
	keys *KeySet

	mu        sync.Mutex // guards disc and nextFetch, and serialises fetches
	disc      *Discovery
	nextFetch time.Time
}

// Discovery is the part of a provider's discovery document the client uses.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	// ResponseIssuer is whether the provider names itself in authorization
	// responses (RFC 9207): true if so. Any, so that a provider with
	// something else there is still usable.
	ResponseIssuer any `json:"authorization_response_iss_parameter_supported"`
}

// New checks o and returns a Client. It does not contact the provider:
// discovery happens at the first sign-in, and the key set is fetched when
// the first ID token is verified, so a provider outage never keeps a node
// from starting.
func New(o Options) (*Client, error) {
	switch {
	case !SecureURL(o.Issuer):
		return nil, fmt.Errorf("oidc: issuer %q must be an https URL (http only for a loopback host)", o.Issuer)
	case o.ClientID == "":
		return nil, errors.New("oidc: client ID is required")
	case o.ClientSecret == "":
		return nil, errors.New("oidc: client secret is required")
	case o.RedirectURI == "":
		return nil, errors.New("oidc: redirect URI is required")
	}
	c := &Client{
		issuer: o.Issuer, clientID: o.ClientID, secret: o.ClientSecret, redirect: o.RedirectURI,
		scopes: o.Scopes, now: o.Now, log: o.Logger,
	}
	if c.scopes == nil {
		c.scopes = slices.Clone(config.DefaultOIDCScopes)
	}
	if !slices.Contains(c.scopes, "openid") {
		return nil, errors.New("oidc: scopes must include openid")
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	hc := &http.Client{}
	if o.HTTPClient != nil {
		cp := *o.HTTPClient
		hc = &cp
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.hc = hc
	keys, err := NewKeySet(KeySetOptions{Issuer: o.Issuer, HTTPClient: o.HTTPClient, Now: c.now, Logger: c.log})
	if err != nil {
		return nil, err
	}
	c.keys = keys
	return c, nil
}

// SecureURL reports whether s is an absolute https URL, or an http URL on a
// loopback host (tests), with no user info or fragment.
func SecureURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && config.IsLoopbackHost(u.Hostname())
}

// Discover returns the provider's discovery document, from the cache when
// it is younger than DiscoveryTTL. When a refresh fails and a previous
// document exists, the previous document is returned (and the failure
// logged), and the refresh is retried a minute later.
func (c *Client) Discover(ctx context.Context) (*Discovery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.disc != nil && now.Before(c.nextFetch) {
		return c.disc, nil
	}
	d, err := c.fetchDiscovery(ctx)
	if err != nil {
		if c.disc != nil {
			c.log.LogAttrs(ctx, slog.LevelWarn, "oidc: discovery refresh failed; using the previous document",
				slog.String("issuer", c.issuer), slog.String("error", err.Error()))
			c.nextFetch = now.Add(discoveryRetry)
			return c.disc, nil
		}
		return nil, err
	}
	c.disc, c.nextFetch = d, now.Add(DiscoveryTTL)
	return d, nil
}

// fetchDiscovery reads and checks the discovery document.
func (c *Client) fetchDiscovery(ctx context.Context) (*Discovery, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	u := strings.TrimSuffix(c.issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery: %w", ErrProvider, err)
	}
	req.Header.Set("Accept", "application/json")
	body, status, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery %s: %w", ErrProvider, u, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: discovery %s: status %d", ErrProvider, u, status)
	}
	var d Discovery
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("%w: discovery %s: %w", ErrProvider, u, err)
	}
	switch {
	case d.Issuer != c.issuer:
		// OIDC Discovery 1.0 section 4.3: they must be identical.
		return nil, fmt.Errorf("%w: discovery %s: issuer %q is not the configured %q", ErrProvider, u, d.Issuer, c.issuer)
	case !SecureURL(d.AuthorizationEndpoint):
		return nil, fmt.Errorf("%w: discovery %s: authorization_endpoint %q is not an https URL", ErrProvider, u, d.AuthorizationEndpoint)
	case !SecureURL(d.TokenEndpoint):
		return nil, fmt.Errorf("%w: discovery %s: token_endpoint %q is not an https URL", ErrProvider, u, d.TokenEndpoint)
	}
	if _, err := d.authMethod(); err != nil {
		return nil, fmt.Errorf("%w: discovery %s: %w", ErrProvider, u, err)
	}
	return &d, nil
}

// authMethod picks the token endpoint authentication: client_secret_basic,
// the default when the provider lists none (OIDC Discovery 1.0 section 3),
// unless the provider lists client_secret_post and not basic.
func (d *Discovery) authMethod() (string, error) {
	switch m := d.TokenAuthMethods; {
	case len(m) == 0 || slices.Contains(m, AuthBasic):
		return AuthBasic, nil
	case slices.Contains(m, AuthPost):
		return AuthPost, nil
	default:
		return "", fmt.Errorf("token endpoint supports neither %s nor %s (it lists %q)", AuthBasic, AuthPost, m)
	}
}

// do sends req and reads a bounded body.
func (c *Client) do(req *http.Request) ([]byte, int, error) {
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > maxResponse {
		return nil, 0, fmt.Errorf("response is larger than %d bytes", maxResponse)
	}
	return body, resp.StatusCode, nil
}

// RandomString returns 32 bytes from crypto/rand in unpadded base64url: a
// state, nonce or PKCE verifier (43 characters, inside RFC 7636's 43-128).
func RandomString() (string, error) {
	b := make([]byte, randomBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("oidc: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Challenge returns the PKCE S256 code challenge of verifier (RFC 7636
// section 4.2): BASE64URL(SHA256(ASCII(verifier))).
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthURL returns the authorization request URL to send the browser to:
// the authorization code flow with state, nonce and the PKCE S256
// challenge of verifier.
func (c *Client) AuthURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	d, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("%w: authorization_endpoint: %w", ErrProvider, err)
	}
	q := u.Query() // keep parameters the provider put in the endpoint
	q.Set("response_type", "code")
	q.Set("client_id", c.clientID)
	q.Set("redirect_uri", c.redirect)
	q.Set("scope", strings.Join(c.scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CheckResponseIssuer checks the iss parameters of an authorization response
// (RFC 9207), an error response included: there may be one, and it must be the
// provider's issuer exactly. Without one the response passes, unless strict is
// set and the provider's discovery document says that it always sends it. The
// error wraps ErrResponseIssuer, or ErrProvider if discovery failed.
func (c *Client) CheckResponseIssuer(ctx context.Context, iss []string, strict bool) error {
	switch {
	case len(iss) == 1 && iss[0] == c.issuer:
		return nil
	case len(iss) > 0:
		return fmt.Errorf("%w: its iss is not the issuer %q", ErrResponseIssuer, c.issuer)
	case !strict:
		return nil
	}
	d, err := c.Discover(ctx)
	if err != nil {
		return err
	}
	if d.ResponseIssuer == true {
		return fmt.Errorf("%w: it has no iss, which issuer %q says it sends (authorization_response_iss_parameter_supported)", ErrResponseIssuer, c.issuer)
	}
	return nil
}

// tokenResponse is the part of a token endpoint answer the client reads.
type tokenResponse struct {
	IDToken string `json:"id_token"`
	Error   string `json:"error"`
}

// Exchange redeems an authorization code at the token endpoint with the
// PKCE verifier, and returns the checked claims of the ID token it returns,
// which must carry nonce. The token request and the verification of the ID
// token, a key set fetch included, share one requestTimeout.
func (c *Client) Exchange(ctx context.Context, code, verifier, nonce string) (*Claims, error) {
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	method, err := d.authMethod()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProvider, err)
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.redirect},
		"code_verifier": {verifier},
	}
	if method == AuthPost {
		form.Set("client_id", c.clientID)
		form.Set("client_secret", c.secret)
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: token request: %w", ErrProvider, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == AuthBasic {
		// RFC 6749 section 2.3.1: both are form-encoded before Basic.
		req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(c.secret))
	}
	body, status, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: token endpoint %s: %w", ErrProvider, d.TokenEndpoint, err)
	}
	var tr tokenResponse
	jsonErr := json.Unmarshal(body, &tr)
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: token endpoint %s: status %d %s", ErrProvider, d.TokenEndpoint, status, printable(tr.Error))
	}
	if jsonErr != nil {
		return nil, fmt.Errorf("%w: token endpoint %s: answer is not JSON", ErrProvider, d.TokenEndpoint)
	}
	if tr.IDToken == "" {
		return nil, fmt.Errorf("%w: token endpoint %s: no id_token in the answer (is openid among the scopes?)", ErrProvider, d.TokenEndpoint)
	}
	return c.ValidateIDToken(ctx, tr.IDToken, nonce)
}

// printable returns s cut to 64 printable ASCII characters, for quoting a
// provider's error code in a log line.
func printable(s string) string {
	b := make([]byte, 0, min(len(s), 64))
	for i := 0; i < len(s) && len(b) < 64; i++ {
		if s[i] > ' ' && s[i] <= '~' {
			b = append(b, s[i])
		}
	}
	return string(b)
}

// Claims are the checked claims of an ID token.
type Claims struct {
	// Subject is the sub claim: the person's stable identifier at the
	// provider.
	Subject string
	// Name is the name claim, or preferred_username; Email the email
	// claim. Either may be empty.
	Name  string
	Email string
	// raw holds every claim, for Values.
	raw map[string]any
}

// ValidateIDToken checks an ID token and returns its claims. The checks,
// each failing with an error wrapping ErrIDToken:
//
//   - it is a JWS in compact serialization that ParseJWT accepts (but for
//     its length bound): three unpadded base64url segments, a header whose
//     alg is one of RS256, RS384, RS512, ES256, ES384 and EdDSA (so not
//     "none" and not an HMAC algorithm) and has no crit;
//   - its signature verifies with a key of the issuer's JWKS that has the
//     header's kid (or, without a kid, the issuer's only key for alg) and
//     whose type and curve are the algorithm's. The key set is fetched
//     when it is not at hand (see KeySet.Keys), and once more, at most
//     once per MinRefresh, when the key at hand does not verify the token
//     (a key replaced under its kid); with no usable key the token is
//     refused;
//   - iss equals the configured issuer exactly;
//   - aud (a string or an array of strings) contains the client ID, and
//     azp, which must be present when there are several audiences, equals
//     it;
//   - exp is in the future and iat is not, each with Skew allowed;
//   - nonce equals the nonce of the authorization request (compared in
//     constant time);
//   - sub is a non-empty string.
//
// No claim is looked at before the signature has verified. When ctx ends
// while the key set is being fetched, the token is refused with an error
// wrapping ErrProvider instead.
func (c *Client) ValidateIDToken(ctx context.Context, raw, nonce string) (*Claims, error) {
	t, err := parseJWT(raw, maxIDToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIDToken, err)
	}
	if err := c.verifySignature(ctx, t); err != nil {
		return nil, err
	}
	claims := t.claims
	if iss, _ := claims["iss"].(string); iss != c.issuer {
		return nil, fmt.Errorf("%w: iss %q is not the configured issuer %q", ErrIDToken, iss, c.issuer)
	}
	aud, ok := stringOrStrings(claims["aud"])
	if !ok || !slices.Contains(aud, c.clientID) {
		return nil, fmt.Errorf("%w: aud %q does not contain the client ID", ErrIDToken, aud)
	}
	azp, hasAZP := claims["azp"].(string)
	if (len(aud) > 1 || hasAZP) && azp != c.clientID {
		return nil, fmt.Errorf("%w: azp %q is not the client ID", ErrIDToken, azp)
	}
	now := c.now()
	exp, ok := numericDate(claims["exp"])
	if !ok {
		return nil, fmt.Errorf("%w: exp is missing or not a number", ErrIDToken)
	}
	if !now.Before(exp.Add(Skew)) {
		return nil, fmt.Errorf("%w: expired at %s", ErrIDToken, exp.UTC().Format(time.RFC3339))
	}
	iat, ok := numericDate(claims["iat"])
	if !ok {
		return nil, fmt.Errorf("%w: iat is missing or not a number", ErrIDToken)
	}
	if iat.After(now.Add(Skew)) {
		return nil, fmt.Errorf("%w: issued in the future, at %s", ErrIDToken, iat.UTC().Format(time.RFC3339))
	}
	got, _ := claims["nonce"].(string)
	if nonce == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, fmt.Errorf("%w: nonce does not match the authorization request", ErrIDToken)
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, fmt.Errorf("%w: sub is missing", ErrIDToken)
	}
	cl := &Claims{Subject: sub, raw: claims}
	cl.Email, _ = claims["email"].(string)
	if cl.Name, _ = claims["name"].(string); cl.Name == "" {
		cl.Name, _ = claims["preferred_username"].(string)
	}
	return cl, nil
}

// verifySignature checks t's signature with the issuer's keys, and stops
// waiting when ctx ends: a key set fetch has a timeout of its own and
// serves every request waiting for it, so it is left to finish (in a
// goroutine that ends with it) while this request fails with an error
// wrapping ErrProvider.
func (c *Client) verifySignature(ctx context.Context, t *JWT) error {
	done := make(chan error, 1)
	go func() { done <- c.verifyWithKeys(ctx, t) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("%w: the key set of issuer %q was not fetched in time, so the ID token is not verified: %w",
			ErrProvider, c.issuer, ctx.Err())
	}
}

// verifyWithKeys checks t's signature with the issuer's keys for its kid
// and alg. When the keys at hand lack such a key or do not verify it, the
// issuer may have added a key or replaced one under its kid, so
// KeySet.Refresh waits for a fetch in flight and fetches the set again
// (at most once per MinRefresh), and the signature is tried once more
// with the keys then at hand, whatever Refresh did: another request may
// have brought the key in between. A token verified by the keys at hand
// waits for nothing. The error wraps ErrIDToken.
func (c *Client) verifyWithKeys(ctx context.Context, t *JWT) error {
	verified := func() (bool, error) {
		keys, err := c.keys.Keys(ctx, t.Kid, t.Alg)
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(keys, func(k JWK) bool { return t.Verify(&k) == nil }), nil
	}
	if ok, _ := verified(); ok {
		return nil
	}
	c.keys.Refresh(ctx)
	ok, err := verified()
	switch {
	case err != nil:
		return fmt.Errorf("%w: signature cannot be verified: %w", ErrIDToken, err)
	case !ok:
		return fmt.Errorf("%w: signature does not verify with issuer %q key %q", ErrIDToken, c.issuer, printable(t.Kid))
	}
	return nil
}

// stringOrStrings reads a claim that is a string or an array of strings.
func stringOrStrings(v any) ([]string, bool) {
	switch v := v.(type) {
	case string:
		return []string{v}, true
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// numericDate reads a NumericDate claim (seconds since the epoch, possibly
// fractional).
func numericDate(v any) (time.Time, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e12 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}

// Values returns the values of claim, which may be a string or an array
// (non-string elements are ignored). overage reports Microsoft Entra ID
// group overage: the claim is absent and _claim_names names it, which
// Entra sends instead of the groups when a person is in too many; the
// person's values are then unknown, not none, and the fix is to use app
// roles (groups_claim: roles). With groups_claim: roles, a person in too
// many groups and with no role has no values and no overage: _claim_names
// names groups, not roles.
func (c *Claims) Values(claim string) (values []string, overage bool) {
	v, ok := c.raw[claim]
	if !ok {
		names, _ := c.raw["_claim_names"].(map[string]any)
		_, overage = names[claim]
		return nil, overage
	}
	switch v := v.(type) {
	case string:
		return []string{v}, false
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok {
				values = append(values, s)
			}
		}
	}
	return values, false
}

// MapRole returns the role values grant: admin when any is in admin,
// otherwise viewer when any is in viewer. ok is false when neither
// matches: the person is not authorised and must not get a session.
func MapRole(values, admin, viewer []string) (_ Role, ok bool) {
	for _, v := range values {
		if slices.Contains(admin, v) {
			return RoleAdmin, true
		}
	}
	for _, v := range values {
		if slices.Contains(viewer, v) {
			return RoleViewer, true
		}
	}
	return "", false
}
