package testutil

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// OIDCProvider is a fake OpenID Connect provider for sign-in tests and the
// end-to-end test: discovery, an authorization endpoint that approves at
// once and redirects back with a code (no login page), and a token endpoint
// that checks what a real provider checks (client authentication, the
// redirect URI, single-use codes, the PKCE S256 verifier) and returns an ID
// token with configurable claims.
//
// The ID token is signed with the provider's current key, which the relying
// party verifies against /jwks (ADR 0016); Mutate can produce tokens it
// must refuse (see the OIDC* mutators), and SetIDTokenSigner signs them
// with something else.
//
// It is also a workload token issuer (ADR 0023): it serves a JSON Web Key
// Set at /jwks (the discovery document's jwks_uri) and signs tokens for
// real with RS256, ES256 or EdDSA keys (MintWorkloadToken, SignToken),
// whose rotation RotateKey and RetireOldKeys drive.
type OIDCProvider struct {
	// URL is the issuer: the server's base URL, no trailing slash.
	URL string
	// ClientID and ClientSecret are the only client credentials accepted.
	ClientID     string
	ClientSecret string

	srv *httptest.Server

	mu          sync.Mutex
	subject     string
	claims      map[string]any
	mutate      func(header, claims map[string]any)
	discovery   func(doc map[string]any)
	authMethods []string
	idSigner    func(input string) []byte
	deny        string
	codes       map[string]oidcGrant
	authUsed    []string
	tokenCalls  int

	// keys are the workload signing keys, the current one last; jwksCalls
	// counts JWKS requests and jwksStatus, when not 0, is answered instead.
	keys       []*oidcKey
	jwksCalls  int
	jwksStatus int
	// rsaKeys are the RSA keys taken so far, handed on when the test ends.
	rsaKeys []*rsa.PrivateKey
}

// oidcGrant is an issued, not yet redeemed authorization code.
type oidcGrant struct {
	clientID, redirect, challenge, nonce string
}

// NewOIDCProvider starts a fake provider for client ID "stowhouse" and the
// given secret, closed when t ends. With useTLS it serves https from
// httptest's certificate (use Client to trust it); otherwise http on
// loopback, which the relying party accepts for tests. The default person
// is subject "alice" with no groups.
func NewOIDCProvider(t testing.TB, secret string, useTLS bool) *OIDCProvider {
	t.Helper()
	p := &OIDCProvider{ClientID: "stowhouse", ClientSecret: secret, subject: "alice",
		claims: map[string]any{}, codes: map[string]oidcGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.serveDiscovery)
	mux.HandleFunc("GET /authorize", p.serveAuthorize)
	mux.HandleFunc("POST /token", p.serveToken)
	mux.HandleFunc("GET /jwks", p.serveJWKS)
	if useTLS {
		p.srv = httptest.NewTLSServer(mux)
	} else {
		p.srv = httptest.NewServer(mux)
	}
	p.URL = p.srv.URL
	// Last, once nothing signs any more: cleanups run in reverse.
	t.Cleanup(p.releaseKeys)
	t.Cleanup(p.srv.Close)
	return p
}

// Client returns an HTTP client that trusts the provider's certificate.
func (p *OIDCProvider) Client() *http.Client { return p.srv.Client() }

// SetPerson sets the subject and the extra claims (name, email, groups,
// roles, _claim_names...) of the ID tokens issued from now on.
func (p *OIDCProvider) SetPerson(subject string, claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.subject, p.claims = subject, maps.Clone(claims)
}

// SetMutate installs f, called on every ID token's header and claims just
// before it is encoded, to produce tokens the relying party must refuse.
// Nil removes it.
func (p *OIDCProvider) SetMutate(f func(header, claims map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mutate = f
}

// SetIDTokenSigner installs f, which returns the signature of every ID
// token from its signing input (header "." payload) instead of the current
// key's, to produce tokens whose signature must not verify. Nil removes it.
func (p *OIDCProvider) SetIDTokenSigner(f func(input string) []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.idSigner = f
}

// SetDiscovery installs f, called on the discovery document before it is
// served. Nil removes it.
func (p *OIDCProvider) SetDiscovery(f func(doc map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.discovery = f
}

// SetAuthMethods sets token_endpoint_auth_methods_supported, and the
// methods the token endpoint accepts. Nil (the default) omits the field
// and accepts client_secret_basic only, as the specification's default.
func (p *OIDCProvider) SetAuthMethods(m []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.authMethods = slices.Clone(m)
}

// SetDeny makes the authorization endpoint redirect back with error=code
// (such as "access_denied") instead of a code. Empty restores approval.
func (p *OIDCProvider) SetDeny(code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deny = code
}

// AuthMethodsUsed returns the client authentication method of each token
// request so far.
func (p *OIDCProvider) AuthMethodsUsed() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.authUsed)
}

// TokenCalls returns how many token requests were made.
func (p *OIDCProvider) TokenCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenCalls
}

func (p *OIDCProvider) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	doc := map[string]any{
		"issuer":                                p.URL,
		"authorization_endpoint":                p.URL + "/authorize?tenant=fake",
		"token_endpoint":                        p.URL + "/token",
		"jwks_uri":                              p.URL + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	}
	if p.authMethods != nil {
		doc["token_endpoint_auth_methods_supported"] = p.authMethods
	}
	if p.discovery != nil {
		p.discovery(doc)
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, doc)
}

func (p *OIDCProvider) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Scheme == "" || q.Get("tenant") != "fake" {
		http.Error(w, "bad redirect_uri or lost endpoint parameters", http.StatusBadRequest)
		return
	}
	if q.Get("client_id") != p.ClientID || q.Get("response_type") != "code" || q.Get("state") == "" ||
		q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 ||
		!slices.Contains(strings.Fields(q.Get("scope")), "openid") {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	back := redirect.Query()
	back.Set("state", q.Get("state"))
	p.mu.Lock()
	if p.deny != "" {
		back.Set("error", p.deny)
	} else {
		code := randomCode()
		p.codes[code] = oidcGrant{clientID: q.Get("client_id"), redirect: q.Get("redirect_uri"),
			challenge: q.Get("code_challenge"), nonce: q.Get("nonce")}
		back.Set("code", code)
	}
	p.mu.Unlock()
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound) //nolint:gosec // A fake provider: it redirects to the redirect_uri it is given, as a real one does after checking registration.
}

func (p *OIDCProvider) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenCalls++
	// Client authentication: exactly one method, and one the provider
	// accepts.
	accepted := p.authMethods
	if accepted == nil {
		accepted = []string{"client_secret_basic"}
	}
	method, id, secret := "", "", ""
	if u, pw, ok := r.BasicAuth(); ok {
		method = "client_secret_basic"
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(pw)
		if r.PostForm.Has("client_secret") {
			method = "both"
		}
	} else if r.PostForm.Has("client_secret") {
		method, id, secret = "client_secret_post", r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	p.authUsed = append(p.authUsed, method)
	if !slices.Contains(accepted, method) || id != p.ClientID ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostForm.Get("code")
	g, ok := p.codes[code]
	delete(p.codes, code) // single use, even when the rest fails
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case r.PostForm.Get("grant_type") != "authorization_code" || !ok:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	case g.redirect != r.PostForm.Get("redirect_uri") || g.clientID != id:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "redirect_uri"})
		return
	case base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "PKCE"})
		return
	}
	now := time.Now()
	key := p.currentKey()
	header := map[string]any{"alg": key.alg, "typ": "JWT", "kid": key.kid}
	claims := map[string]any{
		"iss": p.URL, "aud": p.ClientID, "sub": p.subject, "nonce": g.nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	maps.Copy(claims, p.claims)
	if p.mutate != nil {
		p.mutate(header, claims)
	}
	// The signature is the current key's whatever the mutated header
	// says, as SignToken's is.
	input := encodeSegment(header) + "." + encodeSegment(claims)
	sig := key.sign([]byte(input))
	if p.idSigner != nil {
		sig = p.idSigner(input)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": randomCode(), "token_type": "Bearer", "expires_in": 300,
		"id_token": input + "." + base64.RawURLEncoding.EncodeToString(sig),
	})
}

// Mutators for SetMutate: each makes a token one ID token check refuses.
var (
	OIDCAlgNone     = func(h, _ map[string]any) { h["alg"] = "none" }
	OIDCNoAlg       = func(h, _ map[string]any) { delete(h, "alg") }
	OIDCWrongIssuer = func(_, c map[string]any) {
		c["iss"] = c["iss"].(string) + "/other"
	}
	OIDCWrongAudience = func(_, c map[string]any) { c["aud"] = "someone-else" }
	// OIDCSeveralAudiencesNoAZP lists the client among several audiences
	// without the azp claim that must then name it.
	OIDCSeveralAudiencesNoAZP = func(_, c map[string]any) { c["aud"] = []string{c["aud"].(string), "other"} }
	OIDCWrongAZP              = func(_, c map[string]any) { c["azp"] = "other" }
	OIDCWrongNonce            = func(_, c map[string]any) { c["nonce"] = "not-the-nonce" }
	OIDCExpired               = func(_, c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }
	OIDCIssuedInFuture        = func(_, c map[string]any) { c["iat"] = time.Now().Add(5 * time.Minute).Unix() }
	OIDCNoSubject             = func(_, c map[string]any) { delete(c, "sub") }
)

func encodeSegment(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var codeSeq struct {
	sync.Mutex
	n int
}

// randomCode returns a unique opaque code.
func randomCode() string {
	codeSeq.Lock()
	defer codeSeq.Unlock()
	codeSeq.n++
	return "code-" + strconv.Itoa(codeSeq.n) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}
