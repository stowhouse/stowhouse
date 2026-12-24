package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// exchangeKey writes a key file and returns its path.
func exchangeKey(t *testing.T, key string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "exchange.key")
	if err := os.WriteFile(p, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const testExchangeKey = "0123456789abcdef0123456789abcdef0123456789abcdef"

// withExchange turns token exchange on with the test key.
func withExchange(t *testing.T) func(*Options) {
	path := exchangeKey(t, testExchangeKey)
	return func(o *Options) { o.Config.Auth.TokenExchange.KeyFile = path }
}

type exchangeReply struct {
	Token     string `json:"token"`
	TokenType string `json:"token_type"`
	Principal string `json:"principal"`
	ExpiresAt string `json:"expires_at"`
	ExpiresIn int    `json:"expires_in"`
	Error     string `json:"error"`
}

// exchange posts authz to the exchange endpoint of a.
func exchange(t *testing.T, a *Authenticator, method, authz string) (*httptest.ResponseRecorder, exchangeReply) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, ExchangePath, nil)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	a.ExchangeHandler().ServeHTTP(rec, req)
	var out exchangeReply
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d: body is not JSON: %q", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control %q", cc)
	}
	return rec, out
}

// mustExchange exchanges a platform token and returns the stowhouse one.
func mustExchange(t *testing.T, a *Authenticator, platform string) string {
	t.Helper()
	rec, out := exchange(t, a, http.MethodPost, "Bearer "+platform)
	if rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body.String())
	}
	return out.Token
}

// TestExchange: a platform token is traded for a token that authenticates
// as the same principal with the rule's grants, in every credential
// shape, and outlives the platform token, but not its own lifetime.
func TestExchange(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t))
	platform := e.ghToken("acme/app", "refs/heads/main", nil)
	rec, out := exchange(t, e.a, http.MethodPost, "Bearer "+platform)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	tok := out.Token
	if !strings.HasPrefix(tok, ExchangeTokenPrefix) || !ValidToken(tok) || oidc.LooksLikeJWT(tok) {
		t.Fatalf("token shape: %d bytes", len(tok))
	}
	if out.TokenType != "Bearer" || out.Principal != "oidc:release:"+ghSub || out.ExpiresIn < 15*60-1 || out.ExpiresIn > 15*60 {
		t.Errorf("reply: %+v", out)
	}
	if at, err := time.Parse(time.RFC3339, out.ExpiresAt); err != nil || at.Sub(e.clock.Now()) > 15*time.Minute || at.Sub(e.clock.Now()) < 14*time.Minute {
		t.Errorf("expires_at %q (%v)", out.ExpiresAt, err)
	}
	for name, authz := range map[string]string{
		"Bearer": "Bearer " + tok, "Basic password": basic("__token__:" + tok), "Basic username": basic(tok + ":"), "bare": tok,
	} {
		if rec := do(t, e.a.Middleware("npm", principalEcho), "", authz); rec.Code != 200 || rec.Body.String() != "oidc:release:"+ghSub {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body.String())
		}
	}
	// No broader than the rule: read and write on npm, nothing on pypi,
	// no admin API scope.
	if rec := send(t, e.a.WritableMiddleware("npm", writeHandler(e.a)), http.MethodPut, "Bearer "+tok); rec.Code != http.StatusCreated {
		t.Errorf("write: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, e.a.Middleware("pypi", principalEcho), "", "Bearer "+tok); rec.Code != http.StatusForbidden {
		t.Errorf("pypi: %d", rec.Code)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if id, err := e.a.Identify(req); err != nil || id.Admin || id.Viewer || id.AllRepositories || !id.Write || id.Name != "oidc:release:"+ghSub {
		t.Errorf("Identify: %+v, %v", id, err)
	}
	// The k8s workload gets its own rule's grants.
	k8s := mustExchange(t, e.a, e.k8sToken(nil))
	if rec := do(t, e.a.Middleware("pypi", principalEcho), "", "Bearer "+k8s); rec.Code != 200 || rec.Body.String() != "oidc:builder:"+k8sSub {
		t.Errorf("k8s: %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+k8s); rec.Code != http.StatusForbidden {
		t.Errorf("k8s on npm: %d", rec.Code)
	}

	// Ten minutes on the platform token (five minutes) is dead and can
	// neither authenticate nor be exchanged; the exchanged one works.
	e.clock.Advance(10 * time.Minute)
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+platform); rec.Code != http.StatusUnauthorized {
		t.Errorf("expired platform token: %d", rec.Code)
	}
	if rec, _ := exchange(t, e.a, http.MethodPost, "Bearer "+platform); rec.Code != http.StatusUnauthorized {
		t.Errorf("exchange of an expired platform token: %d", rec.Code)
	}
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != 200 {
		t.Errorf("exchanged token after 10m: %d", rec.Code)
	}
	// At its own expiry it stops, to the second.
	e.clock.Advance(5*time.Minute - 2*time.Second)
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != 200 {
		t.Errorf("exchanged token just before expiry: %d", rec.Code)
	}
	e.clock.Advance(2 * time.Second)
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
		t.Errorf("exchanged token at expiry: %d", rec.Code)
	}
	logs := e.logs.String()
	for _, want := range []string{"auth: workload token exchanged", "exchanged_jti=", "rule=release", "auth: exchanged token refused", "expired at"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q", want)
		}
	}
	for name, secret := range map[string]string{"platform token": platform, "exchanged token": tok, "k8s exchanged token": k8s,
		"exchanged token signature": tok[strings.LastIndexByte(tok, '.')+1:], "key": testExchangeKey} {
		if strings.Contains(logs, secret) {
			t.Errorf("the %s was logged", name)
		}
	}
}

// TestExchangeRefusals: the exchange endpoint issues nothing for a
// platform token a repository would refuse, with the same statuses, nor
// for a credential that is no platform token.
func TestExchangeRefusals(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t), func(o *Options) { o.FailureBurst = 1000 })
	now := time.Now()
	attacker := testutil.NewOIDCProvider(t, "unused", false)
	main := func(extra map[string]any) string { return e.ghToken("acme/app", "refs/heads/main", extra) }
	good := main(nil)
	parts := strings.Split(good, ".")
	var hdr map[string]any
	b, _ := base64.RawURLEncoding.DecodeString(parts[0])
	_ = json.Unmarshal(b, &hdr)
	ghKid, _ := hdr["kid"].(string)
	claims := testutil.GitHubClaims("acme/app", "refs/heads/main")
	claims["iss"], claims["aud"], claims["iat"], claims["exp"] = e.gh.URL, "stowhouse", now.Unix(), now.Add(5*time.Minute).Unix()
	other := mergeClaims(claims, map[string]any{"jti": "other"})
	exchanged := mustExchange(t, e.a, good)
	tests := []struct {
		name  string
		authz string
		code  int
		log   string
	}{
		{"no credentials", "", 401, ""},
		{"wrong audience", "Bearer " + e.gh.MintWorkloadToken("someone-else", testutil.GitHubClaims("acme/app", "refs/heads/main")), 401, "holds no audience"},
		{"audience of another issuer's rule", "Bearer " + e.gh.MintWorkloadToken("https://stowhouse.example.com", testutil.GitHubClaims("acme/app", "refs/heads/main")), 401, "holds no audience"},
		{"no audience", "Bearer " + main(map[string]any{"aud": nil}), 401, "holds no audience"},
		{"expired", "Bearer " + main(map[string]any{"iat": now.Add(-10 * time.Minute).Unix(), "exp": now.Add(-2 * time.Minute).Unix()}), 401, "expired"},
		{"not yet valid", "Bearer " + main(map[string]any{"nbf": now.Add(3 * time.Minute).Unix()}), 401, "not valid before"},
		{"no exp", "Bearer " + main(map[string]any{"exp": nil}), 401, "exp is missing"},
		{"lifetime over the cap", "Bearer " + main(map[string]any{"exp": now.Add(2 * time.Hour).Unix()}), 401, "max_token_lifetime"},
		{"wrong issuer", "Bearer " + attacker.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main")), 401, "no federation rule trusts issuer"},
		{"bad signature: attacker key, trusted issuer and kid", "Bearer " + attacker.SignToken(map[string]any{"kid": ghKid}, claims), 401, "signature does not verify"},
		{"bad signature: other issuer's key", "Bearer " + e.k8s.SignToken(nil, claims), 401, "has no key"},
		{"bad signature: tampered payload", "Bearer " + parts[0] + "." + seg(t, other) + "." + parts[2], 401, "signature does not verify"},
		{"bad signature: truncated", "Bearer " + good[:len(good)-4], 401, ""},
		{"alg none", "Bearer " + seg(t, map[string]any{"alg": "none", "kid": ghKid}) + "." + seg(t, claims) + ".c2ln", 401, `alg \"none\" is not allowed`},
		{"no subject", "Bearer " + main(map[string]any{"sub": nil}), 401, "sub is missing"},
		{"not a token", "Bearer garbage", 401, "not a platform token"},
		{"malformed header", "Digest abc", 401, ""},
		{"claims match no rule", "Bearer " + e.ghToken("evil/app", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"owner prefix", "Bearer " + e.ghToken("acme-evil/app", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"static token", "Bearer " + tokAll, 400, "principal=all error=\"a configuration or robot token is not a platform token\""},
		{"exchanged token", "Bearer " + exchanged, 400, "error=\"an exchanged token is not a platform token\""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.logs.Reset()
			e.a.fed.Load().unmatchedAt = time.Time{} // log every case
			rec, out := exchange(t, e.a, http.MethodPost, tt.authz)
			if rec.Code != tt.code {
				t.Fatalf("status %d, want %d: %s\nlog: %s", rec.Code, tt.code, rec.Body.String(), e.logs.String())
			}
			if out.Token != "" || out.Error == "" || strings.Contains(rec.Body.String(), ExchangeTokenPrefix) {
				t.Errorf("body: %s", rec.Body.String())
			}
			if (rec.Code == 401) != (rec.Header().Get("WWW-Authenticate") != "") {
				t.Errorf("WWW-Authenticate %q on %d", rec.Header().Get("WWW-Authenticate"), rec.Code)
			}
			if !strings.Contains(e.logs.String(), tt.log) {
				t.Errorf("log lacks %q:\n%s", tt.log, e.logs.String())
			}
			if cred := strings.TrimPrefix(tt.authz, "Bearer "); len(cred) > 20 &&
				(strings.Contains(e.logs.String(), cred) || strings.Contains(rec.Body.String(), cred)) {
				t.Error("the credential was logged or echoed")
			}
			if tt.authz != "" && !strings.Contains(e.logs.String(), "auth: workload token exchange refused") &&
				!strings.Contains(e.logs.String(), "matches no rule's claims") {
				t.Errorf("the refusal was not logged:\n%s", e.logs.String())
			}
			if strings.Contains(e.logs.String(), "auth: workload token exchanged") {
				t.Error("an exchange was logged")
			}
		})
	}
	// Every claim mismatch is logged with its client, not only the first
	// in a minute.
	for i := range 2 {
		e.logs.Reset()
		if rec, _ := exchange(t, e.a, http.MethodPost, "Bearer "+e.ghToken("evil/app", "refs/heads/main", nil)); rec.Code != http.StatusForbidden ||
			!strings.Contains(e.logs.String(), "auth: workload token exchange refused") ||
			!strings.Contains(e.logs.String(), "client_ip=192.0.2.1") || !strings.Contains(e.logs.String(), "reason=forbidden") {
			t.Errorf("claim mismatch %d: %d\n%s", i, rec.Code, e.logs.String())
		}
	}
	if rec, _ := exchange(t, e.a, http.MethodGet, "Bearer "+good); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rec.Code)
	}
	// A feature branch falls through to the readers rule, and its
	// exchanged token reads and does not write.
	feature := mustExchange(t, e.a, main(map[string]any{"ref": "refs/heads/feature"}))
	h := e.a.WritableMiddleware("npm", writeHandler(e.a))
	if rec := send(t, h, http.MethodGet, "Bearer "+feature); rec.Code != http.StatusCreated || !strings.HasPrefix(rec.Body.String(), "oidc:readers:") {
		t.Errorf("feature read: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send(t, h, http.MethodPut, "Bearer "+feature); rec.Code != http.StatusForbidden {
		t.Errorf("feature write: %d", rec.Code)
	}
	// A subject too long for a token, under a long rule name: 400, logged
	// with the principal, and not charged.
	e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule {
		rs[0].Name = strings.Repeat("r", 300)
		return rs
	})
	e.logs.Reset()
	long := main(map[string]any{"sub": strings.Repeat(`\`, maxSubject)})
	if rec, out := exchange(t, e.a, http.MethodPost, "Bearer "+long); rec.Code != http.StatusBadRequest || out.Token != "" ||
		!strings.Contains(e.logs.String(), "auth: workload token exchange refused") ||
		!strings.Contains(e.logs.String(), "the subject is too long for an exchanged token") || strings.Contains(e.logs.String(), long) {
		t.Errorf("oversized subject: %d %s\n%s", rec.Code, rec.Body.String(), e.logs.String())
	}
	for _, reason := range []string{ReasonMissing, ReasonInvalid, ReasonMalformed, ReasonForbidden} {
		if e.obs.failure("/"+reason) == 0 {
			t.Errorf("no failure observed as %s: %v", reason, e.obs.failures)
		}
	}
}

func mergeClaims(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// TestExchangeFailuresAreLimited: refused exchanges charge the client's
// failure budget, and a blocked client is answered 429 even with a good
// token.
func TestExchangeFailuresAreLimited(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t), func(o *Options) { o.FailureBurst = 3 })
	good := e.ghToken("acme/app", "refs/heads/main", nil)
	bad := e.gh.MintWorkloadToken("someone-else", testutil.GitHubClaims("acme/app", "refs/heads/main"))
	unmatched := e.ghToken("evil/app", "refs/heads/main", nil)
	for i, tok := range []string{bad, unmatched, bad} {
		if rec, _ := exchange(t, e.a, http.MethodPost, "Bearer "+tok); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d: limited too early", i)
		}
	}
	rec, _ := exchange(t, e.a, http.MethodPost, "Bearer "+good)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("%d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// reencode returns tok with its payload changed by f, signed by sign (nil
// keeps the original signature).
func reencode(t *testing.T, tok string, f func(map[string]any), sign func(payload string) []byte) string {
	t.Helper()
	payload, sig, _ := strings.Cut(strings.TrimPrefix(tok, ExchangeTokenPrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	f(c)
	payload = seg(t, c)
	if sign != nil {
		sig = base64.RawURLEncoding.EncodeToString(sign(payload))
	}
	return ExchangeTokenPrefix + payload + "." + sig
}

// TestExchangedTokenForgery: an exchanged token is only what this key
// signed, byte for byte.
func TestExchangedTokenForgery(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t), func(o *Options) { o.FailureBurst = 1000 })
	tok := mustExchange(t, e.a, e.ghToken("acme/app", "refs/heads/feature", nil)) // rule readers
	payload, sig, _ := strings.Cut(strings.TrimPrefix(tok, ExchangeTokenPrefix), ".")
	x := e.a.exchange
	otherKey := &exchanger{key: []byte(strings.Repeat("k", 48)), ttl: time.Hour}
	noop := func(map[string]any) {}
	// Sanity: re-encoding and signing with the real key is accepted, so
	// the cases below fail for the reason they name.
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+reencode(t, tok, noop, x.mac)); rec.Code != 200 {
		t.Fatalf("re-signed token: %d\n%s", rec.Code, e.logs.String())
	}
	tests := []struct {
		name, token, log string
	}{
		{"rule swapped for a broader one", reencode(t, tok, func(c map[string]any) { c["rule"] = "release" }, nil), "signature does not verify"},
		{"subject swapped", reencode(t, tok, func(c map[string]any) { c["sub"] = "repo:acme/app:ref:refs/heads/main" }, nil), "signature does not verify"},
		{"expiry extended", reencode(t, tok, func(c map[string]any) { c["exp"] = time.Now().Add(24 * time.Hour).Unix() }, nil), "signature does not verify"},
		{"signed with another key", reencode(t, tok, noop, otherKey.mac), "signature does not verify"},
		{"signed without the context string", reencode(t, tok, noop, func(p string) []byte {
			m := hmac.New(sha256.New, x.key)
			m.Write([]byte(p))
			return m.Sum(nil)
		}), "signature does not verify"},
		{"signature truncated", ExchangeTokenPrefix + payload + "." + sig[:len(sig)-2], "signature does not verify"},
		{"signature empty", ExchangeTokenPrefix + payload + ".", "signature does not verify"},
		{"signature padded", tok + "=", "signature does not verify"},
		{"no signature", ExchangeTokenPrefix + payload, "not an exchanged token"},
		{"payload extended", ExchangeTokenPrefix + payload + "AA." + sig, "signature does not verify"},
		{"other version", reencode(t, tok, func(c map[string]any) { c["v"] = 2 }, x.mac), "version 1"},
		{"unknown field", reencode(t, tok, func(c map[string]any) { c["scopes"] = []string{"admin"} }, x.mac), "version 1"},
		{"lifetime over the maximum", reencode(t, tok, func(c map[string]any) { c["exp"] = time.Now().Add(3 * time.Hour).Unix() }, x.mac), "longer than"},
		{"issued in the future", reencode(t, tok, func(c map[string]any) {
			c["iat"], c["exp"] = time.Now().Add(10*time.Minute).Unix(), time.Now().Add(20*time.Minute).Unix()
		}, x.mac), "issued in the future"},
		{"unknown rule", reencode(t, tok, func(c map[string]any) { c["rule"] = "gone" }, x.mac), "no longer exists"},
		{"fingerprint of another rule", reencode(t, tok, func(c map[string]any) { c["rule"] = "release" }, x.mac), "changed since"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.logs.Reset()
			rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tt.token)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(e.logs.String(), tt.log) {
				t.Errorf("log lacks %q:\n%s", tt.log, e.logs.String())
			}
			if strings.Contains(e.logs.String(), tt.token) {
				t.Error("the token was logged")
			}
		})
	}
	if n := e.obs.failure("npm/" + ReasonInvalid); n < len(tests) {
		t.Errorf("%d refusals observed as invalid, want %d", n, len(tests))
	}
}

// TestExchangedTokenAcrossReplicas: a replica with the same key accepts
// the token with no shared state; one with another key, or with exchange
// off, refuses it.
func TestExchangedTokenAcrossReplicas(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t))
	tok := mustExchange(t, e.a, e.ghToken("acme/app", "refs/heads/main", nil))
	replica := func(keyFile string) *Authenticator {
		cfg := *e.a.cfg
		cfg.Auth.TokenExchange.KeyFile = keyFile
		a, err := New(Options{Config: &cfg, Now: e.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	same := replica(e.a.cfg.Auth.TokenExchange.KeyFile)
	if rec := do(t, same.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != 200 || rec.Body.String() != "oidc:release:"+ghSub {
		t.Errorf("same key: %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(t, replica(exchangeKey(t, strings.Repeat("z", 40))).Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
		t.Errorf("another key: %d", rec.Code)
	}
	off := replica("")
	if rec := do(t, off.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
		t.Errorf("exchange off: %d", rec.Code)
	}
	if off.ExchangeEnabled() || !same.ExchangeEnabled() {
		t.Error("ExchangeEnabled")
	}
	rec, out := exchange(t, off, http.MethodPost, "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil))
	if rec.Code != http.StatusNotFound || out.Token != "" {
		t.Errorf("exchange off: %d %s", rec.Code, rec.Body.String())
	}
	var nilAuth *Authenticator
	if _, err := nilAuth.Exchange(httptest.NewRequestWithContext(t.Context(), http.MethodPost, ExchangePath, nil)); !errors.Is(err, ErrExchangeDisabled) {
		t.Errorf("nil Authenticator: %v", err)
	}
}

// swapRules installs a verifier for the rules f returns from the
// current ones, as a runtime rule load does.
func (e *fedEnv) swapRules(t *testing.T, f func([]config.FederationRule) []config.FederationRule) {
	t.Helper()
	rules := f(slices.Clone(e.a.cfg.Auth.Federation))
	fed, err := newFederation(e.a, rules, func(r config.FederationRule) (*oidc.KeySet, error) { return e.a.fileKeys[r.Issuer], nil })
	if err != nil {
		t.Fatal(err)
	}
	e.a.fed.Store(fed)
}

// TestExchangedTokenFollowsRule: an exchanged token has the grants its
// rule has now, and none once the rule is gone or admits something else.
func TestExchangedTokenFollowsRule(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t), func(o *Options) { o.FailureBurst = 1000 })
	tok := mustExchange(t, e.a, e.ghToken("acme/app", "refs/heads/main", nil)) // rule release: read, write
	h := e.a.WritableMiddleware("npm", writeHandler(e.a))
	if rec := send(t, h, http.MethodPut, "Bearer "+tok); rec.Code != http.StatusCreated {
		t.Fatalf("write: %d", rec.Code)
	}
	// Narrowed grants narrow the token at once.
	e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule {
		rs[0].Scopes = []string{config.ScopeRead}
		return rs
	})
	if rec := send(t, h, http.MethodPut, "Bearer "+tok); rec.Code != http.StatusForbidden {
		t.Errorf("write after the rule lost write: %d", rec.Code)
	}
	if rec := send(t, h, http.MethodGet, "Bearer "+tok); rec.Code != http.StatusCreated {
		t.Errorf("read after the rule lost write: %d", rec.Code)
	}
	// A rule that admits something else is not the rule that admitted
	// this workload, even under the same name and with broader grants.
	for name, change := range map[string]func(*config.FederationRule){
		"claims": func(r *config.FederationRule) {
			r.Claims = map[string]config.ClaimPatterns{"repository": {"acme/other"}}
		},
		"audience":  func(r *config.FederationRule) { r.Audience = "stowhouse-2" },
		"jwks_url":  func(r *config.FederationRule) { r.JWKSURL = "https://keys.example.com/jwks" },
		"jwks_file": func(r *config.FederationRule) { r.JWKSFile = "/etc/stowhouse/jwks.json" },
		"lifetime":  func(r *config.FederationRule) { r.MaxTokenLifetime = config.Duration(time.Minute) },
	} {
		e.logs.Reset()
		e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule {
			change(&rs[0])
			rs[0].Scopes = []string{config.ScopeRead, config.ScopeAdmin}
			return rs
		})
		if rec := send(t, h, http.MethodGet, "Bearer "+tok); rec.Code != http.StatusUnauthorized || !strings.Contains(e.logs.String(), "changed since") {
			t.Errorf("%s changed: %d\n%s", name, rec.Code, e.logs.String())
		}
	}
	// Precedence: the first matching rule decides for a platform token, so
	// a rule put ahead of this one may now be the one that admits the
	// workload, with fewer grants. The exchanged token must not keep the
	// later rule's grants.
	ahead := config.FederationRule{Name: "audit-only", Issuer: e.gh.URL, Audience: "stowhouse",
		MaxTokenLifetime: config.Duration(time.Hour), Claims: map[string]config.ClaimPatterns{"repository": {"acme/app"}},
		Repositories: []string{"npm"}, Scopes: []string{config.ScopeRead}}
	e.logs.Reset()
	e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule {
		return append([]config.FederationRule{ahead}, rs...)
	})
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil)); rec.Body.String() != "oidc:audit-only:"+ghSub {
		t.Fatalf("platform token after the insert: %d %q", rec.Code, rec.Body.String())
	}
	if rec := send(t, h, http.MethodPut, "Bearer "+tok); rec.Code != http.StatusUnauthorized || !strings.Contains(e.logs.String(), "changed since") {
		t.Errorf("rule inserted ahead: %d\n%s", rec.Code, e.logs.String())
	}
	viaAudit := mustExchange(t, e.a, e.ghToken("acme/app", "refs/heads/feature", nil))
	if rec := send(t, h, http.MethodGet, "Bearer "+viaAudit); rec.Code != http.StatusCreated || !strings.HasPrefix(rec.Body.String(), "oidc:audit-only:") {
		t.Fatalf("token through the inserted rule: %d %s", rec.Code, rec.Body.String())
	}
	// Rules behind a token's rule, or of another issuer, never decide for
	// it: adding them leaves it working.
	behind, elsewhere := ahead, ahead
	behind.Name, elsewhere.Name, elsewhere.Issuer = "behind", "elsewhere", e.k8s.URL
	e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule {
		return append(append([]config.FederationRule{elsewhere, ahead}, rs...), behind)
	})
	if rec := send(t, h, http.MethodGet, "Bearer "+viaAudit); rec.Code != http.StatusCreated {
		t.Errorf("rules added behind and for another issuer: %d\n%s", rec.Code, e.logs.String())
	}
	if rec := send(t, h, http.MethodPut, "Bearer "+tok); rec.Code != http.StatusUnauthorized {
		t.Errorf("release token with a rule still ahead: %d", rec.Code)
	}
	// Deleted.
	e.logs.Reset()
	e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule { return rs[1:] })
	if rec := send(t, h, http.MethodGet, "Bearer "+tok); rec.Code != http.StatusUnauthorized || !strings.Contains(e.logs.String(), "no longer exists") {
		t.Errorf("rule deleted: %d\n%s", rec.Code, e.logs.String())
	}
	// Restored as it was: the token works again until it expires.
	e.swapRules(t, func(rs []config.FederationRule) []config.FederationRule { return rs })
	if rec := send(t, h, http.MethodPut, "Bearer "+tok); rec.Code != http.StatusCreated {
		t.Errorf("rule restored: %d", rec.Code)
	}
}

// TestExchangeKeyFile: a node does not start with a key it cannot use,
// and no error quotes the key.
func TestExchangeKeyFile(t *testing.T) {
	short := "short-secret-0123456789"
	for name, path := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "none"), "short": exchangeKey(t, short), "blank": exchangeKey(t, strings.Repeat(" ", 64)),
	} {
		cfg := testConfig(t, false, "")
		cfg.Auth.TokenExchange.KeyFile = path
		if _, err := New(Options{Config: cfg}); err == nil || !strings.Contains(err.Error(), "token exchange key file") || strings.Contains(err.Error(), short) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A subject too long for a token is refused rather than issued as a
	// token no request could present.
	x := &exchanger{key: []byte(testExchangeKey), ttl: time.Minute}
	if _, _, _, err := x.issue(&fedRule{name: strings.Repeat("r", 200), fp: "f"}, strings.Repeat(`"`, maxSubject), time.Now()); !errors.Is(err, ErrNotExchangeable) {
		t.Errorf("oversized token: %v", err)
	}
	if tok, _, _, err := x.issue(&fedRule{name: "r", fp: "f"}, "<s&ub>", time.Now()); err != nil || !ValidToken(tok) {
		t.Errorf("issue: %v", err)
	} else if c, err := x.verify(tok, time.Now()); err != nil || c.Subject != "<s&ub>" || c.Rule != "r" {
		t.Errorf("verify: %+v, %v", c, err)
	}
}
