package auth

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	ghSub  = "repo:acme/app:ref:refs/heads/main"
	k8sSub = "system:serviceaccount:ci:builder"
)

// fedEnv is an Authenticator trusting two fake issuers: "gh", GitHub
// shaped, RS256, whose rules are "release" (acme/app on main: read and
// write on npm, paths @acme/*) and then "readers" (any acme repository:
// read on npm); and "k8s", ES256, rule "builder" (the ci:builder service
// account: read on pypi).
type fedEnv struct {
	a       *Authenticator
	gh, k8s *testutil.OIDCProvider
	clock   *fakeClock
	obs     *recordingObserver
	logs    *syncLog
}

func fedRules(gh, k8s string) string {
	return fmt.Sprintf(`  federation:
    - name: release
      issuer: %[1]q
      audience: stowhouse
      claims: {repository: acme/app, ref: refs/heads/main}
      repositories: [npm]
      scopes: [read, write]
      paths: ["@acme/*"]
    - name: readers
      issuer: %[1]q
      audience: stowhouse
      claims: {repository: "acme/*"}
      repositories: [npm]
    - name: builder
      issuer: %[2]q
      audience: https://stowhouse.example.com
      max_token_lifetime: 2h
      claims: {sub: %[3]q}
      repositories: [pypi]
`, gh, k8s, k8sSub)
}

func newFedEnv(t *testing.T, anonymous bool, opts ...func(*Options)) *fedEnv {
	t.Helper()
	e := &fedEnv{
		gh: testutil.NewOIDCProvider(t, "unused", false), k8s: testutil.NewOIDCProvider(t, "unused", false),
		clock: newClock(), obs: newObserver(), logs: &syncLog{},
	}
	e.clock.t = time.Now()
	e.k8s.RotateKey(testutil.AlgES256)
	o := Options{
		Config: testConfig(t, anonymous, fedRules(e.gh.URL, e.k8s.URL)), Observer: e.obs, Now: e.clock.Now,
		Logger: slog.New(slog.NewTextHandler(e.logs, nil)),
	}
	for _, f := range opts {
		f(&o)
	}
	var err error
	if e.a, err = New(o); err != nil {
		t.Fatal(err)
	}
	return e
}

// ghToken mints a GitHub-shaped token for repo at ref, with claims on top.
func (e *fedEnv) ghToken(repo, ref string, claims map[string]any) string {
	c := testutil.GitHubClaims(repo, ref)
	for k, v := range claims {
		c[k] = v
	}
	return e.gh.MintWorkloadToken("stowhouse", c)
}

func (e *fedEnv) k8sToken(claims map[string]any) string {
	c := testutil.KubernetesClaims("ci", "builder")
	for k, v := range claims {
		c[k] = v
	}
	return e.k8s.MintWorkloadToken("https://stowhouse.example.com", c)
}

// TestFederationAuthenticates: a workload token works in every shape a
// client sends a credential, as the rule it matches.
func TestFederationAuthenticates(t *testing.T) {
	e := newFedEnv(t, false)
	gh := e.ghToken("acme/app", "refs/heads/main", nil)
	k8s := e.k8sToken(nil)
	tests := []struct {
		name, repo, authz, principal string
	}{
		{"npm Bearer", "npm", "Bearer " + gh, "oidc:release:" + ghSub},
		{"uv Basic password", "npm", basic("__token__:" + gh), "oidc:release:" + ghSub},
		{"crane Basic oidc user", "npm", basic("oidc:" + gh), "oidc:release:" + ghSub},
		{"Basic username only", "npm", basic(gh + ":"), "oidc:release:" + ghSub},
		{"cargo bare", "npm", gh, "oidc:release:" + ghSub},
		{"kubernetes", "pypi", "Bearer " + k8s, "oidc:builder:" + k8sSub},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, e.a.Middleware(tt.repo, principalEcho), "", tt.authz)
			if rec.Code != 200 || rec.Body.String() != tt.principal {
				t.Fatalf("%d %q, want 200 %q", rec.Code, rec.Body.String(), tt.principal)
			}
		})
	}
	if !strings.Contains(e.logs.String(), "auth: workload token verified") || !strings.Contains(e.logs.String(), "rule=release") ||
		!strings.Contains(e.logs.String(), "jti=") {
		t.Errorf("log: %s", e.logs.String())
	}
	// Grants are the rule's: the k8s identity may not read npm, and the
	// GitHub one may not read pypi.
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+k8s); rec.Code != 403 ||
		!strings.Contains(rec.Body.String(), "oidc:builder:"+k8sSub) {
		t.Errorf("k8s on npm: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, e.a.Middleware("pypi", principalEcho), "", "Bearer "+gh); rec.Code != 403 {
		t.Errorf("github on pypi: %d", rec.Code)
	}
}

// TestFederationWrites: the release rule writes its paths; the readers
// rule, which a feature branch falls through to, may not write.
func TestFederationWrites(t *testing.T) {
	e := newFedEnv(t, false)
	h := e.a.WritableMiddleware("npm", writeHandler(e.a))
	main := e.ghToken("acme/app", "refs/heads/main", nil)
	feature := e.ghToken("acme/app", "refs/heads/feature", nil)
	if rec := send(t, h, http.MethodPut, "Bearer "+main); rec.Code != http.StatusCreated || rec.Body.String() != "oidc:release:"+ghSub {
		t.Errorf("release write: %d %s", rec.Code, rec.Body.String())
	}
	rec := send(t, h, http.MethodPut, "Bearer "+feature)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "oidc:readers:repo:acme/app:ref:refs/heads/feature") {
		t.Errorf("feature-branch write: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send(t, h, http.MethodGet, "Bearer "+feature); rec.Code != http.StatusCreated {
		t.Errorf("feature-branch read: %d", rec.Code)
	}
}

// TestFederationRefusals: every way a workload token is refused, with its
// status. 401 for a token stowhouse does not accept; 403 for a valid
// token of a trusted issuer and audience that matches no rule's claims.
func TestFederationRefusals(t *testing.T) {
	e := newFedEnv(t, false, func(o *Options) { o.FailureBurst = 1000 })
	now := time.Now()
	attacker := testutil.NewOIDCProvider(t, "unused", false)
	main := func(extra map[string]any) string { return e.ghToken("acme/app", "refs/heads/main", extra) }
	der, err := x509.MarshalPKIXPublicKey(e.gh.PublicKey().(*rsa.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	good := main(nil)
	parts := strings.Split(good, ".")
	var ghKid string
	{
		var h map[string]any
		b, _ := base64.RawURLEncoding.DecodeString(parts[0])
		_ = json.Unmarshal(b, &h)
		ghKid, _ = h["kid"].(string)
	}
	claimsOf := func(extra map[string]any) map[string]any {
		c := testutil.GitHubClaims("acme/app", "refs/heads/main")
		c["iss"], c["aud"], c["iat"], c["exp"] = e.gh.URL, "stowhouse", now.Unix(), now.Add(5*time.Minute).Unix()
		for k, v := range extra {
			c[k] = v
		}
		return c
	}
	forgeHS256 := func(key []byte) string {
		input := seg(t, map[string]any{"alg": "HS256", "kid": ghKid, "typ": "JWT"}) + "." + seg(t, claimsOf(nil))
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	tampered := parts[0] + "." + seg(t, claimsOf(map[string]any{"ref": "refs/heads/main", "repository": "acme/app", "sub": "repo:acme/app:ref:refs/heads/main", "jti": "other"})) + "." + parts[2]
	tests := []struct {
		name  string
		repo  string
		token string
		code  int
		log   string
	}{
		{"expired", "npm", main(map[string]any{"iat": now.Add(-10 * time.Minute).Unix(), "exp": now.Add(-2 * time.Minute).Unix()}), 401, "expired"},
		{"not yet valid", "npm", main(map[string]any{"nbf": now.Add(3 * time.Minute).Unix()}), 401, "not valid before"},
		{"issued in the future", "npm", main(map[string]any{"iat": now.Add(3 * time.Minute).Unix(), "exp": now.Add(8 * time.Minute).Unix()}), 401, "issued in the future"},
		{"lifetime over the cap", "npm", main(map[string]any{"exp": now.Add(2 * time.Hour).Unix()}), 401, "max_token_lifetime"},
		{"wrong audience", "npm", e.gh.MintWorkloadToken("someone-else", testutil.GitHubClaims("acme/app", "refs/heads/main")), 401, "holds no audience"},
		{"audience of another rule's issuer", "npm", e.gh.MintWorkloadToken("https://stowhouse.example.com", testutil.GitHubClaims("acme/app", "refs/heads/main")), 401, "holds no audience"},
		{"no audience", "npm", main(map[string]any{"aud": nil}), 401, "holds no audience"},
		{"untrusted issuer", "npm", attacker.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main")), 401, "no federation rule trusts issuer"},
		{"attacker key, trusted issuer and kid", "npm", attacker.SignToken(map[string]any{"kid": ghKid}, claimsOf(nil)), 401, "signature does not verify"},
		{"attacker key, unknown kid", "npm", attacker.SignToken(map[string]any{"kid": "attacker-kid"}, claimsOf(nil)), 401, "has no key"},
		{"other issuer's key and kid", "npm", e.k8s.SignToken(nil, claimsOf(nil)), 401, "has no key"},
		{"tampered payload", "npm", tampered, 401, "signature does not verify"},
		{"alg none", "npm", seg(t, map[string]any{"alg": "none", "kid": ghKid}) + "." + seg(t, claimsOf(nil)) + ".c2ln", 401, `alg \"none\" is not allowed`},
		{"HS256 keyed with the public key", "npm", forgeHS256(pubPEM), 401, `alg \"HS256\" is not allowed`},
		{"HS256 keyed with the modulus", "npm", forgeHS256(e.gh.PublicKey().(*rsa.PublicKey).N.Bytes()), 401, "HS256"},
		{"alg relabelled", "npm", e.gh.SignToken(map[string]any{"alg": "RS512"}, claimsOf(nil)), 401, "has no key"},
		{"no subject", "npm", main(map[string]any{"sub": nil}), 401, "sub is missing"},
		{"subject with a control character", "npm", main(map[string]any{"sub": "repo:acme/app\n"}), 401, "not printable"},
		{"subject too long", "npm", main(map[string]any{"sub": strings.Repeat("a", 256)}), 401, "longer than"},
		{"no exp", "npm", main(map[string]any{"exp": nil}), 401, "exp is missing"},
		{"crit header", "npm", e.gh.SignToken(map[string]any{"crit": []string{"exp"}}, claimsOf(nil)), 401, "crit"},
		{"wrong ref", "npm", main(map[string]any{"ref": "refs/heads/feature"}), 0, ""}, // readers: read only, checked below
		{"other owner", "npm", e.ghToken("evil/app", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"owner prefix", "npm", e.ghToken("acme-evil/app", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"owner suffix", "npm", e.ghToken("xacme/app", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"nested repository", "npm", e.ghToken("acme/app/x", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"repository case", "npm", e.ghToken("ACME/app", "refs/heads/main", nil), 403, "matches no rule's claims"},
		{"repository as an array", "npm", main(map[string]any{"repository": []string{"acme/app"}}), 403, "matches no rule's claims"},
		{"repository a number", "npm", main(map[string]any{"repository": 5}), 403, "matches no rule's claims"},
		{"repository with NUL", "npm", main(map[string]any{"repository": "acme/app\x00"}), 403, "matches no rule's claims"},
		{"repository missing", "npm", main(map[string]any{"repository": nil}), 403, "matches no rule's claims"},
	}
	for _, tt := range tests {
		if tt.code == 0 {
			continue
		}
		t.Run(tt.name, func(t *testing.T) {
			e.logs.Reset()
			e.a.fed.Load().unmatchedAt = time.Time{} // log every case
			rec := do(t, e.a.Middleware(tt.repo, principalEcho), "", "Bearer "+tt.token)
			if rec.Code != tt.code {
				t.Fatalf("status %d, want %d: %s\nlog: %s", rec.Code, tt.code, rec.Body.String(), e.logs.String())
			}
			if !strings.Contains(e.logs.String(), tt.log) {
				t.Errorf("log lacks %q:\n%s", tt.log, e.logs.String())
			}
			if tt.code == 403 && !strings.Contains(rec.Body.String(), `"oidc:release:`) {
				t.Errorf("403 body does not name the rule: %s", rec.Body.String())
			}
			if strings.Contains(e.logs.String(), tt.token) {
				t.Error("the token was logged")
			}
		})
	}
	// A feature branch of acme/app falls through to the readers rule.
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+main(map[string]any{"ref": "refs/heads/feature"})); rec.Code != 200 ||
		!strings.HasPrefix(rec.Body.String(), "oidc:readers:") {
		t.Errorf("feature branch: %d %s", rec.Code, rec.Body.String())
	}
	if n := e.obs.failure("npm/" + ReasonInvalid); n == 0 {
		t.Errorf("401s were not observed as invalid: %v", e.obs.failures)
	}
	if n := e.obs.failure("npm/" + ReasonForbidden); n == 0 {
		t.Errorf("403s were not observed as forbidden: %v", e.obs.failures)
	}
}

// TestFederationRuleOrderAndCaps: rules are tried in order, each with its
// own audience and lifetime cap.
func TestFederationRuleOrderAndCaps(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	cfg := testConfig(t, false, fmt.Sprintf(`  federation:
    - {name: short, issuer: %[1]q, audience: a, max_token_lifetime: 10m, claims: {sub: x}, repositories: [npm], scopes: [read, write]}
    - {name: long, issuer: %[1]q, audience: a, max_token_lifetime: 1h, claims: {sub: x}, repositories: [npm]}
    - {name: other-aud, issuer: %[1]q, audience: b, claims: {sub: x}, repositories: [pypi]}
`, p.URL))
	a, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tests := []struct {
		aud      string
		lifetime time.Duration
		repo     string
		want     string
	}{
		{"a", 5 * time.Minute, "npm", "oidc:short:x"},
		{"a", 30 * time.Minute, "npm", "oidc:long:x"},
		{"b", 30 * time.Minute, "pypi", "oidc:other-aud:x"},
	}
	for _, tt := range tests {
		tok := p.MintWorkloadToken(tt.aud, map[string]any{"sub": "x", "exp": now.Add(tt.lifetime).Unix()})
		if rec := do(t, a.Middleware(tt.repo, principalEcho), "", "Bearer "+tok); rec.Code != 200 || rec.Body.String() != tt.want {
			t.Errorf("aud %s lifetime %s: %d %s, want %s", tt.aud, tt.lifetime, rec.Code, rec.Body.String(), tt.want)
		}
	}
}

// TestFederationCache: a verified token is not verified again until it
// expires, for at most FederationCacheTTL, so it works through an issuer
// outage for that long and no longer than it is valid.
func TestFederationCache(t *testing.T) {
	e := newFedEnv(t, false)
	tok := e.ghToken("acme/app", "refs/heads/main", nil)
	h := e.a.Middleware("npm", principalEcho)
	if rec := do(t, h, "", "Bearer "+tok); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	key := sha256.Sum256([]byte(tok))
	if e.a.fed.Load().cached(key, e.clock.Now()) == nil {
		t.Fatal("not cached")
	}
	e.logs.Reset()
	for range 5 {
		if rec := do(t, h, "", "Bearer "+tok); rec.Code != 200 {
			t.Fatal(rec.Code)
		}
	}
	if strings.Contains(e.logs.String(), "verified") || e.gh.JWKSCalls() != 1 {
		t.Errorf("verified again: %d JWKS calls, log %s", e.gh.JWKSCalls(), e.logs.String())
	}
	// The cache entry ends at FederationCacheTTL; the token (exp in 5m)
	// then fails verification as expired.
	e.clock.Advance(FederationCacheTTL + oidc.Skew)
	if e.a.fed.Load().cached(key, e.clock.Now()) != nil {
		t.Error("cached past its time")
	}
	if rec := do(t, h, "", "Bearer "+tok); rec.Code != 401 {
		t.Errorf("after expiry: %d", rec.Code)
	}
	// A token expiring before FederationCacheTTL is cached until exp.
	short := e.ghToken("acme/app", "refs/heads/main", map[string]any{
		"iat": e.clock.Now().Unix(), "nbf": nil, "exp": e.clock.Now().Add(time.Minute).Unix(),
	})
	if rec := do(t, h, "", "Bearer "+short); rec.Code != 200 {
		t.Fatalf("short token: %d %s", rec.Code, e.logs.String())
	}
	e.clock.Advance(time.Minute)
	if e.a.fed.Load().cached(sha256.Sum256([]byte(short)), e.clock.Now()) != nil {
		t.Error("cached past exp")
	}
}

func TestFederationCacheBounded(t *testing.T) {
	e := newFedEnv(t, false)
	now := e.clock.Now()
	first := [sha256.Size]byte{1}
	e.a.fed.Load().store(first, &entry{name: "first"}, now.Add(time.Hour))
	e.a.fed.Load().store(first, &entry{name: "first"}, now.Add(time.Hour)) // replaced, not duplicated
	for i := range FederationCacheSize {
		e.a.fed.Load().store(sha256.Sum256([]byte(fmt.Sprint(i))), &entry{}, now.Add(time.Hour))
	}
	if n := e.a.fed.Load().lru.Len(); n != FederationCacheSize || len(e.a.fed.Load().byKey) != FederationCacheSize {
		t.Errorf("%d entries, %d keys, want %d", n, len(e.a.fed.Load().byKey), FederationCacheSize)
	}
	if e.a.fed.Load().cached(first, now) != nil {
		t.Error("the least recently used entry was kept")
	}
}

// TestFederationFailuresAreLimited: refused workload tokens charge the
// client's failure budget like unknown tokens.
func TestFederationFailuresAreLimited(t *testing.T) {
	e := newFedEnv(t, false, func(o *Options) { o.FailureBurst, o.FailureRefill = 2, time.Minute })
	h := e.a.Middleware("npm", principalEcho)
	expired := e.ghToken("acme/app", "refs/heads/main", map[string]any{"exp": time.Now().Add(-time.Hour).Unix(), "iat": time.Now().Add(-2 * time.Hour).Unix()})
	const client = "198.51.100.7:4000"
	for range 2 {
		if rec := do(t, h, client, "Bearer "+expired); rec.Code != 401 {
			t.Fatal(rec.Code)
		}
	}
	if rec := do(t, h, client, "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil)); rec.Code != http.StatusTooManyRequests {
		t.Errorf("after two refusals: %d", rec.Code)
	}
}

// TestFederationIssuerDown: without keys, a token is refused 401 and the
// outage logged; once the issuer is back (and MinRefresh has passed) it
// works.
func TestFederationIssuerDown(t *testing.T) {
	e := newFedEnv(t, false)
	e.gh.SetJWKSStatus(http.StatusBadGateway)
	tok := e.ghToken("acme/app", "refs/heads/main", nil)
	h := e.a.Middleware("npm", principalEcho)
	if rec := do(t, h, "", "Bearer "+tok); rec.Code != 401 {
		t.Fatalf("issuer down: %d", rec.Code)
	}
	if !strings.Contains(e.logs.String(), "key set refresh failed") {
		t.Errorf("log: %s", e.logs.String())
	}
	e.gh.SetJWKSStatus(0)
	if rec := do(t, h, "", "Bearer "+tok); rec.Code != 401 {
		t.Fatalf("within MinRefresh: %d", rec.Code)
	}
	e.clock.Advance(oidc.MinRefresh)
	if rec := do(t, h, "", "Bearer "+tok); rec.Code != 200 {
		t.Fatalf("issuer back: %d %s", rec.Code, e.logs.String())
	}
}

// TestFederationKeyRotation: a token signed with a newly rotated key
// works after one refetch.
func TestFederationKeyRotation(t *testing.T) {
	e := newFedEnv(t, false)
	h := e.a.Middleware("npm", principalEcho)
	if rec := do(t, h, "", "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil)); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	e.gh.RotateKey(testutil.AlgEdDSA)
	e.clock.Advance(oidc.MinRefresh)
	if rec := do(t, h, "", "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil)); rec.Code != 200 || e.gh.JWKSCalls() != 2 {
		t.Fatalf("rotated: %d, %d JWKS calls", rec.Code, e.gh.JWKSCalls())
	}
}

func TestFederationIdentify(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	cfg := testConfig(t, false, fmt.Sprintf(`  federation:
    - {name: tf, issuer: %q, audience: stowhouse, claims: {sub: terraform}, repositories: ["*"], scopes: [admin]}
`, p.URL))
	a, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/repositories", nil)
	req.Header.Set("Authorization", "Bearer "+p.MintWorkloadToken("stowhouse", map[string]any{"sub": "terraform"}))
	id, err := a.Identify(req)
	if err != nil || id.Name != "oidc:tf:terraform" || !id.Admin || !id.AllRepositories || id.Robot {
		t.Errorf("Identify = %+v %v", id, err)
	}
	req.Header.Set("Authorization", "Bearer "+p.MintWorkloadToken("other", map[string]any{"sub": "terraform"}))
	if _, err := a.Identify(req); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("wrong audience: %v", err)
	}
}

// TestFederationAnonymousRead: with anonymous read on, an unmatched
// workload still reads (it could anonymously) but an invalid one is 401.
func TestFederationAnonymousRead(t *testing.T) {
	e := newFedEnv(t, true)
	h := e.a.Middleware("npm", principalEcho)
	if rec := do(t, h, "", "Bearer "+e.ghToken("evil/app", "refs/heads/main", nil)); rec.Code != 200 ||
		rec.Body.String() != "oidc:release:repo:evil/app:ref:refs/heads/main" {
		t.Errorf("unmatched: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, "", "Bearer "+e.gh.MintWorkloadToken("wrong", nil)); rec.Code != 401 {
		t.Errorf("wrong audience: %d", rec.Code)
	}
}

// TestJWTShapedStaticToken: a configuration token is looked up first,
// even when it is shaped like a JWT; without federation a JWT is just an
// unknown token.
func TestJWTShapedStaticToken(t *testing.T) {
	const tok = "eyJzdGF0aWMiOnRydWV9.eyJ4IjoxfQ.c2ln"
	cfg := testConfig(t, false, fmt.Sprintf("    - {name: jwt-shaped, sha256: %s, repositories: [npm]}\n", Hash(tok)))
	a, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Middleware("npm", principalEcho)
	if rec := do(t, h, "", "Bearer "+tok); rec.Code != 200 || rec.Body.String() != "jwt-shaped" {
		t.Errorf("static: %d %s", rec.Code, rec.Body.String())
	}
	p := testutil.NewOIDCProvider(t, "unused", false)
	if rec := do(t, h, "", "Bearer "+p.MintWorkloadToken("stowhouse", map[string]any{"sub": "x"})); rec.Code != 401 {
		t.Errorf("JWT without federation: %d", rec.Code)
	}
}

// TestFederationLongToken: a workload token longer than MaxTokenLength
// passes Extract in every shape, up to oidc.MaxJWTLength.
func TestFederationLongToken(t *testing.T) {
	e := newFedEnv(t, false)
	tok := e.ghToken("acme/app", "refs/heads/main", map[string]any{"pad": strings.Repeat("p", 3000)})
	if len(tok) <= MaxTokenLength {
		t.Fatalf("token is only %d bytes", len(tok))
	}
	for _, authz := range []string{"Bearer " + tok, basic("oidc:" + tok), tok} {
		if rec := do(t, e.a.Middleware("npm", principalEcho), "", authz); rec.Code != 200 {
			t.Errorf("%.20s...: %d", authz, rec.Code)
		}
	}
	huge := e.ghToken("acme/app", "refs/heads/main", map[string]any{"pad": strings.Repeat("p", oidc.MaxJWTLength)})
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+huge); rec.Code != 401 {
		t.Errorf("token over MaxJWTLength: %d", rec.Code)
	}
}

func TestFederationNewErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(bad, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(dir, "missing.json"), bad} {
		cfg := testConfig(t, false, fmt.Sprintf(`  federation:
    - {name: k8s, issuer: "https://k8s.example.com", audience: stowhouse, jwks_file: %q, claims: {sub: x}, repositories: [npm]}
`, f))
		if _, err := New(Options{Config: cfg}); err == nil || !strings.Contains(err.Error(), `federation rule "k8s"`) {
			t.Errorf("jwks_file %s: %v", f, err)
		}
	}
	// A config built in code that Validate would refuse: an http issuer.
	cfg := testConfig(t, false, "")
	cfg.Auth.Federation = []config.FederationRule{{Name: "x", Issuer: "http://issuer.example.com", Audience: "a"}}
	if _, err := New(Options{Config: cfg}); err == nil {
		t.Error("http issuer accepted")
	}
}

func TestFederationJWKSFile(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	p.RotateKey(testutil.AlgES256)
	file := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(file, p.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t, false, fmt.Sprintf(`  federation:
    - {name: k8s, issuer: %q, audience: stowhouse, jwks_file: %q, claims: {sub: %q}, repositories: [pypi]}
`, p.URL, file, k8sSub))
	a, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	tok := p.MintWorkloadToken("stowhouse", testutil.KubernetesClaims("ci", "builder"))
	if rec := do(t, a.Middleware("pypi", principalEcho), "", "Bearer "+tok); rec.Code != 200 || p.JWKSCalls() != 0 {
		t.Errorf("%d, %d JWKS calls", rec.Code, p.JWKSCalls())
	}
}

func TestFederationConcurrent(t *testing.T) {
	e := newFedEnv(t, false)
	h := e.a.Middleware("npm", principalEcho)
	toks := []string{
		e.ghToken("acme/app", "refs/heads/main", nil),
		e.ghToken("acme/app", "refs/heads/feature", nil),
		e.ghToken("evil/app", "refs/heads/main", nil),
	}
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() {
			rec := do(t, h, "", "Bearer "+toks[i%3])
			if want := []int{200, 200, 403}[i%3]; rec.Code != want {
				t.Errorf("token %d: %d, want %d", i%3, rec.Code, want)
			}
		})
	}
	wg.Wait()
}

func seg(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Reset clears the log.
func (l *syncLog) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
}
