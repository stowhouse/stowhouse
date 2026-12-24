package oidc

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

const secret = "s3cret value/with+symbols"

func newClient(t *testing.T, p *testutil.OIDCProvider, now func() time.Time) *Client {
	t.Helper()
	c, err := New(Options{Issuer: p.URL, ClientID: p.ClientID, ClientSecret: secret,
		RedirectURI: "https://stowhouse.example.com/ui/auth/callback", HTTPClient: p.Client(), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signIn runs the authorization request against the fake (which approves
// at once) and redeems the code, as the callback would.
func signIn(t *testing.T, c *Client) (*Claims, error) {
	t.Helper()
	verifier, err := RandomString()
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := RandomString()
	u, err := c.AuthURL(t.Context(), "the-state", nonce, verifier)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("authorize = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if loc.Query().Get("state") != "the-state" {
		t.Fatalf("state not returned: %s", loc)
	}
	return c.Exchange(t.Context(), loc.Query().Get("code"), verifier, nonce)
}

// TestPKCE checks the S256 challenge against RFC 7636 appendix B and the
// shape of generated verifiers.
func TestPKCE(t *testing.T) {
	if got := Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("Challenge = %q", got)
	}
	a, err := RandomString()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := RandomString()
	if len(a) != 43 || a == b || strings.ContainsAny(a, "+/=") {
		t.Errorf("RandomString = %q, %q", a, b)
	}
}

func TestSecureURL(t *testing.T) {
	for s, want := range map[string]bool{
		"https://login.example.com/":     true,
		"http://127.0.0.1:8080":          true,
		"http://localhost/x":             true,
		"http://login.example.com":       false,
		"https://user@login.example.com": false,
		"https://login.example.com/#f":   false,
		"/relative":                      false,
		"ftp://login.example.com":        false,
	} {
		if SecureURL(s) != want {
			t.Errorf("SecureURL(%q) = %t", s, !want)
		}
	}
	if _, err := New(Options{Issuer: "http://login.example.com", ClientID: "c", ClientSecret: "s", RedirectURI: "r"}); err == nil {
		t.Error("New accepted an http issuer")
	}
	if _, err := New(Options{Issuer: "https://x", ClientID: "c", ClientSecret: "", RedirectURI: "r"}); err == nil {
		t.Error("New accepted no secret")
	}
	if _, err := New(Options{Issuer: "https://x", ClientID: "c", ClientSecret: "s", RedirectURI: "r", Scopes: []string{"email"}}); err == nil {
		t.Error("New accepted scopes without openid")
	}
}

func TestAuthURL(t *testing.T) {
	p := testutil.NewOIDCProvider(t, secret, true)
	c := newClient(t, p, nil)
	u, err := c.AuthURL(t.Context(), "st", "no", "verifier-verifier")
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(u)
	q := pu.Query()
	want := map[string]string{
		"response_type": "code", "client_id": "stowhouse", "redirect_uri": "https://stowhouse.example.com/ui/auth/callback",
		"scope": "openid profile email", "state": "st", "nonce": "no", "code_challenge": Challenge("verifier-verifier"),
		"code_challenge_method": "S256", "tenant": "fake",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if q.Has("code_verifier") || strings.Contains(u, "verifier-verifier") {
		t.Error("the verifier leaked into the authorization URL")
	}
}

func TestSignIn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tls      bool
		methods  []string
		wantAuth string
	}{
		{"default basic over TLS", true, nil, AuthBasic},
		{"basic listed with post", true, []string{AuthPost, AuthBasic}, AuthBasic},
		{"post only", false, []string{AuthPost}, AuthPost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testutil.NewOIDCProvider(t, secret, tc.tls)
			p.SetAuthMethods(tc.methods)
			p.SetPerson("sub-1", map[string]any{"name": "Alice", "email": "alice@example.com", "groups": []string{"a", "b"}})
			c := newClient(t, p, nil)
			cl, err := signIn(t, c)
			if err != nil {
				t.Fatal(err)
			}
			if cl.Subject != "sub-1" || cl.Name != "Alice" || cl.Email != "alice@example.com" {
				t.Errorf("claims = %+v", cl)
			}
			if v, over := cl.Values("groups"); !slices.Equal(v, []string{"a", "b"}) || over {
				t.Errorf("groups = %v, %t", v, over)
			}
			if got := p.AuthMethodsUsed(); !slices.Equal(got, []string{tc.wantAuth}) {
				t.Errorf("auth methods used = %v, want %s", got, tc.wantAuth)
			}
		})
	}
}

// TestIDTokenChecksAgainstProvider runs each failing check end to end: the
// fake issues a bad token, Exchange refuses it with ErrIDToken.
func TestIDTokenChecksAgainstProvider(t *testing.T) {
	p := testutil.NewOIDCProvider(t, secret, false)
	c := newClient(t, p, nil)
	for name, m := range map[string]func(h, c map[string]any){
		"alg none":                      testutil.OIDCAlgNone,
		"no alg":                        testutil.OIDCNoAlg,
		"wrong issuer":                  testutil.OIDCWrongIssuer,
		"wrong audience":                testutil.OIDCWrongAudience,
		"several audiences without azp": testutil.OIDCSeveralAudiencesNoAZP,
		"wrong azp":                     testutil.OIDCWrongAZP,
		"wrong nonce":                   testutil.OIDCWrongNonce,
		"expired":                       testutil.OIDCExpired,
		"issued in the future":          testutil.OIDCIssuedInFuture,
		"no subject":                    testutil.OIDCNoSubject,
	} {
		p.SetMutate(m)
		if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
			t.Errorf("%s: err = %v, want ErrIDToken", name, err)
		}
	}
	p.SetMutate(nil)
	if _, err := signIn(t, c); err != nil {
		t.Errorf("good token after the bad ones: %v", err)
	}
}

// fileKeys makes the keys the only ones c trusts, as a static key set, so
// that a test needs no provider.
func fileKeys(t *testing.T, c *Client, keys ...*testKey) {
	t.Helper()
	docs := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		docs = append(docs, k.jwk())
	}
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, jwksDoc(t, docs...), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := NewKeySet(KeySetOptions{Issuer: c.issuer, JWKSFile: path, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	c.keys = ks
}

// TestValidateIDToken checks each rule at its boundary with a fixed clock.
func TestValidateIDToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c, err := New(Options{Issuer: "https://login.example.com/", ClientID: "stowhouse", ClientSecret: "x",
		RedirectURI: "https://s/ui/auth/callback", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	key := newTestKey(t, RS256, "k1")
	fileKeys(t, c, key)
	token := func(t *testing.T, header, claims map[string]any) string { return key.token(t, header, claims) }
	base := func() map[string]any {
		return map[string]any{"iss": "https://login.example.com/", "aud": "stowhouse", "sub": "s",
			"nonce": "n", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	}
	var rs map[string]any // the key's own header
	for _, tc := range []struct {
		name   string
		header map[string]any
		mod    func(map[string]any)
		ok     bool
	}{
		{"good", rs, func(map[string]any) {}, true},
		{"fractional times", rs, func(c map[string]any) { c["exp"] = float64(now.Unix()) + 0.5 }, true},
		{"exp just inside the skew", rs, func(c map[string]any) { c["exp"] = now.Add(-59 * time.Second).Unix() }, true},
		{"exp just outside the skew", rs, func(c map[string]any) { c["exp"] = now.Add(-61 * time.Second).Unix() }, false},
		{"exp missing", rs, func(c map[string]any) { delete(c, "exp") }, false},
		{"exp a string", rs, func(c map[string]any) { c["exp"] = "tomorrow" }, false},
		{"iat just inside the skew", rs, func(c map[string]any) { c["iat"] = now.Add(59 * time.Second).Unix() }, true},
		{"iat just outside the skew", rs, func(c map[string]any) { c["iat"] = now.Add(61 * time.Second).Unix() }, false},
		{"iat missing", rs, func(c map[string]any) { delete(c, "iat") }, false},
		{"issuer without the trailing slash", rs, func(c map[string]any) { c["iss"] = "https://login.example.com" }, false},
		{"aud array with azp", rs, func(c map[string]any) { c["aud"] = []string{"other", "stowhouse"}; c["azp"] = "stowhouse" }, true},
		{"aud array of one, no azp", rs, func(c map[string]any) { c["aud"] = []string{"stowhouse"} }, true},
		{"aud array with azp of another", rs, func(c map[string]any) { c["aud"] = []string{"other", "stowhouse"}; c["azp"] = "other" }, false},
		{"aud with a non-string", rs, func(c map[string]any) { c["aud"] = []any{"stowhouse", 1} }, false},
		{"aud missing", rs, func(c map[string]any) { delete(c, "aud") }, false},
		{"nonce missing", rs, func(c map[string]any) { delete(c, "nonce") }, false},
		{"nonce differs", rs, func(c map[string]any) { c["nonce"] = "m" }, false},
		{"alg none", map[string]any{"alg": "none"}, func(map[string]any) {}, false},
		{"alg NONE", map[string]any{"alg": "NONE"}, func(map[string]any) {}, false},
		{"alg missing", map[string]any{"alg": nil}, func(map[string]any) {}, false},
		{"sub missing", rs, func(c map[string]any) { delete(c, "sub") }, false},
		{"sub not a string", rs, func(c map[string]any) { c["sub"] = 7 }, false},
		{"many groups, longer than a workload token may be", rs, func(c map[string]any) {
			c["groups"] = slices.Repeat([]string{"a-group-with-a-long-name"}, 1000)
		}, true},
	} {
		claims := base()
		tc.mod(claims)
		_, err := c.ValidateIDToken(t.Context(), token(t, tc.header, claims), "n")
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrIDToken)) {
			t.Errorf("%s: err = %v, want ok %t", tc.name, err, tc.ok)
		}
	}
	for name, raw := range map[string]string{
		"two parts":     "a.b",
		"JWE":           "a.b.c.d.e",
		"bad base64":    "!!!.e30.c2ln",
		"not an object": base64.RawURLEncoding.EncodeToString([]byte(`[1]`)) + ".e30.c2ln",
	} {
		if _, err := c.ValidateIDToken(t.Context(), raw, "n"); !errors.Is(err, ErrIDToken) {
			t.Errorf("%s: err = %v, want ErrIDToken", name, err)
		}
	}
	// An empty expected nonce never matches, even an empty claim.
	claims := base()
	claims["nonce"] = ""
	if _, err := c.ValidateIDToken(t.Context(), token(t, rs, claims), ""); !errors.Is(err, ErrIDToken) {
		t.Errorf("empty nonce accepted: %v", err)
	}
}

// TestIDTokenSignature checks that an ID token is accepted only with a
// signature of a key the issuer publishes, of the type its alg names: every
// other token fails closed with ErrIDToken, whatever its claims.
func TestIDTokenSignature(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	const issuer = "https://login.example.com/"
	c, err := New(Options{Issuer: issuer, ClientID: "stowhouse", ClientSecret: "x",
		RedirectURI: "https://s/ui/auth/callback", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	rs, ec, ed := newTestKey(t, RS256, "rsa"), newTestKey(t, ES256, "ec"), newTestKey(t, EdDSA, "ed")
	// Two published keys allow RS256, so a token must name one.
	fileKeys(t, c, rs, ec, ed, &testKey{alg: RS256, kid: "rsa2", signer: rs.signer})
	claims := map[string]any{"iss": issuer, "aud": "stowhouse", "sub": "s", "nonce": "n",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	for _, k := range []*testKey{rs, ec, ed, {alg: RS384, kid: "rsa", signer: rs.signer}, {alg: RS512, kid: "rsa", signer: rs.signer}} {
		// An RSA key published with alg RS256 verifies RS256 only.
		want := k.alg != RS384 && k.alg != RS512
		if _, err := c.ValidateIDToken(t.Context(), k.token(t, nil, claims), "n"); want != (err == nil) {
			t.Errorf("%s token of a published key: err = %v, want ok %t", k.alg, err, want)
		}
	}

	good := rs.token(t, nil, claims)
	parts := strings.Split(good, ".")
	stranger := &testKey{alg: ES256, kid: "ec", signer: newTestKey(t, ES256, "").signer} // claims a published kid
	hs := func(alg string) string {
		// The classic confusion: the public key's bytes as an HMAC secret.
		input := seg(t, map[string]any{"alg": alg, "kid": "rsa"}) + "." + parts[1]
		mac := hmac.New(sha256.New, rs.signer.Public().(*rsa.PublicKey).N.Bytes())
		mac.Write([]byte(input))
		return input + "." + b64(mac.Sum(nil))
	}
	otherClaims := maps.Clone(claims)
	otherClaims["sub"] = "someone-else"
	for name, raw := range map[string]string{
		"unknown kid":                     rs.token(t, map[string]any{"kid": "gone"}, claims),
		"no kid, two keys for the alg":    (&testKey{alg: RS256, signer: rs.signer}).token(t, map[string]any{"kid": nil}, claims),
		"alg none, signature kept":        seg(t, map[string]any{"alg": "none", "kid": "rsa"}) + "." + parts[1] + "." + parts[2],
		"alg none, no signature":          seg(t, map[string]any{"alg": "none"}) + "." + parts[1] + ".",
		"alg NONE":                        rs.token(t, map[string]any{"alg": "NONE"}, claims),
		"HS256 with the public key":       hs("HS256"),
		"HS512 with the public key":       hs("HS512"),
		"PS256, not in the allowlist":     rs.token(t, map[string]any{"alg": "PS256"}, claims),
		"ES256 naming the RSA key":        ec.token(t, map[string]any{"kid": "rsa"}, claims),
		"RS256 naming the EC key":         rs.token(t, map[string]any{"kid": "ec"}, claims),
		"EdDSA naming the EC key":         ed.token(t, map[string]any{"kid": "ec"}, claims),
		"alg ES256 over an RSA signature": rs.token(t, map[string]any{"alg": "ES256"}, claims),
		"another key under a known kid":   stranger.token(t, nil, claims),
		"payload swapped under signature": parts[0] + "." + seg(t, otherClaims) + "." + parts[2],
		"signature of another token":      parts[0] + "." + parts[1] + "." + strings.Split(rs.token(t, nil, otherClaims), ".")[2],
		"empty signature":                 parts[0] + "." + parts[1] + ".",
		"truncated signature":             parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-4],
		"placeholder signature":           parts[0] + "." + parts[1] + ".c2ln",
		"crit header":                     rs.token(t, map[string]any{"crit": []string{"x"}}, claims),
		"key in the header (jwk)":         stranger.token(t, map[string]any{"kid": nil, "jwk": stranger.jwk()}, claims),
		"padded segments":                 parts[0] + "=." + parts[1] + "." + parts[2],
		"newline in the token":            parts[0] + ".\n" + parts[1] + "." + parts[2],
		"longer than the bound":           parts[0] + "." + strings.Repeat("A", maxIDToken) + "." + parts[2],
		"data after the payload's object": rs.token(t, nil, claims)[:len(parts[0])+1] + b64([]byte(`{} {}`)) + "." + parts[2],
	} {
		if _, err := c.ValidateIDToken(t.Context(), raw, "n"); !errors.Is(err, ErrIDToken) {
			t.Errorf("%s: err = %v, want ErrIDToken", name, err)
		}
	}
	if _, err := c.ValidateIDToken(t.Context(), good, "n"); err != nil {
		t.Errorf("good token after the bad ones: %v", err)
	}

	// With no key at all, nothing verifies.
	c2, err := New(Options{Issuer: "http://127.0.0.1:1", ClientID: "stowhouse", ClientSecret: "x",
		RedirectURI: "https://s/ui/auth/callback", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	claims["iss"] = "http://127.0.0.1:1"
	if _, err := c2.ValidateIDToken(t.Context(), rs.token(t, nil, claims), "n"); !errors.Is(err, ErrIDToken) {
		t.Errorf("unreachable issuer: err = %v, want ErrIDToken", err)
	}
}

// TestIDTokenSignatureAgainstProvider runs sign-in end to end against the
// fake's key set: a forged signature and an unavailable key set refuse the
// sign-in, and a rotated key is picked up.
func TestIDTokenSignatureAgainstProvider(t *testing.T) {
	p := testutil.NewOIDCProvider(t, secret, true)
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	// The key set cannot be fetched: fail closed, and recover without a
	// restart once it can (after MinRefresh).
	p.SetJWKSStatus(http.StatusServiceUnavailable)
	c := newClient(t, p, clock)
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Fatalf("sign-in with the key set unavailable: err = %v, want ErrIDToken", err)
	}
	p.SetJWKSStatus(0)
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("sign-in within MinRefresh of the failed fetch: err = %v, want ErrIDToken", err)
	}
	advance(MinRefresh)
	if _, err := signIn(t, c); err != nil {
		t.Fatalf("sign-in once the key set is back: %v", err)
	}
	calls := p.JWKSCalls()
	if _, err := signIn(t, c); err != nil || p.JWKSCalls() != calls {
		t.Errorf("second sign-in: err = %v, JWKS calls %d -> %d, want the cached keys", err, calls, p.JWKSCalls())
	}

	// A token the token endpoint returns with someone else's signature.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p.SetIDTokenSigner(func(input string) []byte {
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, other, crypto.SHA256, sum[:])
		if err != nil {
			panic(err)
		}
		return sig
	})
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("forged signature: err = %v, want ErrIDToken", err)
	}
	p.SetIDTokenSigner(func(string) []byte { return []byte("fake-signature") })
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("placeholder signature: err = %v, want ErrIDToken", err)
	}
	p.SetIDTokenSigner(nil)

	// Rotation: the new kid is unknown, so the set is fetched again, at
	// most once per MinRefresh; a retired key stops verifying at the next
	// fetch.
	for _, alg := range []string{testutil.AlgES256, testutil.AlgEdDSA} {
		advance(MinRefresh)
		p.RotateKey(alg)
		if cl, err := signIn(t, c); err != nil || cl.Subject != "alice" {
			t.Errorf("sign-in after rotating to %s: %v", alg, err)
		}
	}
	p.RotateKey(testutil.AlgRS256)
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("new key within MinRefresh of a fetch: err = %v, want ErrIDToken", err)
	}

	// The header names an algorithm the key is not for.
	advance(MinRefresh)
	p.SetMutate(func(h, _ map[string]any) { h["alg"] = "ES256" })
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("alg/key mismatch: err = %v, want ErrIDToken", err)
	}
	p.SetMutate(func(h, _ map[string]any) { h["kid"] = "no-such-key" })
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("unknown kid: err = %v, want ErrIDToken", err)
	}
	p.SetMutate(nil)
	if _, err := signIn(t, c); err != nil {
		t.Errorf("good sign-in after the refused ones: %v", err)
	}
}

// TestIDTokenKeyReplacedUnderItsKid checks that a key the issuer replaces
// without changing its kid is picked up by a refetch when a signature
// fails, and that tokens which never verify cannot make the node fetch
// more than once per MinRefresh.
func TestIDTokenKeyReplacedUnderItsKid(t *testing.T) {
	p := testutil.NewOIDCProvider(t, secret, true)
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}
	c := newClient(t, p, clock)
	if _, err := signIn(t, c); err != nil {
		t.Fatal(err)
	}
	calls := p.JWKSCalls()

	p.ReplaceKey()
	// Within MinRefresh of the last fetch the old key is all there is.
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) || p.JWKSCalls() != calls {
		t.Errorf("replaced key within MinRefresh: err = %v, JWKS calls %d -> %d; want ErrIDToken and no fetch", err, calls, p.JWKSCalls())
	}
	advance(MinRefresh)
	if _, err := signIn(t, c); err != nil || p.JWKSCalls() != calls+1 {
		t.Errorf("replaced key after MinRefresh: err = %v, JWKS calls %d -> %d; want one refetch", err, calls, p.JWKSCalls())
	}
	if _, err := signIn(t, c); err != nil || p.JWKSCalls() != calls+1 {
		t.Errorf("sign-in with the refetched key: err = %v, JWKS calls %d -> %d", err, calls, p.JWKSCalls())
	}

	// Forged tokens: one refetch per MinRefresh, however many arrive, and
	// none is accepted.
	p.SetIDTokenSigner(func(string) []byte { return []byte("not a signature") })
	advance(MinRefresh)
	for range 5 {
		if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
			t.Errorf("forged token: err = %v, want ErrIDToken", err)
		}
	}
	if got := p.JWKSCalls(); got != calls+2 {
		t.Errorf("JWKS calls after 5 forged tokens = %d, want %d", got, calls+2)
	}
	// A refetch that fails keeps the keys, and the token is still refused.
	advance(MinRefresh)
	p.SetJWKSStatus(http.StatusServiceUnavailable)
	if _, err := signIn(t, c); !errors.Is(err, ErrIDToken) {
		t.Errorf("forged token with the key set unavailable: err = %v, want ErrIDToken", err)
	}
	p.SetIDTokenSigner(nil)
	if _, err := signIn(t, c); err != nil {
		t.Errorf("good token with cached keys while the key set is unavailable: %v", err)
	}
}

// TestIDTokenKeyFetchHonoursContext checks that a sign-in stops waiting
// for a hanging key set when its context ends, and is refused.
func TestIDTokenKeyFetchHonoursContext(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	c, err := New(Options{Issuer: srv.URL, ClientID: "stowhouse", ClientSecret: "x", RedirectURI: "https://s/ui/auth/callback"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw := newTestKey(t, ES256, "k").token(t, nil, map[string]any{"iss": srv.URL, "aud": "stowhouse", "sub": "s",
		"nonce": "n", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = c.ValidateIDToken(ctx, raw, "n")
	if !errors.Is(err, ErrProvider) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want ErrProvider wrapping the deadline", err)
	}
	if d := time.Since(start); d > requestTimeout/2 {
		t.Errorf("waited %s for a hanging key set after the context ended", d)
	}
}

// TestIDTokenKeyRefreshedByAnotherRequest checks the interleaving in which
// another request refetches a key replaced under its kid after this one
// read the old key and before it asks for a refetch: no fetch is allowed
// then, and the token must still be tried with the keys now at hand.
func TestIDTokenKeyRefreshedByAnotherRequest(t *testing.T) {
	p := testutil.NewOIDCProvider(t, secret, true)
	var (
		mu    sync.Mutex
		now   = time.Now()
		armed bool
		c     *Client
	)
	// The clock is read by KeySet.Keys between loading the keys and
	// returning them: when armed, the other request's refetch runs there.
	clock := func() time.Time {
		mu.Lock()
		fire := armed
		armed = false
		n := now
		mu.Unlock()
		if fire && !c.keys.Refresh(t.Context()) {
			t.Error("the other request's Refresh fetched nothing")
		}
		return n
	}
	c = newClient(t, p, clock)
	if _, err := signIn(t, c); err != nil {
		t.Fatal(err)
	}
	p.ReplaceKey()
	mu.Lock()
	now = now.Add(MinRefresh)
	n := now
	armed = true
	mu.Unlock()
	calls := p.JWKSCalls()
	raw := p.SignToken(nil, map[string]any{"iss": p.URL, "aud": p.ClientID, "sub": "alice", "nonce": "n",
		"iat": n.Unix(), "exp": n.Add(time.Hour).Unix()})
	if _, err := c.ValidateIDToken(t.Context(), raw, "n"); err != nil {
		t.Errorf("token of the replaced key, refetched by another request: %v", err)
	}
	if got := p.JWKSCalls(); got != calls+1 {
		t.Errorf("JWKS calls = %d, want %d: one refetch", got, calls+1)
	}
}

// TestIDTokenNewKeyDuringFetch checks that a token naming a new kid, which
// arrives while another request is already fetching the key set, waits
// for that fetch instead of being refused for a key the old set lacks.
func TestIDTokenNewKeyDuringFetch(t *testing.T) {
	old, fresh := newTestKey(t, ES256, "old"), newTestKey(t, ES256, "new")
	var (
		mu      sync.Mutex
		keys    = []map[string]any{old.jwk()}
		gate    chan struct{}
		entered = make(chan struct{}, 8)
		issuer  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			_, _ = w.Write(fmt.Appendf(nil, `{"issuer":%q,"jwks_uri":%q}`, issuer, issuer+"/jwks"))
			return
		}
		mu.Lock()
		doc, g := jwksDoc(t, keys...), gate
		mu.Unlock()
		if g != nil {
			entered <- struct{}{}
			<-g
		}
		_, _ = w.Write(doc)
	}))
	t.Cleanup(srv.Close)
	issuer = srv.URL
	now := time.Now()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	c, err := New(Options{Issuer: issuer, ClientID: "stowhouse", ClientSecret: "x", RedirectURI: "https://s/ui/auth/callback", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": issuer, "aud": "stowhouse", "sub": "s", "nonce": "n",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	if _, err := c.ValidateIDToken(t.Context(), old.token(t, nil, claims), "n"); err != nil {
		t.Fatal(err)
	}

	// The issuer adds a key; the fetch that finds it hangs at the gate.
	g := make(chan struct{})
	mu.Lock()
	keys = append(keys, fresh.jwk())
	gate = g
	now = now.Add(MinRefresh)
	mu.Unlock()
	raw := fresh.token(t, nil, claims)
	errs := make(chan error, 2)
	go func() { _, err := c.ValidateIDToken(t.Context(), raw, "n"); errs <- err }()
	<-entered // the first request's fetch is in flight
	go func() { _, err := c.ValidateIDToken(t.Context(), raw, "n"); errs <- err }()
	select {
	case err := <-errs:
		t.Errorf("a request answered before the fetch in flight finished: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	// A token of a key at hand waits for nothing meanwhile.
	if _, err := c.ValidateIDToken(t.Context(), old.token(t, nil, claims), "n"); err != nil {
		t.Errorf("token of a cached key during the fetch: %v", err)
	}
	close(g)
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("token of the new key: %v", err)
		}
	}
	if got := c.keys.Fetches(); got != 2 {
		t.Errorf("fetches = %d, want 2", got)
	}
}

func TestDiscovery(t *testing.T) {
	var mu sync.Mutex
	fetches := 0
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	p := testutil.NewOIDCProvider(t, secret, false)
	p.SetDiscovery(func(map[string]any) { mu.Lock(); fetches++; mu.Unlock() })
	c := newClient(t, p, clock)
	for range 3 {
		if _, err := c.Discover(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return fetches }
	if count() != 1 {
		t.Fatalf("%d discovery fetches for 3 uses, want 1 (cached)", count())
	}
	mu.Lock()
	now = now.Add(DiscoveryTTL + time.Second)
	mu.Unlock()
	if _, err := c.Discover(t.Context()); err != nil || count() != 2 {
		t.Fatalf("after the TTL: %v, %d fetches, want 2", err, count())
	}

	// A failed refresh keeps the previous document.
	p.SetDiscovery(func(d map[string]any) { mu.Lock(); fetches++; mu.Unlock(); d["issuer"] = "https://evil.example.com" })
	mu.Lock()
	now = now.Add(DiscoveryTTL + time.Second)
	mu.Unlock()
	if d, err := c.Discover(t.Context()); err != nil || d.Issuer != p.URL {
		t.Fatalf("failed refresh: %+v, %v; want the previous document", d, err)
	}
	if _, err := c.Discover(t.Context()); err != nil || count() != 3 {
		t.Fatalf("retry within a minute of a failed refresh: %d fetches, want 3", count())
	}
}

func TestDiscoveryRejects(t *testing.T) {
	for name, f := range map[string]func(map[string]any){
		"issuer mismatch":         func(d map[string]any) { d["issuer"] = d["issuer"].(string) + "/" },
		"http token endpoint":     func(d map[string]any) { d["token_endpoint"] = "http://login.example.com/token" },
		"http authorization":      func(d map[string]any) { d["authorization_endpoint"] = "http://login.example.com/a" },
		"no token endpoint":       func(d map[string]any) { delete(d, "token_endpoint") },
		"unsupported client auth": func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"} },
		"not JSON":                nil,
	} {
		t.Run(name, func(t *testing.T) {
			p := testutil.NewOIDCProvider(t, secret, false)
			if f != nil {
				p.SetDiscovery(f)
			} else {
				p.SetDiscovery(func(d map[string]any) { d["issuer"] = 7 })
			}
			c := newClient(t, p, nil)
			if _, err := c.Discover(t.Context()); !errors.Is(err, ErrProvider) {
				t.Errorf("err = %v, want ErrProvider", err)
			}
		})
	}
}

func TestExchangeFailures(t *testing.T) {
	p := testutil.NewOIDCProvider(t, secret, false)
	c := newClient(t, p, nil)
	// A wrong client secret: the provider refuses, and the error names
	// neither the secret nor the code.
	bad, err := New(Options{Issuer: p.URL, ClientID: p.ClientID, ClientSecret: "wrong-secret",
		RedirectURI: "https://stowhouse.example.com/ui/auth/callback"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = signIn(t, bad)
	if !errors.Is(err, ErrProvider) || strings.Contains(err.Error(), "wrong-secret") || !strings.Contains(err.Error(), "invalid_client") {
		t.Errorf("wrong secret: %v", err)
	}
	// A wrong verifier fails PKCE at the provider.
	nonce, _ := RandomString()
	u, err := c.AuthURL(t.Context(), "s", nonce, "the-real-verifier")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if _, err := c.Exchange(t.Context(), code, "another-verifier", nonce); !errors.Is(err, ErrProvider) {
		t.Errorf("wrong verifier: %v, want ErrProvider", err)
	}
	// The code was spent by the failed attempt.
	if _, err := c.Exchange(t.Context(), code, "the-real-verifier", nonce); !errors.Is(err, ErrProvider) {
		t.Errorf("reused code: %v, want ErrProvider", err)
	}
}

func TestValuesAndRoles(t *testing.T) {
	cl := &Claims{raw: map[string]any{"groups": "admins", "roles": []any{"Viewer", 3, "Admin"}}}
	if v, _ := cl.Values("groups"); !slices.Equal(v, []string{"admins"}) {
		t.Errorf("string claim = %v", v)
	}
	if v, _ := cl.Values("roles"); !slices.Equal(v, []string{"Viewer", "Admin"}) {
		t.Errorf("array claim = %v", v)
	}
	if v, over := cl.Values("missing"); v != nil || over {
		t.Errorf("missing claim = %v, %t", v, over)
	}
	entra := &Claims{raw: map[string]any{"_claim_names": map[string]any{"groups": "src1"}}}
	if v, over := entra.Values("groups"); v != nil || !over {
		t.Errorf("Entra overage = %v, %t; want no values and overage", v, over)
	}
	if v, over := entra.Values("roles"); v != nil || over {
		t.Errorf("no roles, with overage of groups = %v, %t; want no values and no overage", v, over)
	}

	admins, viewers := []string{"Admin"}, []string{"Viewer", "admins"}
	for _, tc := range []struct {
		values []string
		role   Role
		ok     bool
	}{
		{[]string{"Viewer", "Admin"}, RoleAdmin, true}, // admin wins
		{[]string{"admins"}, RoleViewer, true},
		{[]string{"admin"}, "", false}, // case-sensitive
		{nil, "", false},
	} {
		if role, ok := MapRole(tc.values, admins, viewers); role != tc.role || ok != tc.ok {
			t.Errorf("MapRole(%v) = %q, %t; want %q, %t", tc.values, role, ok, tc.role, tc.ok)
		}
	}
}
