package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestParseJWKSSkipsUnusableKeys: each unusable key is skipped and the
// good key beside it kept.
func TestParseJWKSSkipsUnusableKeys(t *testing.T) {
	rs := newTestKey(t, RS256, "good").jwk()
	es := newTestKey(t, ES256, "ec").jwk()
	ed := newTestKey(t, EdDSA, "ed").jwk()
	// with returns base as kid "bad" with member k set to v (nil removes
	// it), and k2 to v2 when given.
	with := func(base map[string]any, k string, v any, more ...any) map[string]any {
		m := maps.Clone(base)
		m["kid"] = "bad"
		set := func(k string, v any) {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		set(k, v)
		if len(more) == 2 {
			set(more[0].(string), more[1])
		}
		return m
	}
	small := sharedRSA(t).N.Bytes()[:128] // 1024 bits
	tests := map[string]map[string]any{
		"oct (an HMAC secret)":      {"kty": "oct", "k": b64([]byte("secret")), "kid": "bad"},
		"unknown kty":               with(rs, "kty", "XYZ"),
		"use enc":                   with(rs, "use", "enc"),
		"key_ops without verify":    with(rs, "key_ops", []string{"encrypt"}),
		"alg outside the allowlist": with(rs, "alg", "PS256"),
		"alg HS256":                 with(rs, "alg", "HS256"),
		"RSA key with alg ES256":    with(rs, "alg", ES256),
		"EC key with alg RS256":     with(es, "alg", RS256),
		"RSA modulus 1024 bits":     with(rs, "n", b64(small)),
		"RSA modulus leading zero":  with(rs, "n", b64(append([]byte{0}, sharedRSA(t).N.Bytes()...))),
		"RSA modulus too long":      with(rs, "n", b64(bytes.Repeat([]byte{0xff}, 1025))),
		"RSA modulus not base64url": with(rs, "n", "a+b"),
		"RSA no exponent":           with(rs, "e", nil),
		"RSA even exponent":         with(rs, "e", b64(big.NewInt(65536).Bytes())),
		"RSA exponent 1":            with(rs, "e", b64([]byte{1})),
		"RSA exponent five bytes":   with(rs, "e", b64([]byte{1, 0, 0, 0, 1})),
		"RSA exponent over 2^31":    with(rs, "e", b64([]byte{0xff, 0xff, 0xff, 0xff})),
		"RSA exponent leading zero": with(rs, "e", b64([]byte{0, 1, 0, 1})),
		"EC unknown curve":          with(es, "crv", "P-521"),
		"EC short x":                with(es, "x", b64(make([]byte, 31))),
		"EC y not base64url":        with(es, "y", "!!"),
		"EC point not on the curve": with(es, "y", b64(bytes.Repeat([]byte{1}, 32))),
		"EC point at zero":          with(es, "x", b64(make([]byte, 32)), "y", b64(make([]byte, 32))),
		"OKP X25519":                with(ed, "crv", "X25519"),
		"OKP short key":             with(ed, "x", b64(make([]byte, 31))),
		"not an object":             nil,
	}
	for name, bad := range tests {
		t.Run(name, func(t *testing.T) {
			var doc []byte
			if bad == nil {
				doc = []byte(`{"keys":["string", ` + string(mustJSON(t, rs)) + `]}`)
			} else {
				doc = jwksDoc(t, bad, rs)
			}
			keys, err := ParseJWKS(doc)
			if err != nil || len(keys) != 1 || keys[0].Kid != "good" {
				t.Errorf("ParseJWKS = %v %v, want only the good key", keys, err)
			}
			if bad != nil {
				if _, err := ParseJWKS(jwksDoc(t, bad)); err == nil || !strings.Contains(err.Error(), "no usable signing key") {
					t.Errorf("only the bad key: %v", err)
				}
			}
		})
	}
	// Each usable kind, with and without optional members.
	noOps := maps.Clone(ed)
	noOps["key_ops"] = []string{"verify"}
	keys, err := ParseJWKS(jwksDoc(t, rs, es, ed, noOps, newTestKey(t, ES384, "p384").jwk()))
	if err != nil || len(keys) != 5 {
		t.Errorf("good keys: %d %v", len(keys), err)
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseJWKSDocumentErrors(t *testing.T) {
	rs := newTestKey(t, RS256, "k").jwk()
	many := make([]map[string]any, MaxKeys+1)
	for i := range many {
		many[i] = rs
	}
	tests := map[string]struct {
		doc  []byte
		want string
	}{
		"not JSON":     {[]byte("<html>"), "not a JSON object"},
		"an array":     {[]byte(`[]`), "not a JSON object"},
		"no keys":      {[]byte(`{}`), "no keys array"},
		"keys null":    {[]byte(`{"keys":null}`), "no keys array"},
		"empty keys":   {[]byte(`{"keys":[]}`), "no usable signing key"},
		"too many":     {jwksDoc(t, many...), "more than"},
		"keys a value": {[]byte(`{"keys":5}`), "not a JSON object"},
	}
	for name, tt := range tests {
		if _, err := ParseJWKS(tt.doc); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newKeySet(t *testing.T, o KeySetOptions) *KeySet {
	t.Helper()
	ks, err := NewKeySet(o)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestKeySetDiscoveryAndRotation(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	clock := &fakeClock{t: time.Now()}
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL, Now: clock.now})
	first := p.MintWorkloadToken("stowhouse", nil)
	jwt, err := ParseJWT(first)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg)
	if err != nil || len(keys) != 1 || jwt.Verify(&keys[0]) != nil {
		t.Fatalf("Keys = %v %v", keys, err)
	}
	// Known keys need no fetch.
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil || ks.Fetches() != 1 || p.JWKSCalls() != 1 {
		t.Fatalf("second lookup: %v, %d fetches, %d JWKS calls", err, ks.Fetches(), p.JWKSCalls())
	}

	// A rotated key is unknown; it is fetched once, but not within
	// MinRefresh of the last fetch.
	kid := p.RotateKey(testutil.AlgES256)
	if _, err := ks.Keys(t.Context(), kid, ES256); !errors.Is(err, ErrJWT) || p.JWKSCalls() != 1 {
		t.Fatalf("unknown kid within MinRefresh: %v, %d JWKS calls", err, p.JWKSCalls())
	}
	clock.add(MinRefresh)
	if keys, err := ks.Keys(t.Context(), kid, ES256); err != nil || len(keys) != 1 || p.JWKSCalls() != 2 {
		t.Fatalf("rotated key after MinRefresh: %v %v, %d JWKS calls", keys, err, p.JWKSCalls())
	}
	// A flood of unknown kids costs no fetch within MinRefresh.
	for i := range 50 {
		if _, err := ks.Keys(t.Context(), fmt.Sprintf("forged-%d", i), RS256); !errors.Is(err, ErrJWT) {
			t.Fatal(err)
		}
	}
	if p.JWKSCalls() != 2 {
		t.Fatalf("unknown kids: %d JWKS calls, want 2", p.JWKSCalls())
	}
	// The old key stays usable while the issuer publishes it.
	if _, err := ks.Keys(t.Context(), jwt.Kid, RS256); err != nil {
		t.Fatal(err)
	}
	// After KeysTTL the set is fetched again, and a retired key goes.
	p.RetireOldKeys()
	clock.add(KeysTTL)
	if _, err := ks.Keys(t.Context(), jwt.Kid, RS256); !errors.Is(err, ErrJWT) || p.JWKSCalls() != 3 {
		t.Fatalf("retired key after KeysTTL: %v, %d JWKS calls", err, p.JWKSCalls())
	}
}

func TestKeySetRefreshFailureKeepsKeys(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	clock := &fakeClock{t: time.Now()}
	var logs bytes.Buffer
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL, Now: clock.now,
		Logger: slog.New(slog.NewTextHandler(&syncWriter{w: &logs}, nil))})
	jwt, _ := ParseJWT(p.MintWorkloadToken("stowhouse", nil))
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
		t.Fatal(err)
	}
	p.SetJWKSStatus(http.StatusServiceUnavailable)
	clock.add(KeysTTL)
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
		t.Fatalf("stale set, issuer down: %v", err)
	}
	if !strings.Contains(logs.String(), "status 503") {
		t.Errorf("log: %s", logs.String())
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func TestKeySetFirstFetchFails(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	p.SetJWKSStatus(http.StatusInternalServerError)
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL})
	if _, err := ks.Keys(t.Context(), "k", RS256); !errors.Is(err, ErrJWT) {
		t.Errorf("Keys = %v", err)
	}
}

// TestKeySetDiscoveryErrors: each bad discovery or JWKS answer fails the
// fetch, which leaves no key.
func TestKeySetDiscoveryErrors(t *testing.T) {
	good := newTestKey(t, RS256, "k").jwk()
	tests := map[string]struct {
		disc func(base string) (int, string)
		jwks func() (int, string)
		want string
	}{
		"discovery 404":      {disc: func(string) (int, string) { return 404, "" }, want: "status 404"},
		"discovery not JSON": {disc: func(string) (int, string) { return 200, "<html>" }, want: "invalid character"},
		"issuer mismatch": {disc: func(base string) (int, string) {
			return 200, fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, base+"/other", base+"/jwks")
		}, want: "is not the configured"},
		"jwks_uri not https": {disc: func(base string) (int, string) {
			return 200, fmt.Sprintf(`{"issuer":%q,"jwks_uri":"http://keys.example.com/jwks"}`, base)
		}, want: "is not an https URL"},
		"jwks_uri missing": {disc: func(base string) (int, string) {
			return 200, fmt.Sprintf(`{"issuer":%q}`, base)
		}, want: "is not an https URL"},
		"discovery too large": {disc: func(base string) (int, string) {
			return 200, fmt.Sprintf(`{"issuer":%q,"pad":%q}`, base, strings.Repeat("x", maxResponse))
		}, want: "larger than"},
		"jwks 500":      {jwks: func() (int, string) { return 500, "" }, want: "status 500"},
		"jwks not JSON": {jwks: func() (int, string) { return 200, "nope" }, want: "not a JSON object"},
		"jwks empty":    {jwks: func() (int, string) { return 200, `{"keys":[]}` }, want: "no usable"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					code, body := 200, fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, srv.URL, srv.URL+"/jwks")
					if tt.disc != nil {
						code, body = tt.disc(srv.URL)
					}
					w.WriteHeader(code)
					_, _ = w.Write([]byte(body))
				case "/jwks":
					code, body := 200, string(jwksDoc(t, good))
					if tt.jwks != nil {
						code, body = tt.jwks()
					}
					w.WriteHeader(code)
					_, _ = w.Write([]byte(body))
				}
			}))
			defer srv.Close()
			ks := newKeySet(t, KeySetOptions{Issuer: srv.URL})
			if _, err := ks.fetch(t.Context()); !errors.Is(err, ErrProvider) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("fetch = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestKeySetNoRedirects(t *testing.T) {
	target := testutil.NewOIDCProvider(t, "unused", false)
	srv := httptest.NewServer(http.RedirectHandler(target.URL+"/jwks", http.StatusFound))
	defer srv.Close()
	ks := newKeySet(t, KeySetOptions{Issuer: srv.URL, JWKSURL: srv.URL + "/jwks"})
	if _, err := ks.fetch(t.Context()); err == nil || !strings.Contains(err.Error(), "status 302") || target.JWKSCalls() != 0 {
		t.Errorf("fetch = %v, %d calls to the target", err, target.JWKSCalls())
	}
}

func TestKeySetJWKSURLAndBearer(t *testing.T) {
	k := newTestKey(t, ES256, "sa-key")
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("first-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		if r.URL.Path != "/openid/v1/jwks" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(jwksDoc(t, k.jwk()))
	}))
	defer srv.Close()
	clock := &fakeClock{t: time.Now()}
	ks := newKeySet(t, KeySetOptions{Issuer: "https://kubernetes.default.svc.cluster.local",
		JWKSURL: srv.URL + "/openid/v1/jwks", BearerTokenFile: tokFile, Now: clock.now})
	if _, err := ks.Keys(t.Context(), "sa-key", ES256); err != nil {
		t.Fatal(err)
	}
	if got.Load() != "Bearer first-token" {
		t.Errorf("Authorization %q", got.Load())
	}
	// The file is read at every fetch: a rotated token is sent.
	if err := os.WriteFile(tokFile, []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.add(KeysTTL)
	if _, err := ks.Keys(t.Context(), "sa-key", ES256); err != nil || got.Load() != "Bearer rotated" {
		t.Errorf("after rotation: %v, Authorization %q", err, got.Load())
	}
	// A missing token file fails the fetch.
	if err := os.Remove(tokFile); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.fetch(t.Context()); !errors.Is(err, ErrProvider) || !strings.Contains(err.Error(), "bearer_token_file") {
		t.Errorf("missing token file: %v", err)
	}
	// Without a bearer file, nothing is sent.
	ks = newKeySet(t, KeySetOptions{Issuer: srv.URL, JWKSURL: srv.URL + "/openid/v1/jwks"})
	if _, err := ks.fetch(t.Context()); err != nil || got.Load() != "" {
		t.Errorf("no bearer: %v, Authorization %q", err, got.Load())
	}
}

func TestKeySetCAFile(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", true)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, p.CertificatePEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	jwt, _ := ParseJWT(p.MintWorkloadToken("stowhouse", nil))
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL, CAFile: ca})
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
	// Without it, the test certificate is not trusted.
	ks = newKeySet(t, KeySetOptions{Issuer: p.URL})
	if _, err := ks.fetch(t.Context()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("without ca_file: %v", err)
	}
	// A ca_file that is missing, or holds no certificate, fails NewKeySet.
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(dir, "missing"), notPEM} {
		if _, err := NewKeySet(KeySetOptions{Issuer: p.URL, CAFile: f}); err == nil || !strings.Contains(err.Error(), "ca_file") {
			t.Errorf("ca_file %s: %v", f, err)
		}
	}
}

func TestKeySetJWKSFile(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	dir := t.TempDir()
	file := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(file, p.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Now()}
	ks := newKeySet(t, KeySetOptions{Issuer: "https://kubernetes.default.svc", JWKSFile: file, Now: clock.now})
	jwt, _ := ParseJWT(p.MintWorkloadToken("stowhouse", nil))
	if keys, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil || jwt.Verify(&keys[0]) != nil || ks.Fetches() != 0 {
		t.Fatalf("Keys = %v, %d fetches", err, ks.Fetches())
	}
	// A rotated key is read from the updated file, at most once a minute.
	kid := p.RotateKey(testutil.AlgEdDSA)
	if err := os.WriteFile(file, p.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Keys(t.Context(), kid, EdDSA); err != nil || ks.Fetches() != 1 {
		t.Fatalf("rotated key: %v, %d fetches", err, ks.Fetches())
	}
	if p.JWKSCalls() != 0 {
		t.Errorf("the issuer was contacted %d times", p.JWKSCalls())
	}
	// A broken file at refresh keeps the keys.
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.add(KeysTTL)
	if _, err := ks.Keys(t.Context(), kid, EdDSA); err != nil {
		t.Fatalf("broken file at refresh: %v", err)
	}
	// A missing, invalid or oversized file fails NewKeySet.
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), maxResponse+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(dir, "missing.json"), file, big} {
		if _, err := NewKeySet(KeySetOptions{Issuer: "https://k", JWKSFile: f}); err == nil || !strings.Contains(err.Error(), "jwks_file") {
			t.Errorf("jwks_file %s: %v", f, err)
		}
	}
}

func TestNewKeySetErrors(t *testing.T) {
	for _, o := range []KeySetOptions{
		{Issuer: ""},
		{Issuer: "http://issuer.example.com"},
		{Issuer: "https://issuer.example.com", JWKSURL: "http://keys.example.com/jwks"},
		{Issuer: "https://issuer.example.com", JWKSURL: "ftp://x"},
		{Issuer: "https://issuer.example.com", BearerTokenFile: "/token"},
	} {
		if _, err := NewKeySet(o); err == nil {
			t.Errorf("NewKeySet(%+v) succeeded", o)
		}
	}
	// A given HTTP client is copied, not changed.
	hc := &http.Client{}
	if _, err := NewKeySet(KeySetOptions{Issuer: "https://issuer.example.com", HTTPClient: hc}); err != nil || hc.CheckRedirect != nil {
		t.Errorf("client changed: %v", err)
	}
}

func TestKeySetEmptyKid(t *testing.T) {
	a := newTestKey(t, ES256, "a").jwk()
	b := newTestKey(t, ES256, "b").jwk()
	r := newTestKey(t, RS256, "r").jwk()
	dir := t.TempDir()
	write := func(keys ...map[string]any) string {
		f := filepath.Join(dir, fmt.Sprintf("jwks-%d.json", len(keys)))
		if err := os.WriteFile(f, jwksDoc(t, keys...), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	// One ES256 key among others: a token without kid uses it.
	ks := newKeySet(t, KeySetOptions{Issuer: "https://k", JWKSFile: write(a, r)})
	if keys, err := ks.Keys(t.Context(), "", ES256); err != nil || len(keys) != 1 || keys[0].Kid != "a" {
		t.Errorf("one candidate: %v %v", keys, err)
	}
	// Two: a token without kid is refused rather than tried on each.
	ks = newKeySet(t, KeySetOptions{Issuer: "https://k", JWKSFile: write(a, b, r)})
	if _, err := ks.Keys(t.Context(), "", ES256); !errors.Is(err, ErrJWT) {
		t.Errorf("two candidates: %v", err)
	}
}

// TestKeySetFetchSurvivesCancel: a fetch started by a request whose
// context ends still completes for the others.
func TestKeySetFetchSurvivesCancel(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	jwt, _ := ParseJWT(p.MintWorkloadToken("stowhouse", nil))
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ks.Keys(ctx, jwt.Kid, jwt.Alg); err != nil {
		t.Errorf("Keys with a cancelled context: %v", err)
	}
}

func TestKeySetConcurrent(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	jwt, _ := ParseJWT(p.MintWorkloadToken("stowhouse", nil))
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if p.JWKSCalls() != 1 {
		t.Errorf("%d JWKS calls, want 1", p.JWKSCalls())
	}
}
