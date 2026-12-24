package upstream

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// hostMux is an http.RoundTripper that serves each host from its own
// handler, in process, so tests can use https URLs on the default port
// (which urlguard requires of artifact hosts and realms on other hosts).
// It records every request it serves.
type hostMux struct {
	mu    sync.Mutex
	hosts map[string]http.Handler
	seen  []seenRequest
}

type seenRequest struct {
	url, auth string
}

func (m *hostMux) RoundTrip(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	h, ok := m.hosts[req.URL.Host]
	m.seen = append(m.seen, seenRequest{req.URL.String(), req.Header.Get("Authorization")})
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("dial %s: connection refused", req.URL.Host)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// requests returns the recorded requests to host.
func (m *hostMux) requests(host string) []seenRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []seenRequest
	for _, s := range m.seen {
		if strings.Contains(s.url, "://"+host+"/") {
			out = append(out, s)
		}
	}
	return out
}

// fakeRegistry is a registry in the manner of Docker Hub: every path needs
// a bearer token for the scope "repository:<path>:pull", which its realm
// issues, with Basic credentials when user is set.
type fakeRegistry struct {
	realm, service string
	user, pass     string

	mu        sync.Mutex
	valid     map[string]string // token -> scope
	issued    int
	expiresIn int    // 0: omitted
	tokenBody string // when set, the realm's verbatim answer
	tokenCode int    // when set, the realm's status
	accessKey bool   // answer access_token instead of token
	oneScope  string // when set, every path needs this scope
}

func (f *fakeRegistry) scope(path string) string {
	if f.oneScope != "" {
		return f.oneScope
	}
	return "repository:" + strings.Trim(path, "/") + ":pull"
}

func (f *fakeRegistry) challenge(path string) string {
	return fmt.Sprintf(`Bearer realm=%q,service=%q,scope=%q`, f.realm, f.service, f.scope(path))
}

func (f *fakeRegistry) serveToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tokenCode != 0 {
		w.WriteHeader(f.tokenCode)
		return
	}
	if f.user != "" {
		u, p, ok := r.BasicAuth()
		if !ok || u != f.user || p != f.pass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if f.tokenBody != "" {
		_, _ = io.WriteString(w, f.tokenBody)
		return
	}
	if r.URL.Query().Get("service") != f.service {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.issued++
	tok := fmt.Sprintf("tok-%d", f.issued)
	if f.valid == nil {
		f.valid = map[string]string{}
	}
	f.valid[tok] = strings.Join(r.URL.Query()["scope"], " ")
	body := map[string]any{"token": tok}
	if f.accessKey {
		body = map[string]any{"access_token": tok}
	}
	if f.expiresIn != 0 {
		body["expires_in"] = f.expiresIn
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	scope, ok := f.valid[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	f.mu.Unlock()
	if !ok || scope != f.scope(r.URL.Path) {
		w.Header().Set("WWW-Authenticate", f.challenge(r.URL.Path))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, _ = io.WriteString(w, "ok")
}

func (f *fakeRegistry) tokens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issued
}

func (f *fakeRegistry) revokeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.valid = nil
}

// registryHandler serves f's realm at /token and everything else as
// registry paths.
func registryHandler(f *fakeRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			f.serveToken(w, r)
			return
		}
		f.serve(w, r)
	})
}

const regBase = "https://registry.example"

type authFixture struct {
	client *Client
	mux    *hostMux
	reg    *fakeRegistry
	clock  *clock
	obs    *recorder
}

// newAuthFixture returns a Client for regBase backed by mux, with the
// fake registry serving its own realm, plus hosts for other hosts.
func newAuthFixture(t *testing.T, mutate func(*config.Upstream), env map[string]string) *authFixture {
	t.Helper()
	f := &authFixture{
		reg:   &fakeRegistry{realm: regBase + "/token", service: "registry.example"},
		clock: &clock{t: t0},
		obs:   &recorder{},
	}
	f.mux = &hostMux{hosts: map[string]http.Handler{"registry.example": registryHandler(f.reg)}}
	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })
	cfg := testConfig()
	cfg.URL = regBase
	if mutate != nil {
		mutate(&cfg)
	}
	f.client, err = New(Options{
		Repo: "oci", Config: cfg, Blobs: blobs, Meta: newFakeMeta(),
		HTTPClient: &http.Client{Transport: f.mux}, Now: f.clock.Now, Observer: f.obs,
		Getenv: func(k string) string { return env[k] },
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// get runs one roundTrip for path and returns the status and body.
func (f *authFixture) get(t *testing.T, rawURL string) (int, string, error) {
	t.Helper()
	resp, done, err := f.client.roundTrip(context.Background(), KindMetadata, rawURL, nil)
	if err != nil {
		return 0, "", err
	}
	defer closeBody(resp)
	b, _ := io.ReadAll(resp.Body)
	done(false)
	return resp.StatusCode, string(b), nil
}

func (f *authFixture) mustGet(t *testing.T, path string) {
	t.Helper()
	code, body, err := f.get(t, regBase+path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	if code != http.StatusOK || body != "ok" {
		t.Fatalf("GET %s = %d %q, want 200 \"ok\"", path, code, body)
	}
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

var basicCreds = &config.UpstreamCredentials{UsernameEnv: "REG_USER", PasswordEnv: "REG_PASS"}

var basicEnv = map[string]string{"REG_USER": "alice", "REG_PASS": "s3cret-pass"}

func TestBearerChallengeAnonymous(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.mustGet(t, "/v2/library/alpine/manifests/latest")
	if n := f.reg.tokens(); n != 1 {
		t.Fatalf("tokens issued = %d, want 1", n)
	}
	reqs := f.mux.requests("registry.example")
	// 401, anonymous token request, retry.
	if len(reqs) != 3 {
		t.Fatalf("requests = %+v, want 3", reqs)
	}
	if reqs[0].auth != "" || reqs[1].auth != "" || reqs[2].auth != "Bearer tok-1" {
		t.Errorf("Authorization headers = %q, %q, %q", reqs[0].auth, reqs[1].auth, reqs[2].auth)
	}

	// The same scope again: the last token goes along, no 401.
	f.mustGet(t, "/v2/library/alpine/manifests/latest")
	if n := len(f.mux.requests("registry.example")); n != 4 {
		t.Errorf("requests after the second GET = %d, want 4", n)
	}
	var tokenEvents int
	for _, e := range f.obs.requests {
		if e.Kind == KindToken {
			tokenEvents++
			if e.Status != http.StatusOK {
				t.Errorf("token event status = %d", e.Status)
			}
		}
	}
	if tokenEvents != 1 {
		t.Errorf("token request events = %d, want 1", tokenEvents)
	}
}

func TestBearerChallengeWithCredentials(t *testing.T) {
	f := newAuthFixture(t, func(u *config.Upstream) { u.Credentials = basicCreds }, basicEnv)
	f.reg.user, f.reg.pass = "alice", "s3cret-pass"

	f.mustGet(t, "/v2/acme/app/manifests/1.0")
	reqs := f.mux.requests("registry.example")
	want := basicHeader("alice", "s3cret-pass")
	if reqs[0].auth != want {
		t.Errorf("first request Authorization = %q, want Basic (bearer not yet known)", reqs[0].auth)
	}
	if reqs[1].auth != want {
		t.Errorf("token request Authorization = %q, want Basic", reqs[1].auth)
	}

	// Once the upstream has asked for bearer tokens, Basic is no longer
	// sent to it unasked.
	f.mustGet(t, "/v2/acme/other/manifests/1.0")
	for _, r := range f.mux.requests("registry.example")[3:] {
		if !strings.Contains(r.url, "/token") && strings.HasPrefix(r.auth, "Basic ") {
			t.Errorf("Basic credentials sent to %s after a bearer challenge", r.url)
		}
	}
}

func TestBearerWrongCredentials(t *testing.T) {
	f := newAuthFixture(t, func(u *config.Upstream) { u.Credentials = basicCreds }, basicEnv)
	f.reg.user, f.reg.pass = "alice", "another"
	_, _, err := f.get(t, regBase+"/v2/acme/app/manifests/1.0")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusUnauthorized || errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want a 401 StatusError that is not ErrUnavailable", err)
	}
	if strings.Contains(err.Error(), "s3cret-pass") || strings.Contains(err.Error(), "alice") {
		t.Errorf("error %q leaks a credential", err)
	}
	if f.client.BreakerState() != BreakerClosed {
		t.Errorf("breaker = %v after refused credentials", f.client.BreakerState())
	}
}

func TestTokenCachedPerScope(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.mustGet(t, "/v2/a/manifests/1")
	f.mustGet(t, "/v2/b/manifests/1")
	// Alternating images: each directory's token goes along up front.
	for range 3 {
		f.mustGet(t, "/v2/a/manifests/1")
		f.mustGet(t, "/v2/b/manifests/1")
	}
	if n := f.reg.tokens(); n != 2 {
		t.Errorf("tokens issued = %d, want 2 (one per scope)", n)
	}
	// Two challenges (401, token, retry each), then one request per GET.
	if n := len(f.mux.requests("registry.example")); n != 2*3+6 {
		t.Errorf("requests = %d, want %d: no 401 once each scope is known", n, 2*3+6)
	}
}

func TestTokenExpiry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		expiresIn int
		fresh     time.Duration // still cached after this long
		stale     time.Duration // refetched after this long
	}{
		{"default 60s", 0, 50 * time.Second, 55 * time.Second},
		{"expires_in 300", 300, 260 * time.Second, 271 * time.Second},
		{"capped at 24h", 1 << 40, 21 * time.Hour, 22 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthFixture(t, nil, nil)
			f.reg.expiresIn = tc.expiresIn
			f.mustGet(t, "/v2/a/manifests/1")
			f.clock.Advance(tc.fresh)
			f.mustGet(t, "/v2/a/manifests/1")
			if n := f.reg.tokens(); n != 1 {
				t.Fatalf("tokens issued after %v = %d, want 1", tc.fresh, n)
			}
			f.clock.Advance(tc.stale - tc.fresh)
			f.mustGet(t, "/v2/a/manifests/1")
			if n := f.reg.tokens(); n != 2 {
				t.Fatalf("tokens issued after %v = %d, want 2", tc.stale, n)
			}
		})
	}
}

func TestAccessTokenField(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.reg.accessKey = true
	f.mustGet(t, "/v2/a/manifests/1")
}

func TestRefusedCachedTokenDroppedNotBlocked(t *testing.T) {
	// Every path needs one scope. A cached token the upstream refuses on a
	// path that did not send it is dropped, not put in a refusal window:
	// the next request fetches a fresh one.
	f := newAuthFixture(t, nil, nil)
	f.reg.oneScope = "repository:x:pull"
	f.mustGet(t, "/v2/a/manifests/1")
	f.reg.revokeAll()
	if code, _, err := f.get(t, regBase+"/v2/b/manifests/1"); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("GET with the revoked cached token = %d, %v; want 401", code, err)
	}
	if n := f.reg.tokens(); n != 1 {
		t.Fatalf("tokens = %d, want 1 (the cached one was tried)", n)
	}
	f.mustGet(t, "/v2/b/manifests/1")
	if n := f.reg.tokens(); n != 2 {
		t.Errorf("tokens = %d, want 2", n)
	}
}

func TestScopelessRefusalDoesNotDenyOtherPaths(t *testing.T) {
	// A challenge without a scope gives every path one token key. A path
	// the token cannot read opens the refusal window for its own
	// directory only.
	f := newAuthFixture(t, nil, nil)
	challenge := fmt.Sprintf(`Bearer realm=%q,service=%q`, f.reg.realm, f.reg.service)
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			f.reg.serveToken(w, r)
			return
		}
		f.reg.mu.Lock()
		_, valid := f.reg.valid[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.reg.mu.Unlock()
		if valid && strings.HasPrefix(r.URL.Path, "/v2/ok/") {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
	})
	f.mustGet(t, "/v2/ok/manifests/1")
	for range 2 { // the cached token refused, then a fresh one
		if code, _, err := f.get(t, regBase+"/v2/secret/manifests/1"); err != nil || code != http.StatusUnauthorized {
			t.Fatalf("secret = %d, %v; want 401", code, err)
		}
	}
	issued := f.reg.tokens()
	if code, _, err := f.get(t, regBase+"/v2/secret/manifests/1"); err != nil || code != http.StatusUnauthorized || f.reg.tokens() != issued {
		t.Fatalf("secret in its window = %d, %v, tokens %d -> %d; want 401 without a token request", code, err, issued, f.reg.tokens())
	}
	// The other path still works within the window.
	f.mustGet(t, "/v2/ok/manifests/1")
	f.mustGet(t, "/v2/ok/blobs/x")
}

func TestTokenRefusedKeepsNewerToken(t *testing.T) {
	c := &clock{t: t0}
	a := (&authorizer{now: c.Now, base: regBase}).init()
	bc := bearerChallenge{realm: regBase + "/token", scopes: []string{"repository:a:pull"}}
	u, _ := url.Parse(regBase + "/v2/a/manifests/1")
	// Another request cached a newer token after this one sent "older".
	a.tokens.put(bc.key(), cachedToken{value: "newer", expires: t0.Add(time.Hour)}, nil)
	a.tokenRefused(bc, u, "older", false)
	if t2, ok := a.tokens.get(bc.key()); !ok || t2.value != "newer" {
		t.Errorf("newer token dropped: %+v, %t", t2, ok)
	}
	if a.refusing(bc, u) {
		t.Error("a refused cached token opened the refusal window")
	}
	a.tokenRefused(bc, u, "newer", true)
	if _, ok := a.tokens.get(bc.key()); ok {
		t.Error("the refused token stayed cached")
	}
	other, _ := url.Parse(regBase + "/v2/b/manifests/1")
	if !a.refusing(bc, u) || a.refusing(bc, other) {
		t.Error("refusal window not per directory")
	}
}

func TestRefusedTokenRetriedOnceWithFreshToken(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.mustGet(t, "/v2/a/manifests/1")
	f.reg.revokeAll()
	f.mustGet(t, "/v2/a/manifests/1")
	if n := f.reg.tokens(); n != 2 {
		t.Errorf("tokens issued = %d, want 2 (the refused one replaced)", n)
	}
}

func TestChallengeAnsweredOnlyOnce(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			f.reg.serveToken(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", f.reg.challenge(r.URL.Path))
		w.WriteHeader(http.StatusUnauthorized)
	})
	code, _, err := f.get(t, regBase+"/v2/a/manifests/1")
	if err != nil || code != http.StatusUnauthorized {
		t.Fatalf("GET = %d, %v; want the second 401 returned", code, err)
	}
	if n := len(f.mux.requests("registry.example")); n != 3 {
		t.Errorf("requests = %d, want 3 (401, token, one retry)", n)
	}
	// The fresh token was refused: within the refusal window the 401 is
	// answered as is, without asking the realm.
	f.clock.Advance(refusedFor - time.Second)
	if code, _, err := f.get(t, regBase+"/v2/a/manifests/1"); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("GET in the refusal window = %d, %v", code, err)
	}
	if n := len(f.mux.requests("registry.example")); n != 4 || f.reg.tokens() != 1 {
		t.Errorf("requests = %d, tokens = %d; want 4 and 1", n, f.reg.tokens())
	}
	f.clock.Advance(2 * time.Second)
	if code, _, err := f.get(t, regBase+"/v2/a/manifests/1"); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("GET after the window = %d, %v", code, err)
	}
	if n := f.reg.tokens(); n != 2 {
		t.Errorf("tokens after the window = %d, want 2", n)
	}
}

func TestBearerRealmRules(t *testing.T) {
	for _, tc := range []struct {
		name      string
		realm     string
		hosts     []string // token_realm_hosts
		artifacts []string // artifact_hosts
		ok        bool
	}{
		{"same origin", regBase + "/token", nil, nil, true},
		{"token realm host", "https://auth.example/token", []string{"auth.example"}, nil, true},
		{"token realm host with query", "https://auth.example/token?client=x", []string{"auth.example"}, nil, true},
		{"cross origin", "https://evil.example/token", nil, nil, false},
		{"artifact host is no realm", "https://auth.example/token", nil, []string{"auth.example"}, false},
		{"token realm host on another port", "https://auth.example:8443/token", []string{"auth.example"}, nil, false},
		{"https to http", "http://registry.example/token", nil, nil, false},
		{"http token realm host", "http://auth.example/token", []string{"auth.example"}, nil, false},
		{"user info", "https://u:p@registry.example/token", nil, nil, false},
		{"not http", "ftp://registry.example/token", nil, nil, false},
		{"relative", "/token", nil, nil, false},
		{"fragment", regBase + "/token#x", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthFixture(t, func(u *config.Upstream) {
				u.Credentials = basicCreds
				u.TokenRealmHosts = tc.hosts
				u.ArtifactHosts = tc.artifacts
			}, basicEnv)
			f.reg.realm = tc.realm
			f.mux.hosts["auth.example"] = registryHandler(f.reg)
			f.mux.hosts["evil.example"] = registryHandler(f.reg)
			f.mux.hosts["auth.example:8443"] = registryHandler(f.reg)
			code, _, err := f.get(t, regBase+"/v2/a/manifests/1")
			if tc.ok {
				if err != nil || code != http.StatusOK {
					t.Fatalf("GET = %d, %v; want 200", code, err)
				}
				// The listed realm gets the credentials.
				var got []string
				for _, h := range []string{"registry.example", "auth.example"} {
					for _, r := range f.mux.requests(h) {
						if strings.Contains(r.url, "/token") {
							got = append(got, r.auth)
						}
					}
				}
				if len(got) != 1 || got[0] != basicHeader("alice", "s3cret-pass") {
					t.Errorf("token request Authorization = %q, want Basic", got)
				}
				return
			}
			if !errors.Is(err, ErrURLRefused) {
				t.Fatalf("err = %v, want ErrURLRefused", err)
			}
			for _, h := range []string{"evil.example", "auth.example", "auth.example:8443"} {
				if r := f.mux.requests(h); len(r) != 0 {
					t.Errorf("requests to refused realm host %s: %+v", h, r)
				}
			}
			for _, r := range f.mux.requests("registry.example") {
				if strings.Contains(r.url, "/token") {
					t.Errorf("token requested from refused realm: %s", r.url)
				}
			}
			if f.client.BreakerState() != BreakerClosed {
				t.Errorf("breaker = %v; a refused realm is not an outage", f.client.BreakerState())
			}
		})
	}
}

func TestTokenEndpointFailures(t *testing.T) {
	for _, tc := range []struct {
		name        string
		code        int
		body        string
		down        bool // realm host unreachable
		unavailable bool
		refused     bool
	}{
		{name: "5xx", code: http.StatusServiceUnavailable, unavailable: true},
		{name: "429", code: http.StatusTooManyRequests, unavailable: true},
		{name: "403", code: http.StatusForbidden},
		{name: "not json", body: "<html>"},
		{name: "no token", body: `{"expires_in": 60}`},
		{name: "token with space", body: `{"token": "a b"}`},
		{name: "unreachable", down: true, unavailable: true},
		{name: "redirect", code: http.StatusFound, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthFixture(t, func(u *config.Upstream) { u.TokenRealmHosts = []string{"auth.example"} }, nil)
			f.reg.realm = "https://auth.example/token"
			f.reg.tokenCode, f.reg.tokenBody = tc.code, tc.body
			if !tc.down {
				f.mux.hosts["auth.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.code == http.StatusFound {
						http.Redirect(w, r, "https://auth.example/elsewhere", http.StatusFound)
						return
					}
					f.reg.serveToken(w, r)
				})
			}
			_, _, err := f.get(t, regBase+"/v2/a/manifests/1")
			switch {
			case err == nil:
				t.Fatal("GET succeeded")
			case errors.Is(err, ErrUnavailable) != tc.unavailable:
				t.Fatalf("err = %v; ErrUnavailable = %t, want %t", err, !tc.unavailable, tc.unavailable)
			case errors.Is(err, ErrURLRefused) != tc.refused:
				t.Fatalf("err = %v; ErrURLRefused = %t, want %t", err, !tc.refused, tc.refused)
			}
			if r := f.mux.requests("auth.example"); len(r) > 1 {
				t.Errorf("token requests = %+v; a redirect must not be followed", r)
			}
		})
	}
}

func TestTokenEndpointOutageTripsBreaker(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.reg.tokenCode = http.StatusBadGateway
	for range 3 {
		if _, _, err := f.get(t, regBase+"/v2/a/manifests/1"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v, want ErrUnavailable", err)
		}
	}
	if f.client.BreakerState() != BreakerOpen {
		t.Errorf("breaker = %v after 3 token outages, want open", f.client.BreakerState())
	}
}

func TestStaticToken(t *testing.T) {
	env := map[string]string{"NPM_TOKEN": "npm_abc123"}
	f := newAuthFixture(t, func(u *config.Upstream) {
		u.Credentials = &config.UpstreamCredentials{TokenEnv: "NPM_TOKEN"}
		u.ArtifactHosts = []string{"files.example"}
	}, env)
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer npm_abc123" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("WWW-Authenticate", f.reg.challenge(r.URL.Path))
		w.WriteHeader(http.StatusUnauthorized)
	})
	f.mux.hosts["files.example"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "file")
	})
	f.mustGet(t, "/private-pkg")

	// Never to another origin, even one the Client may fetch artifacts from.
	if code, _, err := f.get(t, "https://files.example/x.tgz"); err != nil || code != http.StatusOK {
		t.Fatalf("artifact GET = %d, %v", code, err)
	}
	if r := f.mux.requests("files.example"); len(r) != 1 || r[0].auth != "" {
		t.Errorf("artifact host requests = %+v, want one without Authorization", r)
	}

	// A refused static token is not exchanged at a realm.
	f.mux.hosts["registry.example"] = registryHandler(f.reg)
	code, _, err := f.get(t, regBase+"/v2/a/manifests/1")
	if err != nil || code != http.StatusUnauthorized {
		t.Fatalf("GET = %d, %v; want 401", code, err)
	}
	if f.reg.tokens() != 0 {
		t.Error("a token was fetched although a static token is configured")
	}
}

func TestBasicCredentialsWithoutChallenge(t *testing.T) {
	f := newAuthFixture(t, func(u *config.Upstream) { u.Credentials = basicCreds }, basicEnv)
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok && u == "alice" && p == "s3cret-pass" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="npm"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	f.mustGet(t, "/simple/private/")
	f.mustGet(t, "/simple/private/")
	if n := len(f.mux.requests("registry.example")); n != 2 {
		t.Errorf("requests = %d, want 2 (Basic sent up front, no 401)", n)
	}
}

func TestChallengeFromOtherOriginIgnored(t *testing.T) {
	f := newAuthFixture(t, func(u *config.Upstream) { u.ArtifactHosts = []string{"files.example"} }, nil)
	f.mux.hosts["files.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", f.reg.challenge(r.URL.Path))
		w.WriteHeader(http.StatusUnauthorized)
	})
	resp, done, err := f.client.roundTrip(context.Background(), KindArtifact, "https://files.example/blob", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	done(false)
	if resp.StatusCode != http.StatusUnauthorized || f.reg.tokens() != 0 {
		t.Errorf("status %d, tokens %d; a challenge from an artifact host is not answered", resp.StatusCode, f.reg.tokens())
	}
}

func TestAuthorizationNotForwardedAcrossOrigins(t *testing.T) {
	env := map[string]string{"TOK": "static-token"}
	f := newAuthFixture(t, func(u *config.Upstream) {
		u.Credentials = &config.UpstreamCredentials{TokenEnv: "TOK"}
		u.ArtifactHosts = []string{"cdn.registry.example"}
	}, env)
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/blob", http.StatusTemporaryRedirect)
		case "/cross":
			http.Redirect(w, r, "https://cdn.registry.example/blob", http.StatusTemporaryRedirect)
		default:
			_, _ = io.WriteString(w, "blob")
		}
	})
	f.mux.hosts["cdn.registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "blob")
	})
	for _, p := range []string{"/same", "/cross"} {
		resp, done, err := f.client.roundTrip(context.Background(), KindArtifact, regBase+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		done(false)
	}
	for _, r := range f.mux.requests("registry.example") {
		if r.auth != "Bearer static-token" {
			t.Errorf("%s: Authorization = %q, want the token on the upstream's origin", r.url, r.auth)
		}
	}
	// A subdomain, which net/http itself would forward the header to.
	if r := f.mux.requests("cdn.registry.example"); len(r) != 1 || r[0].auth != "" {
		t.Errorf("CDN requests = %+v, want one without Authorization", r)
	}
}

func TestConcurrentChallengesShareOneTokenRequest(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	var wg sync.WaitGroup
	release := make(chan struct{})
	inner := f.mux.hosts["registry.example"]
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			<-release
		}
		inner.ServeHTTP(w, r)
	})
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			code, _, err := f.get(t, regBase+"/v2/a/manifests/1")
			if err == nil && code != http.StatusOK {
				err = fmt.Errorf("status %d", code)
			}
			errs <- err
		})
	}
	// Let every goroutine reach the token request before it is answered.
	deadline := time.Now().Add(5 * time.Second)
	for len(f.mux.requests("registry.example")) < 9 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if n := f.reg.tokens(); n != 1 {
		t.Errorf("tokens issued = %d, want 1", n)
	}
}

func TestDocumentBehindBearer(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	doc, err := f.client.Document(context.Background(), DocumentRequest{Key: "a", URL: "/v2/a/tags/list"})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, doc.Body); got != "ok" {
		t.Errorf("body = %q", got)
	}
}

func TestLRU(t *testing.T) {
	l := newLRU[int](3)
	expired := func(v int) bool { return v < 0 }
	l.put("a", 1, expired)
	l.put("b", -1, expired)
	l.put("c", 3, expired)
	// Full: the expired entry goes first, although "a" is older.
	l.put("d", 4, expired)
	if _, ok := l.get("b"); ok || len(l.m) != 3 {
		t.Fatalf("expired entry kept: %v", l.m)
	}
	// Nothing expired: the least recently used goes. Reading "a" makes "c"
	// the oldest.
	if v, ok := l.get("a"); !ok || v != 1 {
		t.Fatalf("get a = %d, %t", v, ok)
	}
	l.put("e", 5, expired)
	if _, ok := l.get("c"); ok {
		t.Error("the least recently used entry was kept")
	}
	for _, k := range []string{"a", "d", "e"} {
		if _, ok := l.get(k); !ok {
			t.Errorf("%s evicted", k)
		}
	}
	// Replacing a key neither grows nor evicts; nil expired skips the sweep.
	l.put("a", 10, nil)
	if v, _ := l.get("a"); v != 10 || len(l.m) != 3 {
		t.Errorf("replace: a = %d, size %d", v, len(l.m))
	}
	l.put("f", 6, nil)
	if _, ok := l.get("d"); ok || len(l.m) != 3 {
		t.Errorf("LRU without a sweep: %v", l.m)
	}
	l.del("f")
	if _, ok := l.get("f"); ok {
		t.Error("del kept f")
	}
}

func TestTokenCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := &clock{t: t0}
	a := (&authorizer{now: c.Now, base: regBase}).init()
	live := cachedToken{value: "t", expires: t0.Add(time.Hour)}
	for i := range maxCacheEntries {
		a.tokens.put(fmt.Sprint(i), live, a.expired)
	}
	a.tokens.get("0") // recently used: survives
	a.tokens.put("new", live, a.expired)
	if _, ok := a.tokens.get("0"); !ok {
		t.Error("a recently used token was evicted")
	}
	if _, ok := a.tokens.get("1"); ok {
		t.Error("the least recently used token was kept")
	}
	if len(a.tokens.m) != maxCacheEntries {
		t.Errorf("size = %d", len(a.tokens.m))
	}
}

func TestReadCredentials(t *testing.T) {
	env := map[string]string{
		"U": "alice-user", "P": "pw-secret", "T": "tok-secret", "COLON": "a:b-secret", "CTL": "x\ny-secret", "SPACE": "a b-secret",
		"LONG": strings.Repeat("x", maxTokenLen+1),
	}
	getenv := func(k string) string { return env[k] }
	for _, tc := range []struct {
		name string
		c    *config.UpstreamCredentials
		want credentials
		err  string
	}{
		{name: "nil", c: nil},
		{name: "basic", c: &config.UpstreamCredentials{UsernameEnv: "U", PasswordEnv: "P"}, want: credentials{username: "alice-user", password: "pw-secret"}},
		{name: "token", c: &config.UpstreamCredentials{TokenEnv: "T"}, want: credentials{token: "tok-secret"}},
		{name: "both", c: &config.UpstreamCredentials{UsernameEnv: "U", TokenEnv: "T"}, err: "not both"},
		{name: "unset token", c: &config.UpstreamCredentials{TokenEnv: "NOPE"}, err: "NOPE, which should hold the upstream token, is unset"},
		{name: "token with space", c: &config.UpstreamCredentials{TokenEnv: "SPACE"}, err: "SPACE holds no valid bearer token"},
		{name: "token too long", c: &config.UpstreamCredentials{TokenEnv: "LONG"}, err: "LONG holds no valid bearer token"},
		{name: "no username variable", c: &config.UpstreamCredentials{PasswordEnv: "P"}, err: "username variable name is empty"},
		{name: "unset password", c: &config.UpstreamCredentials{UsernameEnv: "U", PasswordEnv: "NOPE"}, err: "NOPE, which should hold the upstream password"},
		{name: "colon in username", c: &config.UpstreamCredentials{UsernameEnv: "COLON", PasswordEnv: "P"}, err: "COLON holds a username"},
		{name: "control in username", c: &config.UpstreamCredentials{UsernameEnv: "CTL", PasswordEnv: "P"}, err: "CTL holds a username"},
		{name: "control in password", c: &config.UpstreamCredentials{UsernameEnv: "U", PasswordEnv: "CTL"}, err: "CTL holds a password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readCredentials(tc.c, getenv)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.err)
				}
				for _, v := range env {
					if strings.Contains(err.Error(), v) {
						t.Errorf("error %q contains a variable's value", err)
					}
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestNewCredentials(t *testing.T) {
	blobs := nopBlobs{}
	mk := func(url string, c *config.UpstreamCredentials, env map[string]string) error {
		cfg := testConfig()
		cfg.URL = url
		cfg.Credentials = c
		_, err := New(Options{Repo: "r", Config: cfg, Blobs: blobs, Meta: newFakeMeta(), Getenv: func(k string) string { return env[k] }})
		return err
	}
	if err := mk("http://registry.example", basicCreds, basicEnv); err == nil || !strings.Contains(err.Error(), "only over https") {
		t.Errorf("plain http upstream with credentials: err = %v", err)
	}
	for _, u := range []string{"https://registry.example", "http://127.0.0.1:8080", "http://localhost:1"} {
		if err := mk(u, basicCreds, basicEnv); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	if err := mk("http://registry.example", nil, nil); err != nil {
		t.Errorf("anonymous plain http: %v", err)
	}
	err := mk("https://registry.example", basicCreds, map[string]string{"REG_USER": "alice"})
	if err == nil || !strings.Contains(err.Error(), "REG_PASS") || !strings.HasPrefix(err.Error(), "upstream: r: ") {
		t.Errorf("unset password: err = %v", err)
	}
	t.Setenv("STOWHOUSE_TEST_UPSTREAM_TOKEN", "from-os")
	cfg := testConfig()
	cfg.URL = "https://registry.example"
	cfg.Credentials = &config.UpstreamCredentials{TokenEnv: "STOWHOUSE_TEST_UPSTREAM_TOKEN"}
	c, err := New(Options{Repo: "r", Config: cfg, Blobs: blobs, Meta: newFakeMeta()})
	if err != nil || c.auth.creds.token != "from-os" {
		t.Errorf("default Getenv: %v", err)
	}
}

func TestReadOffer(t *testing.T) {
	h := http.Header{}
	h.Add("WWW-Authenticate", `Basic realm="x"`)
	h.Add("WWW-Authenticate", `Bearer error="invalid_token"`)
	h.Add("WWW-Authenticate", `Bearer realm="https://auth.example/token",service="svc",scope="repository:b:pull repository:a:pull repository:a:pull"`)
	h.Add("WWW-Authenticate", `Bearer realm="https://second.example/token"`)
	o := readOffer(h)
	if !o.hasBearer || !o.basic || o.bearer.realm != "https://auth.example/token" || o.bearer.service != "svc" ||
		strings.Join(o.bearer.scopes, " ") != "repository:a:pull repository:b:pull" {
		t.Fatalf("readOffer = %+v", o)
	}
	if o := readOffer(http.Header{"Www-Authenticate": {`Basic realm="x"`}}); o.hasBearer || !o.basic {
		t.Errorf("Basic only: %+v", o)
	}
	if o := readOffer(http.Header{}); o.hasBearer || o.basic {
		t.Errorf("no challenge: %+v", o)
	}
}

func TestExpiresIn(t *testing.T) {
	for _, tc := range []struct {
		json string
		want time.Duration
	}{
		{`300`, 300 * time.Second},
		{`1.5`, 1500 * time.Millisecond},
		{`"120"`, 120 * time.Second},
		{`"2.5"`, 2500 * time.Millisecond},
		{`1e12`, maxTokenLifetime},
		{`0`, defaultTokenLifetime},
		{`-5`, defaultTokenLifetime},
		{`"abc"`, defaultTokenLifetime},
		{`""`, defaultTokenLifetime},
		{`null`, defaultTokenLifetime},
		{`true`, defaultTokenLifetime},
		{`{}`, defaultTokenLifetime},
		{`[1]`, defaultTokenLifetime},
		{`"1e400"`, defaultTokenLifetime},
		{`"NaN"`, defaultTokenLifetime},
		{`"Inf"`, defaultTokenLifetime},
	} {
		var tr tokenResponse
		if err := json.Unmarshal([]byte(`{"token":"t","expires_in":`+tc.json+`}`), &tr); err != nil {
			t.Errorf("%s: %v", tc.json, err)
			continue
		}
		if got := tr.ExpiresIn.lifetime(); got != tc.want {
			t.Errorf("expires_in %s: lifetime %v, want %v", tc.json, got, tc.want)
		}
	}
}

func TestTokenWithStringExpiresIn(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"token":"tok-s","expires_in":"600"}`)
			return
		}
		if r.Header.Get("Authorization") == "Bearer tok-s" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("WWW-Authenticate", f.reg.challenge(r.URL.Path))
		w.WriteHeader(http.StatusUnauthorized)
	})
	f.mustGet(t, "/v2/a/manifests/1")
	f.clock.Advance(500 * time.Second) // within 90% of 600s
	f.mustGet(t, "/v2/a/manifests/1")
	if n := len(f.mux.requests("registry.example")); n != 4 {
		t.Errorf("requests = %d, want 4 (the token still cached)", n)
	}
}

// mixedRegistry serves /v2/ with bearer tokens from its realm and /simple/
// behind Basic, as a registry fronting several formats may. /v2/basic/
// switched to Basic, offering both schemes, and refuses every token.
func mixedRegistry(f *authFixture) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, isBasic := r.BasicAuth()
		basicOK := isBasic && u == "alice" && p == "s3cret-pass"
		switch {
		case r.URL.Path == "/token":
			f.reg.serveToken(w, r)
		case strings.HasPrefix(r.URL.Path, "/simple/") || strings.HasPrefix(r.URL.Path, "/v2/basic/"):
			if basicOK {
				_, _ = io.WriteString(w, "ok")
				return
			}
			if strings.HasPrefix(r.URL.Path, "/v2/") {
				w.Header().Add("WWW-Authenticate", f.reg.challenge(r.URL.Path))
			}
			w.Header().Add("WWW-Authenticate", `Basic realm="simple"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			f.reg.serve(w, r)
		}
	})
}

func TestMixedUpstream(t *testing.T) {
	f := newAuthFixture(t, func(u *config.Upstream) { u.Credentials = basicCreds }, basicEnv)
	f.reg.user, f.reg.pass = "alice", "s3cret-pass"
	f.mux.hosts["registry.example"] = mixedRegistry(f)
	basic := basicHeader("alice", "s3cret-pass")

	f.mustGet(t, "/v2/a/manifests/1") // Basic up front, 401, token, retry
	n := len(f.mux.requests("registry.example"))

	// Bearer under /v2/ does not stop Basic under /simple/.
	f.mustGet(t, "/simple/pkg/")
	reqs := f.mux.requests("registry.example")
	if len(reqs) != n+1 || reqs[n].auth != basic {
		t.Fatalf("/simple/ requests = %+v, want one with Basic up front", reqs[n:])
	}

	// Under /v2/, Basic is no longer sent unasked.
	f.mustGet(t, "/v2/b/manifests/1")
	for _, r := range f.mux.requests("registry.example")[n+1:] {
		if !strings.Contains(r.url, "/token") && r.auth == basic {
			t.Errorf("Basic sent unasked to %s", r.url)
		}
	}

	// Both schemes offered, the token refused: Basic is tried once more,
	// and from then on sent up front under /v2/ again.
	n = len(f.mux.requests("registry.example"))
	f.mustGet(t, "/v2/basic/manifests/1")
	reqs = f.mux.requests("registry.example")[n:]
	var auths []string
	for _, r := range reqs {
		auths = append(auths, r.auth)
	}
	if len(reqs) != 4 || reqs[0].auth != "" || !strings.HasPrefix(reqs[2].auth, "Bearer ") || reqs[3].auth != basic {
		t.Fatalf("requests = %q, want none, token (Basic), Bearer, Basic", auths)
	}
	n = len(f.mux.requests("registry.example"))
	f.mustGet(t, "/v2/basic/manifests/2")
	if reqs := f.mux.requests("registry.example")[n:]; len(reqs) != 1 || reqs[0].auth != basic {
		t.Errorf("after Basic worked: %+v, want one request with Basic", reqs)
	}
}

func TestBasicOnlyChallengeAfterBearer(t *testing.T) {
	// An upstream that turned to Basic under a path where bearer tokens
	// worked (or lied about it) costs one round trip, not the request.
	f := newAuthFixture(t, func(u *config.Upstream) { u.Credentials = basicCreds }, basicEnv)
	f.reg.user, f.reg.pass = "alice", "s3cret-pass"
	f.mustGet(t, "/v2/a/manifests/1")
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok && u == "alice" && p == "s3cret-pass" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	n := len(f.mux.requests("registry.example"))
	f.mustGet(t, "/v2/z/manifests/1")
	if reqs := f.mux.requests("registry.example")[n:]; len(reqs) != 2 || reqs[0].auth != "" {
		t.Errorf("requests = %+v, want an unauthenticated one, then Basic", reqs)
	}

	// Without credentials a Basic challenge is returned as is.
	g := newAuthFixture(t, nil, nil)
	g.mux.hosts["registry.example"] = f.mux.hosts["registry.example"]
	if code, _, err := g.get(t, regBase+"/simple/x/"); err != nil || code != http.StatusUnauthorized {
		t.Errorf("anonymous Basic challenge = %d, %v", code, err)
	}
}

func TestBearerFailureFallsBackToBasic(t *testing.T) {
	// The realm is not allowed, but the 401 offers Basic too.
	f := newAuthFixture(t, func(u *config.Upstream) { u.Credentials = basicCreds }, basicEnv)
	f.mustGet(t, "/v2/a/manifests/1") // marks /v2/ as a bearer path
	f.reg.realm = "https://evil.example/token"
	calls := 0
	f.mux.hosts["registry.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 1 {
			if _, _, ok := r.BasicAuth(); ok {
				_, _ = io.WriteString(w, "ok")
				return
			}
		}
		w.Header().Add("WWW-Authenticate", f.reg.challenge(r.URL.Path))
		w.Header().Add("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	// The first request carried no Basic (/v2/ is a bearer path now).
	f.mustGet(t, "/v2/q/manifests/1")
	if calls != 2 {
		t.Errorf("registry calls = %d, want 2", calls)
	}
}

func TestRedirectToUpstreamIsNotAnswered(t *testing.T) {
	// An artifact host redirecting to the upstream must not make the retry
	// carry credentials to the artifact host.
	f := newAuthFixture(t, func(u *config.Upstream) {
		u.Credentials = basicCreds
		u.ArtifactHosts = []string{"files.example"}
	}, basicEnv)
	f.mux.hosts["files.example"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, regBase+"/v2/a/blobs/x", http.StatusFound)
	})
	resp, done, err := f.client.roundTrip(context.Background(), KindArtifact, "https://files.example/blob", nil)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(resp)
	done(false)
	if resp.StatusCode != http.StatusUnauthorized || f.reg.tokens() != 0 {
		t.Errorf("status %d, tokens %d; want the 401 unanswered", resp.StatusCode, f.reg.tokens())
	}
	for _, r := range f.mux.requests("files.example") {
		if r.auth != "" {
			t.Errorf("artifact host got Authorization %q", r.auth)
		}
	}
}
