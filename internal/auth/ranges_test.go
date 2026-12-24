package auth

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	inside  = "10.1.2.3:4000"
	outside = "203.0.113.9:4000"
)

func TestSourcesAllow(t *testing.T) {
	some := newSources([]string{"10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32"})
	for ip, want := range map[string]bool{
		"10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false, "192.0.2.7": true, "192.0.2.8": false,
		"::ffff:10.1.2.3": true, "::ffff:11.1.2.3": false, "2001:db8:1::5": true, "2001:db9::5": false,
		// What audit.ClientIP returns for a peer that is no address.
		"": false, "@": false, "not an address": false, "10.1.2.3:80": false, "10.1.2": false,
	} {
		if got := some.allow(ip); got != want {
			t.Errorf("allow(%q) = %v, want %v", ip, got, want)
		}
		if !newSources(nil).allow(ip) {
			t.Errorf("no ranges refuse %q", ip)
		}
		if newSources([]string{"nonsense"}).allow(ip) {
			t.Errorf("a range that does not parse allows %q", ip)
		}
	}
	if newSources([]string{"0.0.0.0/0"}).allow("2001:db8::1") {
		t.Error("every IPv4 address includes an IPv6 one")
	}
}

// rangesEnv is an Authenticator with a token of every kind, each accepted from
// 10.0.0.0/8 only and granted everything its kind can have.
type rangesEnv struct {
	a      *Authenticator
	obs    *recordingObserver
	logs   *syncLog
	clock  *fakeClock
	store  *robotStore
	tokens map[string]string // by kind

	mu       sync.Mutex
	refusals []AddressRefusal
}

func newRangesEnv(t *testing.T, anonymous bool, opts ...func(*Options)) *rangesEnv {
	t.Helper()
	e := &rangesEnv{obs: newObserver(), logs: &syncLog{}, clock: newClock(), store: &robotStore{RobotTokens: testutil.NewStore()}}
	e.clock.t = time.Now()
	idp := testutil.NewOIDCProvider(t, "unused", false)
	ranges := []string{"10.0.0.0/8"}
	cfg := testConfig(t, anonymous, "")
	cfg.Auth.Tokens = append(cfg.Auth.Tokens, config.Token{Name: "static", SHA256: Hash("stw_static-secret"),
		Repositories: []string{"*"}, Scopes: []string{"admin"}, AllowedCIDRs: ranges})
	cfg.Auth.Federation = []config.FederationRule{{Name: "ci", Issuer: idp.URL, Audience: "stowhouse", MaxTokenLifetime: config.Duration(time.Hour),
		Claims: map[string]config.ClaimPatterns{"repository": {"acme/app"}}, Repositories: []string{"*"}, Scopes: []string{"read", "write"}, AllowedCIDRs: ranges}}
	cfg.Auth.TokenExchange.KeyFile = exchangeKey(t, testExchangeKey)
	cfg.Auth.DownloadLinks.KeyFile = exchangeKey(t, testExchangeKey)
	now := e.clock.Now()
	if _, err := e.store.CreateRobotToken(t.Context(), meta.RobotToken{Name: "robot", SHA256: Hash("stw_robot-old-secret"), Repositories: []string{"*"},
		Scopes: []string{"admin"}, AllowedCIDRs: ranges, CreatedAt: now, CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.RotateRobotToken(t.Context(), meta.RobotTokenRotation{Name: "robot", FromSHA256: Hash("stw_robot-old-secret"),
		SHA256: Hash("stw_robot-new-secret"), At: now, PreviousExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	o := Options{Config: cfg, Observer: e.obs, Now: e.clock.Now, RobotTokens: e.store, Logger: slog.New(slog.NewJSONHandler(e.logs, nil)),
		FailureBurst: 1000,
		OnAddressRefused: func(_ context.Context, ref AddressRefusal) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.refusals = append(e.refusals, ref)
		}}
	for _, f := range opts {
		f(&o)
	}
	var err error
	if e.a, err = New(o); err != nil {
		t.Fatal(err)
	}
	e.tokens = map[string]string{"static": "stw_static-secret", "robot": "stw_robot-new-secret", "robot, replaced secret": "stw_robot-old-secret", //nolint:gosec // Test secrets.
		"workload": idp.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main"))}
	rec := e.serve(t, e.a.ExchangeHandler(), http.MethodPost, ExchangePath, inside, "Bearer "+e.tokens["workload"])
	_, tok, _ := strings.Cut(rec.Body.String(), `"token":"`)
	tok, _, _ = strings.Cut(tok, `"`)
	if rec.Code != http.StatusOK || tok == "" {
		t.Fatalf("exchange inside the ranges: %d %s", rec.Code, rec.Body.String())
	}
	e.tokens["exchanged"] = tok
	return e
}

func (e *rangesEnv) serve(t *testing.T, h http.Handler, method, path, remote, authz string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	req.RemoteAddr = remote
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func sameAnswer(a, b *httptest.ResponseRecorder) bool {
	return a.Code == b.Code && a.Body.String() == b.Body.String() && maps.EqualFunc(a.Header(), b.Header(), slices.Equal[[]string])
}

// TestAllowedCIDRs: a token of any kind is accepted from its ranges, and from
// elsewhere answered as an unknown one is, by every guard and every way to
// resolve an identity, also where anonymous read is on.
func TestAllowedCIDRs(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		e := newRangesEnv(t, anonymous)
		status := func(err error) int {
			if err != nil {
				return http.StatusUnauthorized
			}
			return http.StatusOK
		}
		doors := map[string]struct {
			method string
			h      http.Handler
		}{
			"read":        {http.MethodGet, e.a.Middleware("npm", principalEcho)},
			"hosted read": {http.MethodGet, e.a.WritableMiddleware("npm", principalEcho)},
			"write":       {http.MethodPut, e.a.WritableMiddleware("npm", principalEcho)},
			"group read":  {http.MethodGet, e.a.GroupMiddleware("npm", principalEcho)},
			"group write": {http.MethodPut, e.a.GroupMiddleware("npm", principalEcho)},
			"metrics":     {http.MethodGet, e.a.RequireAll(principalEcho)},
			"identify": {http.MethodGet, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := e.a.Identify(r)
				w.WriteHeader(status(err))
			})},
			"authenticate": {http.MethodPost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := e.a.Authenticate(r)
				w.WriteHeader(status(err))
			})},
		}
		for kind, tok := range e.tokens {
			for name, door := range doors {
				if rec := e.serve(t, door.h, door.method, "/repository/npm/x", inside, "Bearer "+tok); rec.Code != http.StatusOK {
					t.Errorf("%s, %s, inside: %d %s", kind, name, rec.Code, rec.Body.String())
				}
				got := e.serve(t, door.h, door.method, "/repository/npm/x", outside, "Bearer "+tok)
				if want := e.serve(t, door.h, door.method, "/repository/npm/x", outside, "Bearer stw_nobody-has-this"); got.Code != http.StatusUnauthorized || !sameAnswer(got, want) {
					t.Errorf("%s, %s, outside: %d %v %s; an unknown token gets %d %v %s", kind, name,
						got.Code, got.Header(), got.Body.String(), want.Code, want.Header(), want.Body.String())
				}
				// As a peer that is no address, such as a Unix socket's.
				if rec := e.serve(t, door.h, door.method, "/repository/npm/x", "@", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
					t.Errorf("%s, %s, no address: %d", kind, name, rec.Code)
				}
			}
		}
		if n, want := e.obs.failure("npm/"+ReasonAddress), 2*5*len(e.tokens); n != want {
			t.Errorf("anonymous %v: %d refusals counted by address, want %d", anonymous, n, want)
		}
	}
}

// TestAllowedCIDRsExchange: the exchange endpoint does not tell a token from
// elsewhere from one that is none.
func TestAllowedCIDRsExchange(t *testing.T) {
	e := newRangesEnv(t, false)
	h := e.a.ExchangeHandler()
	unknown := e.serve(t, h, http.MethodPost, ExchangePath, outside, "Bearer stw_nobody-has-this")
	for kind, tok := range e.tokens {
		if got := e.serve(t, h, http.MethodPost, ExchangePath, outside, "Bearer "+tok); got.Code != http.StatusUnauthorized || !sameAnswer(got, unknown) {
			t.Errorf("%s: %d %s", kind, got.Code, got.Body.String())
		}
	}
	if n := e.obs.failure("/" + ReasonAddress); n != len(e.tokens) {
		t.Errorf("%d refusals counted by address, want %d", n, len(e.tokens))
	}
}

// TestAllowedCIDRsFollowRule: an exchanged token goes by the ranges its rule
// has now.
func TestAllowedCIDRsFollowRule(t *testing.T) {
	e := newRangesEnv(t, false)
	rules := slices.Clone(e.a.cfg.Auth.Federation)
	rules[0].AllowedCIDRs = []string{"203.0.113.0/24"}
	fed, err := newFederation(e.a, rules, e.a.fileKeySet)
	if err != nil {
		t.Fatal(err)
	}
	e.a.fed.Store(fed)
	h := e.a.Middleware("npm", principalEcho)
	for remote, want := range map[string]int{inside: http.StatusUnauthorized, outside: http.StatusOK} {
		if rec := e.serve(t, h, http.MethodGet, "/", remote, "Bearer "+e.tokens["exchanged"]); rec.Code != want {
			t.Errorf("from %s: %d, want %d", remote, rec.Code, want)
		}
	}
}

// TestAllowedCIDRsLinks: a download link works from where the token it was
// given to does, a link given to who came with a link too, and from elsewhere
// it is answered as a forged one.
func TestAllowedCIDRsLinks(t *testing.T) {
	e := newRangesEnv(t, false)
	const path = "/repository/npm/a.zip"
	var query string
	h := e.a.Middleware("npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = e.a.LinkQuery(r, "npm", "a.zip")
		principalEcho(w, r)
	}))
	for kind, tok := range e.tokens {
		e.serve(t, h, http.MethodGet, path, inside, "Bearer "+tok)
		for range 2 {
			link := query
			if link == "" {
				t.Fatalf("%s: no link", kind)
			}
			forged := e.serve(t, h, http.MethodGet, path+link[:len(link)-4]+"AAAA", outside, "")
			if got := e.serve(t, h, http.MethodGet, path+link, outside, ""); got.Code != http.StatusUnauthorized || !sameAnswer(got, forged) {
				t.Errorf("%s: a link from elsewhere: %d %s", kind, got.Code, got.Body.String())
			}
			if rec := e.serve(t, h, http.MethodGet, path+link, inside, ""); rec.Code != http.StatusOK {
				t.Errorf("%s: a link from the ranges: %d %s", kind, rec.Code, rec.Body.String())
			}
		}
	}
	if n, want := e.obs.failure("npm/"+ReasonAddress), 2*len(e.tokens); n != want {
		t.Errorf("%d refused links counted, want %d", n, want)
	}
	// The most ranges, at their longest, still fit.
	var most []string
	for range config.MaxAllowedCIDRs {
		most = append(most, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
	}
	id := Identity{e: newEntry(PrincipalPrefix+"rule:"+strings.Repeat("s", maxSubject), []string{"*"}, []string{"read"}, nil)}
	id.e.from = newSources(most)
	req := httptest.NewRequestWithContext(WithIdentity(t.Context(), id), http.MethodGet, path, nil)
	if q := e.a.LinkQuery(req, "npm", "a.zip"); len(q)-len(linkParam)-2 > maxLinkLen {
		t.Errorf("a link of %d bytes is refused as too long", len(q))
	}
}

// TestAllowedCIDRsTold: the operator learns which token was used from where,
// once a minute for each address; the client pays with its failure budget, and
// the attempt is no use of the token.
func TestAllowedCIDRsTold(t *testing.T) {
	const burst = 5
	e := newRangesEnv(t, false, func(o *Options) { o.FailureBurst, o.FailureRefill = burst, time.Hour })
	h := e.a.Middleware("npm", principalEcho)
	robot := "Bearer " + e.tokens["robot"]
	for i := range burst + 1 {
		want := http.StatusUnauthorized
		if i == burst {
			want = http.StatusTooManyRequests
		}
		if rec := e.serve(t, h, http.MethodGet, "/", outside, robot); rec.Code != want {
			t.Errorf("attempt %d: %d, want %d", i, rec.Code, want)
		}
	}
	e.a.robots.touches.Wait()
	if n := e.store.touches.Load(); n != 0 {
		t.Errorf("a refused token was recorded as used %d times", n)
	}
	want := AddressRefusal{Principal: "robot", Repo: "npm", ClientIP: "203.0.113.9", Allowed: []string{"10.0.0.0/8"}}
	if len(e.refusals) != 1 || e.refusals[0].Principal != want.Principal || e.refusals[0].Repo != want.Repo ||
		e.refusals[0].ClientIP != want.ClientIP || !slices.Equal(e.refusals[0].Allowed, want.Allowed) {
		t.Errorf("told %+v, want %+v once", e.refusals, want)
	}
	log := e.logs.String()
	if strings.Count(log, "not in its allowed_cidrs") != 1 || !strings.Contains(log, `"principal":"robot","client_ip":"203.0.113.9"`) ||
		strings.Count(log, `"reason":"address"`) != burst {
		t.Errorf("log:\n%s", log)
	}
	if strings.Contains(log, "stw_") {
		t.Error("the token is in the log")
	}
	e.serve(t, h, http.MethodGet, "/", "198.51.100.1:1", robot)
	e.clock.Advance(addressNoteInterval)
	e.serve(t, h, http.MethodGet, "/", "198.51.100.1:1", robot)
	if len(e.refusals) != 3 {
		t.Errorf("told %d times, want again for another address and after a minute", len(e.refusals))
	}
}

// TestAllowedCIDRsBehindProxy: the address is the one the trusted proxies
// report, and a header of anybody else counts for nothing.
func TestAllowedCIDRsBehindProxy(t *testing.T) {
	e := newRangesEnv(t, false, func(o *Options) {
		o.Config.Server.TrustedProxies = []string{"192.0.2.1/32"}
		o.TrustedProxies = o.Config.Server.TrustedProxyPrefixes()
	})
	h := e.a.Middleware("npm", principalEcho)
	for _, tt := range []struct {
		what, remote, forwarded string
		want                    int
	}{
		{"client in the ranges", "192.0.2.1:1", "10.1.2.3", 200},
		{"mapped client in the ranges", "192.0.2.1:1", "::ffff:10.1.2.3", 200},
		{"client elsewhere", "192.0.2.1:1", "203.0.113.9", 401},
		{"client that claims to be another proxy's", "192.0.2.1:1", "10.1.2.3, 203.0.113.9", 401},
		{"no proxy", "203.0.113.9:1", "10.1.2.3", 401},
		{"the proxy itself", "192.0.2.1:1", "", 401},
		{"no address in the header", "192.0.2.1:1", "unknown", 401},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = tt.remote
		req.Header.Set("Authorization", "Bearer "+e.tokens["static"])
		for _, k := range []string{"X-Real-Ip", "Forwarded", "True-Client-Ip"} {
			req.Header.Set(k, "10.1.2.3")
		}
		if tt.forwarded != "" {
			req.Header.Set("X-Forwarded-For", tt.forwarded)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("%s: %d, want %d", tt.what, rec.Code, tt.want)
		}
	}
}
