package auth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// limitedAuth is an Authenticator with limits on testConfig's tokens, on a
// clock of its own.
func limitedAuth(t *testing.T, anonymous bool, limits config.RateLimits, o Options) (*Authenticator, *fakeClock, *recordingObserver) {
	t.Helper()
	clk, obs := newClock(), newObserver()
	o.Config, o.Now, o.Observer = testConfig(t, anonymous, ""), clk.Now, obs
	o.Config.Server.RateLimits = &limits
	if err := o.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a, clk, obs
}

func limit(rps float64, burst int) *config.RateLimit {
	return &config.RateLimit{RequestsPerSecond: rps, Burst: burst}
}

// codes sends n requests and returns how many had each status.
func codes(t *testing.T, h http.Handler, n int, remote, authz string) map[int]int {
	t.Helper()
	out := map[int]int{}
	for range n {
		out[do(t, h, remote, authz).Code]++
	}
	return out
}

func wantCodes(t *testing.T, what string, got map[int]int, want ...int) {
	t.Helper()
	for ; len(want) > 1; want = want[2:] {
		if code, n := want[0], want[1]; got[code] != n {
			t.Errorf("%s: %v, want %d times %d", what, got, n, code)
		}
	}
}

func TestRateLimitPerPrincipal(t *testing.T) {
	a, clk, obs := limitedAuth(t, false, config.RateLimits{PerPrincipal: limit(0.4, 3)}, Options{})
	h := a.CountRequests(a.Middleware("npm", principalEcho))

	// One bucket, whatever the address.
	wantCodes(t, "first address", codes(t, h, 2, "192.0.2.1:1", "Bearer "+tokAll), 200, 2)
	wantCodes(t, "second address", codes(t, h, 3, "192.0.2.2:1", "Bearer "+tokAll), 200, 1, 429, 2)
	rec := do(t, h, "192.0.2.1:1", "Bearer "+tokAll)
	// 2.5 s to the next token: told to wait no less.
	if got := rec.Header().Get("Retry-After"); rec.Code != 429 || got != "3" {
		t.Errorf("status %d, Retry-After %q; want 429, 3", rec.Code, got)
	}
	if want := `too many requests: the limit of "all" is reached; retry in 3 s` + "\n"; rec.Body.String() != want {
		t.Errorf("body %q, want %q", rec.Body, want)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("headers %v", rec.Header())
	}
	wantCodes(t, "another token, same address", codes(t, h, 1, "192.0.2.1:1", "Bearer "+tokNPM), 200, 1)

	clk.Advance(3 * time.Second)
	wantCodes(t, "after Retry-After", codes(t, h, 2, "192.0.2.1:1", "Bearer "+tokAll), 200, 1, 429, 1)
	clk.Advance(time.Hour)
	wantCodes(t, "refilled no further than the burst", codes(t, h, 4, "192.0.2.1:1", "Bearer "+tokAll), 200, 3, 429, 1)

	if got := obs.limited["npm/"+LimitPrincipal]; got != 5 {
		t.Errorf("observed %d limited requests, want 5 (%v)", got, obs.limited)
	}
	if len(obs.failures) != 0 {
		t.Errorf("a limited request is no failed authentication: %v", obs.failures)
	}
}

// TestRateLimitCannotBeSpentByOthers: requests that prove no principal
// charge none, and the two limiters do not mix.
func TestRateLimitCannotBeSpentByOthers(t *testing.T) {
	a, _, obs := limitedAuth(t, true, config.RateLimits{PerPrincipal: limit(1, 2), Anonymous: limit(1, 2)}, Options{})
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	wantCodes(t, "wrong tokens", codes(t, h, 30, "192.0.2.66:1", "Bearer stw_all"), 401, DefaultFailureBurst, 429, 30-DefaultFailureBurst)
	if len(obs.limited) != 0 {
		t.Errorf("wrong tokens met a request limit: %v", obs.limited)
	}
	wantCodes(t, "the flooding address without credentials", codes(t, h, 3, "192.0.2.66:1", ""), 200, 2, 429, 1)
	wantCodes(t, "the principal", codes(t, h, 3, "192.0.2.1:1", "Bearer "+tokAll), 200, 2, 429, 1)
	// Going past the request limit is no failure: the address may go on.
	codes(t, h, 50, "192.0.2.1:1", "Bearer "+tokAll)
	wantCodes(t, "another token from it", codes(t, h, 1, "192.0.2.1:1", "Bearer "+tokNPM), 200, 1)
}

func TestRateLimitAnonymous(t *testing.T) {
	a, _, obs := limitedAuth(t, true, config.RateLimits{Anonymous: limit(1, 2)},
		Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	get := func(remote, forwarded string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		if forwarded != "" {
			req.Header.Set("X-Forwarded-For", forwarded)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	// A client that is no proxy cannot choose its address.
	for i, want := range []int{200, 200, 429, 429} {
		if got := get("192.0.2.1:1", fmt.Sprintf("198.51.100.%d", i)); got != want {
			t.Errorf("forged address %d: %d, want %d", i, got, want)
		}
	}
	// Behind the proxy each client has its own bucket, and what it sends
	// before the address the proxy adds does not count.
	for i, want := range []int{200, 200, 429} {
		if got := get("10.0.0.1:1", fmt.Sprintf("203.0.113.%d, 192.0.2.7", i)); got != want {
			t.Errorf("client of the proxy, request %d: %d, want %d", i, got, want)
		}
	}
	if got := get("10.0.0.1:1", "192.0.2.8"); got != 200 {
		t.Errorf("another client of the proxy: %d", got)
	}
	// An IPv6 network is one client.
	for i, want := range []int{200, 200, 429} {
		if got := get(fmt.Sprintf("[2001:db8:1:2::%d]:1", i+1), ""); got != want {
			t.Errorf("IPv6 address %d: %d, want %d", i, got, want)
		}
	}
	if got := get("[2001:db8:1:3::1]:1", ""); got != 200 {
		t.Errorf("another /64: %d", got)
	}
	wantCodes(t, "tokens are not limited", codes(t, h, 9, "192.0.2.1:1", "Bearer "+tokAll), 200, 9)
	if got := obs.limited["npm/"+LimitAnonymous]; got != 4 || len(obs.limited) != 1 {
		t.Errorf("observed %v, want 4 anonymous", obs.limited)
	}
}

// TestRateLimitChallenge: the request without credentials that many clients
// send first, to be asked for them, is not charged to their address.
func TestRateLimitChallenge(t *testing.T) {
	a, _, _ := limitedAuth(t, false, config.RateLimits{PerPrincipal: limit(1, 1), Anonymous: limit(1, 1)}, Options{})
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	wantCodes(t, "challenges", codes(t, h, 20, "192.0.2.1:1", ""), 401, 20)
	if n := a.requests.anonymous.size(); n != 0 {
		t.Errorf("%d addresses counted", n)
	}
}

func TestRateLimitOverrides(t *testing.T) {
	a, _, _ := limitedAuth(t, false, config.RateLimits{PerPrincipal: limit(1, 1), Overrides: []config.RateLimitOverride{
		{Principals: []string{"npm-*"}, RequestsPerSecond: 1, Burst: 3},
		{Principals: []string{"all"}, Unlimited: true},
	}}, Options{})
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	wantCodes(t, "pattern", codes(t, h, 5, "", "Bearer "+tokNPM), 200, 3, 429, 2)
	wantCodes(t, "unlimited", codes(t, h, 50, "", "Bearer "+tokAll), 200, 50)
}

// TestRateLimitCountsOnce: a request counts once however often it is
// authenticated, and not at all outside CountRequests or inside Uncounted.
func TestRateLimitCountsOnce(t *testing.T) {
	a, _, _ := limitedAuth(t, true, config.RateLimits{PerPrincipal: limit(1, 2), Anonymous: limit(1, 2)}, Options{})
	twice := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err1 := a.Authenticate(r)
		_, err2 := a.Identify(r)
		if errors.Is(err1, ErrNoCredentials) {
			err1, err2 = a.CountAnonymous(r), a.CountAnonymous(r)
		}
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("one request was both let through and refused: %v, %v", err1, err2)
		}
		var limited *RateLimitedError
		if errors.As(err1, &limited) {
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	for _, authz := range []string{"Bearer " + tokAll, ""} {
		wantCodes(t, "outside "+authz, codes(t, twice, 9, "", authz), 200, 9)
		wantCodes(t, "uncounted "+authz, codes(t, a.CountRequests(a.Uncounted(twice)), 9, "", authz), 200, 9)
		wantCodes(t, "counted "+authz, codes(t, a.CountRequests(twice), 5, "", authz), 200, 2, 429, 3)
	}
	// What a handler asks another repository in process, as a group does.
	inner := a.Middleware("pypi", principalEcho)
	outer := a.CountRequests(a.GroupMiddleware("npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 10 {
			rec := httptest.NewRecorder()
			if inner.ServeHTTP(rec, r); rec.Code != 200 {
				t.Errorf("in process: %d", rec.Code)
			}
		}
		w.WriteHeader(http.StatusOK)
	})))
	wantCodes(t, "group", codes(t, outer, 2, "198.51.100.1:1", ""), 200, 2)
}

// TestRateLimitPersonalTokens: the personal tokens of a user share one limit.
func TestRateLimitPersonalTokens(t *testing.T) {
	store := testutil.NewStore()
	owner := signIn(t, store, meta.UserRoleAdmin, t0).ID
	createOwned(t, store, "laptop", "stw_laptop", owner, config.ScopeRead)
	createOwned(t, store, "desktop", "stw_desktop", owner, config.ScopeRead)
	createOwned(t, store, "service", "stw_service", 0, config.ScopeRead)
	a, _, _ := limitedAuth(t, false, config.RateLimits{PerPrincipal: limit(1, 2)}, Options{RobotTokens: store})
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	for i, tt := range []struct {
		name string
		want int
	}{{"laptop", 200}, {"desktop", 200}, {"desktop", 429}, {"service", 200}, {"laptop", 429}} {
		if got := do(t, h, "", "Bearer stw_"+tt.name).Code; got != tt.want {
			t.Errorf("request %d, of %s: %d, want %d", i, tt.name, got, tt.want)
		}
	}
}

// TestRateLimitOff: without the block nothing is wrapped or kept.
func TestRateLimitOff(t *testing.T) {
	a, err := New(Options{Config: testConfig(t, true, "")})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	h := a.CountRequests(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen++
		if r.Context().Value(countKey{}) != nil {
			t.Error("a request is marked although nothing is limited")
		}
	}))
	do(t, h, "", "")
	if a.requests != nil || seen != 1 {
		t.Errorf("limits %v, seen %d", a.requests, seen)
	}
	var none *Authenticator
	if err := none.CountAnonymous(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)); err != nil {
		t.Errorf("no Authenticator: %v", err)
	}
}

// TestRateLimitLog: refusals are logged at most once a minute, with their
// number, and never with a credential; each reaches OnRateLimited.
func TestRateLimitLog(t *testing.T) {
	var logs testutil.SyncBuffer
	noted := 0
	store := testutil.NewStore()
	createOwned(t, store, "robot", "stw_robot", 0, config.ScopeRead)
	a, clk, _ := limitedAuth(t, false, config.RateLimits{PerPrincipal: limit(0.01, 1), Overrides: []config.RateLimitOverride{
		{Principals: []string{"all", "typo", "robot", "x-*", "oidc:gh:repo:a/b"}, RequestsPerSecond: 0.01, Burst: 1}}},
		Options{Logger: slog.New(slog.NewTextHandler(&logs, nil)), RobotTokens: store,
			OnRateLimited: func(_ *http.Request, principal string) {
				if noted++; principal != "all" {
					t.Errorf("principal %q", principal)
				}
			}})
	if got := logs.String(); !strings.Contains(got, "principals=[typo]") {
		t.Errorf("the unknown principal is not reported alone:\n%s", got)
	}
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	const line = "refused by server.rate_limits"
	codes(t, h, 101, "192.0.2.1:1", "Bearer "+tokAll)
	if got := strings.Count(logs.String(), line); got != 1 {
		t.Errorf("%d lines for 100 refusals", got)
	}
	clk.Advance(limitLogInterval)
	codes(t, h, 5, "192.0.2.1:1", "Bearer "+tokAll)
	got := logs.String()
	if strings.Count(got, line) != 2 || !strings.Contains(got, "refused_since_last_line=100 repo=npm principal=all client_ip=192.0.2.1") {
		t.Errorf("logs:\n%s", got)
	}
	if strings.Contains(got, tokAll) {
		t.Error("a token is in the log")
	}
	if noted != 105 {
		t.Errorf("OnRateLimited called %d times, want 105", noted)
	}
}

// TestRateLimitBounded: a flood of addresses fills the anonymous map to its
// bound, does not scan it for each request, and touches no principal.
func TestRateLimitBounded(t *testing.T) {
	a, clk, _ := limitedAuth(t, true, config.RateLimits{PerPrincipal: limit(0.01, 1), Anonymous: limit(100_000, 2)}, Options{})
	a.requests.anonymous.max = 100
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	wantCodes(t, "principal", codes(t, h, 2, "", "Bearer "+tokAll), 200, 1, 429, 1)
	for i := range 1000 {
		do(t, h, fmt.Sprintf("10.0.%d.%d:1", i/256, i%256), "")
		clk.Advance(time.Millisecond)
	}
	if n := a.requests.anonymous.size(); n > 100 {
		t.Errorf("%d addresses kept, at most 100", n)
	}
	if swept := a.requests.anonymous.lastSweep; clk.Now().Sub(swept) < 100*time.Millisecond {
		t.Errorf("swept %v ago: more than once a second", clk.Now().Sub(swept))
	}
	wantCodes(t, "principal after the flood", codes(t, h, 1, "", "Bearer "+tokAll), 429, 1)
}

// TestRateLimitConcurrent: however many requests race, exactly the burst
// gets through.
func TestRateLimitConcurrent(t *testing.T) {
	a, _, obs := limitedAuth(t, true, config.RateLimits{PerPrincipal: limit(1, 50), Anonymous: limit(1, 50)}, Options{})
	h := a.CountRequests(a.Middleware("npm", principalEcho))
	for _, authz := range []string{"Bearer " + tokAll, ""} {
		var wg sync.WaitGroup
		var mu sync.Mutex
		total := map[int]int{}
		for range 8 {
			wg.Go(func() {
				got := codes(t, h, 25, "192.0.2.1:1", authz)
				mu.Lock()
				defer mu.Unlock()
				for c, n := range got {
					total[c] += n
				}
			})
		}
		wg.Wait()
		wantCodes(t, "racing "+authz, total, 200, 50, 429, 150)
	}
	if obs.limited["npm/"+LimitPrincipal] != 150 || obs.limited["npm/"+LimitAnonymous] != 150 {
		t.Errorf("observed %v", obs.limited)
	}
}
