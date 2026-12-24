package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	tokAll   = "stw_all_repositories_token"
	tokNPM   = "stw_npm_only_token"
	tokFile  = "stw_from_the_tokens_file"
	tokFile2 = "stw_second_file_token"
)

// testConfig returns a validated configuration with repositories npm and
// pypi and two inline tokens: "all" (every repository) and "npm-only".
func testConfig(t testing.TB, anonymous bool, extra string) *config.Config {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: pypi, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}}
auth:
  anonymous_read: %t
  tokens:
    - {name: all, sha256: %s, repositories: ["*"]}
    - {name: npm-only, sha256: %s, repositories: [npm]}
%s`, anonymous, Hash(tokAll), Hash(tokNPM), extra)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// recordingObserver counts failures by "repo/reason" and reloads by outcome.
type recordingObserver struct {
	mu       sync.Mutex
	failures map[string]int
	reloads  map[string]int
	limited  map[string]int
}

func newObserver() *recordingObserver {
	return &recordingObserver{failures: map[string]int{}, reloads: map[string]int{}, limited: map[string]int{}}
}

func (o *recordingObserver) ObserveAuthFailure(repo, reason string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.failures[repo+"/"+reason]++
}

func (o *recordingObserver) ObserveTokensReload(outcome string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.reloads[outcome]++
}

func (o *recordingObserver) ObserveRateLimited(repo, kind string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.limited[repo+"/"+kind]++
}

func (o *recordingObserver) failure(key string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.failures[key]
}

func (o *recordingObserver) reload(outcome string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.reloads[outcome]
}

// principalEcho answers 200 with the request's principal.
var principalEcho = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte(Principal(r.Context())))
})

func do(t *testing.T, h http.Handler, remote, authz string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/x/", nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMiddlewareMatrix(t *testing.T) {
	tests := []struct {
		name      string
		anonymous bool
		repo      string
		authz     string
		code      int
		principal string // body on 200
		reason    string // observed failure reason
	}{
		{name: "closed, no credentials", repo: "npm", code: 401, reason: ReasonMissing},
		{name: "closed, wildcard token, npm", repo: "npm", authz: "Bearer " + tokAll, code: 200, principal: "all"},
		{name: "closed, wildcard token, pypi", repo: "pypi", authz: basic("x:" + tokAll), code: 200, principal: "all"},
		{name: "closed, npm token, npm", repo: "npm", authz: tokNPM, code: 200, principal: "npm-only"},
		{name: "closed, npm token, pypi", repo: "pypi", authz: basic("__token__:" + tokNPM), code: 403, reason: ReasonForbidden},
		{name: "closed, unknown token", repo: "npm", authz: "Bearer stw_wrong", code: 401, reason: ReasonInvalid},
		{name: "closed, malformed", repo: "npm", authz: "Basic %%%", code: 401, reason: ReasonMalformed},
		{name: "open, no credentials", anonymous: true, repo: "npm", code: 200, principal: Anonymous},
		{name: "open, valid token", anonymous: true, repo: "npm", authz: "Bearer " + tokNPM, code: 200, principal: "npm-only"},
		{name: "open, token not granted the repository", anonymous: true, repo: "pypi", authz: "Bearer " + tokNPM, code: 200, principal: "npm-only"},
		{name: "open, unknown token", anonymous: true, repo: "npm", authz: "Bearer stw_wrong", code: 401, reason: ReasonInvalid},
		{name: "open, malformed", anonymous: true, repo: "npm", authz: "Weird x", code: 401, reason: ReasonMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := newObserver()
			a, err := New(Options{Config: testConfig(t, tt.anonymous, ""), Observer: obs})
			if err != nil {
				t.Fatal(err)
			}
			rec := do(t, a.Middleware(tt.repo, principalEcho), "", tt.authz)
			if rec.Code != tt.code {
				t.Fatalf("status %d, want %d: %s", rec.Code, tt.code, rec.Body.String())
			}
			h := rec.Header()
			switch tt.code {
			case 200:
				if rec.Body.String() != tt.principal {
					t.Errorf("principal %q, want %q", rec.Body.String(), tt.principal)
				}
			case 401:
				if got := h.Get("WWW-Authenticate"); got != `Basic realm="stowhouse"` {
					t.Errorf("WWW-Authenticate = %q", got)
				}
			}
			if tt.code != 200 {
				if h.Get("Cache-Control") != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", h.Get("Cache-Control"))
				}
				if tt.code == 403 && h.Get("WWW-Authenticate") != "" {
					t.Error("403 carries a challenge")
				}
				if tt.authz != "" && strings.Contains(rec.Body.String(), strings.TrimPrefix(tt.authz, "Bearer ")) {
					t.Errorf("body echoes the credential: %q", rec.Body.String())
				}
				if obs.failure(tt.repo+"/"+tt.reason) != 1 {
					t.Errorf("failures observed %v, want %s/%s once", obs.failures, tt.repo, tt.reason)
				}
			}
			if a.Required(tt.repo) == tt.anonymous {
				t.Errorf("Required = %t with anonymous_read %t", a.Required(tt.repo), tt.anonymous)
			}
		})
	}
}

func TestRequireAll(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		obs := newObserver()
		a, err := New(Options{Config: testConfig(t, anonymous, ""), Observer: obs})
		if err != nil {
			t.Fatal(err)
		}
		h := a.RequireAll(principalEcho)
		for _, tt := range []struct {
			authz string
			code  int
		}{
			{"", 401}, {"Bearer " + tokNPM, 403}, {"Bearer " + tokAll, 200}, {"Bearer nope", 401},
		} {
			if rec := do(t, h, "", tt.authz); rec.Code != tt.code {
				t.Errorf("anonymous_read %t, %q: status %d, want %d", anonymous, tt.authz, rec.Code, tt.code)
			}
		}
		if obs.failure("/"+ReasonForbidden) != 1 || obs.failure("/"+ReasonMissing) != 1 {
			t.Errorf("failures %v", obs.failures)
		}
	}
}

func TestNilAuthenticatorRequiresNothing(t *testing.T) {
	var a *Authenticator
	if a.Required("npm") {
		t.Error("nil Authenticator requires credentials")
	}
	if got := Principal(context.Background()); got != Anonymous {
		t.Errorf("Principal of a bare context = %q", got)
	}
}

func TestRateLimit(t *testing.T) {
	clk := newClock()
	obs := newObserver()
	a, err := New(Options{
		Config: testConfig(t, false, ""), Observer: obs, Now: clk.Now,
		FailureBurst: 3, FailureRefill: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Middleware("npm", principalEcho)
	const attacker, other = "198.51.100.1:5000", "198.51.100.2:5000"
	for i := range 3 {
		if rec := do(t, h, attacker, "Bearer stw_guess"+fmt.Sprint(i)); rec.Code != 401 {
			t.Fatalf("guess %d: %d", i, rec.Code)
		}
	}
	// Exhausted: even a valid token is refused until the bucket refills,
	// so the limiter is not an oracle.
	rec := do(t, h, attacker, "Bearer "+tokAll)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "10" {
		t.Fatalf("limited client: %d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if obs.failure("npm/"+ReasonRateLimited) != 1 {
		t.Errorf("failures %v", obs.failures)
	}
	if rec := do(t, h, other, "Bearer "+tokAll); rec.Code != 200 {
		t.Errorf("another client: %d", rec.Code)
	}
	// Requests without credentials are never limited: pip and others
	// probe anonymously first.
	if rec := do(t, h, attacker, ""); rec.Code != 401 {
		t.Errorf("anonymous probe from a limited client: %d, want 401", rec.Code)
	}
	clk.Advance(10 * time.Second)
	if rec := do(t, h, attacker, "Bearer "+tokAll); rec.Code != 200 {
		t.Errorf("after refill: %d", rec.Code)
	}
	// Successes and forbidden tokens do not charge the bucket.
	for range 10 {
		do(t, h, attacker, "Bearer "+tokAll)
		do(t, a.Middleware("pypi", principalEcho), attacker, "Bearer "+tokNPM)
	}
	if blocked, _ := a.limit.Blocked("198.51.100.1"); blocked {
		t.Error("valid tokens charged the failure limiter")
	}
}

func TestTrustedProxyClientIP(t *testing.T) {
	cfg := testConfig(t, false, "")
	a, err := New(Options{Config: cfg, FailureBurst: 1, FailureRefill: time.Hour,
		TrustedProxies: cfg.Server.TrustedProxyPrefixes()})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Middleware("npm", principalEcho)
	// No trusted proxies: X-Forwarded-For is ignored, so a client cannot
	// dodge the limit by forging it.
	for _, xff := range []string{"203.0.113.1", "203.0.113.2"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.50:1234"
		req.Header.Set("X-Forwarded-For", xff)
		req.Header.Set("Authorization", "Bearer stw_bad")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if blocked, _ := a.limit.Blocked("192.0.2.50"); !blocked {
		t.Error("forged X-Forwarded-For spread failures over several buckets")
	}
}

func writeTokens(t testing.TB, path string, tokens map[string]string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("tokens:\n")
	for name, tok := range tokens {
		fmt.Fprintf(&b, "  - {name: %s, sha256: %s, repositories: [pypi]}\n", name, Hash(tok))
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	// Rename, as a Kubernetes Secret volume swaps its files atomically.
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func fileConfig(t testing.TB, path string) *config.Config {
	t.Helper()
	return testConfig(t, false, "  tokens_file: "+path+"\n  tokens_file_check_interval: 10ms\n")
}

func TestTokensFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.yaml")
	writeTokens(t, path, map[string]string{"file-a": tokFile})
	obs := newObserver()
	a, err := New(Options{Config: fileConfig(t, path), Observer: obs})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Middleware("pypi", principalEcho)
	check := func(tok string, code int) {
		t.Helper()
		if rec := do(t, h, "", "Bearer "+tok); rec.Code != code {
			t.Fatalf("token %s: %d, want %d", tok, rec.Code, code)
		}
	}
	check(tokFile, 200)
	check(tokAll, 200) // inline tokens stay
	check(tokFile2, 401)
	if a.Tokens() != 3 {
		t.Errorf("Tokens = %d, want 3", a.Tokens())
	}

	if changed, err := a.Reload(t.Context()); changed || err != nil {
		t.Fatalf("unchanged file: Reload = %t, %v", changed, err)
	}

	// Rotate: file-a revoked, file-b added.
	writeTokens(t, path, map[string]string{"file-b": tokFile2})
	if changed, err := a.Reload(t.Context()); !changed || err != nil {
		t.Fatalf("changed file: Reload = %t, %v", changed, err)
	}
	check(tokFile, 401)
	check(tokFile2, 200)

	// An invalid file keeps the last good set.
	if err := os.WriteFile(path, []byte("tokens:\n  - {name: x, sha256: nothex, repositories: [pypi]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Reload(t.Context()); err == nil {
		t.Fatal("invalid file reloaded")
	}
	check(tokFile2, 200)
	// A missing file too.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Reload(t.Context()); err == nil {
		t.Fatal("missing file reloaded")
	}
	check(tokFile2, 200)
	if obs.reload(ReloadOK) != 1 || obs.reload(ReloadError) != 2 {
		t.Errorf("reloads %v, want ok 1, error 2", obs.reloads)
	}
}

func TestNewErrors(t *testing.T) {
	dir := t.TempDir()
	clash := filepath.Join(dir, "clash.yaml")
	if err := os.WriteFile(clash, []byte("tokens:\n  - {name: all, sha256: "+Hash("x")+", repositories: [npm]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		cfg  *config.Config
		want string
	}{
		{"nil config", nil, "Config is required"},
		{"missing tokens file", fileConfig(t, filepath.Join(dir, "absent.yaml")), "no such file"},
		{"name used inline", fileConfig(t, clash), "already used by a token in auth.tokens"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(Options{Config: tt.cfg}); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

// TestTokensFileReloadRace rotates the tokens file while Run polls it and
// requests authenticate concurrently: under -race it checks that reloads
// and lookups share no unsynchronised state, and that a request only ever
// sees a whole token set (the inline token always works).
func TestTokensFileReloadRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.yaml")
	writeTokens(t, path, map[string]string{"file-a": tokFile})
	a, err := New(Options{Config: fileConfig(t, path), FailureBurst: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { a.Run(ctx) })
	h := a.Middleware("pypi", principalEcho)
	var bad atomic.Int64
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				if rec := do(t, h, "", "Bearer "+tokAll); rec.Code != 200 {
					bad.Add(1)
				}
				do(t, h, "", "Bearer "+tokFile)
			}
		})
	}
	for i := range 20 {
		toks := map[string]string{"file-a": tokFile}
		if i%2 == 1 {
			toks = map[string]string{"file-b": tokFile2}
		}
		writeTokens(t, path, toks)
		_, _ = a.Reload(ctx)
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("the inline token failed %d times during reloads", bad.Load())
	}
}
