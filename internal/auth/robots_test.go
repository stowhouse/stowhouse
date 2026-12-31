package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// robotStore wraps an in-memory store, counting touches and failing on
// demand.
type robotStore struct {
	meta.RobotTokens
	touches  atomic.Int64
	failGen  atomic.Bool
	failList atomic.Bool
	failTch  atomic.Bool
}

var errStore = errors.New("store down")

func (s *robotStore) RobotTokenGeneration(ctx context.Context) (int64, error) {
	if s.failGen.Load() {
		return 0, errStore
	}
	return s.RobotTokens.RobotTokenGeneration(ctx)
}

func (s *robotStore) ListUnrevokedRobotTokens(ctx context.Context) ([]meta.RobotToken, int64, error) {
	if s.failList.Load() {
		return nil, 0, errStore
	}
	return s.RobotTokens.ListUnrevokedRobotTokens(ctx)
}

func (s *robotStore) TouchRobotToken(ctx context.Context, name string, at time.Time) error {
	s.touches.Add(1)
	if s.failTch.Load() {
		return errStore
	}
	return s.RobotTokens.TouchRobotToken(ctx, name, at)
}

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// syncLog is a concurrency-safe log buffer.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// robotEnv is an Authenticator over a robot token store.
type robotEnv struct {
	store *robotStore
	clk   *clock
	log   *syncLog
	a     *Authenticator
}

func newRobotEnv(t *testing.T, anonymous bool, seed ...meta.RobotToken) *robotEnv {
	t.Helper()
	e := &robotEnv{store: &robotStore{RobotTokens: testutil.NewStore()}, clk: &clock{t: t0}, log: &syncLog{}}
	for _, tok := range seed {
		e.create(t, tok)
	}
	a, err := New(Options{
		Config: testConfig(t, anonymous, ""), RobotTokens: e.store, Now: e.clk.now,
		Logger: slog.New(slog.NewJSONHandler(e.log, nil)), RobotPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	return e
}

// robot returns a robot token named name for secret on repositories,
// with scopes.
func robot(name, secret string, repos, scopes []string) meta.RobotToken {
	return meta.RobotToken{Name: name, SHA256: Hash(secret), Repositories: repos, Scopes: scopes, CreatedAt: t0, CreatedBy: "admin"}
}

func (e *robotEnv) create(t *testing.T, tok meta.RobotToken) {
	t.Helper()
	if _, err := e.store.CreateRobotToken(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
}

// get reads npm with authz and returns the status and body.
func (e *robotEnv) get(t *testing.T, authz string) (int, string) {
	t.Helper()
	rec := do(t, e.a.Middleware("npm", principalEcho), "", authz)
	return rec.Code, rec.Body.String()
}

const tokRobot = "stw_robot_token_for_ci"

func TestRobotTokenAuthenticates(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"npm"}, []string{"read", "write"}))
	for _, authz := range []string{"Bearer " + tokRobot, basic("__token__:" + tokRobot), basic("anyone:" + tokRobot), tokRobot} {
		if code, body := e.get(t, authz); code != 200 || body != "ci-bot" {
			t.Errorf("%q: %d %q", authz, code, body)
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tokRobot)
	if id, err := e.a.Identify(req); err != nil || id != (TokenIdentity{Name: "ci-bot", Read: true, Write: true, Robot: true}) {
		t.Errorf("Identify = %+v, %v", id, err)
	}
	// Not granted pypi.
	if rec := do(t, e.a.Middleware("pypi", principalEcho), "", "Bearer "+tokRobot); rec.Code != 403 {
		t.Errorf("pypi: %d", rec.Code)
	}
	if code, _ := e.get(t, "Bearer stw_unknown_robot"); code != 401 {
		t.Errorf("unknown token: %d", code)
	}
}

func TestRobotTokenExpiry(t *testing.T) {
	tok := robot("short", tokRobot, []string{"*"}, []string{"read"})
	tok.ExpiresAt = t0.Add(time.Hour)
	e := newRobotEnv(t, true, tok)
	if code, _ := e.get(t, "Bearer "+tokRobot); code != 200 {
		t.Fatalf("before expiry: %d", code)
	}
	e.clk.add(time.Hour)
	// Expired is invalid (401), even with anonymous read on: a broken
	// client fails loudly rather than reading as anonymous.
	if code, _ := e.get(t, "Bearer "+tokRobot); code != 401 {
		t.Errorf("at expiry: %d, want 401", code)
	}
}

func TestRobotTokenRevoke(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}),
		robot("other", "stw_other_robot", []string{"*"}, []string{"read"}))
	if code, _ := e.get(t, "Bearer "+tokRobot); code != 200 {
		t.Fatalf("before revoke: %d", code)
	}
	// Forget stops it at once, before any load.
	e.a.ForgetRobotToken(Hash(tokRobot))
	e.a.ForgetRobotToken(Hash(tokRobot)) // already gone: no-op
	e.a.ForgetRobotToken("not hex")
	if code, _ := e.get(t, "Bearer "+tokRobot); code != 401 {
		t.Errorf("after forget: %d, want 401", code)
	}
	if code, _ := e.get(t, "Bearer stw_other_robot"); code != 200 {
		t.Errorf("other token after forget: %d", code)
	}
	// Revoked in the store: a load leaves it out.
	if _, err := e.store.RevokeRobotToken(t.Context(), "other", t0); err != nil {
		t.Fatal(err)
	}
	if err := e.a.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.get(t, "Bearer stw_other_robot"); code != 401 {
		t.Errorf("after revoke and load: %d, want 401", code)
	}
}

// TestRobotTokenPoll checks Run picks up a token created and one revoked
// in the store within the poll interval, as another replica would.
func TestRobotTokenPoll(t *testing.T) {
	e := newRobotEnv(t, false)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitCode := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if code, _ := e.get(t, "Bearer "+tokRobot); code == want {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("token never answered %d", want)
	}
	waitCode(401)
	e.create(t, robot("ci-bot", tokRobot, []string{"npm"}, []string{"read"}))
	waitCode(200)
	if _, err := e.store.RevokeRobotToken(t.Context(), "ci-bot", t0); err != nil {
		t.Fatal(err)
	}
	waitCode(401)
	if !strings.Contains(e.log.String(), "auth: robot tokens loaded") {
		t.Errorf("no load logged: %s", e.log.String())
	}
}

func TestRobotTokenNameOfFileToken(t *testing.T) {
	// "all" is a configuration token; a robot token of that name is
	// refused, the configuration's still works.
	e := newRobotEnv(t, false, robot("all", tokRobot, []string{"*"}, []string{"read"}))
	if code, _ := e.get(t, "Bearer "+tokRobot); code != 401 {
		t.Errorf("robot named like a file token: %d, want 401", code)
	}
	if code, body := e.get(t, "Bearer "+tokAll); code != 200 || body != "all" {
		t.Errorf("file token: %d %q", code, body)
	}
	if !strings.Contains(e.log.String(), "a token in the configuration has its name") {
		t.Errorf("clash not logged: %s", e.log.String())
	}
	if !e.a.FileTokenNamed("all") || e.a.FileTokenNamed("ci-bot") {
		t.Error("FileTokenNamed")
	}
}

// TestRobotTokenTouch checks last use is written at most once per
// TouchInterval per token, asynchronously, and that a failed write is
// logged without failing the request.
func TestRobotTokenTouch(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}))
	use := func() {
		t.Helper()
		if code, _ := e.get(t, "Bearer "+tokRobot); code != 200 {
			t.Fatalf("request refused: %d", code)
		}
		e.a.robots.touches.Wait()
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { _, _ = e.get(t, "Bearer "+tokRobot) })
	}
	wg.Wait()
	e.a.robots.touches.Wait()
	if n := e.store.touches.Load(); n != 1 {
		t.Fatalf("20 concurrent uses wrote last use %d times, want 1", n)
	}
	e.clk.add(30 * time.Second)
	use()
	if n := e.store.touches.Load(); n != 1 {
		t.Errorf("a use 30s later wrote: %d touches", n)
	}
	e.clk.add(31 * time.Second)
	use()
	if n := e.store.touches.Load(); n != 2 {
		t.Errorf("a use 61s later: %d touches, want 2", n)
	}
	got, err := e.store.GetRobotToken(t.Context(), "ci-bot")
	if err != nil || !got.LastUsedAt.Equal(t0.Add(61*time.Second)) {
		t.Errorf("stored last use %v, %v", got.LastUsedAt, err)
	}

	e.store.failTch.Store(true)
	e.clk.add(2 * time.Minute)
	use()
	if !strings.Contains(e.log.String(), "recording last use failed") {
		t.Errorf("failed touch not logged: %s", e.log.String())
	}

	// A replica starting after a recent use does not write again at once.
	e2 := &robotEnv{store: e.store, clk: &clock{t: t0.Add(90 * time.Second)}, log: &syncLog{}}
	a2, err := New(Options{Config: testConfig(t, false, ""), RobotTokens: e2.store, Now: e2.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	e2.a = a2
	before := e.store.touches.Load()
	if code, _ := e2.get(t, "Bearer "+tokRobot); code != 200 {
		t.Fatalf("second replica: %d", code)
	}
	a2.robots.touches.Wait()
	if e.store.touches.Load() != before {
		t.Error("second replica touched within a minute of the stored last use")
	}
}

func TestRobotTokenLoadFailure(t *testing.T) {
	store := &robotStore{RobotTokens: testutil.NewStore()}
	store.failGen.Store(true)
	log := &syncLog{}
	a, err := New(Options{Config: testConfig(t, false, ""), RobotTokens: store, Logger: slog.New(slog.NewJSONHandler(log, nil))})
	if err != nil {
		t.Fatalf("a store failure kept the node from starting: %v", err)
	}
	if code := do(t, a.Middleware("npm", principalEcho), "", "Bearer "+tokAll).Code; code != 200 {
		t.Errorf("file token with the store down: %d", code)
	}
	if err := a.ApplyRobotTokens(t.Context()); !errors.Is(err, errStore) {
		t.Errorf("apply: %v", err)
	}
	if n := strings.Count(log.String(), "robot tokens: load failed"); n != 1 {
		t.Errorf("logged %d times, want once per distinct error", n)
	}
	store.failGen.Store(false)
	store.failList.Store(true)
	if err := a.ApplyRobotTokens(t.Context()); !errors.Is(err, errStore) {
		t.Errorf("apply with list failing: %v", err)
	}
	store.failList.Store(false)
	if err := a.ApplyRobotTokens(t.Context()); err != nil {
		t.Errorf("apply after recovery: %v", err)
	}
	if !loaderQuiet(a) {
		t.Error("lastErr not cleared")
	}
}

// loaderQuiet reports whether the robot loader has no error remembered.
func loaderQuiet(a *Authenticator) bool {
	a.robots.mu.Lock()
	defer a.robots.mu.Unlock()
	return a.robots.lastErr == ""
}

func TestRobotTokensWithoutStore(t *testing.T) {
	a, err := New(Options{Config: testConfig(t, false, "")})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyRobotTokens(t.Context()); err != nil {
		t.Error(err)
	}
	a.ForgetRobotToken(Hash(tokRobot))
	// Run returns at once with neither a tokens file nor a store.
	done := make(chan struct{})
	go func() { a.Run(t.Context()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
}

func TestRobotPollIntervalDefaults(t *testing.T) {
	cfg := testConfig(t, false, "")
	a, err := New(Options{Config: cfg, RobotTokens: testutil.NewStore()})
	if err != nil {
		t.Fatal(err)
	}
	if a.robots.interval != cfg.RuntimeRepositories.PollInterval.Std() {
		t.Errorf("interval %s, want runtime_repositories.poll_interval", a.robots.interval)
	}
	cfg.RuntimeRepositories.PollInterval = 0
	if a, err = New(Options{Config: cfg, RobotTokens: testutil.NewStore()}); err != nil || a.robots.interval != DefaultRobotPollInterval {
		t.Errorf("interval %s, %v, want the default", a.robots.interval, err)
	}
}

// TestRobotTokenForgetKeepsSet: forgetting one token leaves the rest of the
// set as it was, with the owners and projects that polls compare.
func TestRobotTokenForgetKeepsSet(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}))
	set := *e.a.robots.set.Load()
	set.owners = map[int64]tokenOwner{1: {role: meta.UserRoleAdmin}}
	set.projects = map[string][]string{"team": {"npm"}}
	e.a.robots.set.Store(&set)
	e.a.ForgetRobotToken(Hash(tokRobot))
	want := set
	want.byDigest = map[[sha256.Size]byte]*entry{}
	if got := e.a.robots.set.Load(); !reflect.DeepEqual(*got, want) {
		t.Errorf("set after forgetting its token = %+v, want %+v", *got, want)
	}
}
