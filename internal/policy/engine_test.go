package policy

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var t0 = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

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
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type recorder struct {
	mu    sync.Mutex
	rules []RuleResult
	evals []EvaluationEvent
}

func (r *recorder) ObserveRule(_ string, _ coord.Coordinates, rr RuleResult) {
	r.mu.Lock()
	r.rules = append(r.rules, rr)
	r.mu.Unlock()
}

func (r *recorder) ObserveEvaluation(e EvaluationEvent) {
	r.mu.Lock()
	r.evals = append(r.evals, e)
	r.mu.Unlock()
}

func (r *recorder) lastEval() EvaluationEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.evals[len(r.evals)-1]
}

// published returns a Provider reporting the given publish time and
// counting calls.
func published(t time.Time, calls *int) Provider {
	return ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		if calls != nil {
			*calls++
		}
		return VersionInfo{Coordinates: c, Published: t}, nil
	})
}

func npm(name, v string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: "npm", Name: name, Version: v}
}

func minAgeRule(d time.Duration) config.Rule {
	return config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(d), OnError: config.FailClosed}
}

func osvRule(name string) config.Rule {
	return config.Rule{Name: name, Type: config.RuleOSVMalicious, OnError: config.FailClosed}
}

func newTestEngine(t *testing.T, store *fakeStore, clk *clock, ttl time.Duration, rules ...config.Rule) (*Engine, *recorder) {
	t.Helper()
	rec := &recorder{}
	e, err := New(Options{Repo: "npmjs", Rules: rules, DecisionCacheTTL: ttl, Store: store, Now: clk.now, Observer: rec})
	if err != nil {
		t.Fatal(err)
	}
	return e, rec
}

func TestRuleSetHash(t *testing.T) {
	base := []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}
	h := RuleSetHash("npmjs", false, base)
	if len(h) != 64 || h != RuleSetHash("npmjs", false, []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}) {
		t.Fatalf("hash not stable: %s", h)
	}
	variants := map[string]func() (string, []config.Rule){
		"repo":  func() (string, []config.Rule) { return "other", base },
		"order": func() (string, []config.Rule) { return "npmjs", []config.Rule{base[1], base[0]} },
		"min age": func() (string, []config.Rule) {
			return "npmjs", []config.Rule{base[0], minAgeRule(48 * time.Hour)}
		},
		"name": func() (string, []config.Rule) { return "npmjs", []config.Rule{osvRule("osv2"), base[1]} },
		"dry run": func() (string, []config.Rule) {
			r := base[1]
			r.DryRun = true
			return "npmjs", []config.Rule{base[0], r}
		},
		"on error": func() (string, []config.Rule) {
			r := base[0]
			r.OnError = config.FailOpen
			return "npmjs", []config.Rule{r, base[1]}
		},
		"subset": func() (string, []config.Rule) { return "npmjs", base[:1] },
		"empty":  func() (string, []config.Rule) { return "npmjs", nil },
	}
	seen := map[string]string{h: "base"}
	for name, f := range variants {
		repo, rules := f()
		got := RuleSetHash(repo, false, rules)
		if prev, dup := seen[got]; dup {
			t.Errorf("variant %q hashes like %q", name, prev)
		}
		seen[got] = name
	}
	// The repository dry-run setting changes the hash even when every rule
	// is already dry-run, so toggling it always misses the cache.
	allDry := []config.Rule{base[0], base[1]}
	allDry[0].DryRun, allDry[1].DryRun = true, true
	for _, rules := range [][]config.Rule{base, allDry, nil} {
		if RuleSetHash("npmjs", true, rules) == RuleSetHash("npmjs", false, rules) {
			t.Errorf("repository dry-run does not change the hash of %v", rules)
		}
	}
}

func TestMinAge(t *testing.T) {
	week := 7 * 24 * time.Hour
	tests := []struct {
		name        string
		rule        config.Rule
		p           Provider
		wantVerdict Verdict
		wantOutcome Verdict
		wantErr     error
		wantReason  string
		validUntil  time.Time
	}{
		{"old enough", minAgeRule(week), published(t0.Add(-8*24*time.Hour), nil), Allow, Allow, nil, "at least the minimum age 7d", time.Time{}},
		{"exactly old enough", minAgeRule(week), published(t0.Add(-week), nil), Allow, Allow, nil, "", time.Time{}},
		{"too new", minAgeRule(week), published(t0.Add(-26*time.Hour), nil), Deny, Deny, nil, "1d2h ago, under the minimum age 7d; allowed from 2026-11-27T10:00:00Z", t0.Add(-26 * time.Hour).Add(week)},
		{"future publish time", minAgeRule(week), published(t0.Add(time.Hour), nil), Deny, Deny, nil, "-1h ago", t0.Add(time.Hour + week)},
		{"no publish time fail-closed", minAgeRule(week), published(time.Time{}, nil), Deny, Deny, ErrNoPublishTime, "denied (fail-closed)", time.Time{}},
		{"no publish time fail-open", func() config.Rule { r := minAgeRule(week); r.OnError = config.FailOpen; return r }(), published(time.Time{}, nil), Allow, Allow, ErrNoPublishTime, "allowed (fail-open)", time.Time{}},
		{"no provider", minAgeRule(week), nil, Deny, Deny, ErrNoProvider, "", time.Time{}},
		{"provider error", minAgeRule(week), ProviderFunc(func(context.Context, coord.Coordinates) (VersionInfo, error) {
			return VersionInfo{}, errors.New("upstream down")
		}), Deny, Deny, nil, "upstream down", time.Time{}},
		{"dry run too new", func() config.Rule { r := minAgeRule(week); r.DryRun = true; return r }(), published(t0.Add(-time.Hour), nil), Allow, Deny, nil, "allowed; dry-run rule age would deny", t0.Add(-time.Hour + week)},
		{"dry run fail-closed", func() config.Rule { r := minAgeRule(week); r.DryRun = true; return r }(), published(time.Time{}, nil), Allow, Deny, ErrNoPublishTime, "dry-run rule age would deny: rule age could not decide", time.Time{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, rec := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, tt.rule)
			res, err := e.Evaluate(context.Background(), npm("left-pad", "1.3.0"), tt.p)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.wantVerdict || len(res.Rules) != 1 {
				t.Fatalf("result = %+v", res)
			}
			rr := res.Rules[0]
			if rr.Outcome != tt.wantOutcome || rr.Verdict != tt.wantVerdict || rr.DryRun != tt.rule.DryRun {
				t.Errorf("rule result = %+v", rr)
			}
			if tt.wantErr != nil && !errors.Is(rr.Err, tt.wantErr) {
				t.Errorf("rule error %v, want %v", rr.Err, tt.wantErr)
			}
			if !strings.Contains(res.Reason, tt.wantReason) {
				t.Errorf("reason %q does not contain %q", res.Reason, tt.wantReason)
			}
			if !rr.ValidUntil.Equal(tt.validUntil) {
				t.Errorf("valid until %v, want %v", rr.ValidUntil, tt.validUntil)
			}
			if res.Refused() && res.Rule != "age" {
				t.Errorf("deciding rule %q", res.Rule)
			}
			if !res.Refused() && res.Rule != "" {
				t.Errorf("allow names rule %q", res.Rule)
			}
			if len(rec.rules) != 1 || len(rec.evals) != 1 {
				t.Errorf("observed %d rules, %d evals", len(rec.rules), len(rec.evals))
			}
		})
	}
}

func TestMinAgeCacheExpiresWhenVersionMatures(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	clk := &clock{t: t0}
	e, _ := newTestEngine(t, store, clk, 24*time.Hour, minAgeRule(3*24*time.Hour))
	pub := t0.Add(-70 * time.Hour) // matures 2h from now
	calls := 0
	c := npm("fresh", "2.0.0")

	res, _ := e.Evaluate(ctx, c, published(pub, &calls))
	if res.Verdict != Deny || res.FromCache {
		t.Fatalf("first = %+v", res)
	}
	if want := pub.Add(72 * time.Hour); !res.ExpiresAt.Equal(want) {
		t.Errorf("cached until %v, want %v (when the version matures, before the 24h TTL)", res.ExpiresAt, want)
	}
	clk.add(time.Hour)
	res, _ = e.Evaluate(ctx, c, published(pub, &calls))
	if res.Verdict != Deny || !res.FromCache || res.Rule != "age" || !strings.Contains(res.Reason, "under the minimum age") {
		t.Fatalf("cached = %+v", res)
	}
	if calls != 1 {
		t.Errorf("provider called %d times, want 1 (not on a cache hit)", calls)
	}
	clk.add(time.Hour)
	res, _ = e.Evaluate(ctx, c, published(pub, &calls))
	if res.Verdict != Allow || res.FromCache {
		t.Fatalf("after maturing = %+v", res)
	}
	if want := clk.now().Add(24 * time.Hour); !res.ExpiresAt.Equal(want) {
		t.Errorf("allow cached until %v, want TTL %v", res.ExpiresAt, want)
	}
}

func TestErrorsAreNotCached(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, minAgeRule(time.Hour))
	c := npm("x", "1.0.0")
	for i := 0; i < 2; i++ {
		res, _ := e.Evaluate(ctx, c, published(time.Time{}, nil))
		if res.Verdict != Deny || res.FromCache || !res.ExpiresAt.IsZero() {
			t.Fatalf("call %d = %+v", i, res)
		}
	}
	if store.puts != 0 {
		t.Errorf("errored evaluation stored %d decisions", store.puts)
	}
}

func TestCacheDisabled(t *testing.T) {
	store := newFakeStore()
	e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(time.Hour))
	for i := 0; i < 2; i++ {
		if res, _ := e.Evaluate(context.Background(), npm("x", "1.0.0"), published(t0.Add(-2*time.Hour), nil)); res.FromCache {
			t.Fatal("cache used with TTL 0")
		}
	}
	if store.gets != 0 || store.puts != 0 {
		t.Errorf("store used: %d gets, %d puts", store.gets, store.puts)
	}
}

func TestConfigChangeMissesCache(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	clk := &clock{t: t0}
	c := npm("x", "1.0.0")
	p := published(t0.Add(-48*time.Hour), nil)
	e1, _ := newTestEngine(t, store, clk, time.Hour, minAgeRule(24*time.Hour))
	if res, _ := e1.Evaluate(ctx, c, p); res.Verdict != Allow {
		t.Fatalf("e1 = %+v", res)
	}
	e2, _ := newTestEngine(t, store, clk, time.Hour, minAgeRule(72*time.Hour))
	res, _ := e2.Evaluate(ctx, c, p)
	if res.FromCache || res.Verdict != Deny {
		t.Fatalf("after raising min_age = %+v", res)
	}
}

func TestCacheFailuresAreWorkedAround(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	store.getErr = errors.New("db read down")
	store.putErr = errors.New("db write down")
	e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, minAgeRule(time.Hour))
	res, err := e.Evaluate(ctx, npm("x", "1.0.0"), published(t0.Add(-2*time.Hour), nil))
	if err != nil || res.Verdict != Allow || !res.ExpiresAt.IsZero() {
		t.Fatalf("result = %+v, %v", res, err)
	}
	ce := rec.lastEval().CacheErr
	if ce == nil || !strings.Contains(ce.Error(), "db read down") || !strings.Contains(ce.Error(), "db write down") {
		t.Errorf("CacheErr = %v", ce)
	}

	// An unknown verdict in the cache is a miss, not a result.
	store2 := newFakeStore()
	e2, rec2 := newTestEngine(t, store2, &clock{t: t0}, time.Hour, minAgeRule(time.Hour))
	c := npm("y", "1.0.0")
	store2.decisions[decisionKey(c, e2.RuleSetHash())] = meta.Decision{Coordinates: c, RuleSetHash: e2.RuleSetHash(), Verdict: "maybe", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	res, _ = e2.Evaluate(ctx, c, published(t0.Add(-2*time.Hour), nil))
	if res.FromCache || res.Verdict != Allow || rec2.lastEval().CacheErr == nil {
		t.Errorf("unknown cached verdict: %+v, %v", res, rec2.lastEval().CacheErr)
	}
}

func TestEvaluateRejectsBadCoordinates(t *testing.T) {
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour)
	for _, c := range []coord.Coordinates{{Ecosystem: "npm", Name: "x"}, {Ecosystem: "NPM", Name: "x", Version: "1"}} {
		if _, err := e.Evaluate(context.Background(), c, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("Evaluate(%+v) error %v, want ErrInvalid", c, err)
		}
	}
	res, err := e.Evaluate(context.Background(), npm("x", "1.0.0"), nil)
	if err != nil || res.Verdict != Allow || res.Reason != "allowed: no policy rules" {
		t.Errorf("no rules: %+v, %v", res, err)
	}
}

// fixedRule returns a fixed outcome or error, for testing how outcomes
// combine.
type fixedRule struct {
	out Outcome
	err error
	ctx context.CancelFunc
}

func (r fixedRule) Evaluate(context.Context, *Input) (Outcome, error) {
	if r.ctx != nil {
		r.ctx()
	}
	return r.out, r.err
}

func (fixedRule) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

func bound(name string, r Rule, dryRun bool) boundRule {
	return boundRule{cfg: config.Rule{Name: name, Type: "fixed", OnError: config.FailClosed, DryRun: dryRun}, impl: r}
}

func TestCombine(t *testing.T) {
	allow := fixedRule{out: Outcome{Verdict: Allow, Reason: "fine"}}
	hold := fixedRule{out: Outcome{Verdict: Hold, Reason: "wait"}}
	deny := fixedRule{out: Outcome{Verdict: Deny, Reason: "bad"}}
	deny2 := fixedRule{out: Outcome{Verdict: Deny, Reason: "worse"}}
	tests := []struct {
		name      string
		rules     []boundRule
		verdict   Verdict
		rule      string
		reason    string
		evaluated int
		wouldDeny int
	}{
		{"all allow", []boundRule{bound("a", allow, false), bound("b", allow, false)}, Allow, "", "allowed; a: fine; b: fine", 2, 0},
		{"deny beats earlier hold", []boundRule{bound("h", hold, false), bound("d", deny, false)}, Deny, "d", "bad", 2, 0},
		{"first deny decides", []boundRule{bound("d1", deny, false), bound("d2", deny2, false)}, Deny, "d1", "bad", 2, 0},
		{"hold", []boundRule{bound("a", allow, false), bound("h", hold, false)}, Hold, "h", "wait", 2, 0},
		{"dry-run deny then enforced allow", []boundRule{bound("d", deny, true), bound("a", allow, false)}, Allow, "", "allowed; dry-run rule d would deny: bad", 2, 1},
		{"dry-run deny does not hide enforced deny", []boundRule{bound("dd", deny2, true), bound("d", deny, false)}, Deny, "d", "bad", 2, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recorder{}
			clk := &clock{t: t0}
			e := newEngine(Options{Repo: "r", Store: newFakeStore(), Observer: rec}, tt.rules, clk.now)
			res, err := e.Evaluate(context.Background(), npm("x", "1.0.0"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.verdict || res.Rule != tt.rule || res.Reason != tt.reason {
				t.Errorf("result = %v %q %q, want %v %q %q", res.Verdict, res.Rule, res.Reason, tt.verdict, tt.rule, tt.reason)
			}
			if len(res.Rules) != tt.evaluated || len(rec.rules) != tt.evaluated {
				t.Errorf("evaluated %d, observed %d, want %d", len(res.Rules), len(rec.rules), tt.evaluated)
			}
			n := 0
			for _, r := range res.Rules {
				if r.WouldRefuse() {
					n++
				}
			}
			if n != tt.wouldDeny {
				t.Errorf("would-refuse count %d, want %d", n, tt.wouldDeny)
			}
		})
	}
}

func TestEvaluateCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	e := newEngine(Options{Repo: "r", Store: newFakeStore()}, []boundRule{
		bound("c", fixedRule{err: context.Canceled, ctx: cancel}, false),
	}, (&clock{t: t0}).now)
	if _, err := e.Evaluate(ctx, npm("x", "1.0.0"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want context.Canceled", err)
	}
}

func TestNewRejects(t *testing.T) {
	store := newFakeStore()
	bad := []Options{
		{Store: store},
		{Repo: "r"},
		{Repo: "r", Store: store, DecisionCacheTTL: -1},
		{Repo: "r", Store: store, Rules: []config.Rule{{Name: "x", Type: "nope", OnError: config.FailClosed}}},
		{Repo: "r", Store: store, Rules: []config.Rule{{Name: "x", Type: config.RuleMinAge, OnError: config.FailClosed}}},
		{Repo: "r", Store: store, Rules: []config.Rule{{Name: "x", Type: config.RuleOSVMalicious}}},
	}
	for i, o := range bad {
		if _, err := New(o); err == nil {
			t.Errorf("case %d: New succeeded", i)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                                   "0s",
		45 * time.Second:                    "45s",
		7 * 24 * time.Hour:                  "7d",
		26*time.Hour + 3*time.Minute:        "1d2h3m",
		-2 * time.Hour:                      "-2h",
		1500 * time.Millisecond:             "2s",
		24*time.Hour + 59*time.Second + 1e8: "1d59s",
	} {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%v) = %q, want %q", d, got, want)
		}
	}
}
