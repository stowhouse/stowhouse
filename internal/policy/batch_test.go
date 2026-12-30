package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// publishedMap is a Provider answering from a map, safe for concurrent use,
// counting calls.
func publishedMap(m map[string]time.Time, calls *atomic.Int64) Provider {
	return ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		calls.Add(1)
		return VersionInfo{Coordinates: c, Published: m[c.Version]}, nil
	})
}

// strip clears what legitimately differs between equal evaluations made by
// different calls.
func strip(rs []Result) []Result {
	out := slices.Clone(rs)
	for i := range out {
		out[i].Rules = slices.Clone(out[i].Rules)
		for j := range out[i].Rules {
			out[i].Rules[j].Duration = 0
		}
	}
	return out
}

func TestEvaluateManyMatchesEvaluate(t *testing.T) {
	week := 7 * 24 * time.Hour
	pub := map[string]time.Time{
		"1.0.0": t0.Add(-30 * 24 * time.Hour), // old: allow
		"2.0.0": t0.Add(-time.Hour),           // young: deny until pub+week
		"3.0.0": {},                           // unknown: on_error
	}
	dry := minAgeRule(week)
	dry.Name, dry.DryRun = "age-dry", true
	rules := []config.Rule{osvRule("osv"), minAgeRule(week), dry}
	cs := []coord.Coordinates{npm("x", "1.0.0"), npm("x", "2.0.0"), npm("x", "3.0.0"), npm("evil", "1.0.0")}
	// Longer than the young version's wait, so its expiry is its maturity.
	ttl := 30 * 24 * time.Hour

	var want []Result
	{
		store := newFakeStore()
		syncedFeed(store, "npm", `"e1"`, allVersions("evil", "MAL-1"))
		e, _ := newTestEngine(t, store, &clock{t: t0}, ttl, rules...)
		var calls atomic.Int64
		for _, c := range cs {
			r, err := e.Evaluate(context.Background(), c, publishedMap(pub, &calls))
			if err != nil {
				t.Fatal(err)
			}
			// The one difference: which of the two was asked.
			if r.Listed {
				t.Errorf("Evaluate(%s) is listed", c)
			}
			r.Listed = true
			want = append(want, r)
		}
	}

	store := newFakeStore()
	syncedFeed(store, "npm", `"e1"`, allVersions("evil", "MAL-1"))
	e, rec := newTestEngine(t, store, &clock{t: t0}, ttl, rules...)
	var calls atomic.Int64
	got, err := e.EvaluateMany(context.Background(), cs, publishedMap(pub, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(strip(got), strip(want)) {
		t.Fatalf("EvaluateMany =\n%+v\nwant (from Evaluate)\n%+v", got, want)
	}
	if store.batchGets != 1 || store.batchPuts != 1 || store.gets != 0 || store.puts != 0 {
		t.Errorf("store calls: batch gets %d puts %d, single gets %d puts %d; want one batch get and put",
			store.batchGets, store.batchPuts, store.gets, store.puts)
	}
	if calls.Load() != int64(len(cs)) {
		t.Errorf("provider calls %d, want %d", calls.Load(), len(cs))
	}
	if len(rec.evals) != len(cs) || len(rec.rules) != len(cs)*len(rules) {
		t.Errorf("observed %d evaluations and %d rules, want %d and %d", len(rec.evals), len(rec.rules), len(cs), len(cs)*len(rules))
	}
	// 3.0.0 failed (no publish time) and is not cached; the rest are, the
	// young one only until it matures.
	if n := len(store.decisions); n != 3 {
		t.Errorf("%d cached decisions, want 3", n)
	}
	if got[1].ExpiresAt != pub["2.0.0"].Add(week) || !got[2].ExpiresAt.IsZero() {
		t.Errorf("expiries %v, %v", got[1].ExpiresAt, got[2].ExpiresAt)
	}
	if !slices.Equal(got[0].DryRunFindings, nil) || !slices.Equal(got[1].DryRunFindings, []string{"age-dry"}) {
		t.Errorf("dry-run findings %v, %v", got[0].DryRunFindings, got[1].DryRunFindings)
	}

	// Second call: the cached three are hits, read in one batch; 3.0.0 is
	// evaluated again.
	calls.Store(0)
	again, err := e.EvaluateMany(context.Background(), cs, publishedMap(pub, &calls))
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range again {
		if r.FromCache != (i != 2) {
			t.Errorf("result %d FromCache %v", i, r.FromCache)
		}
		if r.Verdict != got[i].Verdict || r.Rule != got[i].Rule || r.Reason != got[i].Reason ||
			!slices.Equal(r.DryRunFindings, got[i].DryRunFindings) {
			t.Errorf("cached result %d = %+v, want the fresh %+v", i, r, got[i])
		}
	}
	if calls.Load() != 1 || store.batchGets != 2 {
		t.Errorf("provider calls %d, batch gets %d; want 1, 2", calls.Load(), store.batchGets)
	}
	if !again[1].WouldRefuse() && !again[1].Refused() {
		t.Error("cached young version lost its findings")
	}
}

func TestEvaluateManyCacheFailures(t *testing.T) {
	week := 7 * 24 * time.Hour
	pub := map[string]time.Time{"1.0.0": t0.Add(-30 * 24 * time.Hour), "2.0.0": t0.Add(-30 * 24 * time.Hour)}
	cs := []coord.Coordinates{npm("x", "1.0.0"), npm("x", "2.0.0")}
	var calls atomic.Int64

	t.Run("read", func(t *testing.T) {
		store := newFakeStore()
		store.getErr = errors.New("db down")
		e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, minAgeRule(week))
		got, err := e.EvaluateMany(context.Background(), cs, publishedMap(pub, &calls))
		if err != nil || len(got) != 2 || got[0].Verdict != Allow {
			t.Fatalf("results %+v, %v", got, err)
		}
		for _, ev := range rec.evals {
			if ev.CacheErr == nil {
				t.Error("cache read failure not reported")
			}
		}
		if store.batchPuts != 1 {
			t.Errorf("batch puts %d: results should still be cached", store.batchPuts)
		}
	})
	t.Run("write", func(t *testing.T) {
		store := newFakeStore()
		store.putErr = errors.New("db read-only")
		e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, minAgeRule(week))
		got, err := e.EvaluateMany(context.Background(), cs, publishedMap(pub, &calls))
		if err != nil || got[0].Verdict != Allow || !got[0].ExpiresAt.IsZero() {
			t.Fatalf("results %+v, %v", got, err)
		}
		for _, ev := range rec.evals {
			if ev.CacheErr == nil || !strings.Contains(ev.CacheErr.Error(), "write decision cache") {
				t.Errorf("cache write failure not reported: %v", ev.CacheErr)
			}
		}
	})
	t.Run("disabled", func(t *testing.T) {
		store := newFakeStore()
		e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(week))
		if _, err := e.EvaluateMany(context.Background(), cs, publishedMap(pub, &calls)); err != nil {
			t.Fatal(err)
		}
		if store.batchGets != 0 || store.batchPuts != 0 {
			t.Errorf("cache used while disabled: %d gets, %d puts", store.batchGets, store.batchPuts)
		}
	})
	t.Run("feed state failure", func(t *testing.T) {
		store := newFakeStore()
		store.feedErr = errors.New("db down")
		e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, osvRule("osv"))
		got, err := e.EvaluateMany(context.Background(), cs, nil)
		if err != nil || got[0].Verdict != Deny {
			t.Fatalf("results %+v, %v; want fail-closed deny", got, err)
		}
		if store.batchGets != 0 || store.batchPuts != 0 || rec.evals[0].CacheErr == nil {
			t.Errorf("cache key failure: gets %d puts %d, CacheErr %v", store.batchGets, store.batchPuts, rec.evals[0].CacheErr)
		}
	})
}

func TestEvaluateManyInputs(t *testing.T) {
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour)
	got, err := e.EvaluateMany(context.Background(), nil, nil)
	if err != nil || len(got) != 0 {
		t.Errorf("empty batch = %+v, %v", got, err)
	}
	if _, err := e.EvaluateMany(context.Background(), []coord.Coordinates{npm("x", "1.0.0"), {Ecosystem: "npm", Name: "x"}}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("batch with a versionless coordinate: err %v, want ErrInvalid", err)
	}
	if err := CheckCoordinates(npm("x", "1.0.0")); err != nil {
		t.Errorf("CheckCoordinates(valid) = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ce := newEngine(Options{Repo: "r", Store: newFakeStore()}, []boundRule{
		bound("c", fixedRule{err: context.Canceled, ctx: cancel}, false),
	}, (&clock{t: t0}).now)
	cs := make([]coord.Coordinates, 50)
	for i := range cs {
		cs[i] = npm("x", fmt.Sprintf("1.0.%d", i))
	}
	if _, err := ce.EvaluateMany(ctx, cs, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled batch: err %v, want context.Canceled", err)
	}
}

// TestEvaluateManyConcurrency checks misses are evaluated in parallel, but
// never more than Options.Concurrency at once.
func TestEvaluateManyConcurrency(t *testing.T) {
	var inFlight, peak atomic.Int64
	p := ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		inFlight.Add(-1)
		return VersionInfo{Coordinates: c, Published: t0.Add(-30 * 24 * time.Hour)}, nil
	})
	e, err := New(Options{Repo: "r", Rules: []config.Rule{minAgeRule(time.Hour)}, DecisionCacheTTL: time.Hour,
		Store: newFakeStore(), Now: (&clock{t: t0}).now, Concurrency: 3})
	if err != nil {
		t.Fatal(err)
	}
	cs := make([]coord.Coordinates, 30)
	for i := range cs {
		cs[i] = npm("x", fmt.Sprintf("1.0.%d", i))
	}
	if _, err := e.EvaluateMany(context.Background(), cs, p); err != nil {
		t.Fatal(err)
	}
	if got := peak.Load(); got < 2 || got > 3 {
		t.Errorf("peak concurrency %d, want 2..3", got)
	}
	if _, err := New(Options{Repo: "r", Store: newFakeStore(), Concurrency: -1}); err == nil {
		t.Error("negative concurrency accepted")
	}
}

func TestEvaluateUpload(t *testing.T) {
	week := 7 * 24 * time.Hour
	c := coord.Coordinates{Ecosystem: "pypi", Name: "six", Version: "1.17.0"}
	const file = "six-1.17.0.tar.gz"
	young, old := t0.Add(-time.Hour), t0.Add(-2*week)
	dry := minAgeRule(week)
	dry.DryRun = true
	open := minAgeRule(week)
	open.OnError = config.FailOpen
	tests := []struct {
		name     string
		rules    []config.Rule
		uploaded time.Time
		verdict  Verdict
		rule     string
		reason   string
		findings []string
		observed int
	}{
		{"young", []config.Rule{osvRule("osv"), minAgeRule(week)}, young, Deny, "age",
			"file six-1.17.0.tar.gz uploaded 2026-11-21T11:00:00Z, 1h ago, under the minimum age 7d; allowed from 2026-11-28T11:00:00Z", nil, 1},
		{"old", []config.Rule{minAgeRule(week)}, old, Allow, "",
			"allowed; age: file six-1.17.0.tar.gz uploaded 2026-11-07T12:00:00Z, at least the minimum age 7d", nil, 1},
		{"dry run", []config.Rule{dry}, young, Allow, "", "allowed; dry-run rule age would deny: file six-1.17.0.tar.gz uploaded", []string{"age"}, 1},
		{"no time fail-closed", []config.Rule{minAgeRule(week)}, time.Time{}, Deny, "age",
			"rule age could not decide, denied (fail-closed): policy: publish time unknown for file six-1.17.0.tar.gz of pypi:six@1.17.0", nil, 1},
		{"no time fail-open", []config.Rule{open}, time.Time{}, Allow, "", "allowed (fail-open)", nil, 1},
		{"no min-age rule", []config.Rule{osvRule("osv")}, young, Allow, "", "allowed: no min-age rule", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newFakeStore()
			e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, tt.rules...)
			res, err := e.EvaluateUpload(context.Background(), c, file, tt.uploaded)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.verdict || res.Rule != tt.rule || !strings.Contains(res.Reason, tt.reason) ||
				!slices.Equal(res.DryRunFindings, tt.findings) {
				t.Errorf("result %v %q %q %v, want %v %q containing %q, findings %v",
					res.Verdict, res.Rule, res.Reason, res.DryRunFindings, tt.verdict, tt.rule, tt.reason, tt.findings)
			}
			if len(rec.rules) != tt.observed || len(rec.evals) != 0 {
				t.Errorf("observed %d rules and %d evaluations, want %d and 0", len(rec.rules), len(rec.evals), tt.observed)
			}
			if store.gets+store.puts+store.batchGets+store.batchPuts != 0 {
				t.Error("EvaluateUpload used the decision cache")
			}
		})
	}
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, minAgeRule(week))
	if _, err := e.EvaluateUpload(context.Background(), coord.Coordinates{Ecosystem: "pypi", Name: "six"}, file, old); !errors.Is(err, ErrInvalid) {
		t.Errorf("versionless: err %v, want ErrInvalid", err)
	}
}

// TestCachedDryRunFindings checks a single Evaluate stores the dry-run
// findings and a cache hit returns them.
func TestCachedDryRunFindings(t *testing.T) {
	store := newFakeStore()
	dry := minAgeRule(7 * 24 * time.Hour)
	dry.DryRun = true
	e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, dry)
	c := npm("x", "1.0.0")
	fresh, err := e.Evaluate(context.Background(), c, published(t0.Add(-time.Hour), nil))
	if err != nil {
		t.Fatal(err)
	}
	cached, err := e.Evaluate(context.Background(), c, published(t0.Add(-time.Hour), nil))
	if err != nil {
		t.Fatal(err)
	}
	if !cached.FromCache || !slices.Equal(cached.DryRunFindings, []string{"age"}) || !slices.Equal(fresh.DryRunFindings, []string{"age"}) {
		t.Errorf("fresh %v, cached %v (FromCache %v)", fresh.DryRunFindings, cached.DryRunFindings, cached.FromCache)
	}
	if !cached.WouldRefuse() {
		t.Error("cached result does not report its dry-run finding")
	}
	var d meta.Decision
	for _, v := range store.decisions {
		d = v
	}
	if !slices.Equal(d.DryRunFindings, []string{"age"}) {
		t.Errorf("stored findings %v", d.DryRunFindings)
	}
}

// A listing reads its package's advisories once, not for each version, and
// does not keep a failed read or anything past the call.
func TestEvaluateManyReadsAdvisoriesOnce(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	syncedFeed(store, "npm", `"e1"`, allVersions("evil", "MAL-1"))
	e, err := New(Options{Repo: "npmjs", Rules: []config.Rule{osvRule("osv")}, Store: store, Concurrency: 1, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	var cs []coord.Coordinates
	for i := range 50 {
		cs = append(cs, npm("evil", fmt.Sprintf("1.%d.0", i)), npm("good", fmt.Sprintf("1.%d.0", i)))
	}
	judge := func(wantReads int, want map[string]Verdict) {
		t.Helper()
		store.maliciousGets = 0
		res, err := e.EvaluateMany(ctx, cs, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range res {
			if r.Verdict != want[cs[i].Name] {
				t.Fatalf("%s: %s, want %s", cs[i], r.Verdict, want[cs[i].Name])
			}
		}
		if store.maliciousGets != wantReads {
			t.Errorf("read the advisories %d times, want %d", store.maliciousGets, wantReads)
		}
	}
	judge(2, map[string]Verdict{"evil": Deny, "good": Allow})
	store.malicious["npm"] = []meta.MaliciousRecord{allVersions("good", "MAL-2")}
	judge(2, map[string]Verdict{"evil": Allow, "good": Deny})
	store.maliciousErr = errors.New("db down")
	judge(len(cs), map[string]Verdict{"evil": Deny, "good": Deny})
}

// Versions whose keys differ, whatever their order, are looked up under
// their own.
func TestEvaluateManyKeysInTurn(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	approval := Approval{ID: "a1", Repo: AllRepos, Package: "x", Versions: []string{"2.0.0"}, Rules: []string{"age"}, Reason: "r", Expires: t0.Add(24 * time.Hour)}
	e, err := New(Options{Repo: "npmjs", Rules: []config.Rule{minAgeRule(7 * 24 * time.Hour)}, Store: store, DecisionCacheTTL: time.Hour,
		Approvals: StaticApprovals{approval}, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	cs := []coord.Coordinates{npm("x", "1.0.0"), npm("x", "2.0.0"), npm("x", "3.0.0")}
	for _, cached := range []bool{false, true} {
		res, err := e.EvaluateMany(ctx, cs, published(t0.Add(-time.Hour), nil))
		if err != nil {
			t.Fatal(err)
		}
		for i, want := range []Verdict{Deny, Allow, Deny} {
			if res[i].Verdict != want || res[i].FromCache != cached {
				t.Errorf("%s: %s, cached %t; want %s, %t", cs[i], res[i].Verdict, res[i].FromCache, want, cached)
			}
		}
	}
	single, err := e.Evaluate(ctx, cs[2], published(t0.Add(-time.Hour), nil))
	if err != nil || !single.FromCache {
		t.Errorf("Evaluate does not find what EvaluateMany cached: %+v, %v", single, err)
	}
}
