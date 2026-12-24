package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func syncedFeed(store *fakeStore, eco, etag string, recs ...meta.MaliciousRecord) {
	_ = store.ReplaceMalicious(context.Background(), eco, recs,
		meta.FeedState{Ecosystem: eco, ETag: etag, LastAttempt: t0.Add(-time.Hour), LastSuccess: t0.Add(-time.Hour)})
}

func allVersions(name, id string) meta.MaliciousRecord {
	return meta.MaliciousRecord{
		Ecosystem: "npm", Name: name, ID: id, Summary: "Malicious code in " + name,
		Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}},
	}
}

func TestOSVMalicious(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	syncedFeed(store, "npm", `"v1"`,
		allVersions("@evil/pkg", "MAL-2026-1"),
		meta.MaliciousRecord{Ecosystem: "npm", Name: "typo", ID: "MAL-2026-2", Versions: []string{"1.0.1"}},
		meta.MaliciousRecord{Ecosystem: "npm", Name: "weird", ID: "MAL-2026-3", Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "1.0.0"}}}}},
	)
	syncedFeed(store, "PyPI", `"p1"`, meta.MaliciousRecord{
		Ecosystem: "PyPI", Name: "evil-pkg", ID: "MAL-2026-4", Versions: []string{"1.0"},
	})
	syncedFeed(store, "Maven", `"m1"`,
		meta.MaliciousRecord{Ecosystem: "Maven", Name: "org.x:lib", ID: "MAL-2026-5", Versions: []string{"1.0-SNAPSHOT"}},
		meta.MaliciousRecord{Ecosystem: "Maven", Name: "org.x:early", ID: "MAL-2026-6", Ranges: []meta.Range{{Type: "ECOSYSTEM", Events: []meta.Event{{Introduced: "0"}, {Fixed: "1.0"}}}}},
		meta.MaliciousRecord{Ecosystem: "Maven", Name: "org.x:build", ID: "MAL-2026-7", Versions: []string{"1.0-20261127.120000-3"}},
	)
	mvn := func(name, v string) coord.Coordinates {
		return coord.Coordinates{Ecosystem: "maven", Name: "org.x:" + name, Version: v}
	}
	e, _ := newTestEngine(t, store, &clock{t: t0}, 0, osvRule("osv"))

	tests := []struct {
		c       coord.Coordinates
		verdict Verdict
		reason  string
		err     bool
	}{
		{npm("@evil/pkg", "3.2.1"), Deny, "malicious package: MAL-2026-1 (Malicious code in @evil/pkg)", false},
		{npm("typo", "1.0.1"), Deny, "MAL-2026-2", false},
		{npm("typo", "1.0.2"), Allow, "no OSV malicious-package advisory (npm feed synced 2026-11-21T11:00:00Z)", false},
		{npm("express", "4.21.2"), Allow, "no OSV", false},
		{npm("weird", "not-semver"), Deny, "could not decide, denied (fail-closed)", true},
		{coord.Coordinates{Ecosystem: "pypi", Name: "Evil_Pkg", Version: "1.0.0"}, Deny, "MAL-2026-4", false},
		{coord.Coordinates{Ecosystem: "pypi", Name: "evil.pkg", Version: "1.1"}, Allow, "PyPI feed synced", false},
		{coord.Coordinates{Ecosystem: "oci", Name: "library/alpine", Version: "3.20"}, Deny, "unsupported", true},
		// A timestamped build is judged as its SNAPSHOT version too.
		{mvn("lib", "1.0-20261127.120000-3"), Deny, "MAL-2026-5", false},
		{mvn("lib", "1.1-20261127.120000-3"), Allow, "", false},
		{mvn("early", "1.0-20261127.120000-3"), Deny, "MAL-2026-6", false},
		{mvn("early", "1.1-20261127.120000-3"), Allow, "", false},
		{mvn("build", "1.0-20261127.120000-3"), Deny, "MAL-2026-7", false},
		{mvn("build", "1.0-20261127.120000-4"), Allow, "", false},
	}
	for _, tt := range tests {
		res, err := e.Evaluate(ctx, tt.c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.verdict || !strings.Contains(res.Reason, tt.reason) {
			t.Errorf("%s: %v %q, want %v containing %q", tt.c, res.Verdict, res.Reason, tt.verdict, tt.reason)
		}
		if (res.Rules[0].Err != nil) != tt.err {
			t.Errorf("%s: rule error %v, want error %v", tt.c, res.Rules[0].Err, tt.err)
		}
	}
}

func TestOSVFeedNotSynced(t *testing.T) {
	ctx := context.Background()
	for _, onErr := range []string{config.FailClosed, config.FailOpen} {
		store := newFakeStore()
		r := osvRule("osv")
		r.OnError = onErr
		e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, r)
		res, _ := e.Evaluate(ctx, npm("x", "1.0.0"), nil)
		want := Deny
		if onErr == config.FailOpen {
			want = Allow
		}
		if res.Verdict != want || !errors.Is(res.Rules[0].Err, ErrFeedNotSynced) || !strings.Contains(res.Reason, "never synced") {
			t.Errorf("%s: %+v", onErr, res)
		}
		if store.puts != 0 {
			t.Errorf("%s: unsynced verdict cached", onErr)
		}
	}

	store := newFakeStore()
	store.feedErr = errors.New("db down")
	e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, osvRule("osv"))
	res, _ := e.Evaluate(ctx, npm("x", "1.0.0"), nil)
	if res.Verdict != Deny || rec.lastEval().CacheErr == nil {
		t.Errorf("feed state error: %+v, cache err %v", res, rec.lastEval().CacheErr)
	}
}

// TestOSVFeedChangeInvalidatesCache: a cached allow is not served once the
// feed's records are replaced (seen after FeedStateTTL), even though the
// decision cache TTL has not passed; a 304 that only advances LastSuccess
// keeps the cached decision.
func TestOSVFeedChangeInvalidatesCache(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	clk := &clock{t: t0}
	syncedFeed(store, "npm", `"v1"`)
	e, _ := newTestEngine(t, store, clk, 24*time.Hour, osvRule("osv"))
	c := npm("soon-evil", "1.0.0")

	if res, _ := e.Evaluate(ctx, c, nil); res.Verdict != Allow || res.FromCache {
		t.Fatalf("first = %+v", res)
	}
	if res, _ := e.Evaluate(ctx, c, nil); !res.FromCache {
		t.Fatalf("second not cached: %+v", res)
	}

	// A 304: validators and records unchanged.
	st, _ := store.GetFeedState(ctx, "npm")
	st.LastSuccess = t0.Add(time.Minute)
	_ = store.PutFeedState(ctx, st)
	clk.add(DefaultFeedStateTTL + time.Second)
	if res, _ := e.Evaluate(ctx, c, nil); !res.FromCache {
		t.Fatalf("a not-modified feed invalidated the cache: %+v", res)
	}

	// New data arrives.
	syncedFeed(store, "npm", `"v2"`, allVersions("soon-evil", "MAL-2026-9"))
	if res, _ := e.Evaluate(ctx, c, nil); !res.FromCache {
		t.Fatalf("feed state re-read before FeedStateTTL: %+v", res)
	}
	clk.add(DefaultFeedStateTTL)
	res, _ := e.Evaluate(ctx, c, nil)
	if res.FromCache || res.Verdict != Deny || !strings.Contains(res.Reason, "MAL-2026-9") {
		t.Fatalf("after feed change = %+v", res)
	}
}

func TestOSVTokenWithoutValidators(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	r := &osvMalicious{store: store, feeds: newFeedCache("OSV", store.GetFeedState, 0, (&clock{t: t0}).now)}
	syncedFeed(store, "npm", "")
	a, _ := r.StateToken(ctx, npm("x", "1"))
	_ = store.ReplaceMalicious(ctx, "npm", nil, meta.FeedState{Ecosystem: "npm", LastSuccess: t0})
	b, _ := r.StateToken(ctx, npm("x", "1"))
	if a == b || a == "" {
		t.Errorf("tokens %q and %q: a replace without validators must change the token", a, b)
	}
}

func TestOSVAndMinAgeTogether(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	syncedFeed(store, "npm", `"v1"`, allVersions("evil", "MAL-1"))
	age := minAgeRule(72 * time.Hour)
	age.DryRun = true
	e, rec := newTestEngine(t, store, &clock{t: t0}, time.Hour, osvRule("osv"), age)
	res, _ := e.Evaluate(ctx, npm("evil", "1.0.0"), published(t0.Add(-time.Hour), nil))
	if res.Verdict != Deny || res.Rule != "osv" || len(res.Rules) != 2 || !res.Rules[1].WouldRefuse() {
		t.Fatalf("result = %+v", res)
	}
	if len(rec.rules) != 2 {
		t.Errorf("observed %d rule results", len(rec.rules))
	}
	res, _ = e.Evaluate(ctx, npm("good", "1.0.0"), published(t0.Add(-time.Hour), nil))
	if res.Verdict != Allow || !strings.Contains(res.Reason, "dry-run rule age would deny") {
		t.Fatalf("good = %+v", res)
	}
	// The dry-run finding survives caching in the reason. The version
	// matures in 71h, after the 1h TTL, so the TTL bounds the entry.
	if !res.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("expires %v", res.ExpiresAt)
	}
	cached, _ := e.Evaluate(ctx, npm("good", "1.0.0"), nil)
	if !cached.FromCache || cached.Reason != res.Reason {
		t.Errorf("cached = %+v", cached)
	}
}

func TestGC(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	c := npm("x", "1.0.0")
	_ = store.PutDecision(ctx, meta.Decision{Coordinates: c, RuleSetHash: "a", Verdict: "allow", DecidedAt: t0.Add(-2 * time.Hour), ExpiresAt: t0.Add(-time.Hour)})
	_ = store.PutDecision(ctx, meta.Decision{Coordinates: c, RuleSetHash: "b", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)})
	g, err := NewGC(GCOptions{Store: store, Now: (&clock{t: t0}).now})
	if err != nil {
		t.Fatal(err)
	}

	unlock, _, _ := store.TryLock(ctx, meta.LockDecisionGC)
	if n, ran, err := g.CollectOnce(ctx); n != 0 || ran || err != nil {
		t.Errorf("with lock held: %d, %v, %v", n, ran, err)
	}
	unlock()
	if n, ran, err := g.CollectOnce(ctx); n != 1 || !ran || err != nil {
		t.Errorf("collect: %d, %v, %v", n, ran, err)
	}
	if len(store.decisions) != 1 {
		t.Errorf("%d decisions left, want 1", len(store.decisions))
	}
	if _, err := NewGC(GCOptions{}); err == nil {
		t.Error("NewGC without store succeeded")
	}

	runCtx, cancel := context.WithCancel(ctx)
	g2, _ := NewGC(GCOptions{Store: store, Interval: time.Millisecond, Now: func() time.Time { return t0.Add(2 * time.Hour) }})
	done := make(chan struct{})
	go func() { g2.Run(runCtx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		store.mu.Lock()
		n := len(store.decisions)
		store.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if len(store.decisions) != 0 {
		t.Errorf("Run left %d decisions", len(store.decisions))
	}
}
