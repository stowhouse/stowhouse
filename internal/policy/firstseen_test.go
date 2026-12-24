package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// seenFacts is a Provider for a format whose publish time the upstream
// does not vouch for (ADR 0011 as amended).
func seenFacts(pub time.Time) Provider {
	return ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{Coordinates: c, Published: pub, CountFromFirstSeen: true}, nil
	})
}

// TestMinAgeFirstSeen: with CountFromFirstSeen, min-age counts from the
// later of the claimed publish time and the repository's first sight of
// the version, which it records the first time it asks.
func TestMinAgeFirstSeen(t *testing.T) {
	week := 7 * 24 * time.Hour
	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "go", Name: "example.com/m", Version: "v1.0.0"}

	t.Run("backdated", func(t *testing.T) {
		store, clk := newFakeStore(), &clock{t: t0}
		e, _ := newTestEngine(t, store, clk, 0, minAgeRule(week))
		pub := t0.AddDate(-2, 0, 0)
		res, err := e.Evaluate(ctx, c, seenFacts(pub))
		if err != nil {
			t.Fatal(err)
		}
		want := "published " + pub.Format(time.RFC3339) + " upstream, first seen " + t0.Format(time.RFC3339) + ", 0s ago, under the minimum age 7d"
		if res.Verdict != Deny || !strings.Contains(res.Reason, want) || !res.Rules[0].ValidUntil.Equal(t0.Add(week)) {
			t.Fatalf("first sight = %+v, want a refusal %q until %v", res, want, t0.Add(week))
		}
		if got := store.firstSeen["npmjs|"+c.String()]; !got.Equal(t0) {
			t.Errorf("recorded first seen %v, want %v", got, t0)
		}
		clk.add(week - time.Second)
		if res, _ := e.Evaluate(ctx, c, seenFacts(pub)); res.Verdict != Deny {
			t.Errorf("a second before the age = %+v", res)
		}
		clk.add(time.Second)
		if res, _ := e.Evaluate(ctx, c, seenFacts(pub)); res.Verdict != Allow || !strings.Contains(res.Reason, "first seen "+t0.Format(time.RFC3339)+", at least") {
			t.Errorf("once the age has passed = %+v", res)
		}
	})

	t.Run("publish time later than first seen", func(t *testing.T) {
		store := newFakeStore()
		store.firstSeen["npmjs|"+c.String()] = t0.Add(-30 * 24 * time.Hour)
		e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(week))
		pub := t0.Add(-time.Hour)
		res, _ := e.Evaluate(ctx, c, seenFacts(pub))
		if res.Verdict != Deny || !strings.Contains(res.Reason, "published "+pub.Format(time.RFC3339)+", 1h ago") {
			t.Errorf("result = %+v, want a refusal counted from the publish time", res)
		}
	})

	t.Run("no publish time", func(t *testing.T) {
		store := newFakeStore()
		store.firstSeen["npmjs|"+c.String()] = t0.Add(-8 * 24 * time.Hour)
		e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(week))
		res, _ := e.Evaluate(ctx, c, seenFacts(time.Time{}))
		want := "first seen " + t0.Add(-8*24*time.Hour).Format(time.RFC3339) + ", at least the minimum age 7d"
		if res.Verdict != Allow || !strings.Contains(res.Reason, want) {
			t.Errorf("result = %+v, want an allow %q", res, want)
		}
	})

	t.Run("store failure is the rule's error", func(t *testing.T) {
		store := newFakeStore()
		store.seenErr = errors.New("database down")
		e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(week))
		res, _ := e.Evaluate(ctx, c, seenFacts(t0.AddDate(-2, 0, 0)))
		if res.Verdict != Deny || res.Rules[0].Err == nil || !strings.Contains(res.Reason, "database down") {
			t.Errorf("result = %+v, want the fail-closed refusal", res)
		}
	})

	t.Run("other formats record nothing", func(t *testing.T) {
		store := newFakeStore()
		e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(week))
		if res, _ := e.Evaluate(ctx, npm("left-pad", "1.3.0"), published(t0.AddDate(-2, 0, 0), nil)); res.Verdict != Allow {
			t.Errorf("result = %+v", res)
		}
		if len(store.firstSeen) != 0 {
			t.Errorf("first-seen records %v for a format that vouches for its publish time", store.firstSeen)
		}
	})
}

// manySeen is seenFacts as a FirstSeenProvider.
type manySeen struct{ Provider }

func (manySeen) CountsFromFirstSeen() {}

// TestEvaluateManyFirstSeen: a batch whose versions all count from the
// first sight reads the times once, and decides as asking for each does.
// A store that fails the batch leaves the failure to on_error.
func TestEvaluateManyFirstSeen(t *testing.T) {
	week := 7 * 24 * time.Hour
	ctx := context.Background()
	cs := []coord.Coordinates{{Ecosystem: "conda", Name: "a", Version: "1-0.noarch"}, {Ecosystem: "conda", Name: "b", Version: "1-0.noarch"}}
	store := newFakeStore()
	store.firstSeen["npmjs|"+cs[0].String()] = t0.Add(-2 * week)
	e, _ := newTestEngine(t, store, &clock{t: t0}, 0, minAgeRule(week))
	for _, p := range []Provider{seenFacts(time.Time{}), manySeen{seenFacts(time.Time{})}} {
		got, err := e.EvaluateMany(ctx, cs, p)
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Verdict != Allow || got[1].Verdict != Deny || !strings.Contains(got[1].Reason, "first seen "+t0.Format(time.RFC3339)) {
			t.Errorf("results %+v", got)
		}
	}
	if store.batchSeen != 1 {
		t.Errorf("%d batches of first-seen times, want 1", store.batchSeen)
	}
	store.seenErr = errors.New("db down")
	got, err := e.EvaluateMany(ctx, cs, manySeen{seenFacts(time.Time{})})
	if err != nil || got[0].Verdict != Deny || !strings.Contains(got[0].Reason, "db down") {
		t.Errorf("failing store: %+v, %v", got, err)
	}
}

// TestFirstSeenProviderSkipsDecisionCache: verdicts that cost less than a
// cached decision are not cached for such a batch; those of other rules,
// and of other batches, are.
func TestFirstSeenProviderSkipsDecisionCache(t *testing.T) {
	c := []coord.Coordinates{{Ecosystem: "conda", Name: "a", Version: "1-0.noarch"}}
	bulk, plain := Provider(manySeen{seenFacts(time.Time{})}), seenFacts(time.Time{})
	for name, tc := range map[string]struct {
		p     Provider
		rules []config.Rule
		want  int
	}{
		"cheap rules": {bulk, []config.Rule{minAgeRule(time.Hour)}, 0},
		"one is not":  {bulk, []config.Rule{minAgeRule(time.Hour), depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"zz-*"}})}, 1},
		"no promise":  {plain, []config.Rule{minAgeRule(time.Hour)}, 1},
	} {
		store := newFakeStore()
		e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, tc.rules...)
		for range 2 {
			if got, err := e.EvaluateMany(context.Background(), c, tc.p); err != nil || got[0].Verdict != Deny {
				t.Fatalf("%s: %+v, %v", name, got, err)
			}
		}
		if store.batchGets != 2*tc.want || store.batchPuts != tc.want {
			t.Errorf("%s: %d reads and %d writes of decisions, want %d of each kind", name, store.batchGets, store.batchPuts, tc.want)
		}
	}
}
