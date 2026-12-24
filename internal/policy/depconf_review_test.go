package policy

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeReviews is a ReviewSource holding decisions in memory and recording
// every hold it is told of.
type fakeReviews struct {
	mu        sync.Mutex
	decisions map[string]Review
	held      []meta.HeldNameRecord
}

func newFakeReviews() *fakeReviews { return &fakeReviews{decisions: map[string]Review{}} }

// decide records a decision about an npm name.
func (f *fakeReviews) decide(rule, name, decision, by string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decisions[rule+"\x00npm\x00"+name] = Review{Decision: decision, By: by}
}

func (f *fakeReviews) Review(rule, eco, name string) Review {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.decisions[rule+"\x00"+eco+"\x00"+name]
}

func (f *fakeReviews) Held(r meta.HeldNameRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held = append(f.held, r)
}

func (f *fakeReviews) holds() []meta.HeldNameRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]meta.HeldNameRecord(nil), f.held...)
}

// TestDependencyConfusionReviews holds a typosquat, records it in the
// queue, and then answers what an admin decided: an approval allows the
// name, a refusal denies it, and each decision misses the name's cached
// decisions without disturbing other names.
func TestDependencyConfusionReviews(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	reviews := newFakeReviews()
	rule := depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"acme-tool", "@acme/*"}})
	e, err := New(Options{Repo: "proxy", Rules: []config.Rule{rule}, DecisionCacheTTL: time.Hour, Store: newFakeStore(), Now: clk.now, Reviews: reviews})
	if err != nil {
		t.Fatal(err)
	}
	c := npm("Acme-Tol", "1.0.0")
	res, err := e.Evaluate(ctx, c, nil)
	if err != nil || res.Verdict != Hold || !strings.Contains(res.Reason, "approves it") {
		t.Fatalf("pending = %+v, %v", res, err)
	}
	if !HeldName(rule.Type, res.Verdict, res.Reason) || HeldName(config.RuleMinAge, res.Verdict, res.Reason) {
		t.Errorf("a held name is not recognised: %+v", res)
	}
	hs := reviews.holds()
	if len(hs) != 1 || hs[0] != (meta.HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: "acme-tol", Repo: "proxy",
		SimilarTo: "acme-tool", Reason: res.Reason, Time: t0}) {
		t.Fatalf("holds = %+v", hs)
	}
	if res, _ := e.Evaluate(ctx, c, nil); !res.FromCache || res.Verdict != Hold {
		t.Fatalf("second evaluation = %+v, want the cached hold", res)
	}
	other := npm("acme-toll", "1.0.0")
	if res, _ := e.Evaluate(ctx, other, nil); res.Verdict != Hold {
		t.Fatalf("other = %+v", res)
	}

	reviews.decide("confusion", "acme-tol", meta.HeldApproved, "alice")
	res, _ = e.Evaluate(ctx, c, nil)
	if res.Verdict != Allow || res.FromCache || !strings.Contains(res.Reason, "approved by alice") {
		t.Fatalf("approved = %+v", res)
	}
	if res, _ := e.Evaluate(ctx, other, nil); !res.FromCache || res.Verdict != Hold {
		t.Errorf("an approval of another name missed the cache: %+v", res)
	}
	reviews.decide("confusion", "acme-tol", meta.HeldRefused, "bob")
	res, _ = e.Evaluate(ctx, c, nil)
	if res.Verdict != Deny || res.FromCache || !strings.Contains(res.Reason, "refused by bob") {
		t.Fatalf("refused = %+v", res)
	}
	if !HeldName(rule.Type, res.Verdict, res.Reason) {
		t.Errorf("a name refused in the queue is not recognised: %+v", res)
	}
	if res, _ := e.Evaluate(ctx, npm("@acme/y", "1.0.0"), nil); res.Verdict != Deny || HeldName(rule.Type, res.Verdict, res.Reason) {
		t.Errorf("an internal name is taken for one of the queue: %+v", res)
	}
	if n := len(reviews.holds()); n != 2 {
		t.Errorf("holds recorded = %d, want 2 (only the pending evaluations)", n)
	}

	// A decision never lets an internal name through: it applies to the
	// similarity check only.
	reviews.decide("confusion", "acme-tool", meta.HeldApproved, "alice")
	reviews.decide("confusion", "@acme/x", meta.HeldApproved, "alice")
	for _, name := range []string{"acme-tool", "@acme/x"} {
		if res, _ := e.Evaluate(ctx, npm(name, "1.0.0"), nil); res.Verdict != Deny {
			t.Errorf("approved internal name %s = %+v", name, res)
		}
	}
	// Another rule's decision is not this rule's.
	reviews.decide("elsewhere", "acme-toll", meta.HeldApproved, "alice")
	clk.add(2 * time.Hour)
	if res, _ := e.Evaluate(ctx, other, nil); res.Verdict != Hold {
		t.Errorf("another rule's approval = %+v", res)
	}
}

// TestDependencyConfusionReviewsDeny checks that similar_to_internal: deny
// neither queues names nor reads decisions: operators chose not to review.
func TestDependencyConfusionReviewsDeny(t *testing.T) {
	ctx := context.Background()
	reviews := newFakeReviews()
	reviews.decide("confusion", "acme-tol", meta.HeldApproved, "alice")
	rule := depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"acme-tool"}, SimilarToInternal: config.SimilarDeny})
	e, err := New(Options{Repo: "proxy", Rules: []config.Rule{rule}, Store: newFakeStore(), Now: (&clock{t: t0}).now, Reviews: reviews})
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := e.Evaluate(ctx, npm("acme-tol", "1.0.0"), nil); res.Verdict != Deny {
		t.Errorf("deny mode = %+v", res)
	}
	if n := len(reviews.holds()); n != 0 {
		t.Errorf("holds recorded in deny mode = %d", n)
	}
	if tok, err := e.rules[0].impl.StateToken(ctx, npm("acme-tol", "1.0.0")); err != nil || tok != "" {
		t.Errorf("StateToken in deny mode = %q, %v", tok, err)
	}
}
