package policy

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

func newDryRunEngine(t *testing.T, store *fakeStore, clk *clock, dryRun bool, rules ...config.Rule) (*Engine, *recorder) {
	t.Helper()
	rec := &recorder{}
	e, err := New(Options{Repo: "npmjs", Rules: rules, DecisionCacheTTL: time.Hour, Store: store, Now: clk.now, Observer: rec, DryRun: dryRun})
	if err != nil {
		t.Fatal(err)
	}
	return e, rec
}

func TestRepositoryDryRun(t *testing.T) {
	week := 7 * 24 * time.Hour
	young := published(t0.Add(-time.Hour), nil)
	old := published(t0.Add(-2*week), nil)
	tests := []struct {
		name         string
		dryRun       bool
		p            Provider
		wantVerdict  Verdict
		wantFindings []string
	}{
		// osv-malicious is fail-closed and its feed never synced: an
		// error, which repository dry-run turns into a finding.
		{"enforcing refuses", false, young, Deny, nil},
		{"dry-run allows with every finding", true, young, Allow, []string{"osv", "age"}},
		{"dry-run fail-closed error alone", true, old, Allow, []string{"osv"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, rec := newDryRunEngine(t, newFakeStore(), &clock{t: t0}, tt.dryRun, osvRule("osv"), minAgeRule(week))
			if e.DryRun() != tt.dryRun {
				t.Errorf("DryRun() = %t, want %t", e.DryRun(), tt.dryRun)
			}
			res, err := e.Evaluate(context.Background(), npm("x", "1.0.0"), tt.p)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.wantVerdict || !slices.Equal(res.DryRunFindings, tt.wantFindings) {
				t.Errorf("result %v findings %v, want %v %v (reason %q)", res.Verdict, res.DryRunFindings, tt.wantVerdict, tt.wantFindings, res.Reason)
			}
			if tt.dryRun != res.WouldRefuse() {
				t.Errorf("WouldRefuse() = %t", res.WouldRefuse())
			}
			for _, r := range rec.rules {
				if r.DryRun != tt.dryRun {
					t.Errorf("observed rule %s DryRun %t, want %t", r.Rule, r.DryRun, tt.dryRun)
				}
			}
		})
	}
}

// TestRepositoryDryRunCacheKey checks that toggling repository dry-run does
// not reuse decisions cached under the other setting.
func TestRepositoryDryRunCacheKey(t *testing.T) {
	week := 7 * 24 * time.Hour
	store := newFakeStore()
	clk := &clock{t: t0}
	c := npm("x", "1.0.0")
	young := published(t0.Add(-time.Hour), nil)
	ctx := context.Background()

	enforcing, _ := newDryRunEngine(t, store, clk, false, minAgeRule(week))
	dry, _ := newDryRunEngine(t, store, clk, true, minAgeRule(week))
	ruleDry := minAgeRule(week)
	ruleDry.DryRun = true
	perRule, _ := newDryRunEngine(t, store, clk, false, ruleDry)
	if enforcing.RuleSetHash() == dry.RuleSetHash() || perRule.RuleSetHash() == dry.RuleSetHash() {
		t.Fatal("repository dry-run does not change the rule set hash")
	}

	res, err := enforcing.Evaluate(ctx, c, young)
	if err != nil || res.Verdict != Deny {
		t.Fatalf("enforcing: %v %v", res.Verdict, err)
	}
	res, err = dry.Evaluate(ctx, c, young)
	if err != nil || res.Verdict != Allow || res.FromCache || !slices.Equal(res.DryRunFindings, []string{"age"}) {
		t.Fatalf("dry-run first: %+v %v", res, err)
	}
	res, err = dry.Evaluate(ctx, c, young)
	if err != nil || !res.FromCache || !res.WouldRefuse() {
		t.Fatalf("dry-run cached: %+v %v", res, err)
	}
	res, err = enforcing.Evaluate(ctx, c, young)
	if err != nil || !res.FromCache || res.Verdict != Deny {
		t.Fatalf("enforcing cached: %+v %v", res, err)
	}
}

func TestRepositoryDryRunUpload(t *testing.T) {
	week := 7 * 24 * time.Hour
	for _, dryRun := range []bool{false, true} {
		e, _ := newDryRunEngine(t, newFakeStore(), &clock{t: t0}, dryRun, minAgeRule(week))
		res, err := e.EvaluateUpload(context.Background(), npm("x", "1.0.0"), "x-1.0.0.whl", t0.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if res.Refused() == dryRun || res.WouldRefuse() != dryRun {
			t.Errorf("dryRun %t: verdict %v findings %v", dryRun, res.Verdict, res.DryRunFindings)
		}
	}
}

// TestRepositoryDryRunBoundRules covers newEngine directly: the forced
// dry-run must not modify the caller's rules.
func TestRepositoryDryRunBoundRules(t *testing.T) {
	deny := fixedRule{out: Outcome{Verdict: Deny, Reason: "bad"}}
	rules := []boundRule{bound("d", deny, false)}
	e := newEngine(Options{Repo: "r", Store: newFakeStore(), DryRun: true}, rules, (&clock{t: t0}).now)
	res, err := e.Evaluate(context.Background(), npm("x", "1.0.0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != Allow || res.Reason != "allowed; dry-run rule d would deny: bad" {
		t.Errorf("result %v %q", res.Verdict, res.Reason)
	}
	if rules[0].cfg.DryRun {
		t.Error("newEngine modified the caller's rules")
	}
}
