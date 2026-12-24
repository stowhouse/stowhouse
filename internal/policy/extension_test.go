package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

const needsFactsType = "test-needs-facts"

func init() {
	RegisterRule(needsFactsType, RuleType{
		New: func(config.Rule, RuleDeps) (Rule, error) {
			return fixedRule{out: Outcome{Verdict: Allow, Reason: "ok"}}, nil
		},
		NeedsFacts: true,
	})
}

func TestRegisterRuleStageInvariantMustCoverBothStages(t *testing.T) {
	ctor := func(config.Rule, RuleDeps) (Rule, error) { return fixedRule{}, nil }
	for _, stages := range [][]Stage{{StageMetadata}, {StageArtifact, StagePublish}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("StageInvariant with stages %v did not panic", stages)
				}
			}()
			RegisterRule("x-invariant-"+string(stages[0]), RuleType{New: ctor, Stages: stages, StageInvariant: true})
		}()
	}
}

// TestStageKeyedOnlyByListingAndDownloadRules checks a rule judged only at
// publish or promote does not split the metadata and artifact cache keys.
func TestStageKeyedOnlyByListingAndDownloadRules(t *testing.T) {
	ctx := context.Background()
	c := npm("x", "1.0.0")
	pub := boundRule{cfg: config.Rule{Name: "p", Type: "fixed", OnError: config.FailClosed}, impl: fixedRule{},
		typ: RuleType{Stages: []Stage{StagePublish, StagePromote}}}
	e := newEngine(Options{Repo: "r", Store: newFakeStore()}, []boundRule{pub}, (&clock{t: t0}).now)
	km, _ := e.cacheKey(ctx, c, StageMetadata, nil)
	ka, _ := e.cacheKey(ctx, c, StageArtifact, nil)
	if e.stageKeyed || km != ka {
		t.Errorf("publish-only rule keys by stage: stageKeyed %v", e.stageKeyed)
	}
	art := pub
	art.typ = RuleType{Stages: []Stage{StageArtifact}}
	e = newEngine(Options{Repo: "r", Store: newFakeStore()}, []boundRule{art}, (&clock{t: t0}).now)
	km, _ = e.cacheKey(ctx, c, StageMetadata, nil)
	ka, _ = e.cacheKey(ctx, c, StageArtifact, nil)
	if !e.stageKeyed || km == ka {
		t.Error("an artifact-only rule that is not invariant shares keys")
	}
}

// TestCacheMissesWhenValid checks a cached decision stops answering once
// a rule's ValidUntil passes, once the decision cache TTL passes, and once
// the OSV feed's validators (the rule's state token) change.
func TestCacheMissesWhenValid(t *testing.T) {
	ctx := context.Background()
	c := npm("young", "1.0.0")

	t.Run("valid until", func(t *testing.T) {
		clk := &clock{t: t0}
		e, _ := newTestEngine(t, newFakeStore(), clk, 24*7*time.Hour, minAgeRule(72*time.Hour))
		p := published(t0.Add(-time.Hour), nil)
		first, _ := e.Evaluate(ctx, c, p)
		if first.Verdict != Deny || first.ExpiresAt != t0.Add(71*time.Hour) {
			t.Fatalf("first = %+v", first)
		}
		clk.add(71*time.Hour - time.Second)
		if hit, _ := e.Evaluate(ctx, c, p); !hit.FromCache || hit.Verdict != Deny {
			t.Errorf("before ValidUntil = %+v, want the cached deny", hit)
		}
		clk.add(2 * time.Second)
		if miss, _ := e.Evaluate(ctx, c, p); miss.FromCache || miss.Verdict != Allow {
			t.Errorf("after ValidUntil = %+v, want a fresh allow", miss)
		}
	})

	t.Run("ttl", func(t *testing.T) {
		clk := &clock{t: t0}
		store := newFakeStore()
		syncedFeed(store, "npm", `"v1"`)
		e, _ := newTestEngine(t, store, clk, time.Hour, osvRule("osv"))
		_, _ = e.Evaluate(ctx, c, nil)
		clk.add(59 * time.Minute)
		if hit, _ := e.Evaluate(ctx, c, nil); !hit.FromCache {
			t.Error("within the TTL: miss")
		}
		clk.add(2 * time.Minute)
		if miss, _ := e.Evaluate(ctx, c, nil); miss.FromCache {
			t.Error("past the TTL: hit")
		}
	})

	t.Run("state token", func(t *testing.T) {
		clk := &clock{t: t0}
		store := newFakeStore()
		syncedFeed(store, "npm", `"v1"`)
		e, _ := newTestEngine(t, store, clk, time.Hour, osvRule("osv"))
		_, _ = e.Evaluate(ctx, c, nil)
		before, _ := e.cacheKey(ctx, c, StageArtifact, nil)
		syncedFeed(store, "npm", `"v2"`, allVersions("young", "MAL-9"))
		clk.add(DefaultFeedStateTTL + time.Second)
		after, _ := e.cacheKey(ctx, c, StageArtifact, nil)
		res, _ := e.Evaluate(ctx, c, nil)
		if before == after || res.FromCache || res.Verdict != Deny {
			t.Errorf("after the feed changed: key changed %v, result %+v", before != after, res)
		}
	})
}

// TestRuleSetHashRoundTrips checks a rule set, parameter block included,
// hashes the same after the encodings runtime rules and exports go
// through, and that adding runtime rules to a repository's policy changes
// its hash.
func TestRuleSetHashRoundTrips(t *testing.T) {
	rules := []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour), stagedRuleCfg(map[string]string{"artifact": "deny"})}
	want := RuleSetHash("r", false, rules)

	y, err := config.MarshalRulesYAML(rules)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Policy struct {
			Rules []config.Rule `yaml:"rules"`
		} `yaml:"policy"`
	}
	if err := yaml.Unmarshal(y, &doc); err != nil {
		t.Fatal(err)
	}
	if got := RuleSetHash("r", false, doc.Policy.Rules); got != want {
		t.Errorf("after MarshalRulesYAML: %s, want %s\n%s", got, want, y)
	}

	back := make([]config.Rule, len(rules))
	for i, r := range rules {
		b, err := config.MarshalRuleJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		if back[i], err = config.ParseRuleJSON(b); err != nil {
			t.Fatal(err)
		}
	}
	if got := RuleSetHash("r", false, back); got != want {
		t.Errorf("after MarshalRuleJSON and ParseRuleJSON: %s, want %s", got, want)
	}

	cfg := &config.Config{Policy: config.Policy{Rules: []config.Rule{osvRule("osv")}}}
	repo := config.Repository{Name: "r", Policy: []string{"osv", "week"}}
	week := minAgeRule(7 * 24 * time.Hour)
	week.Name = "week"
	fileOnly := RuleSetHash("r", false, cfg.RulesFor(repo))
	withRuntime := RuleSetHash("r", false, cfg.WithRuntimeRules([]config.Rule{week}).RulesFor(repo))
	if fileOnly == withRuntime {
		t.Error("WithRuntimeRules did not change the repository's hash")
	}
}

func TestTypedNilFacts(t *testing.T) {
	ctx := context.Background()
	var ff *fakeFacts
	rule := stagedRuleCfg(nil)
	rule.Params.(*stagedParams).Fact = string(FactSBOM)
	e, err := New(Options{Repo: "r", Rules: []config.Rule{rule}, Store: newFakeStore(), Facts: ff})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: npm("x", "1.0.0")})
	if err != nil || !errors.Is(res.Rules[0].Err, ErrNoFacts) {
		t.Errorf("typed-nil Facts = %+v, %v; want ErrNoFacts", res, err)
	}
	in := &Input{Coordinates: npm("x", "1.0.0"), stored: ff}
	if _, err := in.StoredFacts(ctx, FactScan, ""); !errors.Is(err, ErrNoFacts) {
		t.Errorf("Input with a typed-nil Facts: %v", err)
	}
	if nilIfTypedNil(&fakeFacts{}) == nil {
		t.Error("a non-nil Facts was dropped")
	}
}

func TestNewRefusesFactsRuleWithoutFacts(t *testing.T) {
	r := config.Rule{Name: "nf", Type: needsFactsType, OnError: config.FailClosed}
	_, err := New(Options{Repo: "r", Rules: []config.Rule{r}, Store: newFakeStore()})
	if err == nil || !strings.Contains(err.Error(), `rule "nf": type test-needs-facts needs stored facts`) {
		t.Errorf("without Facts: %v", err)
	}
	var typedNil *fakeFacts
	if _, err := New(Options{Repo: "r", Rules: []config.Rule{r}, Store: newFakeStore(), Facts: typedNil}); err == nil {
		t.Error("a typed-nil Facts counted as a facts source")
	}
	if _, err := New(Options{Repo: "r", Rules: []config.Rule{r}, Store: newFakeStore(), Facts: &fakeFacts{}}); err != nil {
		t.Errorf("with Facts: %v", err)
	}
}

// TestEngineSnapshotsParams checks the engine keeps its own copy of a
// rule's parameter block: changing the caller's block afterwards changes
// neither the engine's hash nor its decisions.
func TestEngineSnapshotsParams(t *testing.T) {
	ctx := context.Background()
	rule := stagedRuleCfg(map[string]string{"artifact": "allow"})
	before := RuleSetHash("r", false, []config.Rule{rule})
	e, err := New(Options{Repo: "r", Rules: []config.Rule{rule}, Store: newFakeStore(), Now: (&clock{t: t0}).now})
	if err != nil {
		t.Fatal(err)
	}
	rule.Params.(*stagedParams).Verdicts["artifact"] = "deny"
	if e.RuleSetHash() != before {
		t.Error("the engine's hash follows the caller's block")
	}
	p := ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{Coordinates: c}, nil
	})
	if res, _ := e.Evaluate(ctx, npm("x", "1.0.0"), p); res.Verdict != Allow {
		t.Errorf("the engine's rule follows the caller's block: %+v", res)
	}
}

func TestRuleTypeNames(t *testing.T) {
	names := RuleTypeNames()
	for _, want := range []string{config.RuleMinAge, config.RuleOSVMalicious, stagedType, needsFactsType} {
		if !slices.Contains(names, want) {
			t.Errorf("RuleTypeNames() = %v, missing %s", names, want)
		}
	}
	if !slices.IsSorted(names) {
		t.Errorf("RuleTypeNames() = %v, not sorted", names)
	}
}

// TestMultiObserver checks events reach every observer in order and nil
// observers are skipped.
func TestMultiObserver(t *testing.T) {
	a, b := &recorder{}, &recorder{}
	o := MultiObserver(a, nil, NopObserver{}, b)
	o.ObserveRule("r", npm("x", "1"), RuleResult{Rule: "x"})
	o.ObserveEvaluation(EvaluationEvent{Repo: "r"})
	for _, r := range []*recorder{a, b} {
		if len(r.rules) != 1 || len(r.evals) != 1 {
			t.Errorf("observer got %d rules, %d evaluations", len(r.rules), len(r.evals))
		}
	}
}
