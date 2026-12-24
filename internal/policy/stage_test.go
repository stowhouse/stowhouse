package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// stagedType is a rule type registered by the tests only, the way a later
// rule type registers itself: a config block and a policy constructor. It
// answers per stage from its parameters, and reports what it was given.
const stagedType = "test-staged"

type stagedParams struct {
	// Verdicts maps a stage to the verdict there; a missing stage allows.
	Verdicts map[string]string `yaml:"verdicts"`
	// Token is the rule's state token.
	Token string `yaml:"token,omitempty"`
	// Fact, when set, asks for stored facts of this kind and fails when
	// there are none.
	Fact string `yaml:"fact,omitempty"`
	// DenyDigests are artifact digests refused at every stage.
	DenyDigests []string `yaml:"deny_digests,omitempty"`
}

type stagedRule struct{ p *stagedParams }

func (r stagedRule) Evaluate(ctx context.Context, in *Input) (Outcome, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return Outcome{}, err
	}
	if r.p.Fact != "" {
		fs, err := in.StoredFacts(ctx, FactKind(r.p.Fact), info.ArtifactDigest)
		if err != nil {
			return Outcome{}, err
		}
		if len(fs) == 0 {
			return Outcome{}, fmt.Errorf("no %s for %s", r.p.Fact, info.ArtifactDigest)
		}
	}
	v := Verdict(r.p.Verdicts[string(in.Stage)])
	if v == "" {
		v = Allow
	}
	if slices.Contains(r.p.DenyDigests, info.ArtifactDigest) {
		v = Deny
	}
	return Outcome{Verdict: v, Reason: fmt.Sprintf("%s at %s (digest %q, hint %q, licences %v)",
		v, in.Stage, info.ArtifactDigest, info.AttestationHint, info.Licences)}, nil
}

func (r stagedRule) StateToken(context.Context, coord.Coordinates) (string, error) {
	return r.p.Token, nil
}

func init() {
	config.RegisterRuleType(config.RuleType{
		Name:      stagedType,
		Block:     "test_staged",
		NewParams: func() any { return &stagedParams{} },
	})
	RegisterRule(stagedType, RuleType{New: func(cfg config.Rule, _ RuleDeps) (Rule, error) {
		p, ok := cfg.Params.(*stagedParams)
		if !ok {
			return nil, errors.New("test_staged block required")
		}
		return stagedRule{p: p}, nil
	}})
}

func stagedRuleCfg(verdicts map[string]string) config.Rule {
	return config.Rule{Name: "s", Type: stagedType, OnError: config.FailClosed, Params: &stagedParams{Verdicts: verdicts}}
}

func TestRegisterRulePanics(t *testing.T) {
	ctor := func(config.Rule, RuleDeps) (Rule, error) { return fixedRule{}, nil }
	for name, f := range map[string]func(){
		"empty name":     func() { RegisterRule("", RuleType{New: ctor}) },
		"no constructor": func() { RegisterRule("x-none", RuleType{}) },
		"duplicate":      func() { RegisterRule(config.RuleMinAge, RuleType{New: ctor}) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		})
	}
}

func TestNewRuleConstructorErrors(t *testing.T) {
	store := newFakeStore()
	_, err := New(Options{Repo: "r", Store: store, Rules: []config.Rule{{Name: "s", Type: stagedType, OnError: config.FailClosed}}})
	if err == nil || !strings.Contains(err.Error(), `rule "s": test_staged block required`) {
		t.Errorf("constructor error = %v", err)
	}
	// Parameters of a type no rule type registered cannot be encoded, so
	// they cannot be hashed: refused.
	_, err = New(Options{Repo: "r", Store: store, Rules: []config.Rule{{Name: "s", Type: config.RuleOSVMalicious, OnError: config.FailClosed, Params: &struct{}{}}}})
	if err == nil || !strings.Contains(err.Error(), "belong to no rule type") {
		t.Errorf("unregistered parameters error = %v", err)
	}
}

func TestStages(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	rec := &recorder{}
	rule := stagedRuleCfg(map[string]string{"metadata": "allow", "artifact": "deny", "publish": "hold", "promote": "deny"})
	e, err := New(Options{Repo: "r", Rules: []config.Rule{rule}, DecisionCacheTTL: time.Hour, Store: store, Now: (&clock{t: t0}).now, Observer: rec})
	if err != nil {
		t.Fatal(err)
	}
	c := npm("x", "1.0.0")
	info := VersionInfo{Coordinates: c, ArtifactDigest: "sha256:ab", AttestationHint: AttestationPresent, Licences: []string{"MIT"}}
	p := ProviderFunc(func(context.Context, coord.Coordinates) (VersionInfo, error) { return info, nil })

	many, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, p)
	if err != nil || many[0].Verdict != Allow || !strings.Contains(many[0].Reason, "allow at metadata") {
		t.Fatalf("metadata = %+v, %v", many, err)
	}
	// The rule is not stage-invariant, so the metadata allow just cached
	// must not answer the download.
	art, err := e.Evaluate(ctx, c, p)
	if err != nil || art.FromCache || art.Verdict != Deny || art.Reason != `deny at artifact (digest "sha256:ab", hint "present", licences [MIT])` {
		t.Fatalf("artifact = %+v, %v", art, err)
	}
	if again, _ := e.Evaluate(ctx, c, p); !again.FromCache || again.Verdict != Deny {
		t.Errorf("artifact again = %+v, want the cached deny", again)
	}
	if again, _ := e.EvaluateMany(ctx, []coord.Coordinates{c}, p); !again[0].FromCache || again[0].Verdict != Allow {
		t.Errorf("metadata again = %+v, want the cached allow", again)
	}

	puts := store.puts + store.batchPuts
	evals := len(rec.evals)
	pub, err := e.EvaluatePublish(ctx, info)
	if err != nil || pub.Verdict != Hold || pub.Rule != "s" || pub.FromCache || len(pub.Rules) != 1 {
		t.Fatalf("publish = %+v, %v", pub, err)
	}
	prom, err := e.EvaluatePromote(ctx, c, p)
	if err != nil || prom.Verdict != Deny || prom.FromCache {
		t.Fatalf("promote = %+v, %v", prom, err)
	}
	if store.puts+store.batchPuts != puts {
		t.Error("a publish or promote decision was cached")
	}
	if len(rec.evals) != evals+2 {
		t.Errorf("observed %d evaluations for publish and promote, want 2", len(rec.evals)-evals)
	}
}

// TestArtifactDigestKeysCache checks that, with a stage-sensitive rule, an
// artifact-stage decision about one file of a version never answers for
// another file of it: the digest is part of the cache key. Facts that
// cannot be read bypass the cache.
func TestArtifactDigestKeysCache(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	rule := stagedRuleCfg(nil)
	rule.Params.(*stagedParams).DenyDigests = []string{"sha256:wheel"}
	e, err := New(Options{Repo: "r", Rules: []config.Rule{rule}, DecisionCacheTTL: time.Hour, Store: store, Now: (&clock{t: t0}).now})
	if err != nil {
		t.Fatal(err)
	}
	c := coord.Coordinates{Ecosystem: "pypi", Name: "acme", Version: "1.0"}
	calls := 0
	file := func(digest string) Provider {
		return ProviderFunc(func(context.Context, coord.Coordinates) (VersionInfo, error) {
			calls++
			return VersionInfo{Coordinates: c, ArtifactDigest: digest}, nil
		})
	}
	if res, err := e.Evaluate(ctx, c, file("sha256:sdist")); err != nil || res.Verdict != Allow {
		t.Fatalf("sdist = %+v, %v", res, err)
	}
	if res, _ := e.Evaluate(ctx, c, file("sha256:sdist")); !res.FromCache || res.Verdict != Allow {
		t.Errorf("sdist again = %+v, want the cached allow", res)
	}
	res, err := e.Evaluate(ctx, c, file("sha256:wheel"))
	if err != nil || res.FromCache || res.Verdict != Deny {
		t.Fatalf("wheel = %+v, %v; want a fresh refusal, not the sdist's allow", res, err)
	}
	if res, _ := e.Evaluate(ctx, c, file("sha256:wheel")); !res.FromCache || res.Verdict != Deny {
		t.Errorf("wheel again = %+v, want the cached refusal", res)
	}
	if calls != 4 {
		t.Errorf("provider called %d times, want once per evaluation (4)", calls)
	}
	failing := ProviderFunc(func(context.Context, coord.Coordinates) (VersionInfo, error) {
		calls++
		return VersionInfo{}, errors.New("upstream down")
	})
	calls = 0
	puts := store.puts
	if res, err := e.Evaluate(ctx, c, failing); err != nil || res.FromCache || res.Verdict != Deny || calls != 1 {
		t.Errorf("failing facts = %+v, %v, %d calls; want one fresh fail-closed refusal", res, err, calls)
	}
	if store.puts != puts {
		t.Error("an evaluation whose facts failed was cached")
	}
	// Without a provider the key has no digest, as before.
	if res, err := e.Evaluate(ctx, coord.Coordinates{Ecosystem: "pypi", Name: "other", Version: "1.0"}, nil); err != nil || res.Verdict != Deny {
		t.Errorf("no provider = %+v, %v", res, err)
	}
}

// TestStageInvariantSharesCache checks the built-in rules keep sharing
// decisions between a metadata listing and the download that follows, as
// before stages existed.
func TestStageInvariantSharesCache(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	syncedFeed(store, "npm", `"v1"`)
	e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, osvRule("osv"), minAgeRule(time.Hour))
	c := npm("x", "1.0.0")
	if _, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, published(t0.Add(-48*time.Hour), nil)); err != nil {
		t.Fatal(err)
	}
	res, err := e.Evaluate(ctx, c, nil)
	if err != nil || !res.FromCache {
		t.Errorf("download after listing = %+v, %v; want a cache hit", res, err)
	}
	if k1, _ := e.cacheKey(ctx, c, StageMetadata, nil); k1 != func() string { k, _ := e.cacheKey(ctx, c, StageArtifact, nil); return k }() {
		t.Error("stage-invariant rules key decisions by stage")
	}
}

func TestEvaluatePublishBuiltins(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	syncedFeed(store, "npm", `"v1"`, allVersions("evil", "MAL-1"))
	rec := &recorder{}
	e, err := New(Options{Repo: "r", Rules: []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}, DecisionCacheTTL: time.Hour,
		Store: store, Now: (&clock{t: t0}).now, Observer: rec})
	if err != nil {
		t.Fatal(err)
	}
	// Neither built-in judges a publish, even of a known-malicious name
	// published just now: reads still apply both.
	res, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: npm("evil", "1.0.0"), Published: t0})
	if err != nil || res.Verdict != Allow || len(res.Rules) != 0 || res.Reason != "allowed: no rule applies at the publish stage" {
		t.Errorf("publish = %+v, %v", res, err)
	}
	if len(rec.rules) != 0 || len(rec.evals) != 1 {
		t.Errorf("observed %d rules, %d evaluations; want 0 and 1", len(rec.rules), len(rec.evals))
	}
	// A generic file has no version: still judged.
	if res, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "generic", Name: "a/b.tgz"}}); err != nil || res.Verdict != Allow {
		t.Errorf("versionless publish = %+v, %v", res, err)
	}
	if _, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "npm"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid coordinates: %v, want ErrInvalid", err)
	}
	// No rules at all reads as before.
	none, _ := New(Options{Repo: "r", Store: store})
	if res, _ := none.EvaluatePublish(ctx, VersionInfo{Coordinates: npm("x", "1")}); res.Reason != "allowed: no policy rules" {
		t.Errorf("no rules: %q", res.Reason)
	}
	// Promotion applies both, without the cache.
	res, err = e.EvaluatePromote(ctx, npm("evil", "1.0.0"), published(t0.Add(-1000*time.Hour), nil))
	if err != nil || res.Verdict != Deny || res.Rule != "osv" || len(res.Rules) != 2 {
		t.Errorf("promote = %+v, %v", res, err)
	}
	res, err = e.EvaluatePromote(ctx, npm("young", "1.0.0"), published(t0.Add(-time.Hour), nil))
	if err != nil || res.Verdict != Deny || res.Rule != "age" || res.ExpiresAt != (time.Time{}) {
		t.Errorf("promote young = %+v, %v", res, err)
	}
	if store.puts+store.batchPuts != 0 {
		t.Errorf("promote cached %d decisions", store.puts+store.batchPuts)
	}
	if _, err := e.EvaluatePromote(ctx, coord.Coordinates{Ecosystem: "npm", Name: "x"}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("promote without version: %v, want ErrInvalid", err)
	}
	// A generic file has none.
	res, err = e.EvaluatePromote(ctx, coord.Coordinates{Ecosystem: "generic", Name: "a/evil"}, published(t0.Add(-time.Hour), nil))
	if err != nil || res.Verdict != Deny || len(res.Rules) != 2 || res.Rules[1].Verdict != Deny || res.Rules[1].Err != nil {
		t.Errorf("promote a generic file = %+v, %v", res, err)
	}
}

func TestEvaluateOnceCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	e := newEngine(Options{Repo: "r", Store: newFakeStore()}, []boundRule{
		bound("c", fixedRule{err: context.Canceled, ctx: cancel}, false),
	}, (&clock{t: t0}).now)
	if _, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: npm("x", "1.0.0")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want context.Canceled", err)
	}
}

type fakeFacts struct {
	got  []string
	fact []Fact
	err  error
}

func (f *fakeFacts) StoredFacts(_ context.Context, kind FactKind, c coord.Coordinates, digest string) ([]Fact, error) {
	f.got = append(f.got, fmt.Sprintf("%s %s %s", kind, c, digest))
	return f.fact, f.err
}

func TestStoredFacts(t *testing.T) {
	ctx := context.Background()
	rule := stagedRuleCfg(nil)
	rule.Params.(*stagedParams).Fact = string(FactAttestation)
	info := VersionInfo{Coordinates: npm("x", "1.0.0"), ArtifactDigest: "sha512:cd"}

	// Without Options.Facts the rule fails and on_error decides.
	e, err := New(Options{Repo: "r", Rules: []config.Rule{rule}, Store: newFakeStore()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.EvaluatePublish(ctx, info)
	if err != nil || res.Verdict != Deny || !errors.Is(res.Rules[0].Err, ErrNoFacts) {
		t.Errorf("no facts source = %+v, %v", res, err)
	}

	ff := &fakeFacts{fact: []Fact{{Kind: FactAttestation, Digest: "sha512:cd"}}}
	e, err = New(Options{Repo: "r", Rules: []config.Rule{rule}, Store: newFakeStore(), Facts: ff})
	if err != nil {
		t.Fatal(err)
	}
	res, err = e.EvaluatePublish(ctx, info)
	if err != nil || res.Verdict != Allow {
		t.Errorf("with facts = %+v, %v", res, err)
	}
	if len(ff.got) != 1 || ff.got[0] != "attestation npm:x@1.0.0 sha512:cd" {
		t.Errorf("facts asked = %q", ff.got)
	}
	ff.fact = nil
	if res, _ := e.EvaluatePublish(ctx, info); res.Verdict != Deny || res.Rules[0].Err == nil {
		t.Errorf("no facts stored = %+v", res)
	}
}

// TestRuleSetHashParameters checks the hash covers a rule's parameter
// block, so any parameter change misses every cached decision, and pins
// the value of a fixed configuration so that a change of the hash input is
// a deliberate hashVersion bump.
func TestRuleSetHashParameters(t *testing.T) {
	a := stagedRuleCfg(map[string]string{"artifact": "deny"})
	b := stagedRuleCfg(map[string]string{"artifact": "hold"})
	c := stagedRuleCfg(map[string]string{"artifact": "deny"})
	c.Params.(*stagedParams).Token = "t"
	ha, hb, hc := RuleSetHash("r", false, []config.Rule{a}), RuleSetHash("r", false, []config.Rule{b}), RuleSetHash("r", false, []config.Rule{c})
	if ha == hb || ha == hc || hb == hc {
		t.Errorf("parameter changes do not change the hash: %s %s %s", ha, hb, hc)
	}
	same := stagedRuleCfg(map[string]string{"artifact": "deny"})
	if RuleSetHash("r", false, []config.Rule{same}) != ha {
		t.Error("equal parameters hash differently")
	}
	unencodable := config.Rule{Name: "s", Type: config.RuleOSVMalicious, OnError: config.FailClosed, Params: &struct{}{}}
	if RuleSetHash("r", false, []config.Rule{unencodable}) == RuleSetHash("r", false, []config.Rule{osvRule("s")}) {
		t.Error("unencodable parameters hash like none")
	}
	const want = "275b7e388e21aec85f79995f103ad8e59a4e341f24b8a9b12898cf88a193945c"
	if got := RuleSetHash("npmjs", false, []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}); got != want {
		t.Errorf("RuleSetHash = %s, want %s; bump hashVersion when the hash input changes", got, want)
	}
}

func TestAppliesAt(t *testing.T) {
	all := RuleType{}
	some := RuleType{Stages: []Stage{StagePublish}}
	if !all.appliesAt(StageMetadata) || !some.appliesAt(StagePublish) || some.appliesAt(StageArtifact) {
		t.Error("appliesAt")
	}
}
