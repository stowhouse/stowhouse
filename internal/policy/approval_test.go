package policy

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// liveApprovals is an ApprovalSource a test changes while an engine runs.
type liveApprovals struct {
	mu sync.Mutex
	as []Approval
}

func (l *liveApprovals) Approvals() []Approval {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Approval(nil), l.as...)
}

func (l *liveApprovals) set(as ...Approval) {
	l.mu.Lock()
	l.as = as
	l.mu.Unlock()
}

func newApprovalEngine(t *testing.T, store *fakeStore, clk *clock, src ApprovalSource, rules ...config.Rule) *Engine {
	t.Helper()
	e, err := New(Options{Repo: "npmjs", Rules: rules, DecisionCacheTTL: time.Hour, Store: store, Now: clk.now, Approvals: src})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func approval(id, pkg string, versions []string, rules ...string) Approval {
	return Approval{ID: id, Repo: "npmjs", Package: pkg, Versions: versions, Rules: rules,
		Reason: "installer lockfile pins it", Expires: t0.Add(24 * time.Hour)}
}

func mustEval(t *testing.T, e *Engine, c coord.Coordinates, p Provider) Result {
	t.Helper()
	res, err := e.Evaluate(context.Background(), c, p)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The issue's exit criteria, at the engine: a version min-age refuses is
// served once approved, on a replica that had cached the refusal, and is
// refused again when the approval is revoked or expires.
func TestApprovalLetsVersionPastMinAge(t *testing.T) {
	store, clk, src := newFakeStore(), &clock{t: t0}, &liveApprovals{}
	e := newApprovalEngine(t, store, clk, src, minAgeRule(7*24*time.Hour))
	c := npm("@earendil-works/pi-core", "1.10.0")
	p := published(t0.Add(-24*time.Hour), nil)

	if res := mustEval(t, e, c, p); res.Verdict != Deny || res.Rule != "age" {
		t.Fatalf("unapproved: %+v", res)
	}
	if res := mustEval(t, e, c, p); !res.FromCache || res.Verdict != Deny {
		t.Fatalf("refusal not cached: %+v", res)
	}

	src.set(approval("apr-1", "@earendil-works/pi-core", []string{"1.10.0"}, "age"))
	res := mustEval(t, e, c, p)
	if res.Verdict != Allow || res.FromCache {
		t.Fatalf("approved: %+v", res)
	}
	for _, want := range []string{"apr-1", "installer lockfile pins it", "age"} {
		if !strings.Contains(res.Reason, want) {
			t.Errorf("reason %q does not name %q", res.Reason, want)
		}
	}
	if len(res.Rules) != 1 || res.Rules[0].Approval != "apr-1" || res.Rules[0].Outcome != Deny || res.Rules[0].Verdict != Allow {
		t.Errorf("rule result: %+v", res.Rules)
	}
	if want := t0.Add(time.Hour); !res.ExpiresAt.Equal(want) {
		t.Errorf("cached until %v, want %v", res.ExpiresAt, want)
	}
	// Another version of the package and another package stay refused.
	for _, other := range []coord.Coordinates{npm("@earendil-works/pi-core", "1.10.1"), npm("@earendil-works/pi-tui", "1.10.0")} {
		if r := mustEval(t, e, other, p); r.Verdict != Deny {
			t.Errorf("%s: %+v", other, r)
		}
	}
	// The listing (EvaluateMany, the packument) agrees with the tarball.
	many, err := e.EvaluateMany(context.Background(), []coord.Coordinates{c, npm("@earendil-works/pi-core", "1.10.1")}, p)
	if err != nil {
		t.Fatal(err)
	}
	if many[0].Verdict != Allow || many[1].Verdict != Deny {
		t.Errorf("EvaluateMany: %v, %v", many[0].Verdict, many[1].Verdict)
	}

	// Revoked: refused at once, although the allow is still in the cache.
	src.set()
	if res := mustEval(t, e, c, p); res.Verdict != Deny {
		t.Fatalf("revoked: %+v", res)
	}

	// Expiry: the cached allow does not outlive the approval.
	a := approval("apr-2", "@earendil-works/pi-core", []string{"1.10.0"}, "age")
	a.Expires = t0.Add(10 * time.Minute)
	src.set(a)
	if res := mustEval(t, e, c, p); res.Verdict != Allow || !res.ExpiresAt.Equal(a.Expires) {
		t.Fatalf("short approval: %+v", res)
	}
	clk.add(10 * time.Minute)
	if res := mustEval(t, e, c, p); res.Verdict != Deny {
		t.Fatalf("expired: %+v", res)
	}
}

func TestNameApprovalBypassesOnlyTimeAndTrustRules(t *testing.T) {
	store, clk := newFakeStore(), &clock{t: t0}
	syncedFeed(store, "npm", "v1", allVersions("evil", "MAL-1"))
	young := published(t0.Add(-time.Hour), nil)
	rules := []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}

	// A name pattern gets past min-age.
	e := newApprovalEngine(t, store, clk, StaticApprovals{approval("names", "**", nil, "osv", "age")}, rules...)
	if res := mustEval(t, e, npm("fine", "1.0.0"), young); res.Verdict != Allow {
		t.Errorf("name approval and min-age: %+v", res)
	}
	// It never gets a malicious version through.
	res := mustEval(t, e, npm("evil", "1.0.0"), young)
	if res.Verdict != Deny || res.Rule != "osv" {
		t.Errorf("name approval and a malicious version: %+v", res)
	}

	// Only an approval naming the exact version does.
	e = newApprovalEngine(t, store, clk, StaticApprovals{approval("exact", "evil", []string{"1.0.0"}, "osv", "age")}, rules...)
	if res := mustEval(t, e, npm("evil", "1.0.0"), young); res.Verdict != Allow || !strings.Contains(res.Reason, "exact") {
		t.Errorf("exact approval: %+v", res)
	}
	if res := mustEval(t, e, npm("evil", "1.0.1"), young); res.Verdict != Deny {
		t.Errorf("other version under an exact approval: %+v", res)
	}
}

// TestNuGetApprovalSpelling: an approval names a NuGet package and version
// in any spelling of them.
func TestNuGetApprovalSpelling(t *testing.T) {
	store, clk := newFakeStore(), &clock{t: t0}
	young := published(t0.Add(-time.Hour), nil)
	a := approval("n", "Acme.Core", []string{"1.0-RC1"}, "age")
	a.Ecosystem = config.FormatNuGet
	e := newApprovalEngine(t, store, clk, StaticApprovals{a}, minAgeRule(72*time.Hour))
	for v, want := range map[string]Verdict{"1.0.0-rc1": Allow, "1.0.0": Deny} {
		if res := mustEval(t, e, coord.Coordinates{Ecosystem: config.FormatNuGet, Name: "acme.core", Version: v}, young); res.Verdict != want {
			t.Errorf("%s: %+v, want %s", v, res, want)
		}
	}
}

func TestApprovalScope(t *testing.T) {
	c := npm("left-pad", "1.0.0")
	young := published(t0.Add(-time.Hour), nil)
	base := approval("a", "left-pad", nil, "age")
	cases := map[string]struct {
		mut  func(*Approval)
		want Verdict
	}{
		"applies":         {func(*Approval) {}, Allow},
		"all repos":       {func(a *Approval) { a.Repo = AllRepos }, Allow},
		"ecosystem":       {func(a *Approval) { a.Ecosystem = "npm" }, Allow},
		"other repo":      {func(a *Approval) { a.Repo = "pypi" }, Deny},
		"other ecosystem": {func(a *Approval) { a.Ecosystem = "pypi" }, Deny},
		"other rule":      {func(a *Approval) { a.Rules = []string{"osv"} }, Deny},
		"other package":   {func(a *Approval) { a.Package = "left-*x" }, Deny},
		"expired":         {func(a *Approval) { a.Expires = t0 }, Deny},
		"no reason":       {func(a *Approval) { a.Reason = " " }, Deny},
		"no expiry":       {func(a *Approval) { a.Expires = time.Time{} }, Deny},
		"bad pattern":     {func(a *Approval) { a.Package = "a**" }, Deny},
		"NUL in reason":   {func(a *Approval) { a.Reason = "ok\x00ticket" }, Deny},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a := base
			tc.mut(&a)
			e := newApprovalEngine(t, newFakeStore(), &clock{t: t0}, StaticApprovals{a}, minAgeRule(72*time.Hour))
			if res := mustEval(t, e, c, young); res.Verdict != tc.want {
				t.Errorf("verdict %s, want %s: %s", res.Verdict, tc.want, res.Reason)
			}
		})
	}
}

// An approval does not let a publish or a promotion through, and leaves a
// dry-run rule's finding alone.
func TestApprovalLeavesWritesAndDryRunAlone(t *testing.T) {
	c := npm("left-pad", "1.0.0")
	young := published(t0.Add(-time.Hour), nil)
	src := StaticApprovals{approval("a", "left-pad", nil, "age")}
	e := newApprovalEngine(t, newFakeStore(), &clock{t: t0}, src, minAgeRule(72*time.Hour))
	res, err := e.EvaluatePromote(context.Background(), c, young)
	if err != nil || res.Verdict != Deny {
		t.Errorf("promote: %+v, %v", res, err)
	}

	dry := minAgeRule(72 * time.Hour)
	dry.DryRun = true
	e = newApprovalEngine(t, newFakeStore(), &clock{t: t0}, src, dry)
	res = mustEval(t, e, c, young)
	if res.Verdict != Allow || len(res.DryRunFindings) != 1 || res.Rules[0].Approval != "" {
		t.Errorf("dry-run: %+v", res)
	}
}

// Engines without approvals keep the cache keys they had, so deploying the
// change does not miss every cached decision.
func TestNoApprovalsKeepsCacheKey(t *testing.T) {
	clk := &clock{t: t0}
	plain, _ := newTestEngine(t, newFakeStore(), clk, time.Hour, minAgeRule(time.Hour))
	with := newApprovalEngine(t, newFakeStore(), clk, StaticApprovals{approval("a", "other", nil, "age")}, minAgeRule(time.Hour))
	c := npm("left-pad", "1.0.0")
	a, _ := plain.cacheKey(context.Background(), c, StageArtifact, nil)
	b, _ := with.cacheKey(context.Background(), c, StageArtifact, with.approvalsFor(c, t0))
	if a != b || a != plain.RuleSetHash() {
		t.Errorf("keys %q and %q", a, b)
	}
	if k, _ := with.cacheKey(context.Background(), npm("other", "1"), StageArtifact, with.approvalsFor(npm("other", "1"), t0)); k == a {
		t.Error("an approved version shares the unapproved cache key")
	}
}

// flipApprovals answers without the approval on its first reading and with
// it from then on: an approval added between an evaluation's cache lookup
// and its rules.
type flipApprovals struct {
	mu    sync.Mutex
	reads int
	a     Approval
}

func (f *flipApprovals) Approvals() []Approval {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.reads == 1 {
		return nil
	}
	return []Approval{f.a}
}

// An evaluation reads the approvals once: an approval added while it runs
// must not put an allow in the cache under the key of the unapproved
// version, where it would outlive the approval's revocation.
func TestApprovalSnapshotIsReadOncePerEvaluation(t *testing.T) {
	c := npm("left-pad", "1.0.0")
	young := published(t0.Add(-time.Hour), nil)
	for _, many := range []bool{false, true} {
		store := newFakeStore()
		src := &flipApprovals{a: approval("a", "left-pad", nil, "age")}
		e := newApprovalEngine(t, store, &clock{t: t0}, src, minAgeRule(72*time.Hour))
		var res Result
		if many {
			rs, err := e.EvaluateMany(context.Background(), []coord.Coordinates{c}, young)
			if err != nil {
				t.Fatal(err)
			}
			res = rs[0]
		} else {
			res = mustEval(t, e, c, young)
		}
		if res.Verdict != Deny {
			t.Errorf("many=%v: evaluation mixed two readings of the approvals: %+v", many, res)
		}
		if d, ok := store.decisions[decisionKey(c, e.RuleSetHash())]; ok && d.Verdict != string(Deny) {
			t.Errorf("many=%v: unapproved cache key holds %q", many, d.Verdict)
		}
		if src.reads != 1 {
			t.Errorf("many=%v: approvals read %d times in one evaluation", many, src.reads)
		}
	}
}

// An approval that names a Maven SNAPSHOT version covers builds nobody has
// seen yet, so for a timestamped build it answers a min-age rule, as a
// name approval does, and not a rule about the content; one that names the
// build covers any rule.
func TestApprovalOfSnapshotVersion(t *testing.T) {
	const pkg = "org.x:lib"
	build := func(n string) coord.Coordinates {
		return coord.Coordinates{Ecosystem: "maven", Name: pkg, Version: "1.0-20261127.120000-" + n}
	}
	store := newFakeStore()
	src := &liveApprovals{}
	list := denying(entry("maven", pkg))
	ageEngine := newApprovalEngine(t, store, &clock{t: t0}, src, minAgeRule(7*24*time.Hour))
	listEngine := newApprovalEngine(t, store, &clock{t: t0}, src, listRule(list))
	young := published(t0.Add(-time.Hour), nil)
	verdicts := func(what string, n string, age, denied Verdict) {
		t.Helper()
		if res := mustEval(t, ageEngine, build(n), young); res.Verdict != age {
			t.Errorf("%s: min-age of build %s = %v %q, want %v", what, n, res.Verdict, res.Reason, age)
		}
		if res := mustEval(t, listEngine, build(n), young); res.Verdict != denied {
			t.Errorf("%s: package-list of build %s = %v %q, want %v", what, n, res.Verdict, res.Reason, denied)
		}
	}
	verdicts("no approval", "3", Deny, Deny)
	src.set(approval("a", pkg, []string{"1.0-SNAPSHOT"}, "age", "list"))
	verdicts("SNAPSHOT approved", "3", Allow, Deny)
	verdicts("SNAPSHOT approved", "4", Allow, Deny)
	src.set(approval("a", pkg, []string{"1.1-SNAPSHOT"}, "age", "list"))
	verdicts("another SNAPSHOT approved", "3", Deny, Deny)
	src.set(approval("a", pkg, []string{build("3").Version}, "age", "list"))
	verdicts("build approved", "3", Allow, Allow)
	verdicts("build approved", "4", Deny, Deny)
}

// An approval that names a Conan version covers recipe revisions nobody has
// seen yet, and so no more than a name approval does; one that names the
// revision covers any rule.
func TestApprovalOfConanVersion(t *testing.T) {
	const pkg = "zlib"
	revision := func(digit string) coord.Coordinates {
		return coord.Coordinates{Ecosystem: "conan", Name: pkg, Version: "1.3.1#" + strings.Repeat(digit, 32)}
	}
	src := &liveApprovals{}
	store := newFakeStore()
	age := newApprovalEngine(t, store, &clock{t: t0}, src, minAgeRule(7*24*time.Hour))
	list := newApprovalEngine(t, store, &clock{t: t0}, src, listRule(denying(entry("conan", pkg))))
	young := published(t0.Add(-time.Hour), nil)
	for _, tc := range []struct {
		approved  string
		c         coord.Coordinates
		age, list Verdict
	}{
		{"1.3.1", revision("3"), Allow, Deny},
		{"1.3.1", revision("4"), Allow, Deny},
		{"1.3", revision("3"), Deny, Deny},
		{revision("3").Version, revision("3"), Allow, Allow},
		{revision("3").Version, revision("4"), Deny, Deny},
	} {
		src.set(approval("a", pkg, []string{tc.approved}, "age", "list"))
		if got := mustEval(t, age, tc.c, young).Verdict; got != tc.age {
			t.Errorf("%s approved: min-age of %s = %v, want %v", tc.approved, tc.c, got, tc.age)
		}
		if got := mustEval(t, list, tc.c, young).Verdict; got != tc.list {
			t.Errorf("%s approved: package-list of %s = %v, want %v", tc.approved, tc.c, got, tc.list)
		}
	}
}
