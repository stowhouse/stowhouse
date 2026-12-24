package policy

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// A PyPI approval covers every spelling of the release it names (PEP 440
// normalisation), and no other release; other ecosystems compare as
// written.
func TestApprovalVersionsNormalisedForPyPI(t *testing.T) {
	week := 7 * 24 * time.Hour
	p := published(t0.Add(-time.Hour), nil)
	for _, tc := range []struct {
		eco, approved, version string
		want                   Verdict
	}{
		{"pypi", "1.0.post1", "1.0.post1", Allow},
		{"pypi", "1.0-1", "1.0.post1", Allow},
		{"pypi", "1.0.POST1", "1.0.post1", Allow},
		{"pypi", "1.0.post1", "1.0.0.post1", Allow},
		{"pypi", "1.0", "1.0.0", Allow},
		{"pypi", "v1.0rc1", "1.0rc1", Allow},
		{"pypi", "1.0.post1", "1.0.post2", Deny},
		{"pypi", "1.0", "1.0.post1", Deny},
		{"pypi", "1.0", "1.0+local", Deny},
		{"pypi", "not-a-version", "1.0", Deny},
		{"pypi", "legacy_x", "legacy_x", Allow},
		// Maven's 1.0 and 1.0.0 are different artifacts; npm is exact.
		{"maven", "1.0", "1.0.0", Deny},
		{"npm", "1.0", "1.0.0", Deny},
		{"npm", "1.0.0", "1.0.0", Allow},
	} {
		t.Run(tc.eco+"/"+tc.approved+"/"+tc.version, func(t *testing.T) {
			a := approval("apr", "pkg", []string{tc.approved}, "age")
			e := newApprovalEngine(t, newFakeStore(), &clock{t: t0}, StaticApprovals{a}, minAgeRule(week))
			c := coord.Coordinates{Ecosystem: tc.eco, Name: "pkg", Version: tc.version}
			if res := mustEval(t, e, c, p); res.Verdict != tc.want {
				t.Fatalf("approval of %q, version %q: %+v, want %s", tc.approved, tc.version, res, tc.want)
			}
		})
	}
	// A rule that yields only to an exact version (osv) yields to another
	// spelling of it, and to no other release.
	store := newFakeStore()
	syncedFeed(store, "PyPI", "v1", allVersions("pkg", "MAL-1"))
	e := newApprovalEngine(t, store, &clock{t: t0}, StaticApprovals{approval("apr", "pkg", []string{"1.0-1"}, "osv")}, osvRule("osv"))
	c := coord.Coordinates{Ecosystem: "pypi", Name: "pkg", Version: "1.0.post1"}
	if res := mustEval(t, e, c, p); res.Verdict != Allow || len(res.Rules) != 1 || res.Rules[0].Approval != "apr" || res.Rules[0].Outcome != Deny {
		t.Fatalf("malicious version approved under another spelling: %+v", res)
	}
	c.Version = "1.0.post2"
	if res := mustEval(t, e, c, p); res.Verdict != Deny {
		t.Fatalf("another malicious release: %+v", res)
	}
}

// A listing whose versions are each approved on their own has a cache key
// per version, and is still read from the decision cache in one query.
func TestEvaluateManyReadsApprovedVersionsInOneQuery(t *testing.T) {
	store, clk := newFakeStore(), &clock{t: t0}
	var as StaticApprovals
	var cs []coord.Coordinates
	for i := range 20 {
		v := fmt.Sprintf("1.%d.0", i)
		cs = append(cs, npm("left-pad", v))
		if i%2 == 0 {
			as = append(as, approval("apr-"+v, "left-pad", []string{v}, "age"))
		}
	}
	e := newApprovalEngine(t, store, clk, as, minAgeRule(7*24*time.Hour))
	ctx := context.Background()
	// EvaluateMany asks the provider from several goroutines.
	var n atomic.Int64
	prov := ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		n.Add(1)
		return VersionInfo{Coordinates: c, Published: t0.Add(-time.Hour)}, nil
	})
	first, err := e.EvaluateMany(ctx, cs, prov)
	if err != nil {
		t.Fatal(err)
	}
	calls := int(n.Load())
	if store.batchGets != 1 || store.batchPuts != 1 || calls != len(cs) {
		t.Fatalf("first listing: %d cache reads, %d writes, %d provider calls; want 1, 1, %d", store.batchGets, store.batchPuts, calls, len(cs))
	}
	again, err := e.EvaluateMany(ctx, cs, prov)
	if err != nil {
		t.Fatal(err)
	}
	calls = int(n.Load())
	if store.batchGets != 2 || store.batchPuts != 1 || calls != len(cs) || store.gets != 0 {
		t.Fatalf("second listing: %d cache reads, %d writes, %d provider calls, %d single reads; want 2, 1, %d, 0",
			store.batchGets, store.batchPuts, calls, store.gets, len(cs))
	}
	for i := range cs {
		want := Deny
		if i%2 == 0 {
			want = Allow
		}
		if first[i].Verdict != want || again[i].Verdict != want || !again[i].FromCache {
			t.Errorf("%s: first %s, cached %s (from cache %v), want %s", cs[i], first[i].Verdict, again[i].Verdict, again[i].FromCache, want)
		}
	}
	// A cache read failure is worked around for every version.
	store.getErr = context.DeadlineExceeded
	rec := &recorder{}
	e.obs = rec
	res, err := e.EvaluateMany(ctx, cs, prov)
	if err != nil || res[0].Verdict != Allow || res[1].Verdict != Deny || rec.evals[0].CacheErr == nil || rec.evals[1].CacheErr == nil {
		t.Fatalf("read failure: %v, %+v", err, res[:2])
	}
}

// ApprovalState is what a rendered listing is keyed by beside the rule set
// hash: empty without a live approval for the package, and different after
// every add, change, revoke and expiry of one.
func TestApprovalState(t *testing.T) {
	clk, src := &clock{t: t0}, &liveApprovals{}
	e := newApprovalEngine(t, newFakeStore(), clk, src, minAgeRule(time.Hour), osvRule("osv"))
	state := func(name string) string { return e.ApprovalState("npm", name) }
	if got := state("left-pad"); got != "" {
		t.Fatalf("no approvals: %q", got)
	}
	if got := (&Engine{}).ApprovalState("npm", "left-pad"); got != "" {
		t.Fatalf("no source: %q", got)
	}

	a := approval("apr-1", "left-*", []string{"1.0.0"}, "age")
	src.set(a)
	added := state("left-pad")
	if added == "" || state("right-pad") != "" || e.ApprovalState("pypi", "left-pad") == "" {
		t.Fatalf("added: left-pad %q, right-pad %q", added, state("right-pad"))
	}
	if all := e.ApprovalState("npm", ""); all == "" {
		t.Fatal("the whole ecosystem's state is empty with a live approval")
	}

	// Approvals that cannot change an answer here leave the state empty.
	for name, edit := range map[string]func(*Approval){
		"another repository":       func(a *Approval) { a.Repo = "other" },
		"another ecosystem":        func(a *Approval) { a.Ecosystem = "pypi" },
		"a rule the engine lacks":  func(a *Approval) { a.Rules = []string{"licence"} },
		"expired":                  func(a *Approval) { a.Expires = t0 },
		"invalid":                  func(a *Approval) { a.Reason = "" },
		"a name approval past osv": func(a *Approval) { a.Versions, a.Rules = nil, []string{"osv"} },
	} {
		b := a
		edit(&b)
		src.set(b)
		if got := state("left-pad"); got != "" {
			t.Errorf("%s: state %q, want none", name, got)
		}
	}

	changed := a
	changed.Expires = a.Expires.Add(time.Hour)
	src.set(changed)
	if got := state("left-pad"); got == "" || got == added {
		t.Errorf("changed: %q, was %q", got, added)
	}
	src.set(a, approval("apr-2", "left-pad", nil, "age"))
	if got := state("left-pad"); got == "" || got == added {
		t.Errorf("second approval: %q, was %q", got, added)
	}
	src.set(a)
	if got := state("left-pad"); got != added {
		t.Errorf("revoked the second: %q, want %q", got, added)
	}
	clk.add(24 * time.Hour)
	if got := state("left-pad"); got != "" {
		t.Errorf("expired: %q", got)
	}
}

// First-seen (ADR 0011 as amended) is a mode of the min-age rule, not a
// rule type of its own: a name approval bypasses a min-age refusal that
// counts from the first sight of the version as it does one that counts
// from the publish time, and the rule still records the first sight.
func TestNameApprovalBypassesFirstSeenMinAge(t *testing.T) {
	store, clk := newFakeStore(), &clock{t: t0}
	a := Approval{ID: "apr-go", Repo: "npmjs", Ecosystem: "go", Package: "example.com/*", Rules: []string{"age"},
		Reason: "our own modules", Expires: t0.Add(24 * time.Hour)}
	e := newApprovalEngine(t, store, clk, StaticApprovals{a}, minAgeRule(7*24*time.Hour))
	c := coord.Coordinates{Ecosystem: "go", Name: "example.com/m", Version: "v1.0.0"}
	res := mustEval(t, e, c, seenFacts(t0.AddDate(-2, 0, 0)))
	if res.Verdict != Allow || len(res.Rules) != 1 || res.Rules[0].Approval != "apr-go" || res.Rules[0].Outcome != Deny ||
		!strings.Contains(res.Reason, "first seen "+t0.Format(time.RFC3339)) {
		t.Fatalf("approved backdated version: %+v", res)
	}
	if got := store.firstSeen["npmjs|"+c.String()]; !got.Equal(t0) {
		t.Errorf("recorded first seen %v, want %v", got, t0)
	}
	other := coord.Coordinates{Ecosystem: "go", Name: "other.example/m", Version: "v1.0.0"}
	if res := mustEval(t, e, other, seenFacts(t0.AddDate(-2, 0, 0))); res.Verdict != Deny {
		t.Errorf("unapproved module: %+v", res)
	}
	// The min-age type is the only one a name approval bypasses.
	for _, name := range RuleTypeNames() {
		if typ, _ := lookupRule(name); typ.NameApprovable != (name == "min-age") {
			t.Errorf("rule type %s: NameApprovable = %v", name, typ.NameApprovable)
		}
	}
}
