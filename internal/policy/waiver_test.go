package policy

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func waiver(id, pkg, advisory string, versions ...string) Approval {
	return Approval{ID: id, Repo: "npmjs", Package: pkg, Versions: versions, Advisory: advisory, Reason: "not reachable from here", Expires: t0.Add(24 * time.Hour)}
}

// TestJudgeWaived: a waiver keeps its advisory from refusing, whichever
// condition it meets and whether or not every feed is there, except that one
// which does not accept known exploitation gives way to a kev condition.
func TestJudgeWaived(t *testing.T) {
	f := meta.ScanFinding{ID: "GHSA-x", Aliases: []string{"CVE-2024-1"}, Severity: "critical"}
	listed := Exploits{syncedAt: map[string]time.Time{meta.FeedKEV: t0}, records: map[string]exploit{"CVE-2024-1": {listed: true}}}
	quiet := Exploits{syncedAt: map[string]time.Time{meta.FeedKEV: t0}}
	plain, exploited := waiver("w", "*", "cve-2024-1"), waiver("k", "*", "ghsa-X")
	exploited.KnownExploited = true
	later := waiver("later", "*", "GHSA-x")
	later.Expires = t0.Add(48 * time.Hour)
	type cond = config.VulnerabilityConditions
	high, kev := cond{MaxSeverity: "high"}, cond{MaxSeverity: "high", KEV: true}
	for _, tt := range []struct {
		name string
		c    cond
		x    Exploits
		ws   Waivers
		// want is the ID of the waiver, "refused" or "error".
		want string
	}{
		{"by alias, any case", high, Exploits{}, Waivers{plain}, "w"},
		{"another advisory", high, Exploits{}, Waivers{waiver("o", "*", "CVE-2024-2")}, "refused"},
		{"the one that lasts longest", high, Exploits{}, Waivers{plain, later, exploited}, "later"},
		{"kev, not listed", kev, quiet, Waivers{plain}, "w"},
		{"kev, listed", kev, listed, Waivers{plain}, "refused"},
		{"kev, listed, accepted", kev, listed, Waivers{plain, later, exploited}, "k"},
		{"listed, a gate without kev", high, listed, Waivers{plain}, "w"},
		{"kev never synced", kev, Exploits{}, Waivers{plain}, "error"},
		{"kev never synced, accepted", kev, Exploits{}, Waivers{exploited}, "k"},
		{"epss never synced", cond{EPSSAbove: ptr(0.1)}, Exploits{}, Waivers{plain}, "w"},
		{"meets no condition", cond{KEV: true}, quiet, Waivers{plain}, ""},
	} {
		g, err := NewVulnerabilityGate(tt.c)
		if err != nil {
			t.Fatal(err)
		}
		j := g.Judge(f, tt.x, tt.ws, t0)
		got := ""
		switch {
		case j.Err != nil:
			got = "error"
		case j.Refused:
			got = "refused"
		case j.Waiver != nil:
			got = j.Waiver.ID
		}
		if got != tt.want {
			t.Errorf("%s: %q (%+v), want %q", tt.name, got, j, tt.want)
		}
		if tt.name == "kev, listed" && !strings.Contains(strings.Join(j.Met, ", "), "waiver w does not accept known exploitation") {
			t.Errorf("%s: met %q", tt.name, j.Met)
		}
	}
	if w := (Waivers{plain}).Waiver(f, listed); w != nil {
		t.Errorf("a listing shows a known exploited finding as waived by %s", w.ID)
	}
	if w := (Waivers{plain, exploited}).Waiver(f, listed); w == nil || w.ID != "k" {
		t.Errorf("a listing's waiver = %v, want k", w)
	}
}

// TestWaiverLifecycle: a waiver applies as soon as the source has it, is
// named with the finding, ends by itself and applies no more once it is
// withdrawn, whatever was cached meanwhile; other versions, advisories and
// repositories are not touched, nor is the cache key of any of them.
func TestWaiverLifecycle(t *testing.T) {
	store, clk, src := newVulnStore(), &clock{t: t0}, &liveApprovals{}
	store.sync("npm", "v1", before("GHSA-1", "lodash", "critical", "4.17.21", "CVE-2024-1"), before("GHSA-2", "lodash", "low", "4.17.21"))
	e := newVulnEngine(t, store, clk, src, vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "high"}))
	c := npm("lodash", "4.17.20")
	eval := func(what string, version string, want Verdict, cached bool, reason string) Result {
		t.Helper()
		v := c
		v.Version = version
		res := mustEval(t, e, v, nil)
		if res.Verdict != want || res.FromCache != cached || !strings.Contains(res.Reason, reason) {
			t.Fatalf("%s: %s, cached %v, %q; want %s, %v, %q", what, res.Verdict, res.FromCache, res.Reason, want, cached, reason)
		}
		return res
	}
	eval("no waiver", "4.17.20", Deny, false, "GHSA-1")
	eval("no waiver", "4.17.19", Deny, false, "GHSA-1")

	src.set(waiver("sec-9", "lodash", "CVE-2024-1", "4.17.20"))
	res := eval("waived", "4.17.20", Allow, false, "; 1 waived: GHSA-1 (CVE-2024-1, critical, fixed in 4.17.21; waived by sec-9 until 2026-11-22T12:00:00Z)")
	if r := res.Rules[0]; !slices.Equal(r.Waivers, []string{"sec-9"}) || r.Approval != "" || !r.ValidUntil.Equal(t0.Add(24*time.Hour)) {
		t.Errorf("rule result = %+v", r)
	}
	if strings.Contains(res.Reason, "not reachable") {
		t.Errorf("the decision tells the waiver's reason: %q", res.Reason)
	}
	eval("waived, again", "4.17.20", Allow, true, "sec-9")
	eval("another version", "4.17.19", Deny, true, "GHSA-1")

	clk.add(24*time.Hour - time.Second)
	eval("just before the end", "4.17.20", Allow, true, "sec-9")
	clk.add(time.Second)
	eval("expired", "4.17.20", Deny, false, "GHSA-1")

	w := waiver("sec-10", "lodash", "GHSA-1")
	w.Expires = clk.now().Add(time.Hour)
	src.set(w)
	eval("a waiver of every version", "4.17.19", Allow, false, "sec-10")
	src.set()
	eval("withdrawn", "4.17.19", Deny, false, "GHSA-1") // The first refusal was cached for a day.
	w.Repo = "elsewhere"
	src.set(w)
	eval("another repository's", "4.17.19", Deny, true, "GHSA-1")

	// A version with another advisory that refuses names both.
	store.sync("npm", "v2", before("GHSA-1", "lodash", "critical", "4.17.21"), before("GHSA-3", "lodash", "critical", "4.17.21"))
	w.Repo = AllRepos
	src.set(w)
	clk.add(time.Hour - time.Minute)
	res = eval("one waived of two", "4.17.19", Deny, false, "1 known vulnerability above high: GHSA-3")
	if !strings.Contains(res.Reason, "; 1 waived: GHSA-1") {
		t.Errorf("reason = %q", res.Reason)
	}
}

// TestWaiverStages: a waiver holds for a promotion, which no approval of a
// rule does; it lets nothing past any other rule, and it is part of the state
// of a rendered listing only where a rule heeds it.
func TestWaiverStages(t *testing.T) {
	store := newVulnStore()
	store.sync("npm", "v1", before("GHSA-1", "lodash", "critical", "4.17.21"))
	c, src := npm("lodash", "4.17.20"), StaticApprovals{waiver("w", "lodash", "GHSA-1"), approval("a", "lodash", []string{"4.17.20"}, "cves")}
	rule := vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "high"})
	promote := func(src ApprovalSource) Result {
		t.Helper()
		res, err := newVulnEngine(t, store, &clock{t: t0}, src, rule).EvaluatePromote(context.Background(), c, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := promote(src); res.Verdict != Allow || !slices.Equal(res.Rules[0].Waivers, []string{"w"}) {
		t.Errorf("waived promotion = %+v", res)
	}
	if res := promote(src[1:]); res.Verdict != Deny {
		t.Errorf("approved promotion = %+v", res)
	}

	young := published(t0.Add(-time.Hour), nil)
	e := newApprovalEngine(t, newFakeStore(), &clock{t: t0}, src[:1], minAgeRule(72*time.Hour))
	if res := mustEval(t, e, c, young); res.Verdict != Deny {
		t.Errorf("a waiver let a version past min-age: %+v", res)
	}
	if s := e.ApprovalState("npm", "lodash"); s != "" {
		t.Errorf("approval state without a rule that heeds waivers = %q", s)
	}
	with := newVulnEngine(t, store, &clock{t: t0}, src[:1], rule)
	if with.ApprovalState("npm", "lodash") == "" || with.ApprovalState("npm", "express") != "" {
		t.Error("approval state does not follow the waiver")
	}

	// A dry-run rule heeds it too: what it would refuse is what counts.
	dry := rule
	dry.DryRun = true
	if res := mustEval(t, newVulnEngine(t, store, &clock{t: t0}, src[:1], dry), c, nil); len(res.DryRunFindings) != 0 {
		t.Errorf("dry-run findings = %q", res.DryRunFindings)
	}
}

func TestWaiverValidate(t *testing.T) {
	ok := waiver("w", "lodash", "CVE-2024-1")
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for want, edit := range map[string]func(*Approval){
		"names no rules":          func(a *Approval) { a.Rules = []string{"cves"} },
		"at least one rule":       func(a *Approval) { a.Advisory = "" },
		"only for an advisory":    func(a *Approval) { a.Advisory, a.Rules, a.KnownExploited = "", []string{"cves"}, true },
		"reason is required":      func(a *Approval) { a.Reason = " " },
		"expiry is required":      func(a *Approval) { a.Expires = time.Time{} },
		"package pattern is requ": func(a *Approval) { a.Package = "" },
	} {
		a := ok
		edit(&a)
		if err := a.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", a, err, want)
		}
	}
}
