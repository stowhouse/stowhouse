package policy

import (
	"reflect"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestRefusedAdvisories: a vulnerability rule names the advisories it
// refuses for, two at most, one for findings a waiver of the first covers,
// and none when another finding would refuse once those are waived.
func TestRefusedAdvisories(t *testing.T) {
	store := newExploitStore()
	store.sync("npm", "v1",
		before("GHSA-one", "one", "high", "2.0.0", "CVE-2024-1"),
		before("GHSA-kev", "kev", "low", "2.0.0", "CVE-2021-44228"),
		before("GHSA-a", "three", "high", "2.0.0"), before("GHSA-b", "three", "high", "2.0.0"), before("GHSA-c", "three", "high", "2.0.0"),
		before("GHSA-same", "alias", "high", "2.0.0", "PYSEC-1"), before("PYSEC-1", "alias", "high", "2.0.0", "GHSA-same"),
		before("GHSA-sure", "unsure", "high", "2.0.0"), before("GHSA-odd", "unsure", "high", "not a version"))
	store.syncExploits(meta.FeedKEV, "k1", kevRecord("CVE-2021-44228"))
	e := conditionEngine(t, store, &clock{t: t0}, vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "medium", KEV: true}))
	for pkg, want := range map[string][]RefusedAdvisory{
		"one":    {{ID: "GHSA-one"}},
		"kev":    {{ID: "GHSA-kev", KnownExploited: true}},
		"three":  {{ID: "GHSA-a"}, {ID: "GHSA-b"}},
		"alias":  {{ID: "GHSA-same"}},
		"unsure": nil,
	} {
		res := mustEval(t, e, npm(pkg, "1.0.0"), nil)
		if got := res.Rules[0].Advisories; res.Verdict != Deny || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, advisories %+v, want %+v (%s)", pkg, res.Verdict, got, want, res.Reason)
		}
	}
}

// TestFailedClosed recognises the reason the engine gives for a rule that
// could not decide, and no other rule's.
func TestFailedClosed(t *testing.T) {
	store := newExploitStore() // Never synced: the rule cannot decide.
	e := conditionEngine(t, store, &clock{t: t0}, vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "high"}))
	res := mustEval(t, e, npm("web", "1.0.0"), nil)
	if res.Verdict != Deny || !FailedClosed(res.Rule, res.Reason) || FailedClosed("other", res.Reason) || FailedClosed(res.Rule, "too young") {
		t.Errorf("rule %s, reason %q", res.Rule, res.Reason)
	}
}

// TestListed: a version judged among others is Listed, from the cache too,
// and one a client asked for is not.
func TestListed(t *testing.T) {
	store := newExploitStore()
	store.sync("npm", "v1", before("GHSA-one", "one", "high", "2.0.0"))
	e := conditionEngine(t, store, &clock{t: t0}, vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "low"}))
	c := npm("one", "1.0.0")
	for range 2 {
		res, err := e.EvaluateMany(t.Context(), []coord.Coordinates{c}, nil)
		if err != nil || len(res) != 1 || !res[0].Refused() || !res[0].Listed {
			t.Errorf("listing = %+v, %v", res, err)
		}
		if res := mustEval(t, e, c, nil); !res.Refused() || res.Listed {
			t.Errorf("request = %+v", res)
		}
	}
}
