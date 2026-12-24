package api

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// TestPropose offers what would let a version through and nothing else:
// every refusing rule in one approval of the exact version, a waiver first
// when one advisory is all there is, and no approval where it would hide an
// error, would not help or is not needed.
func TestPropose(t *testing.T) {
	types := map[string]string{"age": config.RuleMinAge, "cves": config.RuleOSVVulnerability, "cves2": config.RuleOSVVulnerability,
		"confusion": config.RuleDependencyConfusion}
	event := func(rule, reason string) meta.AuditEvent {
		return meta.AuditEvent{Repo: "npm", Action: meta.ActionDecision, Decision: "deny", Rule: rule, Reason: reason,
			Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/web", Version: "1.2.3"}}
	}
	deny := func(name string, advisories ...policy.RefusedAdvisory) RefusingRule {
		return RefusingRule{Name: name, Type: types[name], Verdict: policy.Deny, Reason: "no", Advisories: advisories}
	}
	failed := deny("cves")
	failed.Failed = true
	held := deny("confusion")
	held.Verdict = policy.Hold
	reviewed := deny("confusion")
	reviewed.Reason = `"web" is one edit from internal name "wub", a possible typosquat: refused by ada in the held names queue`
	internal := deny("confusion")
	internal.Reason = "web matches internal name pattern"
	refused := func(rs ...RefusingRule) CurrentVerdict {
		return CurrentVerdict{Outcome: "refused", Rule: rs[0].Name, Refusing: rs}
	}
	base := config.Approval{Repository: "npm", Ecosystem: "npm", Package: "@acme/web", Versions: []string{"1.2.3"}}
	approval := func(rules ...string) Proposal {
		a := base
		a.Rules = rules
		return Proposal{ProposalApproval, a}
	}
	waiver := func(id string, exploited bool) Proposal {
		a := base
		a.Advisory, a.KnownExploited = id, exploited
		return Proposal{ProposalWaiver, a}
	}
	unknown := CurrentVerdict{Outcome: "unknown", Missing: []string{"metadata"}}
	one, kev, two := policy.RefusedAdvisory{ID: "GHSA-1"}, policy.RefusedAdvisory{ID: "ghsa-1", KnownExploited: true}, policy.RefusedAdvisory{ID: "GHSA-2"}
	closed := "rule age could not decide, denied (fail-closed): no publish time"
	for name, tt := range map[string]struct {
		e    meta.AuditEvent
		now  CurrentVerdict
		want []Proposal
		note string
	}{
		"allowed now":              {event("age", "young"), CurrentVerdict{Outcome: "allowed"}, nil, noteAllowed},
		"one rule":                 {event("age", "young"), refused(deny("age")), []Proposal{approval("age")}, ""},
		"another rule now":         {event("age", "young"), refused(deny("cves", one, two)), []Proposal{approval("cves")}, ""},
		"every rule":               {event("cves", "bad"), refused(deny("cves", one), deny("age")), []Proposal{approval("cves", "age")}, ""},
		"one advisory":             {event("cves", "bad"), refused(deny("cves", one)), []Proposal{waiver("GHSA-1", false), approval("cves")}, ""},
		"one advisory, two rules":  {event("cves", "bad"), refused(deny("cves", one), deny("cves2", kev)), []Proposal{waiver("ghsa-1", true), approval("cves", "cves2")}, ""},
		"two advisories, by rule":  {event("cves", "bad"), refused(deny("cves", one), deny("cves2", two)), []Proposal{approval("cves", "cves2")}, ""},
		"fails closed now":         {event("cves", "bad"), refused(deny("age"), failed), nil, noteFailed},
		"failed then, judged now":  {event("age", closed), refused(deny("age")), []Proposal{approval("age")}, ""},
		"failed then, unknown now": {event("age", closed), unknown, nil, noteFailed},
		"held":                     {event("confusion", "held"), refused(held), nil, noteHeldName},
		"held beside another rule": {event("age", "young"), refused(deny("age"), held), nil, noteHeldName},
		"refused in the queue":     {event("confusion", "refused"), refused(reviewed), nil, noteHeldName},
		"internal name":            {event("confusion", "internal"), refused(internal), []Proposal{approval("confusion")}, ""},
		"checksum, allowed":        {event("generic:checksum", "differs"), CurrentVerdict{Outcome: "allowed"}, nil, noteContent},
		"checksum, unknown":        {event("oci-digest", "differs"), unknown, nil, noteBuiltIn},
		"patterns":                 {event("age", "young"), CurrentVerdict{Outcome: "refused", Rule: config.RuleUpstreamPatterns}, nil, noteBuiltIn},
		"patterns changed":         {event(config.RuleUpstreamPatterns, "not served"), CurrentVerdict{Outcome: "allowed"}, nil, noteAllowed},
		"cached refusal":           {event("age", "young"), CurrentVerdict{Outcome: "refused", Rule: "age"}, nil, noteStale},
		"unknown":                  {event("age", "young"), unknown, []Proposal{approval("age")}, noteUnsure},
		"unknown, a rule refuses":  {event("age", "young"), CurrentVerdict{Outcome: "unknown", Refusing: []RefusingRule{deny("cves", one)}}, []Proposal{waiver("GHSA-1", false), approval("cves")}, noteUnsure},
		"rule gone":                {event("old", "no"), unknown, nil, noteGone},
	} {
		got, note := propose(tt.e, refusedCause(tt.e, types), tt.now, types)
		if !reflect.DeepEqual(got, tt.want) || note != tt.note {
			t.Errorf("%s = %+v, %q; want %+v, %q", name, got, note, tt.want, tt.note)
		}
	}
	e := event("age", "young")
	e.Coordinates.Version = ""
	if got, note := propose(e, RefusedByRule, unknown, types); got != nil || note != noteNoName {
		t.Errorf("a refusal of a name = %+v, %q", got, note)
	}
	// An approval's package is a pattern: this one would cover others.
	for _, name := range []string{"we*", "we?", "we[b]", `we\b`} {
		e := event("age", "young")
		e.Coordinates.Name = name
		if got, note := propose(e, RefusedByRule, refused(deny("age")), types); got != nil || !strings.Contains(note, "pattern") {
			t.Errorf("a refusal of %s = %+v, %q", name, got, note)
		}
	}
}
