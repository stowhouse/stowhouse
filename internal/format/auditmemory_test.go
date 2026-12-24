package format

import (
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
)

func TestAuditMemory(t *testing.T) {
	var a AuditMemory
	now := time.Unix(1_700_000_000, 0)
	res := policy.Result{Coordinates: coord.Coordinates{Ecosystem: "rpm", Name: "evil", Version: "1.0-1.x86_64"}, Verdict: policy.Deny, Rule: "age", Reason: "published 1h ago"}
	if !a.First(res, "rules-1", now) || a.First(res, "rules-1", now.Add(time.Hour)) {
		t.Error("a refusal is not audited exactly once")
	}
	// The reason's wording (an age that grows) is not a new outcome.
	again := res
	again.Reason = "published 2h ago"
	if a.First(again, "rules-1", now.Add(time.Hour)) {
		t.Error("a reworded reason is audited again")
	}
	// Another rule, verdict, version or rule set is.
	byRule, byVerdict, byVersion := res, res, res
	byRule.Rule = "licence"
	byVerdict.Verdict = policy.Hold
	byVersion.Coordinates.Version = "1.1-1.x86_64"
	dry := policy.Result{Coordinates: res.Coordinates, Verdict: policy.Allow, DryRunFindings: []string{"age"}}
	for name, r := range map[string]policy.Result{"rule": byRule, "verdict": byVerdict, "version": byVersion, "dry-run finding": dry} {
		if !a.First(r, "rules-1", now) || a.First(r, "rules-1", now) {
			t.Errorf("another %s is not audited exactly once", name)
		}
	}
	if !a.First(res, "rules-2", now) {
		t.Error("a changed rule set does not audit the refusal again")
	}
	if !a.First(res, "rules-1", now.Add(AuditMemoryTTL)) {
		t.Error("the refusal is not audited again after AuditMemoryTTL")
	}
	// Full of live entries, the memory starts over rather than grow.
	a.m = map[[16]byte]int64{}
	for i := range MaxAuditMemory {
		a.m[[16]byte{byte(i), byte(i >> 8), byte(i >> 16), 1}] = now.Add(time.Hour).Unix()
	}
	if !a.First(res, "rules-1", now) || len(a.m) != 1 {
		t.Errorf("a full memory holds %d entries after one more, want 1", len(a.m))
	}
}
