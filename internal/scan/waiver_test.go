package scan

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// TestVulnerabilityWaived: the vulnerability rule leaves out what a waiver
// names, says so, and judges again when it ends; a scan that is missing is
// no better for it.
func TestVulnerabilityWaived(t *testing.T) {
	now := condNow
	f, other := sev("GHSA-1", meta.SeverityCritical, "2"), sev("GHSA-2", meta.SeverityCritical)
	f.Aliases = []string{"CVE-2024-1"}
	w := policy.Approval{ID: "sec-1", Repo: policy.AllRepos, Package: lodash.Name, Versions: []string{lodash.Version}, Advisory: "cve-2024-1",
		Reason: "the function is not used", Expires: now.Add(time.Hour)}
	engine := func(ev *fakeEvidence, as ...policy.Approval) *policy.Engine {
		t.Helper()
		e, err := policy.New(policy.Options{Repo: "npm", Rules: []config.Rule{vulnRule(config.VulnerabilityParams{MaxSeverity: "high", OnUnscanned: config.OnUnknownDeny})}, DecisionCacheTTL: 1000 * time.Hour,
			Store: condStore(t, now, f), Facts: ev, Now: func() time.Time { return now }, Approvals: policy.StaticApprovals(as)})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	found := func(missing int, fs ...meta.ScanFinding) *fakeEvidence {
		return &fakeEvidence{gen: 1, a: Assessment{SBOMs: 1, Missing: missing, Results: []meta.ScanResult{scanned("trivy", fs...), scanned("grype", fs...)}}}
	}
	const waived = "; 1 waived: GHSA-1 (critical, lodash 4.17.20, fixed in 2; waived by sec-1 until 2026-12-20T13:00:00Z) [trivy]"
	e := engine(found(0, f), w)
	for _, cached := range []bool{false, true} {
		res, err := e.Evaluate(t.Context(), lodash, nil)
		if err != nil || res.Refused() || res.FromCache != cached || !strings.Contains(res.Reason, waived) {
			t.Fatalf("waived = %s, cached %v: %q, %v", res.Verdict, res.FromCache, res.Reason, err)
		}
	}
	published, err := e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: lodash})
	if err != nil {
		t.Fatal(err)
	}
	for stage, res := range map[string]policy.Result{"promotion": promote(t, e, policy.VersionInfo{Coordinates: lodash}), "publish": published} {
		if res.Refused() || !slices.Equal(res.Rules[0].Waivers, []string{"sec-1"}) {
			t.Errorf("%s = %+v", stage, res)
		}
	}
	now = now.Add(time.Hour)
	if res, err := e.Evaluate(t.Context(), lodash, nil); err != nil || !res.Refused() || res.FromCache {
		t.Errorf("once it expired = %s, cached %v: %q, %v", res.Verdict, res.FromCache, res.Reason, err)
	}
	now = condNow
	if res := promote(t, engine(found(0, f, other), w), policy.VersionInfo{Coordinates: lodash}); !res.Refused() ||
		!strings.Contains(res.Reason, "1 vulnerability above high: GHSA-2") || !strings.Contains(res.Reason, waived) {
		t.Errorf("with another finding = %s %q", res.Verdict, res.Reason)
	}
	if res := promote(t, engine(found(1, f), w), policy.VersionInfo{Coordinates: lodash}); !res.Refused() || !strings.Contains(res.Reason, "have not succeeded yet") {
		t.Errorf("with a scan missing = %s %q", res.Verdict, res.Reason)
	}
}
