package bundle

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestApplyPageWaiver: a waiver of the target holds for what is imported or
// replicated into it, from its store and from its file, and no approval of a
// rule does.
func TestApplyPageWaiver(t *testing.T) {
	ps := newPageSource(t)
	cfg := importConfig(t, map[string]string{"cves": "type: min-age, min_age: 1h"}, map[string]string{"npm-internal": "policy: [cves]"})
	cfg.Policy.Rules[0] = config.Rule{Name: "cves", Type: config.RuleOSVVulnerability, OnError: config.FailClosed, Params: &config.OSVVulnerabilityParams{MaxSeverity: "high"}}
	tg := newTarget(t, cfg)
	now := time.Now()
	var recs []meta.VulnerabilityRecord
	for _, n := range []string{"none", "approved", "stored", "filed"} {
		recs = append(recs, meta.VulnerabilityRecord{Ecosystem: "npm", Name: n, ID: "GHSA-1", Severity: "critical", Versions: []string{"1.0.0"}})
	}
	if err := tg.store.ReplaceVulnerabilities(t.Context(), "npm", recs, meta.FeedState{Ecosystem: "npm", LastSuccess: now, LastAttempt: now}); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Approvals = []config.Approval{{ID: "f", Repository: "*", Package: "filed", Advisory: "GHSA-1", Reason: "r", Expires: now.Add(time.Hour)}}
	for _, sp := range []meta.PolicyApprovalSpec{{ID: "s", Package: "stored", Advisory: "GHSA-1"}, {ID: "a", Package: "approved", Versions: []string{"1.0.0"}, Rules: []string{"cves"}}} {
		sp.Repo, sp.Reason, sp.Expires, sp.Actor, sp.Time = "npm-internal", "r", now.Add(time.Hour), "alice", now
		if _, err := tg.store.CreatePolicyApproval(t.Context(), sp); err != nil {
			t.Fatal(err)
		}
	}
	var page []record.Record
	for _, n := range []string{"none", "approved", "stored", "filed"} {
		f := ps.file(n+"/-/"+n+"-1.0.0.tgz", "tarball of "+n)
		f.CreatedAt, f.CreatedBy = t0, "erin"
		page = append(page, record.FromHostedVersion(meta.HostedVersion{Repo: "npm-internal", Name: n, Version: "1.0.0", Metadata: []byte(`{}`), CreatedAt: t0, CreatedBy: "erin"}, []meta.HostedFile{f}))
	}
	rep, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "npm-internal", page...))
	if err != nil {
		t.Fatal(err)
	}
	var refused []string
	for _, r := range rep.Refusals {
		refused = append(refused, r.Rule+" "+strings.Join(r.Key, " "))
	}
	slices.Sort(refused)
	if len(refused) != 2 || !strings.Contains(refused[0], "approved") || !strings.Contains(refused[1], "none") {
		t.Errorf("refused %q, want approved and none", refused)
	}
}
