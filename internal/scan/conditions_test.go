package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var condNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// condStore is a store that knows the advisories of fs since since.
func condStore(t *testing.T, since time.Time, fs ...meta.ScanFinding) *testutil.Store {
	t.Helper()
	s := testutil.NewStore()
	sb, _, err := s.PutSBOM(t.Context(), meta.SBOM{Coordinates: lodash, ArtifactDigest: blob.Sum([]byte("a")), Format: "cyclonedx", SpecVersion: "1.6",
		DocumentDigest: blob.Sum([]byte("d")), DocumentSize: 1, Pin: testutil.PinBlob(t, s, blob.Sum([]byte("d"))), Source: meta.SBOMSourceUpload, CreatedBy: "ci", CreatedAt: since}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutScanResult(t.Context(), meta.ScanResult{SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", ScannedAt: since, Findings: fs}); err != nil {
		t.Fatal(err)
	}
	return s
}

func syncFeed(t *testing.T, s *testutil.Store, feed, etag string, recs ...meta.ExploitRecord) {
	t.Helper()
	if err := s.ReplaceExploits(t.Context(), feed, recs, meta.FeedState{Ecosystem: feed, ETag: etag, LastAttempt: condNow, LastSuccess: condNow}); err != nil {
		t.Fatal(err)
	}
}

func condEngine(t *testing.T, s policy.Store, ev policy.Facts, now func() time.Time, p config.VulnerabilityParams) *policy.Engine {
	t.Helper()
	e, err := policy.New(policy.Options{Repo: "npm", Rules: []config.Rule{vulnRule(p)}, DecisionCacheTTL: 1000 * time.Hour, Store: s, Facts: ev, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestVulnerabilityConditions: each condition refuses alone, the reason
// names what a finding met, and a grace period holds back all but a known
// exploited one, counting from when any scan first reported the advisory
// under any of its names.
func TestVulnerabilityConditions(t *testing.T) {
	score := func(f meta.ScanFinding, s float64) meta.ScanFinding {
		f.CVSS = &meta.CVSS{Score: s, Version: "3.1"}
		return f
	}
	ghsa := sev("GHSA-1", meta.SeverityLow, "2")
	ghsa.Aliases = []string{"CVE-2021-44228"}
	scored := score(sev("CVE-2024-1", meta.SeverityHigh, "2"), 8.8)
	limit := func(f float64) *float64 { return &f }
	day := config.Duration(24 * time.Hour)
	fresh, old := condNow.Add(-time.Hour), condNow.Add(-25*time.Hour)
	for _, tt := range []struct {
		name    string
		p       config.VulnerabilityParams
		f       meta.ScanFinding
		since   time.Time
		missing int
		refused bool
		reason  string
	}{
		{"CVSS", config.VulnerabilityParams{MinCVSS: limit(8.8)}, scored, old, 0, true, "1 vulnerability meeting min_cvss 8.8: CVE-2024-1 (high, lodash 4.17.20, fixed in 2; CVSS 8.8 (v3.1)) [trivy] (trivy db 2@x)"},
		{"CVSS below", config.VulnerabilityParams{MinCVSS: limit(8.9)}, scored, old, 0, false, "no vulnerability meeting min_cvss 8.9 in the latest scans"},
		{"KEV", config.VulnerabilityParams{KEV: true}, ghsa, old, 0, true, "fixed in 2; known exploited (KEV, 2021-12-10)) [trivy] (trivy db 2@x; KEV synced 2026-12-20T12:00:00Z)"},
		{"EPSS", config.VulnerabilityParams{EPSSAbove: limit(0.9)}, ghsa, old, 0, true, "EPSS 0.94"},
		{"EPSS below", config.VulnerabilityParams{EPSSAbove: limit(0.95)}, ghsa, old, 0, false, "no vulnerability meeting epss_above 0.95"},
		{"no score", config.VulnerabilityParams{EPSSAbove: limit(0.9)}, scored, old, 0, false, "; 1 without an EPSS score"},
		{"KEV, some scans missing", config.VulnerabilityParams{KEV: true, OnUnscanned: config.OnUnknownAllow}, ghsa, old, 1, true, "known exploited"},
		{"grace", config.VulnerabilityParams{MaxSeverity: "medium", Grace: day}, scored, fresh, 0, false,
			"no vulnerability above medium in the latest scans of 1 SBOM(s) (trivy db 2@x); 1 in the grace period of 1d: CVE-2024-1 (high, lodash 4.17.20, fixed in 2; known since 2026-12-20T11:00:00Z, refused from 2026-12-21T11:00:00Z) [trivy]"},
		{"grace, some scans missing", config.VulnerabilityParams{MaxSeverity: "medium", Grace: day}, scored, fresh, 1, false, "refused from 2026-12-21T11:00:00Z"},
		{"grace over", config.VulnerabilityParams{MaxSeverity: "medium", Grace: day}, scored, old, 0, true, "1 vulnerability above medium: CVE-2024-1"},
		{"no grace for a known exploited one", config.VulnerabilityParams{MaxSeverity: "medium", KEV: true, Grace: day}, ghsa, fresh, 0, true, "known exploited"},
	} {
		s := condStore(t, tt.since, tt.f)
		syncFeed(t, s, meta.FeedKEV, "k1", meta.ExploitRecord{Feed: meta.FeedKEV, CVE: "CVE-2021-44228", Added: time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC)})
		syncFeed(t, s, meta.FeedEPSS, "e1", meta.ExploitRecord{Feed: meta.FeedEPSS, CVE: "CVE-2021-44228", Score: 0.94})
		// Another SBOM's scan reports it now, under another name.
		reported := tt.f
		if len(reported.Aliases) > 0 {
			reported.ID, reported.Aliases = reported.Aliases[0], []string{reported.ID}
		}
		ev := &fakeEvidence{a: Assessment{SBOMs: 1, Missing: tt.missing, Results: []meta.ScanResult{scanned("trivy", reported), scanned("trivy", reported)}}}
		res := promote(t, condEngine(t, s, ev, func() time.Time { return condNow }, tt.p), policy.VersionInfo{Coordinates: lodash})
		if res.Refused() != tt.refused || !strings.Contains(res.Reason, tt.reason) {
			t.Errorf("%s: %s %q\nwant refused %v, %q", tt.name, res.Verdict, res.Reason, tt.refused, tt.reason)
		}
	}
}

// TestVulnerabilityConditionsCache: a cached decision ends with the grace
// period in it, and when a feed the rule reads changes, not another.
func TestVulnerabilityConditionsCache(t *testing.T) {
	f := sev("CVE-2024-1", meta.SeverityHigh)
	now := condNow
	s := condStore(t, now.Add(-time.Hour), f)
	syncFeed(t, s, meta.FeedKEV, "k1")
	ev := &fakeEvidence{gen: 1, a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", f)}}}
	e := condEngine(t, s, ev, func() time.Time { return now }, config.VulnerabilityParams{MaxSeverity: "medium", KEV: true, Grace: config.Duration(24 * time.Hour)})
	eval := func(what string, refused, cached bool) {
		t.Helper()
		now = now.Add(time.Minute)
		res, err := e.Evaluate(t.Context(), lodash, nil)
		if err != nil || res.Refused() != refused || res.FromCache != cached {
			t.Fatalf("%s: %s, cached %v: %q, %v", what, res.Verdict, res.FromCache, res.Reason, err)
		}
	}
	eval("first", false, false)
	syncFeed(t, s, meta.FeedEPSS, "e1")
	eval("a feed the rule does not read", false, true)
	syncFeed(t, s, meta.FeedKEV, "k2", meta.ExploitRecord{Feed: meta.FeedKEV, CVE: "CVE-2024-1"})
	eval("listed", true, false)
	syncFeed(t, s, meta.FeedKEV, "k3")
	eval("delisted", false, false)
	now = condNow.Add(22 * time.Hour)
	eval("before the end", false, true)
	now = condNow.Add(23 * time.Hour)
	eval("after it", true, false)
}

// plainStore is a policy.Store and nothing more.
type plainStore struct{ policy.Store }

// TestVulnerabilityConditionsStore: a rule whose condition the store cannot
// answer is refused at the start, one without such a condition is not; and
// a feed that never synced is an error only where it matters.
func TestVulnerabilityConditionsStore(t *testing.T) {
	ev := &fakeEvidence{}
	for want, p := range map[string]config.VulnerabilityParams{
		"exploit feeds":             {KEV: true},
		"since when an advisory is": {MaxSeverity: "high", Grace: 1},
		"":                          {MaxSeverity: "high"},
	} {
		_, err := policy.New(policy.Options{Repo: "npm", Rules: []config.Rule{vulnRule(p)}, Store: plainStore{testutil.NewStore()}, Facts: ev})
		if (err != nil) != (want != "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v", p, err)
		}
	}

	now := func() time.Time { return condNow }
	for id, refused := range map[string]bool{"CVE-2024-1": true, "TEMP-1": false} {
		ev := &fakeEvidence{a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", sev(id, meta.SeverityLow))}}}
		res := promote(t, condEngine(t, testutil.NewStore(), ev, now, config.VulnerabilityParams{KEV: true}), policy.VersionInfo{Coordinates: lodash})
		if res.Refused() != refused || errors.Is(res.Rules[0].Err, policy.ErrFeedNotSynced) != refused {
			t.Errorf("%s: %s %q (%v)", id, res.Verdict, res.Reason, res.Rules[0].Err)
		}
	}
}

// TestVulnerabilityConditionsUnderInquiry: an inquiry leaves no generation
// or feed state behind for clients' requests (ADR 0091).
func TestVulnerabilityConditionsUnderInquiry(t *testing.T) {
	f := sev("CVE-2024-1", meta.SeverityLow)
	s := condStore(t, condNow, f)
	syncFeed(t, s, meta.FeedKEV, "k1")
	ev := &fakeEvidence{gen: 1, a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", f)}}}
	e := condEngine(t, s, ev, func() time.Time { return condNow }, config.VulnerabilityParams{KEV: true})
	eval := func(ctx context.Context) policy.Result {
		t.Helper()
		res, err := e.Evaluate(ctx, lodash, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	ctx, _ := inquiry.With(t.Context(), inquiry.Options{})
	for range 2 {
		if res := eval(ctx); res.Refused() {
			t.Fatalf("inquiry = %+v", res)
		}
	}
	if ev.genReads != 1 {
		t.Errorf("an inquiry read the generation %d times", ev.genReads)
	}
	// The feed changes: the client's request right after sees it, which a
	// state the inquiry left behind would have hidden.
	syncFeed(t, s, meta.FeedKEV, "k2", meta.ExploitRecord{Feed: meta.FeedKEV, CVE: "CVE-2024-1"})
	if res := eval(t.Context()); !res.Refused() || res.FromCache || ev.genReads != 2 {
		t.Errorf("client = %+v, %d generation reads", res, ev.genReads)
	}
}
