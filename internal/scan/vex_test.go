package scan

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestVulnerabilityVEXFrom: a VEX document clears a finding only for a rule
// that names who sent it, only when it says not affected or fixed, and only
// for the artifact it is about.
func TestVulnerabilityVEXFrom(t *testing.T) {
	artifact := blob.Sum([]byte("tarball"))
	doc := func(by, status string, components ...string) meta.VEXDocument {
		return meta.VEXDocument{ArtifactDigest: artifact, CreatedBy: by,
			Statements: []meta.VEXStatement{{Vulnerability: "cve-2024-1", Status: status, Components: components}}}
	}
	elsewhere := doc("security", meta.VEXNotAffected)
	elsewhere.ArtifactDigest = blob.Sum([]byte("another file of the version"))
	finding := sev("GHSA-1", meta.SeverityCritical)
	finding.Aliases, finding.PURL = []string{"CVE-2024-1"}, "pkg:npm/lodash@4.17.20"
	trusted := []string{"security"}
	for name, tc := range map[string]struct {
		from    []string
		docs    []meta.VEXDocument
		cleared bool
	}{
		"nobody is trusted by default": {nil, []meta.VEXDocument{doc("security", meta.VEXNotAffected)}, false},
		"someone else's":               {trusted, []meta.VEXDocument{doc("publisher", meta.VEXNotAffected)}, false},
		"not affected":                 {trusted, []meta.VEXDocument{doc("security", meta.VEXNotAffected)}, true},
		"fixed, the component":         {trusted, []meta.VEXDocument{doc("security", meta.VEXFixed, "pkg:npm/lodash@4.17.20")}, true},
		"another component":            {trusted, []meta.VEXDocument{doc("security", meta.VEXFixed, "pkg:npm/lodash@4.17.21")}, false},
		"affected":                     {trusted, []meta.VEXDocument{doc("security", meta.VEXAffected)}, false},
		"under investigation":          {trusted, []meta.VEXDocument{doc("security", meta.VEXUnderInvestigation)}, false},
		"taken back by a newer one":    {trusted, []meta.VEXDocument{doc("security", meta.VEXAffected), doc("security", meta.VEXNotAffected)}, false},
		"a publisher cannot take back": {trusted, []meta.VEXDocument{doc("publisher", meta.VEXAffected), doc("security", meta.VEXNotAffected)}, true},
		"about another artifact":       {trusted, []meta.VEXDocument{elsewhere}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ev := &fakeEvidence{vex: tc.docs, a: Assessment{SBOMs: 1, Artifacts: map[int64]blob.Digest{1: artifact},
				Results: []meta.ScanResult{scanned("trivy", finding)}, Missing: 0}}
			e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, VEXFrom: tc.from}))
			res := promote(t, e, policy.VersionInfo{Coordinates: lodash})
			if (res.Verdict == policy.Allow) != tc.cleared {
				t.Fatalf("decision = %+v", res)
			}
			if named := strings.Contains(res.Reason, "not affected or fixed by a VEX document: GHSA-1"); named != tc.cleared {
				t.Errorf("reason = %q", res.Reason)
			}
			if len(ev.a.Results[0].Findings) != 1 {
				t.Error("the stored result was changed")
			}
		})
	}
}

// TestVulnerabilityVEXError: documents that cannot be read are an error of
// the rule, never findings let through.
func TestVulnerabilityVEXError(t *testing.T) {
	ev := &fakeEvidence{vexErr: errors.New("database away"), a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy")}}}
	e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, VEXFrom: []string{"security"}}))
	if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); res.Verdict != policy.Deny {
		t.Errorf("decision = %+v", res)
	}
}

// TestVEXMovesStateToken: a stored document moves the token cached decisions
// are kept under, and Assess says which artifact each result is of.
func TestVEXMovesStateToken(t *testing.T) {
	store := testutil.NewStore()
	now := time.Now()
	clock := func() time.Time { return now }
	f := NewFacts(store, []string{"trivy"})
	c := lodash
	artifact := blob.Sum([]byte("tarball"))
	doc := blob.Sum([]byte("sbom"))
	sb, _, err := store.PutSBOM(t.Context(), meta.SBOM{Coordinates: c, ArtifactDigest: artifact, Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6",
		DocumentDigest: doc, DocumentSize: 4, Source: meta.SBOMSourceUpload, CreatedAt: now, CreatedBy: "ci", Pin: testutil.PinBlob(t, store, doc)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutScanResult(t.Context(), meta.ScanResult{SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", ScannedAt: now,
		Findings: []meta.ScanFinding{sev("CVE-2024-1", meta.SeverityCritical)}}); err != nil {
		t.Fatal(err)
	}
	e := newEngine(t, f, clock, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, VEXFrom: []string{"security"}}))
	if res := promote(t, e, policy.VersionInfo{Coordinates: c}); res.Verdict != policy.Deny {
		t.Fatalf("before = %+v", res)
	}
	if _, _, err := store.PutVEX(t.Context(), meta.VEXDocument{Coordinates: c, ArtifactDigest: artifact, Format: meta.VEXFormatOpenVEX, SpecVersion: "0.2.0",
		DocumentDigest: artifact, DocumentSize: 1, Source: meta.VEXSourceUpload, CreatedAt: now, CreatedBy: "security",
		Statements: []meta.VEXStatement{{Vulnerability: "CVE-2024-1", Status: meta.VEXNotAffected}}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(GenerationTTL + time.Second)
	if res := promote(t, e, policy.VersionInfo{Coordinates: c}); res.Verdict != policy.Allow {
		t.Errorf("after = %+v", res)
	}
}
