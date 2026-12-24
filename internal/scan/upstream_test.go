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
)

// TestUpstreamSBOMNeverHelps: whatever a version's own SBOMs say, an SBOM
// from its upstream, whatever that says, lets nothing through that is refused
// without it (ADR 0131).
func TestUpstreamSBOMNeverHelps(t *testing.T) {
	clean, bad := scanned("trivy"), scanned("trivy", sev("CVE-1", meta.SeverityCritical))
	own := map[string]Assessment{
		"none":              {},
		"not scanned":       {SBOMs: 1, Missing: 2},
		"partly, clean":     {SBOMs: 1, Missing: 1, Results: []meta.ScanResult{clean}},
		"partly, bad":       {SBOMs: 1, Missing: 1, Results: []meta.ScanResult{bad}},
		"scanned and clean": {SBOMs: 1, Results: []meta.ScanResult{clean, scanned("grype")}},
		"scanned and bad":   {SBOMs: 1, Results: []meta.ScanResult{bad, scanned("grype")}},
	}
	for _, unscanned := range []string{config.OnUnknownDeny, config.OnUnknownWarn, config.OnUnknownAllow} {
		for _, onError := range []string{config.FailClosed, config.FailOpen} {
			for _, vexErr := range []error{nil, errors.New("no database")} {
				for name, a := range own {
					judge := func(up ...meta.ScanResult) policy.Result {
						a := a
						a.Upstream = up
						cfg := vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, OnUnscanned: unscanned, VEXFrom: []string{"ci"}})
						cfg.OnError = onError
						return promote(t, newEngine(t, &fakeEvidence{a: a, vexErr: vexErr}, time.Now, cfg), policy.VersionInfo{Coordinates: lodash})
					}
					before := judge()
					for what, up := range map[string]meta.ScanResult{"clean": clean, "bad": bad} {
						after := judge(up)
						at := strings.Join([]string{"on_unscanned " + unscanned, onError, name, "upstream " + what}, ", ")
						if before.Refused() && !after.Refused() {
							t.Errorf("%s: allowed (%s), refused without it (%s)", at, after.Reason, before.Reason)
						}
						settled := a.SBOMs > 0 && a.Missing == 0
						if vexErr == nil && what == "bad" && !settled && !after.Refused() {
							t.Errorf("%s: allowed: %s", at, after.Rules[0].Reason)
						}
						if vexErr == nil && (what == "clean" || settled) && after.Refused() != before.Refused() {
							t.Errorf("%s: %s %q, without it %s", at, after.Verdict, after.Rules[0].Reason, before.Verdict)
						}
					}
				}
			}
		}
	}
}

// TestUpstreamSBOMReasons: a refusal says whose SBOM it rests on, and an
// allowed version is still called unscanned.
func TestUpstreamSBOMReasons(t *testing.T) {
	reason := func(up meta.ScanResult) string {
		e := newEngine(t, &fakeEvidence{a: Assessment{Upstream: []meta.ScanResult{up}}}, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh}))
		return promote(t, e, policy.VersionInfo{Coordinates: lodash}).Rules[0].Reason
	}
	if got := reason(scanned("trivy", sev("CVE-1", meta.SeverityCritical))); !strings.HasPrefix(got, "1 vulnerability above high in the SBOM its upstream sent: CVE-1") {
		t.Errorf("refused: %s", got)
	}
	if got := reason(scanned("trivy")); !strings.HasPrefix(got, "warning: no SBOM is stored") || !strings.Contains(got, "does not count as a scan, shows nothing above high (trivy db 2@x)") {
		t.Errorf("allowed: %s", got)
	}
}

// TestFactsUpstreamSBOM: Assess keeps the results of an SBOM from upstream
// apart, plugins do not see them, and an upload of the same document makes it
// count at once.
func TestFactsUpstreamSBOM(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	row := meta.SBOM{Coordinates: lodash, ArtifactDigest: blob.Sum([]byte("tarball")), Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6",
		DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 3, Source: meta.SBOMSourceUpstream, CreatedAt: time.Now(), CreatedBy: "upstream"}
	info, err := e.blobs.Put(ctx, strings.NewReader("doc"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	row.Pin = info.Pin
	stored, _, err := e.store.PutSBOM(ctx, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: stored.ID, Scanner: "trivy", Driver: "trivy", DBVersion: "1", ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f := NewFacts(e.store, []string{"trivy", "grype"})
	a, err := f.Assess(ctx, lodash, "")
	if err != nil || a.SBOMs != 0 || a.Missing != 0 || len(a.Results) != 0 || len(a.Upstream) != 1 {
		t.Errorf("assessment = %+v, %v", a, err)
	}
	if facts, err := f.StoredFacts(ctx, policy.FactScan, lodash, ""); err != nil || len(facts) != 0 {
		t.Errorf("facts for a plugin = %+v, %v", facts, err)
	}
	before, _ := f.ScanGeneration(ctx)
	row.Source, row.CreatedBy = meta.SBOMSourceUpload, "ci"
	if _, _, err := e.store.PutSBOM(ctx, row, nil); err != nil {
		t.Fatal(err)
	}
	a, err = f.Assess(ctx, lodash, "")
	if err != nil || a.SBOMs != 1 || a.Missing != 1 || len(a.Results) != 1 || len(a.Upstream) != 0 {
		t.Errorf("assessment after the upload = %+v, %v", a, err)
	}
	if after, _ := f.ScanGeneration(ctx); after == before {
		t.Error("the generation did not move, so cached decisions stay")
	}
}
