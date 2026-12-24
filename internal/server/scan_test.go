package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/scan"
)

// TestScanning boots a node with scanning on and a vulnerability rule on
// the npm repository: a stored critical finding refuses the version at
// the artifact and promote stages, and the rescan loop runs the configured
// scanner (here one that does not exist, so the attempt fails and the
// findings are kept).
func TestScanning(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.config(t, "public")
	cfg.Scan.Enabled = true
	cfg.Scan.PollInterval = config.Duration(time.Second)
	cfg.Scan.Scanners = []config.Scanner{{Name: "trivy", Driver: config.ScanDriverTrivy, Path: "/nonexistent/trivy"}}
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "vulns", Type: config.RuleVulnerability, OnError: config.FailClosed,
		Params: &config.VulnerabilityParams{MaxSeverity: config.SeverityHigh}})
	cfg.Repositories[0].Policy = append(cfg.Repositories[0].Policy, "vulns")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	if _, ok := r.srv.policyFacts().(scan.Evidence); !ok {
		t.Fatal("the node's facts do not serve scan results")
	}

	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "npm", Name: "app-lib", Version: "1.0.0"}
	row, _, err := sbom.NewIngester(store, r.srv.blobs, nil).Ingest(ctx, sbom.Subject{Coordinates: c, ArtifactDigest: blob.Sum([]byte("app-lib")),
		Source: meta.SBOMSourceUpload, Actor: "ci"}, meta.SBOMFormatCycloneDX,
		strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"lodash","version":"4.17.20"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutScanResult(ctx, meta.ScanResult{SBOMID: row.ID, Scanner: "trivy", Driver: "trivy", DBVersion: "2@x", ScannedAt: time.Now().Add(-25 * time.Hour),
		Findings: []meta.ScanFinding{{ID: "CVE-2021-23337", Package: "lodash", Version: "4.17.20", Severity: meta.SeverityCritical}}}); err != nil {
		t.Fatal(err)
	}
	eng := r.srv.router.snapshot()["npm"].policy
	info := policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: time.Now().Add(-30 * 24 * time.Hour)}, nil
	})
	res, err := eng.EvaluatePromote(ctx, c, info)
	if err != nil || !res.Refused() || res.Rule != "vulns" || !strings.Contains(res.Reason, "CVE-2021-23337") {
		t.Errorf("promote = %+v, %v", res, err)
	}

	// The loop rescans (the result is older than the interval; the missing
	// scanner's unknown database is no change) and records the failure.
	deadline := time.Now().Add(10 * time.Second)
	for {
		rs, err := store.ListScanResults(ctx, []int64{row.ID})
		if err == nil && len(rs) == 1 && strings.Contains(rs[0].Error, "/nonexistent/trivy") {
			if len(rs[0].Findings) != 1 {
				t.Errorf("a failed rescan dropped the findings: %+v", rs[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no failed attempt recorded: %+v, %v", rs, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code, body := r.get(t, "/metrics"); code != 200 || !strings.Contains(body, `stowhouse_scan_scans_total{scanner="trivy",result="error"}`) {
		t.Errorf("metrics = %d", code)
	}
}

// TestPolicyFactsWithoutScanning: without scan.enabled the facts are the
// attestation evidence alone, so a vulnerability rule cannot be built.
func TestPolicyFactsWithoutScanning(t *testing.T) {
	s := &Server{}
	if _, ok := s.policyFacts().(*provenance.Facts); !ok {
		t.Errorf("facts = %T", s.policyFacts())
	}
	store := newFakeStore()
	f := nodeFacts{Facts: provenance.NewFacts(store, nil, nil), scans: scan.NewFacts(store, []string{"trivy"})}
	if got, err := f.StoredFacts(context.Background(), policy.FactAttestation, coord.Coordinates{Ecosystem: "npm", Name: "a", Version: "1"}, ""); err != nil || len(got) != 0 {
		t.Errorf("attestation facts = %v, %v", got, err)
	}
	got, err := f.StoredFacts(context.Background(), policy.FactScan, coord.Coordinates{Ecosystem: "npm", Name: "a", Version: "1"}, "")
	if err != nil || len(got) != 0 {
		t.Errorf("scan facts = %v, %v", got, err)
	}
	if g, err := f.ScanGeneration(context.Background()); err != nil || g != 0 {
		t.Errorf("generation = %d, %v", g, err)
	}

	// A scanner the drivers do not know fails the node's construction.
	s = &Server{cfg: &config.Config{Scan: config.Scan{Enabled: true, Interval: config.Duration(time.Hour), PollInterval: config.Duration(time.Minute),
		Concurrency: 1, Scanners: []config.Scanner{{Name: "x", Driver: "clair", Path: "/x"}}}}, meta: store, blobs: fakeBlobs{}, registry: metrics.NewRegistry()}
	if err := s.newScanning(); err == nil {
		t.Error("an unknown driver built")
	}
}

// fakeBlobs is a blob store newScanning only holds.
type fakeBlobs struct{ blob.Store }
