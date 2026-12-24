package meta

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// testScanFindings lists the latest successful scans by finding, across
// the repositories that hold the scanned SBOMs' bytes, with filters,
// order, paging, the summary and when each finding was first reported.
func testScanFindings(t *testing.T, s Store) {
	ctx := context.Background()
	repos := []SBOMRepo{
		{Name: "npm-hosted", Ecosystem: "npm", Content: SBOMContentHosted},
		{Name: "npm-proxy", Ecosystem: "npm", Content: SBOMContentCached},
		{Name: "oci", Ecosystem: "oci", Content: SBOMContentOCI},
		{Name: "npm-all", Ecosystem: "npm", Content: "group"},
	}
	scanners := []string{"trivy", "grype"}
	all := RepositoryFindingFilter{Repos: repos, Scanners: scanners}
	if l, err := s.ListRepositoryFindings(ctx, all); err != nil || l == nil || len(l) != 0 {
		t.Fatalf("empty store = %v, %v", l, err)
	}
	empty := FindingSummary{Severities: []SeverityCount{{Severity: SeverityCritical}, {Severity: SeverityHigh}, {Severity: SeverityMedium},
		{Severity: SeverityLow}, {Severity: SeverityNegligible}, {Severity: SeverityUnknown}}}
	if sum, err := s.SummarizeFindings(ctx, repos, scanners); err != nil || !reflect.DeepEqual(sum, empty) {
		t.Fatalf("empty summary = %+v, %v", sum, err)
	}

	// npm-hosted and npm-proxy both hold left-pad 1.0.0's tarball; oci
	// holds an image; express is cached and has an SBOM never scanned.
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm-hosted", Name: "left-pad",
		Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files:   []HostedFile{hostedFile("left-pad/-/left-pad-1.0.0.tgz", "tarball")}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	for c, content := range map[string]string{"npm:left-pad@1.0.0": "tarball", "npm:express@4.0.0": "express"} {
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "npm-proxy", Coordinates: mustCoord(t, c), Filename: "pkg.tgz"},
			Digest: blob.Sum([]byte(content)), Size: 1, UpstreamURL: "https://registry.example/pkg.tgz", CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	img := ociManifest("library/app", "image")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	tarball := putTestSBOM(t, s, "npm:left-pad@1.0.0", "tarball", "doc-1")
	image := putTestSBOM(t, s, "oci:library/app@"+img.Digest.String(), "image", "doc-2")
	putTestSBOM(t, s, "npm:express@4.0.0", "express", "doc-3")
	unheld := putTestSBOM(t, s, "npm:left-pad@1.0.0", "other bytes", "doc-4")

	crit := ScanFinding{ID: "CVE-2024-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Package: "lodash", Version: "4.17.20",
		PURL: "pkg:npm/lodash@4.17.20", Severity: SeverityCritical, FixedVersions: []string{"4.17.21"}, CVSS: &CVSS{Score: 9.8, Version: "3.1"}}
	low := ScanFinding{ID: "CVE-2024-0002", Package: "requests", Severity: SeverityLow}
	high := ScanFinding{ID: "GHSA-dddd-eeee-ffff", Aliases: []string{"CVE-2024-0003"}, Package: "openssl", Version: "3.0.0",
		Severity: SeverityHigh, FixedVersions: []string{"3.0.1", "3.1.0"}}
	t1 := t0.Add(time.Hour)
	put := func(id int64, scanner string, at time.Time, fs ...ScanFinding) {
		t.Helper()
		if _, err := s.PutScanResult(ctx, testScanResult(id, scanner, at, fs)); err != nil {
			t.Fatal(err)
		}
	}
	put(tarball.ID, "trivy", t0, crit, low)
	put(tarball.ID, "grype", t1, low)
	put(image.ID, "trivy", t0, high)
	// Results that never count: bytes no repository holds, a scanner that
	// is not configured, and an attempt that never succeeded.
	put(unheld.ID, "trivy", t0, crit)
	put(image.ID, "retired", t0, crit)
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: image.ID, Scanner: "grype", Driver: "grype", At: t0, Error: "exit status 1"}); err != nil {
		t.Fatal(err)
	}

	row := func(repo, path string, sb SBOM, scanner string, at time.Time, ordinal int, f ScanFinding) RepositoryFinding {
		f.KnownSince = us(t0) // Every advisory is first reported then, by some scan.
		return RepositoryFinding{Repo: repo, Path: path, SBOM: sb, Scanner: scanner, ScannerVersion: "0.58.1", DBVersion: "2@2026-11-20T00:00:00Z",
			ScannedAt: us(at), Ordinal: ordinal, Finding: f, DetectedAt: us(at)}
	}
	const hostedPath = "left-pad/-/left-pad-1.0.0.tgz"
	want := []RepositoryFinding{
		row("npm-hosted", hostedPath, tarball, "trivy", t0, 1, crit),
		row("npm-proxy", "pkg.tgz", tarball, "trivy", t0, 1, crit),
		row("oci", "", image, "trivy", t0, 1, high),
		row("npm-hosted", hostedPath, tarball, "grype", t1, 1, low),
		row("npm-proxy", "pkg.tgz", tarball, "grype", t1, 1, low),
		row("npm-hosted", hostedPath, tarball, "trivy", t0, 2, low),
		row("npm-proxy", "pkg.tgz", tarball, "trivy", t0, 2, low),
	}
	for _, tc := range []struct {
		name string
		f    RepositoryFindingFilter
		want []RepositoryFinding
	}{
		{"all", all, want},
		{"no repositories", RepositoryFindingFilter{Scanners: scanners}, []RepositoryFinding{}},
		{"no scanners", RepositoryFindingFilter{Repos: repos}, []RepositoryFinding{}},
		{"group only", RepositoryFindingFilter{Repos: repos[3:], Scanners: scanners}, []RepositoryFinding{}},
		{"one repository", RepositoryFindingFilter{Repos: repos[1:2], Scanners: scanners}, []RepositoryFinding{want[1], want[4], want[6]}},
		{"one scanner", RepositoryFindingFilter{Repos: repos, Scanners: scanners[1:]}, []RepositoryFinding{want[3], want[4]}},
		{"severity", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Severity: SeverityHigh}, want[2:3]},
		{"severity with none", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Severity: SeverityMedium}, []RepositoryFinding{}},
		{"not a severity", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Severity: "severe"}, []RepositoryFinding{}},
		{"package", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Package: "library/app"}, want[2:3]},
		{"package is not the component", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Package: "lodash"}, []RepositoryFinding{}},
		{"version", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Package: image.Coordinates.Name, Version: image.Coordinates.Version}, want[2:3]},
		{"another version", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Package: image.Coordinates.Name, Version: "0.0.1"}, []RepositoryFinding{}},
		{"unstorable version", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Version: "a\x00"}, []RepositoryFinding{}},
		{"advisory", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Advisory: "cve-2024-0001"}, want[:2]},
		{"advisory by alias", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Advisory: "CVE-2024-0003"}, want[2:3]},
		{"advisory unknown", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Advisory: "CVE-2024-9999"}, []RepositoryFinding{}},
		{"fixable", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Fixable: true}, want[:3]},
		{"fixable and severity", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Fixable: true, Severity: SeverityLow}, []RepositoryFinding{}},
		{"limit", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Limit: 2}, want[:2]},
		{"offset", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Offset: 2, Limit: 3}, want[2:5]},
		{"past the end", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Offset: 9}, []RepositoryFinding{}},
		{"negative offset", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Offset: -1, Limit: 1}, want[:1]},
		{"unstorable", RepositoryFindingFilter{Repos: repos, Scanners: scanners, Package: "a\x00"}, []RepositoryFinding{}},
	} {
		got, err := s.ListRepositoryFindings(ctx, tc.f)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, %v\nwant %+v", tc.name, got, err, tc.want)
		}
	}

	// The tarball's SBOM counts once though two repositories hold it; the
	// image's is not scanned by grype, express's by neither.
	sum, err := s.SummarizeFindings(ctx, repos, scanners)
	wantSum := FindingSummary{Severities: []SeverityCount{
		{Severity: SeverityCritical, Findings: 1, Fixable: 1}, {Severity: SeverityHigh, Findings: 1, Fixable: 1},
		{Severity: SeverityMedium}, {Severity: SeverityLow, Findings: 2}, {Severity: SeverityNegligible}, {Severity: SeverityUnknown},
	}, Repositories: 3, SBOMs: 3, Scanned: 1}
	if err != nil || !reflect.DeepEqual(sum, wantSum) {
		t.Errorf("summary = %+v, %v\nwant %+v", sum, err, wantSum)
	}
	if sum.Findings() != 4 {
		t.Errorf("total = %d, want 4", sum.Findings())
	}
	sum, err = s.SummarizeFindings(ctx, repos[2:3], scanners[:1])
	wantSum = FindingSummary{Severities: []SeverityCount{
		{Severity: SeverityCritical}, {Severity: SeverityHigh, Findings: 1, Fixable: 1},
		{Severity: SeverityMedium}, {Severity: SeverityLow}, {Severity: SeverityNegligible}, {Severity: SeverityUnknown},
	}, Repositories: 1, SBOMs: 1, Scanned: 1}
	if err != nil || !reflect.DeepEqual(sum, wantSum) {
		t.Errorf("summary of oci by trivy = %+v, %v\nwant %+v", sum, err, wantSum)
	}
	if sum, err := s.SummarizeFindings(ctx, repos, nil); err != nil || sum.Findings() != 0 || sum.SBOMs != 3 || sum.Scanned != 0 || sum.Repositories != 0 {
		t.Errorf("summary without scanners = %+v, %v", sum, err)
	}

	// A rescan that still reports a finding keeps when it was detected; a
	// new finding takes the rescan's time, and one that went is gone.
	t2 := t1.Add(time.Hour)
	put(tarball.ID, "trivy", t2, high, crit)
	// Read on from the last row, page by page, as an export does.
	whole, err := s.ListRepositoryFindings(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	for limit := 1; limit <= 3; limit++ {
		pages, f := []RepositoryFinding{}, all
		for f.Limit = limit; ; {
			page, err := s.ListRepositoryFindings(ctx, f)
			if err != nil || len(pages) > len(whole) {
				t.Fatalf("after %+v: %d findings, %v", f.After, len(pages), err)
			}
			if pages = append(pages, page...); len(page) < limit {
				break
			}
			f.After = page[len(page)-1].Cursor()
		}
		if len(whole) < 4 || !reflect.DeepEqual(pages, whole) {
			t.Errorf("%d at a time: %d findings, want the listing's %d", limit, len(pages), len(whole))
		}
	}
	got, err := s.ListRepositoryFindings(ctx, RepositoryFindingFilter{Repos: repos[:1], Scanners: scanners[:1]})
	kept := row("npm-hosted", hostedPath, tarball, "trivy", t2, 2, crit)
	kept.DetectedAt = us(t0)
	if wantRescan := []RepositoryFinding{kept, row("npm-hosted", hostedPath, tarball, "trivy", t2, 1, high)}; err != nil || !reflect.DeepEqual(got, wantRescan) {
		t.Errorf("after a rescan: got %+v, %v\nwant %+v", got, err, wantRescan)
	}
	// The same findings again move the scan time alone.
	t3 := t2.Add(time.Hour)
	put(tarball.ID, "trivy", t3, high, crit)
	got, err = s.ListRepositoryFindings(ctx, RepositoryFindingFilter{Repos: repos[:1], Scanners: scanners[:1], Severity: SeverityHigh})
	same := row("npm-hosted", hostedPath, tarball, "trivy", t3, 1, high)
	same.DetectedAt = us(t2)
	if err != nil || !reflect.DeepEqual(got, []RepositoryFinding{same}) {
		t.Errorf("after an unchanged rescan: got %+v, %v\nwant %+v", got, err, same)
	}
	// A failed attempt keeps the findings.
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: tarball.ID, Scanner: "trivy", Driver: "trivy", At: t3.Add(time.Hour), Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ListRepositoryFindings(ctx, RepositoryFindingFilter{Repos: repos[:1], Scanners: scanners[:1]}); err != nil || len(got) != 2 {
		t.Errorf("after a failed attempt: got %+v, %v; want 2 findings", got, err)
	}
	// A clean rescan leaves none.
	put(tarball.ID, "trivy", t3.Add(2*time.Hour))
	if got, err := s.ListRepositoryFindings(ctx, RepositoryFindingFilter{Repos: repos[:1], Scanners: scanners[:1]}); err != nil || len(got) != 0 {
		t.Errorf("after a clean rescan: got %+v, %v; want none", got, err)
	}
	if sum, err := s.SummarizeFindings(ctx, repos[:1], scanners[:1]); err != nil || sum.Findings() != 0 || sum.Repositories != 0 || sum.Scanned != 1 {
		t.Errorf("summary after a clean rescan = %+v, %v", sum, err)
	}
}

// testRescanRequest holds the full-rescan request to one at a time.
func testRescanRequest(t *testing.T, s Store) {
	ctx := context.Background()
	if r, err := s.RescanState(ctx); err != nil || r != (Rescan{}) || r.Pending() {
		t.Fatalf("no request = %+v, %v", r, err)
	}
	if _, _, err := s.RequestRescan(ctx, "alice", time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("request without a time: err = %v, want ErrInvalid", err)
	}
	r, ok, err := s.RequestRescan(ctx, "alice", t0)
	if want := (Rescan{RequestedAt: us(t0), RequestedBy: "alice"}); err != nil || !ok || r != want || !r.Pending() {
		t.Fatalf("first request = %+v, %v, %v; want %+v", r, ok, err, want)
	}
	// A second request while the first is pending changes nothing.
	again, ok, err := s.RequestRescan(ctx, "bob", t0.Add(time.Minute))
	if err != nil || ok || again != r {
		t.Errorf("request while pending = %+v, %v, %v; want %+v refused", again, ok, err, r)
	}
	// Finishing another request does nothing.
	if err := s.FinishRescan(ctx, t0.Add(time.Second), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.RescanState(ctx); cur != r {
		t.Errorf("after finishing another request: %+v, want %+v", cur, r)
	}
	// A finish stamped before the request (a slow clock) still ends it.
	if err := s.FinishRescan(ctx, t0, t0.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	cur, err := s.RescanState(ctx)
	if want := (Rescan{RequestedAt: us(t0), RequestedBy: "alice", FinishedAt: us(t0)}); err != nil || cur != want || cur.Pending() {
		t.Errorf("finished = %+v, %v; want %+v", cur, err, want)
	}
	// The next request is pending even when its clock is behind the finish.
	next, ok, err := s.RequestRescan(ctx, "bob", t0.Add(-time.Hour))
	if err != nil || !ok || !next.Pending() || next.RequestedBy != "bob" || !next.RequestedAt.After(cur.FinishedAt) {
		t.Errorf("next request = %+v, %v, %v; want pending, after %v", next, ok, err, cur.FinishedAt)
	}
}

// testPromoteRefusalCount counts refused promotions by repository, rule
// and time.
func testPromoteRefusalCount(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "npm:left-pad@1.0.0")
	for _, e := range []AuditEvent{
		{Time: t0, Repo: "prod", Action: ActionPromoteRefuse, Coordinates: c, Rule: "no-critical", Reason: "refused"},
		{Time: t0.Add(time.Hour), Repo: "prod", Action: ActionPromoteRefuse, Coordinates: c, Rule: "no-critical", Reason: "refused"},
		{Time: t0.Add(time.Hour), Repo: "staging", Action: ActionPromoteRefuse, Coordinates: c, Rule: "no-critical", Reason: "refused"},
		{Time: t0.Add(time.Hour), Repo: "prod", Action: ActionPromoteRefuse, Coordinates: c, Rule: "min-age", Reason: "refused"},
		{Time: t0.Add(time.Hour), Repo: "prod", Action: ActionPromoteRefuse, Coordinates: c, Reason: "not found"},
		{Time: t0.Add(time.Hour), Repo: "prod", Action: ActionDecision, Coordinates: c, Decision: "deny", Rule: "no-critical", Reason: "refused"},
	} {
		if _, err := s.AppendAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name         string
		repos, rules []string
		since        time.Time
		want         int64
	}{
		{"all", []string{"prod", "staging"}, []string{"no-critical"}, t0, 3},
		{"one repository", []string{"prod"}, []string{"no-critical"}, t0, 2},
		{"since", []string{"prod"}, []string{"no-critical"}, t0.Add(time.Minute), 1},
		{"two rules", []string{"prod"}, []string{"no-critical", "min-age"}, t0, 3},
		{"no rules", []string{"prod"}, nil, t0, 0},
		{"no repositories", nil, []string{"no-critical"}, t0, 0},
		{"the empty rule matches nothing", []string{"prod"}, []string{""}, t0, 0},
	} {
		if got, err := s.CountPromoteRefusals(ctx, tc.repos, tc.rules, tc.since); err != nil || got != tc.want {
			t.Errorf("%s: got %d, %v; want %d", tc.name, got, err, tc.want)
		}
	}
}
