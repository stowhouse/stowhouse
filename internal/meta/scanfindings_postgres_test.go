package meta

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestPostgresScanFindingsBackfill puts a store holding scan results back
// to the schema of the previous release, applies the migration that adds
// the findings index, and checks that it lists what the results held, that
// a result written the way the previous release writes one (it knows
// nothing of the index) is followed by the trigger, and that a finding
// that stays keeps when it was first seen.
func TestPostgresScanFindingsBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	repos := []SBOMRepo{{Name: "npm-proxy", Ecosystem: "npm", Content: SBOMContentCached}}
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "npm-proxy", Coordinates: mustCoord(t, "npm:left-pad@1.0.0"), Filename: "pkg.tgz"},
		Digest: blob.Sum([]byte("tarball")), Size: 1, UpstreamURL: "https://registry.example/pkg.tgz", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	sb := putTestSBOM(t, s, "npm:left-pad@1.0.0", "tarball", "doc-1")
	never := putTestSBOM(t, s, "npm:left-pad@1.0.0", "tarball", "doc-2")
	if _, err := s.PutScanResult(ctx, testScanResult(sb.ID, "trivy", t0, testFindings)); err != nil {
		t.Fatal(err)
	}
	// An attempt that never succeeded holds no findings.
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: never.ID, Scanner: "trivy", Driver: "trivy", At: t0, Error: "boom"}); err != nil {
		t.Fatal(err)
	}

	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	// conditions is the migration that adds what the vulnerability rules'
	// conditions need to the index, which reading it needs.
	n, conditions := -1, -1
	for i, mg := range ms {
		switch {
		case strings.HasSuffix(mg.name, "_scan_findings.sql"):
			n = i
		case strings.HasSuffix(mg.name, "_vulnerability_conditions.sql"):
			conditions = i
		}
	}
	if n < 0 || conditions < n {
		t.Fatal("no migration adds the findings index, or none its conditions")
	}
	// As the previous release left it.
	pgExec(t, pg, `DROP TRIGGER scan_findings_sync ON scan_results;
		DROP FUNCTION scan_findings_sync();
		DROP FUNCTION scan_findings_rows(jsonb);
		DROP TABLE scan_findings, scan_finding_counts;
		DROP INDEX audit_log_promote_refuse;
		ALTER TABLE scan_state DROP COLUMN rescan_requested_at, DROP COLUMN rescan_requested_by, DROP COLUMN rescan_finished_at;
		`+dropConditions+`
		DELETE FROM schema_migrations WHERE version >= `+fmt.Sprint(ms[n].version))
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+1]); err != nil {
		t.Fatal(err)
	}
	applied := func(ms []migration) {
		t.Helper()
		for _, mg := range ms {
			if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, mg.version, mg.name); err != nil {
				t.Fatal(err)
			}
		}
	}
	applied(ms[n+1 : conditions])
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:conditions+1]); err != nil {
		t.Fatal(err)
	}
	applied(ms[conditions+1:])

	// The store keeps microseconds.
	first := t0.Truncate(time.Microsecond)
	f := RepositoryFindingFilter{Repos: repos, Scanners: []string{"trivy"}}
	got, err := s.ListRepositoryFindings(ctx, f)
	if err != nil || len(got) != 2 {
		t.Fatalf("after the migration = %+v, %v; want the 2 findings stored before it", got, err)
	}
	for i, want := range testFindings {
		if g := got[i]; g.Finding.ID != want.ID || g.Finding.Severity != want.Severity || !g.DetectedAt.Equal(first) || g.SBOM.ID != sb.ID {
			t.Errorf("finding %d = %+v; want %s detected at the scan", i, g, want.ID)
		}
	}
	sum, err := s.SummarizeFindings(ctx, repos, f.Scanners)
	if err != nil || sum.Findings() != 2 || sum.Severities[0].Findings != 1 || sum.Severities[0].Fixable != 1 {
		t.Errorf("summary after the migration = %+v, %v", sum, err)
	}
	if r, err := s.RescanState(ctx); err != nil || r.Pending() || !r.RequestedAt.IsZero() {
		t.Errorf("RescanState after the migration = %+v, %v", r, err)
	}

	// The previous release's write: the row alone. The first finding
	// stays, the second gives way to a new one.
	t1 := t0.Truncate(time.Second).Add(time.Hour)
	pgExec(t, pg, fmt.Sprintf(`UPDATE scan_results SET scanned_at = '%s', attempted_at = '%s', findings =
		'[{"id":"CVE-2024-0001","aliases":["GHSA-aaaa-bbbb-cccc"],"package":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0","severity":"critical","fixed_versions":["1.3.1"]},
		  {"id":"CVE-2024-0009","package":"qs","severity":"high"}]'
		WHERE sbom_id = %d AND scanner = 'trivy'`, t1.Format(time.RFC3339), t1.Format(time.RFC3339), sb.ID))
	got, err = s.ListRepositoryFindings(ctx, f)
	if err != nil || len(got) != 2 {
		t.Fatalf("after an old release's write = %+v, %v", got, err)
	}
	if g := got[0]; g.Finding.ID != "CVE-2024-0001" || !g.DetectedAt.Equal(first) {
		t.Errorf("kept finding = %+v; want CVE-2024-0001 detected at %s", g, first)
	}
	if g := got[1]; g.Finding.ID != "CVE-2024-0009" || g.Finding.Severity != SeverityHigh || !g.DetectedAt.Equal(t1) {
		t.Errorf("new finding = %+v; want CVE-2024-0009 detected at %s", g, t1)
	}
	sum, err = s.SummarizeFindings(ctx, repos, f.Scanners)
	if err != nil || sum.Findings() != 2 || sum.Severities[1].Findings != 1 || sum.Severities[3].Findings != 0 {
		t.Errorf("summary after an old release's write = %+v, %v", sum, err)
	}
}
