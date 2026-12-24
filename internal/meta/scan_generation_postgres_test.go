package meta

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// scanGenerationSequence reports whether the store's schema holds the
// scan_generation sequence of migration 0018.
func scanGenerationSequence(t *testing.T, pg *Postgres) bool {
	t.Helper()
	var n int
	if err := pg.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_class c
		JOIN pg_namespace ns ON ns.oid = c.relnamespace
		WHERE ns.nspname = $1 AND c.relname = 'scan_generation'`, pg.schema).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// TestPostgresScanGenerationSequenceDropped puts a store holding scan
// results back to the schema of the previous release, with the
// scan_generation sequence, applies the migration that drops it, and checks
// the scan store works without it: the generation is kept, a changed result
// and a deleted one still move it, and it never falls below a value the
// sequence handed out.
func TestPostgresScanGenerationSequenceDropped(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// sequence is the value the sequence last handed out, 0 for none.
		sequence int64
	}{
		// A release: the sequence has not moved since 0019 seeded scan_state.
		{name: "sequence untouched"},
		// A build from between 0018 and 0019 drew from it afterwards.
		{name: "sequence ahead of the counter", sequence: 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pg := newTestPostgres(t)
			s := autoPin(pg)
			if scanGenerationSequence(t, pg) {
				t.Fatal("a migrated schema still holds the scan_generation sequence")
			}
			a := putTestSBOM(t, s, "npm:@acme/app@1.0.0", "tarball", "doc-1")
			b := putTestSBOM(t, s, "npm:@acme/app@1.0.0", "tarball", "doc-2")
			first, err := s.PutScanResult(ctx, testScanResult(a.ID, "trivy", t0, testFindings))
			if err != nil || first.Generation <= 0 {
				t.Fatalf("PutScanResult = %+v, %v", first, err)
			}
			if _, err := s.PutScanResult(ctx, testScanResult(b.ID, "trivy", t0, testFindings[:1])); err != nil {
				t.Fatal(err)
			}
			before, err := s.ScanGeneration(ctx)
			if err != nil {
				t.Fatal(err)
			}

			ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
			if err != nil {
				t.Fatal(err)
			}
			n := -1
			for i, mg := range ms {
				if strings.HasSuffix(mg.name, "_drop_scan_generation.sql") {
					n = i
				}
			}
			if n < 0 {
				t.Fatal("no migration drops the scan_generation sequence")
			}
			// As the previous release left it.
			pgExec(t, pg, `CREATE SEQUENCE scan_generation AS bigint MINVALUE 1;
				DELETE FROM schema_migrations WHERE version >= `+fmt.Sprint(ms[n].version))
			if tc.sequence > 0 {
				pgExec(t, pg, fmt.Sprintf(`SELECT setval('scan_generation', %d)`, tc.sequence))
			}
			if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+1]); err != nil {
				t.Fatal(err)
			}
			for _, later := range ms[n+1:] {
				if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, later.version, later.name); err != nil {
					t.Fatal(err)
				}
			}
			if scanGenerationSequence(t, pg) {
				t.Fatal("the scan_generation sequence is still there after the migration")
			}

			// The generation is kept, or raised to what the sequence reached.
			want := max(before, tc.sequence)
			g, err := s.ScanGeneration(ctx)
			if err != nil || g != want {
				t.Fatalf("generation after the migration = %d, %v; want %d", g, err, want)
			}
			rs, err := s.ListScanResults(ctx, []int64{a.ID, b.ID})
			if err != nil || len(rs) != 2 {
				t.Fatalf("ListScanResults = %+v, %v", rs, err)
			}

			// Unchanged findings keep it, changed ones move it by one.
			same, err := s.PutScanResult(ctx, testScanResult(a.ID, "trivy", t0.Add(time.Hour), testFindings))
			if err != nil || same.Generation != first.Generation {
				t.Errorf("same findings = %+v, %v; want generation %d", same, err, first.Generation)
			}
			changed, err := s.PutScanResult(ctx, testScanResult(a.ID, "trivy", t0.Add(2*time.Hour), testFindings[:1]))
			if err != nil || changed.Generation != want+1 {
				t.Errorf("changed findings = %+v, %v; want generation %d", changed, err, want+1)
			}
			// A first result for another scanner.
			if r, err := s.PutScanResult(ctx, testScanResult(b.ID, "grype", t0, nil)); err != nil || r.Generation != want+2 {
				t.Errorf("first result = %+v, %v; want generation %d", r, err, want+2)
			}
			// A deleted result moves it through the trigger of 0019.
			pgExec(t, pg, fmt.Sprintf(`DELETE FROM sboms WHERE id = %d`, b.ID))
			if g, err := s.ScanGeneration(ctx); err != nil || g != want+3 {
				t.Errorf("generation after a delete = %d, %v; want %d", g, err, want+3)
			}
			if _, err := s.ScanQueue(ctx, ScanQueueQuery{Scanner: "trivy", Limit: 10}); err != nil {
				t.Errorf("ScanQueue: %v", err)
			}
		})
	}
}
