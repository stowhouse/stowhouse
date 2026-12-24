package meta

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// dropConditions takes a store back to before the migration that adds what
// the vulnerability rules' conditions need, but for the function and the
// trigger function it replaces.
const dropConditions = `DROP TRIGGER IF EXISTS osv_vulnerabilities_known ON osv_vulnerabilities;
	DROP FUNCTION osv_vulnerabilities_known();
	DROP TABLE known_advisories, exploit_records, exploit_feeds;
	ALTER TABLE osv_vulnerabilities DROP COLUMN cvss_score, DROP COLUMN cvss_version;`

// TestPostgresConditionsBackfill: a store upgraded with findings and OSV
// records in it knows their advisories since the finding was detected and
// the feed last synced, not since the upgrade, and has the next sync
// download the records anew, for their CVSS scores.
func TestPostgresConditionsBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	sb := putTestSBOM(t, s, "npm:left-pad@1.0.0", "tarball", "doc-1")
	if _, err := s.PutScanResult(ctx, testScanResult(sb.ID, "trivy", t0, testFindings)); err != nil {
		t.Fatal(err)
	}
	t1 := us(t0.Add(time.Hour))
	if err := s.ReplaceVulnerabilities(ctx, "npm", []VulnerabilityRecord{{Ecosystem: "npm", Name: "p", ID: "GHSA-Old", Aliases: []string{"CVE-2019-1"},
		Severity: SeverityHigh, Versions: []string{"1"}}}, FeedState{Ecosystem: "npm", ETag: `"e"`, LastModified: "x", LastAttempt: t1, LastSuccess: t1}); err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for i, mg := range ms {
		if strings.HasSuffix(mg.name, "_vulnerability_conditions.sql") {
			n = i
		}
	}
	if n < 0 {
		t.Fatal("no migration adds the conditions")
	}
	pgExec(t, pg, dropConditions+`ALTER TABLE scan_findings DROP COLUMN cvss_score, DROP COLUMN cvss_version;`)
	if _, err := pg.pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, ms[n].version); err != nil {
		t.Fatal(err)
	}
	if err := applyOne(ctx, pg, ms[n]); err != nil {
		t.Fatal(err)
	}

	since, err := s.ScanAdvisoriesKnownSince(ctx, testFindings[0].Identifiers())
	if err != nil || len(since) != len(testFindings[0].Identifiers()) {
		t.Fatalf("known since = %v, %v", since, err)
	}
	for id, at := range since {
		if !at.Equal(us(t0)) {
			t.Errorf("%s known since %s, want %s", id, at, us(t0))
		}
	}
	recs, err := s.VulnerabilitiesFor(ctx, "npm", "p")
	if err != nil || len(recs) != 1 || !recs[0].KnownSince.Equal(t1) || recs[0].CVSS != nil {
		t.Errorf("records = %+v, %v; want one known since %s", recs, err, t1)
	}
	if st, err := s.GetVulnerabilityFeed(ctx, "npm"); err != nil || st.ETag != "" || st.LastModified != "" || !st.LastSuccess.Equal(t1) {
		t.Errorf("feed state = %+v, %v; want no validators and the last success kept", st, err)
	}
}

// applyOne runs one migration's statements as migrate would, whichever
// later ones are applied.
func applyOne(ctx context.Context, pg *Postgres, mg migration) error {
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, mg.sql); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// TestPostgresConditionsLocks: while the migration reads the stored findings
// and records, rules still read both tables, and it gives up on a table that
// somebody holds instead of queueing, with every later reader behind it.
func TestPostgresConditionsLocks(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := slices.IndexFunc(ms, func(mg migration) bool { return strings.HasSuffix(mg.name, "_vulnerability_conditions.sql") })
	pgExec(t, pg, dropConditions+`ALTER TABLE scan_findings DROP COLUMN cvss_score, DROP COLUMN cvss_version;
		INSERT INTO osv_vulnerability_feeds (ecosystem, etag, last_modified, last_error, records) VALUES ('npm', '', '', '', 0);`)

	// The backfill waits for this row, and with it whatever is locked then.
	hold := func(sql string) (release func()) {
		tx, err := pg.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
		return func() { _ = tx.Rollback(ctx) }
	}
	run := func() (pid uint32, done <-chan error) {
		tx, err := pg.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c := make(chan error, 1)
		pid = tx.Conn().PgConn().PID()
		go func() {
			_, err := tx.Exec(ctx, ms[n].sql)
			c <- errors.Join(err, tx.Rollback(ctx))
		}()
		return pid, c
	}
	release := hold(`UPDATE osv_vulnerability_feeds SET records = 0`)
	pid, done := run()
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		if err := pg.pool.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1)) > 0`, int32(pid)).Scan(&waiting); err != nil { //nolint:gosec // A process id.
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("the migration ended without waiting: %v", err)
		default:
		}
	}
	for _, table := range []string{"scan_findings", "osv_vulnerabilities"} {
		if _, err := pg.pool.Exec(ctx, `SET LOCAL lock_timeout = '2s'; SELECT 1 FROM `+table, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Errorf("reading %s during the backfill: %v", table, err)
		}
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	release = hold(`SELECT 1 FROM scan_findings`)
	defer release()
	_, done = run()
	select {
	case err := <-done:
		if e := (*pgconn.PgError)(nil); !errors.As(err, &e) || e.Code != "55P03" {
			t.Errorf("with a reader = %v, want a lock timeout", err)
		}
	case <-time.After(30 * time.Second):
		t.Error("the migration queues behind a reader")
		release()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
