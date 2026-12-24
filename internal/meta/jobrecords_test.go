package meta

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

const jobTestDSNEnv = "STOWHOUSE_JOB_RECORDS_TEST_DSN"

func readJobs(t *testing.T, dsn, schema string) map[string]JobRecords {
	t.Helper()
	t.Setenv(jobTestDSNEnv, dsn)
	rs, err := ReadJobRecords(context.Background(), config.Metadata{Type: config.MetadataPostgres,
		Postgres: &config.PostgresMetadata{DSNEnv: jobTestDSNEnv, Schema: schema}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != len(jobQueries) {
		t.Fatalf("%d jobs, want %d", len(rs), len(jobQueries))
	}
	out := map[string]JobRecords{}
	for _, r := range rs {
		out[r.Job] = r
	}
	return out
}

// TestReadJobRecords fills every free-text column of the job tables with a
// marker and checks that every query works on the current schema and that no
// marker is read.
func TestReadJobRecords(t *testing.T) {
	const marker = "s3cr3t-marker"
	s := newTestPostgres(t)
	ctx := context.Background()
	for _, sql := range []string{
		`INSERT INTO gc_runs (started_at, mode, trigger, principal, error, skipped) VALUES (now(), 'delete', 'api', '@@', '@@', '{"@@": 1}')`,
		`INSERT INTO retention_runs (started_at, finished_at, mode, trigger, principal, state, forced, summary, error)
			SELECT now(), now(), 'dry-run', 'cli', '@@', 'failed', false, '{"@@": 1}', '@@' FROM generate_series(1, 12)`,
		`INSERT INTO osv_feeds (ecosystem, etag, last_modified, last_error, records) VALUES ('npm', '@@', '@@', '@@', 3)`,
		`INSERT INTO osv_vulnerability_feeds (ecosystem, etag, last_modified, last_error, records) VALUES ('npm', '@@', '@@', '', 3)`,
		`INSERT INTO exploit_feeds (feed, etag, last_modified, last_error, records) VALUES ('kev', '@@', '@@', '@@', 3)`,
		`INSERT INTO blob_scrub_findings (digest, problem, detail) VALUES (decode(repeat('ab', 32), 'hex'), 'missing', '@@')`,
		`INSERT INTO replication_state (repo, source_url, source_repo, source_install_id, cursor, last_error, updated_at)
			VALUES ('mirror', 'https://@@', '@@', '@@', 7, '@@', now())`,
		`INSERT INTO webhook_deliveries (webhook, event_id, event, body, lease_token, error) VALUES ('hook', '@@', '@@', '@@', '@@', '@@')`,
		`INSERT INTO audit_forwards (sink, last_id) VALUES ('siem', 5)`,
		`INSERT INTO bundle_imports (bundle_id, manifest_digest, signature_digest, key_id, options, state, progress_kind, progress_records, counts, error, started_at, actor)
			VALUES ('@@', decode(repeat('ab', 32), 'hex'), decode(repeat('ab', 32), 'hex'), '@@', '{"@@": 1}', 'failed', '@@', 1, '{"@@": 1}', '@@', now(), '@@')`,
	} {
		if _, err := s.pool.Exec(ctx, strings.ReplaceAll(sql, "@@", marker)); err != nil {
			t.Fatalf("%v: %s", err, sql)
		}
	}
	jobs := readJobs(t, s.pool.Config().ConnString(), s.schema)
	for name, r := range jobs {
		if r.Problem != "" {
			t.Errorf("%s: %s", name, r.Problem)
		}
	}
	b, err := json.Marshal(jobs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), marker) {
		t.Errorf("a free-text column is read: %s", b)
	}
	if r := jobs["blob_gc_runs"].Rows; len(r) != 1 || r[0]["failed"] != true || r[0]["finished_at"] != nil {
		t.Errorf("gc runs %v", r)
	}
	if r := jobs["retention_runs"].Rows; len(r) != 10 || r[0]["state"] != "failed" {
		t.Errorf("%d retention runs, want the last 10: %v", len(r), r)
	}
	if r := jobs["replication"].Rows; len(r) != 1 || r[0]["repo"] != "mirror" || r[0]["cursor"] != int64(7) || r[0]["failed"] != true {
		t.Errorf("replication %v", r)
	}
	if r := jobs["osv_vulnerability_feeds"].Rows; len(r) != 1 || r[0]["failed"] != false {
		t.Errorf("vulnerability feeds %v", r)
	}
	if r := jobs["webhook_deliveries"].Rows; len(r) != 1 || r[0]["webhook"] != "hook" || r[0]["state"] != "pending" || r[0]["deliveries"] != int64(1) {
		t.Errorf("webhook deliveries %v", r)
	}
}

// TestReadJobRecordsOtherSchema checks that a database that was never
// migrated, or lacks a table or a column, is read as far as it goes and is
// not changed.
func TestReadJobRecordsOtherSchema(t *testing.T) {
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	conn := connectSchema(t, dsn, schema)
	before := schemaContents(t, conn, schema)
	for name, r := range readJobs(t, dsn, schema) {
		if r.Problem == "" || r.Rows != nil {
			t.Errorf("%s in an empty schema: %+v", name, r)
		}
	}
	if after := schemaContents(t, conn, schema); after != before {
		t.Errorf("the schema changed from %q to %q", before, after)
	}

	openTestPostgres(t, dsn, schema)
	if _, err := conn.Exec(context.Background(), `DROP TABLE audit_forwards; ALTER TABLE gc_runs DROP COLUMN marked`); err != nil {
		t.Fatal(err)
	}
	for name, r := range readJobs(t, dsn, schema) {
		if missing := name == "audit_forwards" || name == "blob_gc_runs"; missing != (r.Problem != "") {
			t.Errorf("%s: problem %q", name, r.Problem)
		}
	}
}
