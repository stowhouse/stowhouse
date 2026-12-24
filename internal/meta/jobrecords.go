package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/config"
)

// JobRecords is what the database records of one background job.
type JobRecords struct {
	Job string `json:"job"`
	// Problem says why Rows is missing; it never holds the database's error.
	Problem string           `json:"problem,omitempty"`
	Rows    []map[string]any `json:"rows"`
}

// jobQueries read the records of the background jobs for a support bundle
// (ADR 0117), which goes to people outside the installation. So each names
// its columns: numbers, times, states of stowhouse's own, and the names of
// repositories, scanners, webhooks and audit sinks. An error's text, a URL
// or a principal is left out, since any of them may hold a secret or name a
// person: "failed" says only that there is an error.
var jobQueries = []struct{ job, sql string }{
	{"blob_gc_runs", `SELECT id, started_at, finished_at, mode, trigger, forced, listed, listed_bytes, eligible, eligible_bytes,
		marked, deleted, deleted_bytes, error <> '' AS failed FROM gc_runs ORDER BY id DESC LIMIT 10`},
	{"blob_gc_state", `SELECT epoch, marker_written, enforce, dangling <> '' AS dangling FROM gc_state`},
	{"blob_scrub", `SELECT started_at, blobs, bytes, mismatched, missing, unreadable, last_started_at, last_completed_at,
		last_blobs, last_bytes, last_mismatched, last_missing, last_unreadable FROM blob_scrub`},
	{"blob_scrub_findings", `SELECT problem, count(*) AS blobs, max(checked_at) AS last_checked_at FROM blob_scrub_findings GROUP BY problem ORDER BY problem`},
	{"retention_runs", `SELECT id, started_at, finished_at, mode, trigger, state, forced, error <> '' AS failed
		FROM retention_runs ORDER BY id DESC LIMIT 10`},
	{"osv_feeds", `SELECT ecosystem, last_attempt, last_success, records, last_error <> '' AS failed FROM osv_feeds ORDER BY ecosystem`},
	{"osv_vulnerability_feeds", `SELECT ecosystem, last_attempt, last_success, records, last_error <> '' AS failed
		FROM osv_vulnerability_feeds ORDER BY ecosystem`},
	{"exploit_feeds", `SELECT feed, last_attempt, last_success, records, last_error <> '' AS failed FROM exploit_feeds ORDER BY feed`},
	{"scans", `SELECT scanner, driver, count(*) AS results, count(*) FILTER (WHERE error <> '') AS failed,
		min(scanned_at) AS oldest_scan, max(attempted_at) AS last_attempt FROM scan_results GROUP BY scanner, driver ORDER BY scanner, driver`},
	{"replication", `SELECT repo, cursor, last_success, updated_at, last_error <> '' AS failed FROM replication_state ORDER BY repo LIMIT 1000`},
	{"replication_source", `SELECT enabled, backfilled, enabled_at FROM replication_source`},
	{"replication_prune", `SELECT next_run, scanned FROM replication_prune_state`},
	{"webhook_deliveries", `SELECT webhook, state, count(*) AS deliveries, min(created_at) AS oldest, max(attempted_at) AS last_attempt
		FROM webhook_deliveries GROUP BY webhook, state ORDER BY webhook, state`},
	{"audit_forwards", `SELECT sink, last_id, (SELECT max(id) FROM audit_log) AS newest_id, updated_at FROM audit_forwards ORDER BY sink`},
	{"usage_reconcile", `SELECT count(*) AS repositories, count(*) FILTER (WHERE reconciled_at IS NULL) AS never_reconciled,
		min(reconciled_at) AS oldest, max(reconciled_at) AS newest FROM repo_usage`},
	{"bundle_imports", `SELECT id, state, started_at, finished_at, progress_records, error <> '' AS failed
		FROM bundle_imports ORDER BY id DESC LIMIT 10`},
	{"download_tracking", `SELECT enabled, tracking_since, counting_since FROM access_state`},
}

// ReadJobRecords reads what the database cfg names records of the
// background jobs. Like ReadSchemaStatus it changes nothing, migrates
// nothing and accepts a database of any release: a job whose tables are not
// there has a Problem. The error never holds the connection string.
func ReadJobRecords(ctx context.Context, cfg config.Metadata) ([]JobRecords, error) {
	if cfg.Type != config.MetadataPostgres {
		return nil, fmt.Errorf("meta: unknown store type %q", cfg.Type)
	}
	dsn, err := postgresDSN(cfg.Postgres)
	if err != nil {
		return nil, err
	}
	out := make([]JobRecords, 0, len(jobQueries))
	if err := withReadOnlyTx(ctx, dsn, *cfg.Postgres, func(tx pgx.Tx, _ string) error {
		for _, q := range jobQueries {
			r, err := readJob(ctx, tx, q.job, q.sql)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("%w (connection string from %s)", err, cfg.Postgres.DSNEnv)
	}
	return out, nil
}

// readJob runs one query in a savepoint, so that its failure does not end
// the transaction. The error is one of the connection's.
func readJob(ctx context.Context, tx pgx.Tx, job, sql string) (JobRecords, error) {
	r := JobRecords{Job: job}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return r, fmt.Errorf("meta: savepoint: %w", err)
	}
	rows, err := sp.Query(ctx, sql)
	if err == nil {
		r.Rows, err = pgx.CollectRows(rows, pgx.RowToMap)
	}
	var pgErr *pgconn.PgError
	switch {
	case err == nil:
	case !errors.As(err, &pgErr):
		return r, fmt.Errorf("meta: read the records of %s: %w", job, err)
	case pgErr.Code == "42P01" || pgErr.Code == "42703":
		r.Problem = "this database's schema does not have these records"
	default:
		r.Problem = "the database refused or did not finish the query (SQLSTATE " + pgErr.Code + ")"
	}
	if r.Problem != "" {
		r.Rows = nil
	}
	for _, row := range r.Rows {
		for k, v := range row {
			if t, ok := v.(time.Time); ok {
				row[k] = t.UTC()
			}
		}
	}
	if err := sp.Rollback(ctx); err != nil {
		return r, fmt.Errorf("meta: end savepoint: %w", err)
	}
	return r, nil
}
