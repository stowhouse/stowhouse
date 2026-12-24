package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ JobRuns = (*Postgres)(nil)

// PutJobRun implements JobRuns.
func (s *Postgres) PutJobRun(ctx context.Context, job, trigger string, took time.Duration, reason string) error {
	if job == "" || trigger == "" || !storable(job) || !storable(trigger) || !storable(reason) {
		return invalid("job run: job %q and trigger %q must be non-empty text", job, trigger)
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO job_runs AS j (job, trigger, started_at, finished_at, last_success_at, error)
		SELECT $1, $2, n.at - $3 * interval '1 microsecond', n.at, CASE WHEN $4 = '' THEN n.at END, $4
		FROM (SELECT clock_timestamp() AS at) n
		ON CONFLICT (job) DO UPDATE SET trigger = EXCLUDED.trigger, started_at = EXCLUDED.started_at, finished_at = EXCLUDED.finished_at,
			last_success_at = coalesce(EXCLUDED.last_success_at, j.last_success_at), error = EXCLUDED.error`,
		job, trigger, durationMicros(max(took, 0)), reason)
	if err != nil {
		return fmt.Errorf("meta: record the run of %s: %w", job, err)
	}
	return nil
}

// ListJobRuns implements JobRuns.
func (s *Postgres) ListJobRuns(ctx context.Context) (map[string]JobRun, error) {
	rows, err := s.pool.Query(ctx, `SELECT job, trigger, started_at, finished_at, last_success_at, error FROM job_runs`)
	if err != nil {
		return nil, fmt.Errorf("meta: list job runs: %w", err)
	}
	defer rows.Close()
	out := map[string]JobRun{}
	for rows.Next() {
		var r JobRun
		var success *time.Time
		if err := rows.Scan(&r.Job, &r.Trigger, &r.StartedAt, &r.FinishedAt, &success, &r.Error); err != nil {
			return nil, fmt.Errorf("meta: list job runs: %w", err)
		}
		r.StartedAt, r.FinishedAt, r.LastSuccessAt = r.StartedAt.UTC(), r.FinishedAt.UTC(), utcOrZero(success)
		r.Failed = r.Error != ""
		out[r.Job] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: list job runs: %w", err)
	}
	return out, nil
}

func utcOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

// LastGCRun implements JobRuns.
func (s *Postgres) LastGCRun(ctx context.Context) (JobRun, error) {
	return s.lastRun(ctx, "garbage collection", `SELECT trigger, started_at, finished_at, error <> '',
			(SELECT finished_at FROM gc_runs WHERE finished_at IS NOT NULL AND error = '' ORDER BY id DESC LIMIT 1)
		FROM gc_runs ORDER BY id DESC LIMIT 1`)
}

// LastRetentionRun implements JobRuns.
func (s *Postgres) LastRetentionRun(ctx context.Context, triggers []string, among bool) (JobRun, error) {
	return s.lastRun(ctx, "retention", `SELECT trigger, started_at, finished_at, state = 'failed',
			(SELECT finished_at FROM retention_runs WHERE state = 'done' AND (trigger = ANY($1)) = $2 ORDER BY id DESC LIMIT 1)
		FROM retention_runs WHERE (trigger = ANY($1)) = $2 ORDER BY id DESC LIMIT 1`, append([]string{}, triggers...), among)
}

func (s *Postgres) lastRun(ctx context.Context, what, sql string, args ...any) (JobRun, error) {
	var r JobRun
	var finished, success *time.Time
	err := s.pool.QueryRow(ctx, sql, args...).Scan(&r.Trigger, &r.StartedAt, &finished, &r.Failed, &success)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return JobRun{}, nil
	case err != nil:
		return JobRun{}, fmt.Errorf("meta: last %s run: %w", what, err)
	}
	r.StartedAt, r.FinishedAt, r.LastSuccessAt = r.StartedAt.UTC(), utcOrZero(finished), utcOrZero(success)
	return r, nil
}

// HeldLocks implements JobRuns. pg_locks shows the two halves of a bigint
// advisory key as classid and objid, with objsubid 1.
func (s *Postgres) HeldLocks(ctx context.Context, names []string) (map[string]bool, error) {
	byKey := make(map[int64]string, len(names))
	keys := make([]int64, 0, len(names))
	for _, n := range names {
		k := lockKey(lockSpaceUser, s.schema, n)
		byKey[k] = n
		keys = append(keys, k)
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT l.key FROM (
			SELECT (classid::bigint << 32) | objid::bigint AS key FROM pg_locks
			WHERE locktype = 'advisory' AND objsubid = 1 AND granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) l
		WHERE l.key = ANY($1)`, keys)
	if err != nil {
		return nil, fmt.Errorf("meta: held locks: %w", err)
	}
	held, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, fmt.Errorf("meta: held locks: %w", err)
	}
	out := make(map[string]bool, len(held))
	for _, k := range held {
		out[byKey[k]] = true
	}
	return out, nil
}
