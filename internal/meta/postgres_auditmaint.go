package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ AuditMaintenance = (*Postgres)(nil)

// AuditExpired implements AuditMaintenance. IDs follow the time of the events
// closely but not strictly, so it takes the largest ID in the last minute of
// expired events, which the index on their time finds.
func (s *Postgres) AuditExpired(ctx context.Context, keep time.Duration) (cutoff time.Time, lastID int64, err error) {
	var now time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, 0, fmt.Errorf("meta: expired audit rows: %w", err)
	}
	cutoff = fromDB(now).Add(-keep)
	err = s.pool.QueryRow(ctx, `SELECT COALESCE(max(id), 0) FROM audit_log
		WHERE occurred_at < $1 AND occurred_at >= (SELECT max(occurred_at) FROM audit_log WHERE occurred_at < $1) - interval '1 minute'`, cutoff).Scan(&lastID)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("meta: expired audit rows: %w", err)
	}
	return cutoff, lastID, nil
}

// AuditPruneRows implements AuditMaintenance by the primary key.
func (s *Postgres) AuditPruneRows(ctx context.Context, cutoff time.Time, afterID int64, limit int) ([]AuditPruneRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, repo, name, occurred_at < $1 AND `+auditPrunable+`, action = '`+ActionDecision+`',
			principal <> '' OR client_ip <> '' OR owner_user_id IS NOT NULL OR agent_run IS NOT NULL
		FROM audit_log WHERE id > $2 ORDER BY id LIMIT $3`, toDB(cutoff), afterID, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: audit rows to prune: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditPruneRow, error) {
		var r AuditPruneRow
		err := row.Scan(&r.ID, &r.Repo, &r.Name, &r.Expired, &r.Decision, &r.Personal)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: audit rows to prune: %w", err)
	}
	return out, nil
}

// PruneAudit implements AuditMaintenance. One statement is one short
// transaction. It locks only rows nothing else writes. While the audit log
// is chained (ADR 0146) it leaves every row that has a link, or waits for
// one, alone.
func (s *Postgres) PruneAudit(ctx context.Context, cutoff time.Time, remove, strip []int64) (int64, error) {
	if len(remove) == 0 && len(strip) == 0 {
		return 0, nil
	}
	var n int64
	err := s.pool.QueryRow(ctx, `WITH stripped AS (
			UPDATE audit_log SET principal = '', client_ip = '', owner_user_id = NULL,
				agent_run = NULL, agent_name = NULL, run_id = NULL
			WHERE id = ANY($2) AND occurred_at < $3 AND `+auditPrunable+`
		), deleted AS (
			DELETE FROM audit_log WHERE id = ANY($1) AND occurred_at < $3 AND `+auditPrunable+` RETURNING 1
		) SELECT count(*) FROM deleted`, remove, strip, toDB(cutoff)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("meta: prune audit log: %w", err)
	}
	return n, nil
}

// AuditSink implements AuditMaintenance.
func (s *Postgres) AuditSink(ctx context.Context, sink string) (int64, error) {
	if sink == "" || !storable(sink) {
		return 0, fmt.Errorf("%w: audit sink %q", ErrInvalid, sink)
	}
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT last_id FROM audit_forwards WHERE sink = $1`, sink).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		// The no-op update returns the row also when another replica made it.
		err = s.pool.QueryRow(ctx, `INSERT INTO audit_forwards (sink, last_id)
			SELECT $1, COALESCE(max(id), 0) FROM audit_log
			ON CONFLICT (sink) DO UPDATE SET sink = excluded.sink RETURNING last_id`, sink).Scan(&id)
	}
	if err != nil {
		return 0, fmt.Errorf("meta: audit sink %s: %w", sink, err)
	}
	return id, nil
}

// AdvanceAuditSink implements AuditMaintenance.
func (s *Postgres) AdvanceAuditSink(ctx context.Context, sink string, from, to int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE audit_forwards SET last_id = $3, updated_at = clock_timestamp()
		WHERE sink = $1 AND last_id = $2 AND $3 >= $2`, sink, from, to)
	if err != nil {
		return false, fmt.Errorf("meta: advance audit sink %s: %w", sink, err)
	}
	return tag.RowsAffected() == 1, nil
}

// AuditSinks implements AuditMaintenance.
func (s *Postgres) AuditSinks(ctx context.Context, sinks []string) (map[string]AuditSinkState, error) {
	out := map[string]AuditSinkState{}
	rows, err := s.pool.Query(ctx, `SELECT f.sink, f.last_id,
			(SELECT a.occurred_at FROM audit_log a WHERE a.id > f.last_id ORDER BY a.id LIMIT 1)
		FROM audit_forwards f WHERE f.sink = ANY($1)`, sinks)
	if err != nil {
		return nil, fmt.Errorf("meta: audit sinks: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var st AuditSinkState
		var waiting pgtype.Timestamptz
		if err := rows.Scan(&name, &st.LastID, &waiting); err != nil {
			return nil, fmt.Errorf("meta: audit sinks: %w", err)
		}
		if waiting.Valid {
			st.Waiting = fromDB(waiting.Time)
		}
		out[name] = st
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: audit sinks: %w", err)
	}
	return out, nil
}

// LastAuditID implements AuditMaintenance.
func (s *Postgres) LastAuditID(ctx context.Context) (int64, error) {
	var id int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(max(id), 0) FROM audit_log`).Scan(&id); err != nil {
		return 0, fmt.Errorf("meta: last audit event: %w", err)
	}
	return id, nil
}
