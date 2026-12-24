package meta

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const agentRunColumns = `id, sha256, principal, parent_key, parent_rule, owner_user_id, agent_name, run_id,
	repositories, scopes, paths, created_at, expires_at, revoked_at, revoked_by`

func scanAgentRun(row pgx.Row) (AgentRun, error) {
	var r AgentRun
	var digest, parent []byte
	var rule pgtype.Text
	var owner pgtype.Int8
	var created, expires time.Time
	var revoked pgtype.Timestamptz
	if err := row.Scan(&r.ID, &digest, &r.Principal, &parent, &rule, &owner, &r.AgentName, &r.RunID,
		&r.Repositories, &r.Scopes, &r.Paths, &created, &expires, &revoked, &r.RevokedBy); err != nil {
		return AgentRun{}, err
	}
	r.SHA256, r.ParentKey = hex.EncodeToString(digest), hex.EncodeToString(parent)
	r.ParentRule, r.OwnerUserID = rule.String, owner.Int64
	if r.Paths == nil {
		r.Paths = []string{}
	}
	r.CreatedAt, r.ExpiresAt, r.RevokedAt = fromDB(created), fromDB(expires), fromNullDB(revoked)
	return r, nil
}

// CreateAgentRun implements AgentRuns. An advisory lock makes the creates of
// one principal wait for one another, so that each counts those before it.
func (s *Postgres) CreateAgentRun(ctx context.Context, r AgentRun, limits AgentRunLimits) (AgentRun, error) {
	if err := r.Validate(); err != nil {
		return AgentRun{}, err
	}
	const what = "create agent run"
	digest, _ := hex.DecodeString(r.SHA256) // Validate checked the form.
	parent, _ := hex.DecodeString(r.ParentKey)
	paths := r.Paths
	if paths == nil {
		paths = []string{}
	}
	var rule any
	if r.ParentRule != "" {
		rule = r.ParentRule
	}
	var out AgentRun
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey(lockSpaceRuns, s.schema, r.Principal)); err != nil {
			return fmt.Errorf("meta: %s: lock: %w", what, err)
		}
		var active, created int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE revoked_at IS NULL AND expires_at > $2), count(*) FILTER (WHERE created_at > $3)
			FROM agent_runs WHERE principal = $1 AND (expires_at > $2 OR created_at > $3)`,
			r.Principal, toDB(r.CreatedAt), toDB(r.CreatedAt.Add(-limits.Window))).Scan(&active, &created); err != nil {
			return fmt.Errorf("meta: %s: count: %w", what, err)
		}
		switch {
		case active >= limits.Active:
			return fmt.Errorf("meta: %s: %w", what, ErrAgentRunsActive)
		case created >= limits.Created:
			return fmt.Errorf("meta: %s: %w", what, ErrAgentRunsCreated)
		}
		var err error
		out, err = scanAgentRun(tx.QueryRow(ctx, `INSERT INTO agent_runs
			(sha256, principal, parent_key, parent_rule, owner_user_id, agent_name, run_id, repositories, scopes, paths, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING `+agentRunColumns,
			digest, r.Principal, parent, rule, nullID(r.OwnerUserID), r.AgentName, r.RunID,
			r.Repositories, r.Scopes, paths, toDB(r.CreatedAt), toDB(r.ExpiresAt)))
		if isPgCode(err, "23505") {
			return fmt.Errorf("meta: %s: digest already exists: %w", what, ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return AgentRun{}, err
	}
	return out, nil
}

// GetAgentRun implements AgentRuns.
func (s *Postgres) GetAgentRun(ctx context.Context, id int64) (AgentRun, error) {
	r, err := scanAgentRun(s.pool.QueryRow(ctx, `SELECT `+agentRunColumns+` FROM agent_runs WHERE id = $1`, id))
	if err != nil {
		return AgentRun{}, wrapRead(err, "agent run %d", id)
	}
	return r, nil
}

// GetAgentRunByDigest implements AgentRuns.
func (s *Postgres) GetAgentRunByDigest(ctx context.Context, sha256Hex string) (AgentRun, error) {
	if !hexHash(sha256Hex) {
		return AgentRun{}, fmt.Errorf("meta: agent run: %w", ErrNotFound)
	}
	digest, _ := hex.DecodeString(sha256Hex) // hexHash checked the form.
	r, err := scanAgentRun(s.pool.QueryRow(ctx, `SELECT `+agentRunColumns+` FROM agent_runs WHERE sha256 = $1`, digest))
	if err != nil {
		return AgentRun{}, wrapRead(err, "agent run by digest")
	}
	return r, nil
}

// ListAgentRuns implements AgentRuns.
func (s *Postgres) ListAgentRuns(ctx context.Context, f AgentRunFilter) ([]AgentRun, error) {
	if !storable(f.Principal) || !storable(f.AgentName) || !storable(f.RunID) {
		return []AgentRun{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	q := `SELECT ` + agentRunColumns + ` FROM agent_runs WHERE true`
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		q += ` AND ` + cond + ` $` + strconv.Itoa(len(args))
	}
	for _, c := range []struct{ col, v string }{{"principal", f.Principal}, {"agent_name", f.AgentName}, {"run_id", f.RunID}} {
		if c.v != "" {
			add(c.col+` =`, c.v)
		}
	}
	if f.OwnerUserID != 0 {
		add(`owner_user_id =`, f.OwnerUserID)
	}
	if !f.ActiveAt.IsZero() {
		add(`revoked_at IS NULL AND expires_at >`, toDB(f.ActiveAt))
	}
	if f.BeforeID != 0 {
		add(`id <`, f.BeforeID)
	}
	args = append(args, int64(limit))
	rows, err := s.pool.Query(ctx, q+` ORDER BY id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list agent runs: %w", err)
	}
	out, err := collect(rows, scanAgentRun)
	if err != nil {
		return nil, fmt.Errorf("meta: list agent runs: %w", err)
	}
	return out, nil
}

// ActiveAgentRuns implements AgentRuns.
func (s *Postgres) ActiveAgentRuns(ctx context.Context, ids []int64, now time.Time) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM agent_runs
		WHERE id = ANY($1) AND expires_at > $2 AND revoked_at IS NULL ORDER BY id`, ids, toDB(now))
	if err != nil {
		return nil, fmt.Errorf("meta: active agent runs: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (id int64, err error) { return id, row.Scan(&id) })
	if err != nil {
		return nil, fmt.Errorf("meta: active agent runs: %w", err)
	}
	return out, nil
}

// RevokeAgentRun implements AgentRuns.
func (s *Postgres) RevokeAgentRun(ctx context.Context, id int64, by string, at time.Time) (AgentRun, error) {
	if by == "" || !storable(by) || at.IsZero() {
		return AgentRun{}, invalid("revoke agent run %d: who and when are required", id)
	}
	// SET reads the row as it was: a second revoke changes nothing.
	r, err := scanAgentRun(s.pool.QueryRow(ctx, `UPDATE agent_runs SET revoked_at = COALESCE(revoked_at, $2),
		revoked_by = CASE WHEN revoked_at IS NULL THEN $3 ELSE revoked_by END
		WHERE id = $1 RETURNING `+agentRunColumns, id, toDB(at), by))
	if err != nil {
		return AgentRun{}, wrapRead(err, "revoke agent run %d", id)
	}
	return r, nil
}

// DeleteAgentRuns implements AgentRuns.
func (s *Postgres) DeleteAgentRuns(ctx context.Context, expiredBefore time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM agent_runs WHERE expires_at < $1`, toDB(expiredBefore))
	if err != nil {
		return 0, fmt.Errorf("meta: delete agent runs: %w", err)
	}
	return tag.RowsAffected(), nil
}
