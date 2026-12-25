package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const policyApprovalColumns = `id, repo, ecosystem, package, versions, rules, reason, expires_at,
	created_by, created_at, updated_by, updated_at, revoked_by, revoked_at, revoke_note, expired_at, version, advisory, known_exploited`

func scanPolicyApproval(row pgx.Row) (PolicyApproval, error) {
	var a PolicyApproval
	var expires, created, updated time.Time
	var revoked, expired *time.Time
	if err := row.Scan(&a.ID, &a.Repo, &a.Ecosystem, &a.Package, &a.Versions, &a.Rules, &a.Reason, &expires,
		&a.CreatedBy, &created, &a.UpdatedBy, &updated, &a.RevokedBy, &revoked, &a.RevokeNote, &expired, &a.Version, &a.Advisory, &a.KnownExploited); err != nil {
		return PolicyApproval{}, err
	}
	a.Expires, a.CreatedAt, a.UpdatedAt = fromDB(expires), fromDB(created), fromDB(updated)
	if revoked != nil {
		a.RevokedAt = fromDB(*revoked)
	}
	if expired != nil {
		a.ExpiredAt = fromDB(*expired)
	}
	if a.Versions == nil {
		a.Versions = []string{}
	}
	return a, nil
}

// bumpApprovalGeneration locks the generation row, so writers are
// serialised and a version is never reused, and returns the next
// generation, stored.
func bumpApprovalGeneration(ctx context.Context, tx pgx.Tx, what string) (int64, error) {
	var gen int64
	if err := tx.QueryRow(ctx, `UPDATE policy_approval_generation SET generation = generation + 1 RETURNING generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: %s: generation: %w", what, err)
	}
	return gen, nil
}

// CreatePolicyApproval implements PolicyApprovals.
func (s *Postgres) CreatePolicyApproval(ctx context.Context, sp PolicyApprovalSpec) (PolicyApproval, error) {
	sp, err := NormalizePolicyApprovalSpec(sp)
	if err != nil {
		return PolicyApproval{}, err
	}
	var out PolicyApproval
	what := fmt.Sprintf("create policy approval %q", sp.ID)
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		// Locked before the insert: a transaction that conflicts rolls
		// the bump back with it.
		gen, err := bumpApprovalGeneration(ctx, tx, what)
		if err != nil {
			return err
		}
		out, err = scanPolicyApproval(tx.QueryRow(ctx, `INSERT INTO policy_approvals
			(id, repo, ecosystem, package, versions, rules, reason, expires_at, created_by, created_at, updated_by, updated_at, version,
				advisory, known_exploited)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $9, $10, $11, $12, $13)
			ON CONFLICT (id) DO NOTHING RETURNING `+policyApprovalColumns,
			sp.ID, sp.Repo, sp.Ecosystem, sp.Package, sp.Versions, sp.Rules, sp.Reason, toDB(sp.Expires), sp.Actor, toDB(sp.Time), gen,
			sp.Advisory, sp.KnownExploited))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("meta: %s: the id is in use: %w", what, ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		repos, d := approvalEvent(out, "")
		return s.emitData(ctx, tx, EventApprovalGranted, repos, sp.Actor, d)
	})
	if err != nil {
		return PolicyApproval{}, err
	}
	return out, nil
}

// UpdatePolicyApproval implements PolicyApprovals.
func (s *Postgres) UpdatePolicyApproval(ctx context.Context, sp PolicyApprovalSpec) (PolicyApproval, bool, error) {
	sp, err := NormalizePolicyApprovalSpec(sp)
	if err != nil {
		return PolicyApproval{}, false, err
	}
	var out PolicyApproval
	var changed bool
	what := fmt.Sprintf("update policy approval %q", sp.ID)
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		changed = false
		cur, err := scanPolicyApproval(tx.QueryRow(ctx, `SELECT `+policyApprovalColumns+` FROM policy_approvals WHERE id = $1 FOR UPDATE`, sp.ID))
		if err != nil {
			return wrapRead(err, "policy approval %q", sp.ID)
		}
		if !cur.RevokedAt.IsZero() {
			return fmt.Errorf("meta: %s: it is revoked: %w", what, ErrConflict)
		}
		if sp.same(cur) {
			out = cur
			return nil
		}
		gen, err := bumpApprovalGeneration(ctx, tx, what)
		if err != nil {
			return err
		}
		if out, err = scanPolicyApproval(tx.QueryRow(ctx, `UPDATE policy_approvals
			SET repo = $2, ecosystem = $3, package = $4, versions = $5, rules = $6, reason = $7, expires_at = $8,
				updated_by = $9, updated_at = $10, expired_at = NULL, version = $11, advisory = $12, known_exploited = $13
			WHERE id = $1 RETURNING `+policyApprovalColumns,
			sp.ID, sp.Repo, sp.Ecosystem, sp.Package, sp.Versions, sp.Rules, sp.Reason, toDB(sp.Expires), sp.Actor, toDB(sp.Time), gen,
			sp.Advisory, sp.KnownExploited)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		changed = true
		return nil
	})
	if err != nil {
		return PolicyApproval{}, false, err
	}
	return out, changed, nil
}

// RevokePolicyApproval implements PolicyApprovals.
func (s *Postgres) RevokePolicyApproval(ctx context.Context, id, actor, note string, at time.Time) (PolicyApproval, bool, error) {
	if err := validateApprovalRevoke(id, actor, note, at); err != nil {
		return PolicyApproval{}, false, err
	}
	var out PolicyApproval
	var changed bool
	what := fmt.Sprintf("revoke policy approval %q", id)
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		changed = false
		cur, err := scanPolicyApproval(tx.QueryRow(ctx, `SELECT `+policyApprovalColumns+` FROM policy_approvals WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return wrapRead(err, "policy approval %q", id)
		}
		if !cur.RevokedAt.IsZero() {
			out = cur
			return nil
		}
		gen, err := bumpApprovalGeneration(ctx, tx, what)
		if err != nil {
			return err
		}
		if out, err = scanPolicyApproval(tx.QueryRow(ctx, `UPDATE policy_approvals
			SET revoked_by = $2, revoked_at = $3, revoke_note = $4, version = $5
			WHERE id = $1 RETURNING `+policyApprovalColumns, id, actor, toDB(at), note, gen)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		changed = true
		repos, d := approvalEvent(out, note)
		return s.emitData(ctx, tx, EventApprovalRevoked, repos, actor, d)
	})
	if err != nil {
		return PolicyApproval{}, false, err
	}
	return out, changed, nil
}

// GetPolicyApproval implements PolicyApprovals.
func (s *Postgres) GetPolicyApproval(ctx context.Context, id string) (PolicyApproval, error) {
	if !storable(id) {
		return PolicyApproval{}, fmt.Errorf("meta: policy approval %q: %w", id, ErrNotFound)
	}
	a, err := scanPolicyApproval(s.pool.QueryRow(ctx, `SELECT `+policyApprovalColumns+` FROM policy_approvals WHERE id = $1`, id))
	if err != nil {
		return PolicyApproval{}, wrapRead(err, "policy approval %q", id)
	}
	return a, nil
}

// ListPolicyApprovals implements PolicyApprovals.
func (s *Postgres) ListPolicyApprovals(ctx context.Context, f PolicyApprovalFilter) ([]PolicyApproval, error) {
	if err := validateApprovalState(f.State); err != nil {
		return nil, err
	}
	if !storable(f.AfterID) {
		return []PolicyApproval{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPolicyApprovalLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT `+policyApprovalColumns+` FROM policy_approvals
		WHERE id > $1 AND CASE $2
			WHEN 'active' THEN revoked_at IS NULL AND expires_at > $3
			WHEN 'expired' THEN revoked_at IS NULL AND expires_at <= $3
			WHEN 'revoked' THEN revoked_at IS NOT NULL
			ELSE true END
		ORDER BY id LIMIT $4`, f.AfterID, f.State, toDB(f.Now), limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list policy approvals: %w", err)
	}
	out, err := collect(rows, scanPolicyApproval)
	if err != nil {
		return nil, fmt.Errorf("meta: list policy approvals: %w", err)
	}
	return out, nil
}

// ListLivePolicyApprovals implements PolicyApprovals. The generation and
// the rows are read in one repeatable-read transaction.
func (s *Postgres) ListLivePolicyApprovals(ctx context.Context, now time.Time) (_ []PolicyApproval, _ int64, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list live policy approvals: %w", err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	var gen int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM policy_approval_generation`).Scan(&gen); err != nil {
		return nil, 0, fmt.Errorf("meta: list live policy approvals: generation: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+policyApprovalColumns+` FROM policy_approvals
		WHERE revoked_at IS NULL AND expires_at > $1 ORDER BY id`, toDB(now))
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list live policy approvals: %w", err)
	}
	out, err := collect(rows, scanPolicyApproval)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list live policy approvals: %w", err)
	}
	return out, gen, nil
}

// PolicyApprovalGeneration implements PolicyApprovals.
func (s *Postgres) PolicyApprovalGeneration(ctx context.Context) (int64, error) {
	var gen int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM policy_approval_generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: policy approval generation: %w", err)
	}
	return gen, nil
}

// ExpirePolicyApprovals implements PolicyApprovals. One UPDATE: of two
// replicas sweeping at once, the second waits for the first's row locks
// and then finds expired_at set, so each expiry is returned once.
func (s *Postgres) ExpirePolicyApprovals(ctx context.Context, now time.Time) ([]PolicyApproval, error) {
	var out []PolicyApproval
	// One transaction, so that each expiry's event is written with it.
	err := s.inTx(ctx, "expire policy approvals", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH swept AS (
				UPDATE policy_approvals SET expired_at = $1
				WHERE revoked_at IS NULL AND expired_at IS NULL AND expires_at <= $1
				RETURNING `+policyApprovalColumns+`)
			SELECT `+policyApprovalColumns+` FROM swept ORDER BY id`, toDB(now))
		if err != nil {
			return fmt.Errorf("meta: expire policy approvals: %w", err)
		}
		if out, err = collect(rows, scanPolicyApproval); err != nil {
			return fmt.Errorf("meta: expire policy approvals: %w", err)
		}
		for _, a := range out {
			repos, d := approvalEvent(a, "")
			if err := s.emitData(ctx, tx, EventApprovalExpired, repos, AuditPrincipalSystem, d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
