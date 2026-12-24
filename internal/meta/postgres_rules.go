package meta

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// GetRuntimeRule implements RuntimeRules.
func (s *Postgres) GetRuntimeRule(ctx context.Context, name string) (RuntimeRule, error) {
	if !storable(name) {
		return RuntimeRule{}, fmt.Errorf("meta: runtime rule %q: %w", name, ErrNotFound)
	}
	r, err := scanRuntimeRule(s.pool.QueryRow(ctx,
		`SELECT `+runtimeRuleColumns+` FROM runtime_rules WHERE name = $1`, name))
	if err != nil {
		return RuntimeRule{}, wrapRead(err, "runtime rule %q", name)
	}
	return r, nil
}

// CreateRuntimeRule implements RuntimeRules.
func (s *Postgres) CreateRuntimeRule(ctx context.Context, w RuntimeRuleWrite) (RuntimeRule, error) {
	if err := w.validate(ChangeCreate); err != nil {
		return RuntimeRule{}, err
	}
	var out RuntimeRule
	err := s.runtimeWrite(ctx, ruleTable, ChangeCreate, w.Name, w.Actor, w.Time, w.RestoredFrom, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanRuntimeRule(tx.QueryRow(ctx, `INSERT INTO runtime_rules
			(name, spec, version, created_by, created_at, updated_by, updated_at, replicated)
			VALUES ($1, $2, $5, $3, $4, $3, $4, $6)
			ON CONFLICT (name) DO NOTHING
			RETURNING `+runtimeRuleColumns, w.Name, w.Spec, w.Actor, toDB(w.Time), gen, w.Replicated))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, fmt.Errorf("meta: runtime rule create %q: already exists: %w", w.Name, ErrConflict)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime rule create %q: %w", w.Name, err)
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return RuntimeRule{}, err
	}
	return out, nil
}

// UpdateRuntimeRule implements RuntimeRules.
func (s *Postgres) UpdateRuntimeRule(ctx context.Context, w RuntimeRuleWrite) (RuntimeRule, error) {
	if err := w.validate(ChangeUpdate); err != nil {
		return RuntimeRule{}, err
	}
	var out RuntimeRule
	err := s.runtimeWrite(ctx, ruleTable, ChangeUpdate, w.Name, w.Actor, w.Time, w.RestoredFrom, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanRuntimeRule(tx.QueryRow(ctx, `UPDATE runtime_rules
			SET spec = $2, version = $6, updated_by = $3, updated_at = $4, replicated = $7
			WHERE name = $1 AND version = $5
			RETURNING `+runtimeRuleColumns, w.Name, w.Spec, w.Actor, toDB(w.Time), w.Version, gen, w.Replicated))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, versionMismatch(ctx, tx, ruleTable, ChangeUpdate, w.Name, w.Version)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime rule update %q: %w", w.Name, err)
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return RuntimeRule{}, err
	}
	return out, nil
}

// DeleteRuntimeRule implements RuntimeRules. The repositories naming the
// rule are read after the generation lock, so no writer can add a
// reference between the check and the commit.
func (s *Postgres) DeleteRuntimeRule(ctx context.Context, w RuntimeRuleWrite) error {
	if err := w.validate(ChangeDelete); err != nil {
		return err
	}
	return s.runtimeWrite(ctx, ruleTable, ChangeDelete, w.Name, w.Actor, w.Time, 0, func(tx pgx.Tx, _ int64) ([]byte, error) {
		var spec []byte
		err := tx.QueryRow(ctx, `DELETE FROM runtime_rules WHERE name = $1 AND version = $2 RETURNING spec`,
			w.Name, w.Version).Scan(&spec)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, versionMismatch(ctx, tx, ruleTable, ChangeDelete, w.Name, w.Version)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime rule delete %q: %w", w.Name, err)
		}
		rows, err := tx.Query(ctx, `SELECT name FROM runtime_repositories WHERE $1 = ANY (rule_refs) ORDER BY name`, w.Name)
		if err != nil {
			return nil, fmt.Errorf("meta: runtime rule delete %q: references: %w", w.Name, err)
		}
		users, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, fmt.Errorf("meta: runtime rule delete %q: references: %w", w.Name, err)
		}
		if len(users) > 0 {
			return nil, fmt.Errorf("meta: runtime rule delete %q: %w", w.Name, &RuleInUseError{Rule: w.Name, Repositories: users})
		}
		return spec, nil
	})
}
