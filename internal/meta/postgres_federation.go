package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	federationRuleColumns   = `name, spec, version, created_by, created_at, updated_by, updated_at`
	federationChangeColumns = `id, name, action, spec, actor, at`
)

func scanFederationRule(row pgx.Row) (FederationRule, error) {
	var r FederationRule
	var created, updated time.Time
	if err := row.Scan(&r.Name, &r.Spec, &r.Version, &r.CreatedBy, &created, &r.UpdatedBy, &updated); err != nil {
		return FederationRule{}, err
	}
	r.CreatedAt, r.UpdatedAt = fromDB(created), fromDB(updated)
	return r, nil
}

func scanFederationChange(row pgx.Row) (FederationRuleChange, error) {
	var c FederationRuleChange
	var at time.Time
	if err := row.Scan(&c.ID, &c.Name, &c.Action, &c.Spec, &c.Actor, &at); err != nil {
		return FederationRuleChange{}, err
	}
	c.Time = fromDB(at)
	return c, nil
}

// federationWrite runs fn in a transaction that first bumps the federation
// rule generation (whose row lock serialises writers) and then appends the
// change record fn returns the spec of. fn gets the new generation, which
// a create or update stores as the rule's version.
func (s *Postgres) federationWrite(ctx context.Context, action, name, actor string, at time.Time,
	fn func(tx pgx.Tx, gen int64) (spec []byte, err error),
) error {
	what := fmt.Sprintf("federation rule %s %q", action, name)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		var gen int64
		if err := tx.QueryRow(ctx, `UPDATE federation_rule_generation SET generation = generation + 1
			RETURNING generation`).Scan(&gen); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		spec, err := fn(tx, gen)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO federation_rule_changes (name, action, spec, actor, at)
			VALUES ($1, $2, $3, $4, $5)`, name, action, spec, actor, toDB(at)); err != nil {
			return fmt.Errorf("meta: %s: history: %w", what, err)
		}
		return nil
	})
}

// federationMismatch returns the error for an update or delete that
// matched no row: ErrNotFound when the rule is missing, ErrConflict when
// it is at another version.
func federationMismatch(ctx context.Context, tx pgx.Tx, action, name string, version int64) error {
	var current int64
	err := tx.QueryRow(ctx, `SELECT version FROM federation_rules WHERE name = $1`, name).Scan(&current)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("meta: federation rule %s %q: %w", action, name, ErrNotFound)
	case err != nil:
		return fmt.Errorf("meta: federation rule %s %q: %w", action, name, err)
	}
	return fmt.Errorf("meta: federation rule %s %q: version is %d, not %d: %w", action, name, current, version, ErrConflict)
}

// ListFederationRules implements FederationRules. The generation and the
// rows are read in one repeatable-read transaction, so the generation
// returned is exactly the one the rows belong to.
func (s *Postgres) ListFederationRules(ctx context.Context) (_ []FederationRule, _ int64, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list federation rules: %w", err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	var gen int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM federation_rule_generation`).Scan(&gen); err != nil {
		return nil, 0, fmt.Errorf("meta: list federation rules: generation: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+federationRuleColumns+` FROM federation_rules ORDER BY name`)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list federation rules: %w", err)
	}
	out, err := collect(rows, scanFederationRule)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list federation rules: %w", err)
	}
	return out, gen, nil
}

// GetFederationRule implements FederationRules.
func (s *Postgres) GetFederationRule(ctx context.Context, name string) (FederationRule, error) {
	if !storable(name) {
		return FederationRule{}, fmt.Errorf("meta: federation rule %q: %w", name, ErrNotFound)
	}
	r, err := scanFederationRule(s.pool.QueryRow(ctx,
		`SELECT `+federationRuleColumns+` FROM federation_rules WHERE name = $1`, name))
	if err != nil {
		return FederationRule{}, wrapRead(err, "federation rule %q", name)
	}
	return r, nil
}

// CreateFederationRule implements FederationRules.
func (s *Postgres) CreateFederationRule(ctx context.Context, w FederationRuleWrite) (FederationRule, error) {
	if err := w.validate(ChangeCreate); err != nil {
		return FederationRule{}, err
	}
	var out FederationRule
	err := s.federationWrite(ctx, ChangeCreate, w.Name, w.Actor, w.Time, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanFederationRule(tx.QueryRow(ctx, `INSERT INTO federation_rules
			(name, spec, version, created_by, created_at, updated_by, updated_at)
			VALUES ($1, $2, $5, $3, $4, $3, $4)
			ON CONFLICT (name) DO NOTHING
			RETURNING `+federationRuleColumns, w.Name, w.Spec, w.Actor, toDB(w.Time), gen))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, fmt.Errorf("meta: federation rule create %q: already exists: %w", w.Name, ErrConflict)
		case err != nil:
			return nil, fmt.Errorf("meta: federation rule create %q: %w", w.Name, err)
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return FederationRule{}, err
	}
	return out, nil
}

// UpdateFederationRule implements FederationRules.
func (s *Postgres) UpdateFederationRule(ctx context.Context, w FederationRuleWrite) (FederationRule, error) {
	if err := w.validate(ChangeUpdate); err != nil {
		return FederationRule{}, err
	}
	var out FederationRule
	err := s.federationWrite(ctx, ChangeUpdate, w.Name, w.Actor, w.Time, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanFederationRule(tx.QueryRow(ctx, `UPDATE federation_rules
			SET spec = $2, version = $6, updated_by = $3, updated_at = $4
			WHERE name = $1 AND version = $5
			RETURNING `+federationRuleColumns, w.Name, w.Spec, w.Actor, toDB(w.Time), w.Version, gen))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, federationMismatch(ctx, tx, ChangeUpdate, w.Name, w.Version)
		case err != nil:
			return nil, fmt.Errorf("meta: federation rule update %q: %w", w.Name, err)
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return FederationRule{}, err
	}
	return out, nil
}

// DeleteFederationRule implements FederationRules.
func (s *Postgres) DeleteFederationRule(ctx context.Context, w FederationRuleWrite) error {
	if err := w.validate(ChangeDelete); err != nil {
		return err
	}
	return s.federationWrite(ctx, ChangeDelete, w.Name, w.Actor, w.Time, func(tx pgx.Tx, _ int64) ([]byte, error) {
		var spec []byte
		err := tx.QueryRow(ctx, `DELETE FROM federation_rules WHERE name = $1 AND version = $2 RETURNING spec`,
			w.Name, w.Version).Scan(&spec)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, federationMismatch(ctx, tx, ChangeDelete, w.Name, w.Version)
		case err != nil:
			return nil, fmt.Errorf("meta: federation rule delete %q: %w", w.Name, err)
		}
		return spec, nil
	})
}

// ListFederationRuleChanges implements FederationRules.
func (s *Postgres) ListFederationRuleChanges(ctx context.Context, name string, limit int) ([]FederationRuleChange, error) {
	if !storable(name) {
		return []FederationRuleChange{}, nil
	}
	if limit <= 0 {
		limit = DefaultChangeLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT `+federationChangeColumns+` FROM federation_rule_changes
		WHERE name = $1 ORDER BY id DESC LIMIT $2`, name, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: federation rule changes %q: %w", name, err)
	}
	out, err := collect(rows, scanFederationChange)
	if err != nil {
		return nil, fmt.Errorf("meta: federation rule changes %q: %w", name, err)
	}
	return out, nil
}

// FederationRuleGeneration implements FederationRules.
func (s *Postgres) FederationRuleGeneration(ctx context.Context) (int64, error) {
	var gen int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM federation_rule_generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: federation rule generation: %w", err)
	}
	return gen, nil
}
