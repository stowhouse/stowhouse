package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const heldNameColumns = `id, rule, ecosystem, name, repo, similar_to, reason, first_held_at, last_held_at,
	decision, decided_by, decided_at, note, version`

func scanHeldName(row pgx.Row) (HeldName, error) {
	var h HeldName
	var first, last time.Time
	var decided *time.Time
	if err := row.Scan(&h.ID, &h.Rule, &h.Ecosystem, &h.Name, &h.Repo, &h.SimilarTo, &h.Reason, &first, &last,
		&h.Decision, &h.DecidedBy, &decided, &h.Note, &h.Version); err != nil {
		return HeldName{}, err
	}
	h.FirstHeldAt, h.LastHeldAt = fromDB(first), fromDB(last)
	if decided != nil {
		h.DecidedAt = fromDB(*decided)
	}
	return h, nil
}

// RecordHeldName implements HeldNames.
func (s *Postgres) RecordHeldName(ctx context.Context, r HeldNameRecord) error {
	if err := r.validate(); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO held_names
		(rule, ecosystem, name, repo, similar_to, reason, first_held_at, last_held_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
		ON CONFLICT (rule, ecosystem, name) DO UPDATE SET
			repo = EXCLUDED.repo, similar_to = EXCLUDED.similar_to, reason = EXCLUDED.reason,
			last_held_at = GREATEST(held_names.last_held_at, EXCLUDED.last_held_at)`,
		r.Rule, r.Ecosystem, r.Name, r.Repo, r.SimilarTo, r.Reason, toDB(r.Time)); err != nil {
		return fmt.Errorf("meta: record held name %q: %w", r.Name, err)
	}
	return nil
}

// ListHeldNames implements HeldNames.
func (s *Postgres) ListHeldNames(ctx context.Context, f HeldNameFilter) ([]HeldName, error) {
	if !storable(f.Rule) || !storable(f.Decision) {
		return []HeldName{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultHeldNameLimit
	}
	order := "id DESC"
	if f.Oldest {
		order = "id"
	}
	rows, err := s.pool.Query(ctx, `SELECT `+heldNameColumns+` FROM held_names
		WHERE ($1 OR decision = $2) AND ($3 = '' OR rule = $3) AND ($4 = 0 OR id < $4) AND id > $6
		ORDER BY `+order+` LIMIT $5`, f.All, f.Decision, f.Rule, f.BeforeID, limit, f.AfterID)
	if err != nil {
		return nil, fmt.Errorf("meta: list held names: %w", err)
	}
	out, err := collect(rows, scanHeldName)
	if err != nil {
		return nil, fmt.Errorf("meta: list held names: %w", err)
	}
	return out, nil
}

// GetHeldName implements HeldNames.
func (s *Postgres) GetHeldName(ctx context.Context, id int64) (HeldName, error) {
	h, err := scanHeldName(s.pool.QueryRow(ctx, `SELECT `+heldNameColumns+` FROM held_names WHERE id = $1`, id))
	if err != nil {
		return HeldName{}, wrapRead(err, "held name %d", id)
	}
	return h, nil
}

// DecideHeldName implements HeldNames. The generation row is locked first,
// so deciders are serialised and a decision's version is never reused.
func (s *Postgres) DecideHeldName(ctx context.Context, d HeldNameDecision) (HeldName, bool, error) {
	if err := d.validate(); err != nil {
		return HeldName{}, false, err
	}
	var out HeldName
	var changed bool
	what := fmt.Sprintf("decide held name %d", d.ID)
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		var gen int64
		if err := tx.QueryRow(ctx, `SELECT generation FROM held_name_generation FOR UPDATE`).Scan(&gen); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		cur, err := scanHeldName(tx.QueryRow(ctx, `SELECT `+heldNameColumns+` FROM held_names WHERE id = $1`, d.ID))
		if err != nil {
			return wrapRead(err, "held name %d", d.ID)
		}
		if cur.Decision == d.Decision && cur.Note == d.Note {
			out = cur
			return nil
		}
		gen++
		if _, err := tx.Exec(ctx, `UPDATE held_name_generation SET generation = $1`, gen); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		if out, err = scanHeldName(tx.QueryRow(ctx, `UPDATE held_names
			SET decision = $2, decided_by = $3, decided_at = $4, note = $5, version = $6
			WHERE id = $1 RETURNING `+heldNameColumns, d.ID, d.Decision, d.Actor, toDB(d.Time), d.Note, gen)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		changed = true
		return nil
	})
	if err != nil {
		return HeldName{}, false, err
	}
	return out, changed, nil
}

// ListHeldNameDecisions implements HeldNames. The generation and the rows
// are read in one repeatable-read transaction.
func (s *Postgres) ListHeldNameDecisions(ctx context.Context) (_ []HeldName, _ int64, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list held name decisions: %w", err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	var gen int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM held_name_generation`).Scan(&gen); err != nil {
		return nil, 0, fmt.Errorf("meta: list held name decisions: generation: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+heldNameColumns+` FROM held_names WHERE decision <> '' ORDER BY id`)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list held name decisions: %w", err)
	}
	out, err := collect(rows, scanHeldName)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list held name decisions: %w", err)
	}
	return out, gen, nil
}

// HeldNameGeneration implements HeldNames.
func (s *Postgres) HeldNameGeneration(ctx context.Context) (int64, error) {
	var gen int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM held_name_generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: held name generation: %w", err)
	}
	return gen, nil
}
