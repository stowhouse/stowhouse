package meta

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var _ RuntimeWebhooks = (*Postgres)(nil)

const runtimeWebhookColumns = `name, spec, secret, version, created_by, created_at, updated_by, updated_at`

func scanRuntimeWebhook(row pgx.Row) (RuntimeWebhook, error) {
	var w RuntimeWebhook
	if err := row.Scan(&w.Name, &w.Spec, &w.Secret, &w.Version, &w.CreatedBy, &w.CreatedAt, &w.UpdatedBy, &w.UpdatedAt); err != nil {
		return RuntimeWebhook{}, err
	}
	w.CreatedAt, w.UpdatedAt = fromDB(w.CreatedAt), fromDB(w.UpdatedAt)
	return w, nil
}

// bumpWebhookGeneration takes the generation's row lock, which serialises
// the writers, and returns the new generation.
func bumpWebhookGeneration(ctx context.Context, tx pgx.Tx, what string) (int64, error) {
	var gen int64
	if err := tx.QueryRow(ctx, `UPDATE runtime_webhook_generation SET generation = generation + 1 RETURNING generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: %s: generation: %w", what, err)
	}
	return gen, nil
}

// CreateRuntimeWebhook implements RuntimeWebhooks.
func (s *Postgres) CreateRuntimeWebhook(ctx context.Context, w RuntimeWebhook, limit int) (RuntimeWebhook, error) {
	if err := w.validate(true); err != nil {
		return RuntimeWebhook{}, err
	}
	what := fmt.Sprintf("create runtime webhook %q", w.Name)
	var out RuntimeWebhook
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		gen, err := bumpWebhookGeneration(ctx, tx, what)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM runtime_webhooks`).Scan(&n); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if n >= limit {
			return fmt.Errorf("meta: %s: there are %d already, the most there can be: %w", what, n, ErrConflict)
		}
		out, err = scanRuntimeWebhook(tx.QueryRow(ctx, `INSERT INTO runtime_webhooks
			(name, spec, secret, version, created_by, created_at, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $5, $6) ON CONFLICT (name) DO NOTHING RETURNING `+runtimeWebhookColumns,
			w.Name, w.Spec, w.Secret, gen, w.UpdatedBy, toDB(w.UpdatedAt)))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("meta: %s: the name is in use: %w", what, ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return RuntimeWebhook{}, err
	}
	return out, nil
}

// webhookVersionMismatch says why an update or delete matched no row.
func webhookVersionMismatch(ctx context.Context, tx pgx.Tx, what, name string, version int64) error {
	var current int64
	err := tx.QueryRow(ctx, `SELECT version FROM runtime_webhooks WHERE name = $1`, name).Scan(&current)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
	case err != nil:
		return fmt.Errorf("meta: %s: %w", what, err)
	}
	return fmt.Errorf("meta: %s: version is %d, not %d: %w", what, current, version, ErrConflict)
}

// UpdateRuntimeWebhook implements RuntimeWebhooks.
func (s *Postgres) UpdateRuntimeWebhook(ctx context.Context, w RuntimeWebhook) (RuntimeWebhook, error) {
	if err := w.validate(false); err != nil {
		return RuntimeWebhook{}, err
	}
	what := fmt.Sprintf("update runtime webhook %q", w.Name)
	var out RuntimeWebhook
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		gen, err := bumpWebhookGeneration(ctx, tx, what)
		if err != nil {
			return err
		}
		out, err = scanRuntimeWebhook(tx.QueryRow(ctx, `UPDATE runtime_webhooks
			SET spec = $2, secret = COALESCE($3, secret), version = $4, updated_by = $5, updated_at = $6
			WHERE name = $1 AND version = $7 RETURNING `+runtimeWebhookColumns,
			w.Name, w.Spec, w.Secret, gen, w.UpdatedBy, toDB(w.UpdatedAt), w.Version))
		if errors.Is(err, pgx.ErrNoRows) {
			return webhookVersionMismatch(ctx, tx, what, w.Name, w.Version)
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return RuntimeWebhook{}, err
	}
	return out, nil
}

// DeleteRuntimeWebhook implements RuntimeWebhooks. The webhook's waiting
// deliveries are left to the prune of webhook_deliveries, which deletes
// those of a webhook nobody has.
func (s *Postgres) DeleteRuntimeWebhook(ctx context.Context, name string, version int64) error {
	what := fmt.Sprintf("delete runtime webhook %q", name)
	if !storable(name) {
		return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
	}
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		if _, err := bumpWebhookGeneration(ctx, tx, what); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM runtime_webhooks WHERE name = $1 AND version = $2`, name, version)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if tag.RowsAffected() == 0 {
			return webhookVersionMismatch(ctx, tx, what, name, version)
		}
		return nil
	})
}

// ListRuntimeWebhooks implements RuntimeWebhooks. One statement, so the
// generation is the one the rows were read at.
func (s *Postgres) ListRuntimeWebhooks(ctx context.Context) ([]RuntimeWebhook, int64, error) {
	var gen int64
	out := []RuntimeWebhook{}
	err := s.inTx(ctx, "list runtime webhooks", func(tx pgx.Tx) error {
		// The row lock makes a writer wait, so no change falls between
		// the generation and the rows.
		if err := tx.QueryRow(ctx, `SELECT generation FROM runtime_webhook_generation FOR SHARE`).Scan(&gen); err != nil {
			return fmt.Errorf("meta: list runtime webhooks: %w", err)
		}
		rows, err := tx.Query(ctx, `SELECT `+runtimeWebhookColumns+` FROM runtime_webhooks ORDER BY name`)
		if err != nil {
			return fmt.Errorf("meta: list runtime webhooks: %w", err)
		}
		if out, err = collect(rows, scanRuntimeWebhook); err != nil {
			return fmt.Errorf("meta: list runtime webhooks: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, gen, nil
}

// RuntimeWebhookGeneration implements RuntimeWebhooks.
func (s *Postgres) RuntimeWebhookGeneration(ctx context.Context) (int64, error) {
	var gen int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM runtime_webhook_generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: runtime webhook generation: %w", err)
	}
	return gen, nil
}
