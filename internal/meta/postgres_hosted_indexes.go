package meta

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// hostedIndexPruneSQL removes the rows of repo ($1) below the prefix ($5)
// that are not at one of the current paths ($2) and are past their window
// (current_at before $3) or, most recently current first, beyond $4 bytes
// in total.
const hostedIndexPruneSQL = `DELETE FROM hosted_indexes WHERE repo = $1 AND starts_with(path, $5) AND path <> ALL($2) AND (current_at < $3 OR path IN (
	SELECT path FROM (
		SELECT path, sum(octet_length(body)) OVER (ORDER BY current_at DESC, path) AS total
		FROM hosted_indexes WHERE repo = $1 AND starts_with(path, $5) AND path <> ALL($2) AND current_at >= $3
	) kept WHERE total > $4))`

// TouchHostedIndexes implements meta.HostedIndexes.
func (s *Postgres) TouchHostedIndexes(ctx context.Context, t HostedIndexTouch) ([]string, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	paths := t.Paths
	if paths == nil {
		paths = []string{}
	}
	have := map[string]bool{}
	err := s.inTxRetry(ctx, "touch hosted indexes of "+t.Repo, func(tx pgx.Tx) error {
		clear(have)
		rows, err := tx.Query(ctx, `UPDATE hosted_indexes SET current_at = GREATEST(current_at, $3)
			WHERE repo = $1 AND path = ANY($2) RETURNING path`, t.Repo, paths, toDB(t.At))
		if err != nil {
			return err
		}
		touched, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, p := range touched {
			have[p] = true
		}
		_, err = tx.Exec(ctx, hostedIndexPruneSQL, t.Repo, paths, toDB(t.Expired), t.KeepBytes, t.Prefix)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: touch hosted indexes of %s: %w", t.Repo, err)
	}
	var missing []string
	for _, p := range paths {
		if !have[p] {
			have[p] = true
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// PutHostedIndex implements meta.HostedIndexes.
func (s *Postgres) PutHostedIndex(ctx context.Context, x HostedIndex) error {
	if err := x.Validate(); err != nil {
		return err
	}
	body := x.Body
	if body == nil {
		body = []byte{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO hosted_indexes (repo, path, body, current_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (repo, path) DO UPDATE SET body = EXCLUDED.body, current_at = GREATEST(hosted_indexes.current_at, EXCLUDED.current_at)`,
		x.Repo, x.Path, body, toDB(x.CurrentAt))
	if err != nil {
		return fmt.Errorf("meta: put hosted index %s in %s: %w", x.Path, x.Repo, err)
	}
	return nil
}

// GetHostedIndex implements meta.HostedIndexes.
func (s *Postgres) GetHostedIndex(ctx context.Context, repo, path string) (HostedIndex, error) {
	x := HostedIndex{Repo: repo, Path: path}
	if !storable(repo) || !storable(path) {
		return HostedIndex{}, fmt.Errorf("meta: hosted index %s in %s: %w", path, repo, ErrNotFound)
	}
	err := s.pool.QueryRow(ctx, `SELECT body, current_at FROM hosted_indexes WHERE repo = $1 AND path = $2`, repo, path).Scan(&x.Body, &x.CurrentAt)
	if err != nil {
		return HostedIndex{}, wrapRead(err, "hosted index %s in %s", path, repo)
	}
	x.CurrentAt = fromDB(x.CurrentAt)
	return x, nil
}
