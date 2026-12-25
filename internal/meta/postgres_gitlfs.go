package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const lfsLockColumns = `id, repo, project, path, owner, ref, locked_at`

func scanLFSLock(row pgx.Row) (LFSLock, error) {
	var l LFSLock
	var at time.Time
	if err := row.Scan(&l.ID, &l.Repo, &l.Project, &l.Path, &l.Owner, &l.Ref, &at); err != nil {
		return LFSLock{}, err
	}
	l.LockedAt = fromDB(at)
	return l, nil
}

// CreateLFSLock implements LFSLocks.
func (s *Postgres) CreateLFSLock(ctx context.Context, l LFSLock) (LFSLock, error) {
	if err := l.Validate(); err != nil {
		return LFSLock{}, err
	}
	what := fmt.Sprintf("lock %q of %s/%s", l.Path, l.Repo, l.Project)
	// A lock that is removed between the two statements is tried again.
	for attempt := 0; ; attempt++ {
		out, err := scanLFSLock(s.pool.QueryRow(ctx, `INSERT INTO gitlfs_locks (repo, project, path, owner, ref, locked_at)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (repo, project, path) DO NOTHING RETURNING `+lfsLockColumns,
			l.Repo, l.Project, l.Path, l.Owner, l.Ref, toDB(l.LockedAt)))
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return LFSLock{}, fmt.Errorf("meta: %s: %w", what, err)
		}
		out, err = scanLFSLock(s.pool.QueryRow(ctx, `SELECT `+lfsLockColumns+` FROM gitlfs_locks WHERE repo = $1 AND project = $2 AND path = $3`,
			l.Repo, l.Project, l.Path))
		switch {
		case err == nil:
			return out, fmt.Errorf("meta: %s: locked by %s: %w", what, out.Owner, ErrConflict)
		case !errors.Is(err, pgx.ErrNoRows) || attempt >= 3:
			return LFSLock{}, fmt.Errorf("meta: %s: %w", what, err)
		}
	}
}

// ListLFSLocks implements LFSLocks.
func (s *Postgres) ListLFSLocks(ctx context.Context, f LFSLockFilter) ([]LFSLock, error) {
	limit := f.Limit
	if limit < 1 || limit > MaxLFSLockPage {
		limit = MaxLFSLockPage
	}
	var q strings.Builder
	q.WriteString(`SELECT ` + lfsLockColumns + ` FROM gitlfs_locks WHERE repo = $1 AND project = $2 AND id > $3`)
	args := []any{f.Repo, f.Project, f.After}
	if f.Path != "" {
		args = append(args, f.Path)
		fmt.Fprintf(&q, ` AND path = $%d`, len(args))
	}
	if f.ID > 0 {
		args = append(args, f.ID)
		fmt.Fprintf(&q, ` AND id = $%d`, len(args))
	}
	args = append(args, limit)
	fmt.Fprintf(&q, ` ORDER BY id LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("meta: lfs locks of %s/%s: %w", f.Repo, f.Project, err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LFSLock, error) { return scanLFSLock(row) })
	if err != nil {
		return nil, fmt.Errorf("meta: lfs locks of %s/%s: %w", f.Repo, f.Project, err)
	}
	return out, nil
}

// DeleteLFSLock implements LFSLocks.
func (s *Postgres) DeleteLFSLock(ctx context.Context, repo, project string, id int64, owner string) (LFSLock, error) {
	what := fmt.Sprintf("unlock %d of %s/%s", id, repo, project)
	var out LFSLock
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		l, err := scanLFSLock(tx.QueryRow(ctx, `SELECT `+lfsLockColumns+` FROM gitlfs_locks WHERE id = $1 AND repo = $2 AND project = $3 FOR UPDATE`, id, repo, project))
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		out = l
		if owner != "" && l.Owner != owner {
			return fmt.Errorf("meta: %s: held by %s: %w", what, l.Owner, ErrConflict)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM gitlfs_locks WHERE id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrConflict) {
		return LFSLock{}, err
	}
	return out, err
}

// DeleteLFSLocks implements LFSLocks.
func (s *Postgres) DeleteLFSLocks(ctx context.Context, repo string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM gitlfs_locks WHERE repo = $1`, repo)
	if err != nil {
		return 0, fmt.Errorf("meta: lfs locks of %s: %w", repo, err)
	}
	return tag.RowsAffected(), nil
}
