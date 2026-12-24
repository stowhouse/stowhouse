package meta

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// pathDateTries bounds the seconds PathDate tries after the candidate: a
// path would need that many contents dated in a row to exhaust them.
const pathDateTries = 64

// pathDateInsertSQL records the date unless the content has one or the
// second is taken, and returns the content's date either way; no row means
// the second is another content's (or a concurrent writer's row is not in
// the statement's snapshot yet, which PathDate reads again).
const pathDateInsertSQL = `WITH ins AS (
	INSERT INTO path_dates (repo, path, modified, digest) VALUES ($1, $2, $3, $4)
	ON CONFLICT DO NOTHING
	RETURNING modified
)
SELECT modified FROM ins
UNION ALL
SELECT modified FROM path_dates WHERE repo = $1 AND path = $2 AND digest = $4
LIMIT 1`

// PathDate implements meta.PathDates.
func (s *Postgres) PathDate(ctx context.Context, repo, path string, d blob.Digest, candidate time.Time) (time.Time, error) {
	if err := ValidatePathDate(repo, path, d, candidate); err != nil {
		return time.Time{}, err
	}
	const sel = `SELECT modified FROM path_dates WHERE repo = $1 AND path = $2 AND digest = $3`
	var t time.Time
	err := s.pool.QueryRow(ctx, sel, repo, path, d[:]).Scan(&t)
	if err == nil {
		return fromDB(t), nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, wrapRead(err, "date of %s at %s in %s", d, path, repo)
	}
	sec := candidate.UTC().Truncate(time.Second)
	for range pathDateTries {
		err = s.pool.QueryRow(ctx, pathDateInsertSQL, repo, path, sec, d[:]).Scan(&t)
		if errors.Is(err, pgx.ErrNoRows) {
			err = s.pool.QueryRow(ctx, sel, repo, path, d[:]).Scan(&t)
		}
		switch {
		case err == nil:
			return fromDB(t), nil
		case !errors.Is(err, pgx.ErrNoRows):
			return time.Time{}, wrapRead(err, "date of %s at %s in %s", d, path, repo)
		}
		sec = sec.Add(time.Second)
	}
	return time.Time{}, invalid("date of %s at %s in %s: no free second in the %d after %s", d, path, repo, pathDateTries, candidate.UTC().Format(time.RFC3339))
}

// ValidatePathDate checks PathDate's arguments, so every store refuses the
// same ones.
func ValidatePathDate(repo, path string, d blob.Digest, candidate time.Time) error {
	switch {
	case repo == "":
		return invalid("path date: repo is required")
	case path == "":
		return invalid("path date in %s: path is required", repo)
	case d.IsZero():
		return invalid("path date of %s in %s: no digest", path, repo)
	case candidate.IsZero():
		return invalid("path date of %s in %s: no time", path, repo)
	}
	return checkStorable("path date", "repo", repo, "path", path)
}
