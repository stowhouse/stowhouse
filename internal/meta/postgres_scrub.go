package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
)

var _ BlobScrub = (*Postgres)(nil)

// BlobScrubState implements BlobScrub.
func (s *Postgres) BlobScrubState(ctx context.Context) (BlobScrubState, error) {
	var st BlobScrubState
	var started, lastStarted, lastCompleted *time.Time
	var pos []byte
	err := s.pool.QueryRow(ctx, `SELECT started_at, position, blobs, bytes, mismatched, missing, unreadable,
			last_started_at, last_completed_at, last_blobs, last_bytes, last_mismatched, last_missing, last_unreadable
		FROM blob_scrub`).Scan(&started, &pos, &st.Counts.Blobs, &st.Counts.Bytes, &st.Counts.Mismatched, &st.Counts.Missing, &st.Counts.Unreadable,
		&lastStarted, &lastCompleted, &st.Last.Blobs, &st.Last.Bytes, &st.Last.Mismatched, &st.Last.Missing, &st.Last.Unreadable)
	if err != nil {
		return BlobScrubState{}, fmt.Errorf("meta: scrub: state: %w", err)
	}
	copy(st.Position[:], pos)
	for _, x := range []struct {
		to   *time.Time
		from *time.Time
	}{{&st.StartedAt, started}, {&st.LastStartedAt, lastStarted}, {&st.LastCompletedAt, lastCompleted}} {
		if x.from != nil {
			*x.to = x.from.UTC()
		}
	}
	return st, nil
}

// SaveBlobScrubState implements BlobScrub.
func (s *Postgres) SaveBlobScrubState(ctx context.Context, st BlobScrubState) error {
	null := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	var pos []byte
	if !st.Position.IsZero() {
		pos = st.Position[:]
	}
	tag, err := s.pool.Exec(ctx, `UPDATE blob_scrub SET started_at = $1, position = $2,
			blobs = $3, bytes = $4, mismatched = $5, missing = $6, unreadable = $7,
			last_started_at = $8, last_completed_at = $9,
			last_blobs = $10, last_bytes = $11, last_mismatched = $12, last_missing = $13, last_unreadable = $14`,
		null(st.StartedAt), pos, st.Counts.Blobs, st.Counts.Bytes, st.Counts.Mismatched, st.Counts.Missing, st.Counts.Unreadable,
		null(st.LastStartedAt), null(st.LastCompletedAt),
		st.Last.Blobs, st.Last.Bytes, st.Last.Mismatched, st.Last.Missing, st.Last.Unreadable)
	if err != nil {
		return fmt.Errorf("meta: scrub: save the state: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errors.New("meta: scrub: save the state: the blob_scrub row is gone")
	}
	return nil
}

// RecordBlobProblem implements BlobScrub.
func (s *Postgres) RecordBlobProblem(ctx context.Context, d blob.Digest, problem, detail string, limit int) (bool, bool, error) {
	detail, err := checkBlobProblem(d, problem, detail, limit)
	if err != nil {
		return false, false, err
	}
	var before string
	err = s.pool.QueryRow(ctx, `WITH old AS (SELECT problem FROM blob_scrub_findings WHERE digest = $1)
		INSERT INTO blob_scrub_findings (digest, problem, detail)
		SELECT $1, $2, $3
		WHERE EXISTS (SELECT 1 FROM old) OR (SELECT count(*) FROM blob_scrub_findings) < $4
		ON CONFLICT (digest) DO UPDATE SET problem = excluded.problem, detail = excluded.detail, checked_at = clock_timestamp()
		RETURNING COALESCE((SELECT problem FROM old), '')`, d[:], problem, detail, limit).Scan(&before)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, true, nil
	case err != nil:
		return false, false, fmt.Errorf("meta: scrub: record %s: %w", d, err)
	}
	return true, before != problem, nil
}

// ResolveBlobProblem implements BlobScrub.
func (s *Postgres) ResolveBlobProblem(ctx context.Context, d blob.Digest) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM blob_scrub_findings WHERE digest = $1`, d[:])
	if err != nil {
		return false, fmt.Errorf("meta: scrub: resolve %s: %w", d, err)
	}
	return tag.RowsAffected() > 0, nil
}

// BlobScrubFindings implements BlobScrub.
func (s *Postgres) BlobScrubFindings(ctx context.Context, checkedBefore time.Time, limit int) ([]BlobScrubFinding, error) {
	if err := validateGCLimit(limit); err != nil {
		return nil, err
	}
	var before *time.Time
	if !checkedBefore.IsZero() {
		before = &checkedBefore
	}
	rows, err := s.pool.Query(ctx, `SELECT digest, problem, detail, found_at, checked_at FROM blob_scrub_findings
		WHERE $1::timestamptz IS NULL OR checked_at < $1
		ORDER BY checked_at, digest LIMIT $2`, before, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: scrub: findings: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BlobScrubFinding, error) {
		var f BlobScrubFinding
		var d []byte
		if err := row.Scan(&d, &f.Problem, &f.Detail, &f.FoundAt, &f.CheckedAt); err != nil {
			return f, err
		}
		copy(f.Digest[:], d)
		f.FoundAt, f.CheckedAt = f.FoundAt.UTC(), f.CheckedAt.UTC()
		return f, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: scrub: findings: %w", err)
	}
	return out, nil
}

// blobReferrersSQL selects source, repository and name of the rows that
// reference $1, at most $2 of them.
func blobReferrersSQL() string {
	parts := make([]string, len(BlobRefColumns))
	for i, c := range BlobRefColumns {
		repo := c.Repo
		if repo == "" {
			repo = "''"
		}
		parts[i] = fmt.Sprintf(`(SELECT DISTINCT '%s.%s' COLLATE "C" AS source, (%s) COLLATE "C" AS repo, (%s) COLLATE "C" AS name
			FROM %s WHERE %s ORDER BY repo, name LIMIT $2)`, c.Table, c.Column, repo, c.Name, c.Table, c.refMatch("$1::bytea"))
	}
	return "SELECT source, repo, name FROM (" + strings.Join(parts, " UNION ALL ") + ") refs ORDER BY source, repo, name LIMIT $2"
}

// BlobReferrers implements BlobScrub.
func (s *Postgres) BlobReferrers(ctx context.Context, d blob.Digest, limit int) ([]BlobReferrer, bool, error) {
	if d.IsZero() {
		return nil, false, errGCDigest("name the referrers")
	}
	if err := validateGCLimit(limit); err != nil {
		return nil, false, err
	}
	rows, err := s.pool.Query(ctx, blobReferrersSQL(), d[:], limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("meta: scrub: referrers of %s: %w", d, err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[BlobReferrer])
	if err != nil {
		return nil, false, fmt.Errorf("meta: scrub: referrers of %s: %w", d, err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}
