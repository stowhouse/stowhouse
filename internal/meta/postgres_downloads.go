package meta

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PackageDownloads implements DownloadCounts, on the prefix of the access
// table's primary key.
func (s *Postgres) PackageDownloads(ctx context.Context, repo, name string, limit int) ([]Downloads, error) {
	if !storable(repo) || !storable(name) {
		return []Downloads{}, nil
	}
	var most *int64 // LIMIT NULL is no limit
	if limit > 0 {
		n := int64(limit)
		most = &n
	}
	rows, err := s.pool.Query(ctx, `SELECT name, version, downloads, last_downloaded FROM access
		WHERE repo = $1 AND name = $2 AND downloads > 0 AND last_downloaded IS NOT NULL
		ORDER BY last_downloaded DESC, version LIMIT $3`, repo, name, most)
	if err != nil {
		return nil, fmt.Errorf("meta: downloads of %s %q: %w", repo, name, err)
	}
	out, err := collect(rows, scanDownloads)
	if err != nil {
		return nil, fmt.Errorf("meta: downloads of %s %q: %w", repo, name, err)
	}
	if out == nil {
		out = []Downloads{}
	}
	return out, nil
}

// FileDownloads implements DownloadCounts.
func (s *Postgres) FileDownloads(ctx context.Context, repo string, paths []string) (map[string]Downloads, error) {
	out := map[string]Downloads{}
	known := make([]string, 0, len(paths))
	for _, p := range paths {
		if storable(p) {
			known = append(known, p)
		}
	}
	if !storable(repo) || len(known) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT name, version, downloads, last_downloaded FROM access
		WHERE repo = $1 AND name = ANY ($2::text[]) AND version = '' AND downloads > 0 AND last_downloaded IS NOT NULL`, repo, known)
	if err != nil {
		return nil, fmt.Errorf("meta: file downloads of %s: %w", repo, err)
	}
	ds, err := collect(rows, scanDownloads)
	if err != nil {
		return nil, fmt.Errorf("meta: file downloads of %s: %w", repo, err)
	}
	for _, d := range ds {
		out[d.Name] = d
	}
	return out, nil
}

func scanDownloads(row pgx.Row) (Downloads, error) {
	var d Downloads
	err := row.Scan(&d.Name, &d.Version, &d.Count, &d.Last)
	d.Last = fromDB(d.Last)
	return d, err
}

// DownloadsSince implements DownloadCounts. It derives the later of the two
// starts when read, so a replica of the previous release that turns
// tracking back on, which knows tracking_since alone, moves it too.
func (s *Postgres) DownloadsSince(ctx context.Context) (time.Time, error) {
	var t time.Time
	if err := s.pool.QueryRow(ctx, `SELECT greatest(counting_since, tracking_since) FROM access_state`).Scan(&t); err != nil {
		return time.Time{}, fmt.Errorf("meta: download counting start: %w", err)
	}
	return fromDB(t), nil
}
