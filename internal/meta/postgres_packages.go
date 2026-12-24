package meta

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// Package browsing compares and orders names with COLLATE "C", byte order,
// whatever the database's default collation: keyset pagination needs the
// order of the ORDER BY and of the "> after" comparison to be the same
// total order, and byte order is also what the in-memory store and Go's
// string comparison use. Migration 0005 indexes (repo, name COLLATE "C") so
// that a page is an index range scan rather than a sort of the repository.

// ListPackages implements Packages.
func (s *Postgres) ListPackages(ctx context.Context, f PackageFilter) ([]string, error) {
	out := []string{}
	if f.Repo == "" || !storable(f.Repo) || !storable(f.Prefix) || !storable(f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	// The range starts at whichever of the prefix and the cursor sorts
	// later; starts_with then keeps the names under the prefix.
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT name COLLATE "C" FROM artifacts
		WHERE repo = $1 AND name COLLATE "C" > $2 AND name COLLATE "C" >= $3 AND starts_with(name, $3)
		ORDER BY 1 LIMIT $4`, f.Repo, f.After, f.Prefix, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list packages of %s: %w", f.Repo, err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("meta: list packages of %s: %w", f.Repo, err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: list packages of %s: %w", f.Repo, err)
	}
	return out, nil
}

// ListPackageArtifacts implements Packages.
func (s *Postgres) ListPackageArtifacts(ctx context.Context, repo, name string, limit int) ([]Artifact, error) {
	out := []Artifact{}
	if !storable(repo) || !storable(name) {
		return out, nil
	}
	if limit <= 0 {
		limit = DefaultArtifactLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT ecosystem, version, filename, digest, size, sha1, upstream_url, created_at
		FROM artifacts WHERE repo = $1 AND name = $2
		ORDER BY created_at DESC, version COLLATE "C", filename COLLATE "C", ecosystem COLLATE "C" LIMIT $3`,
		repo, name, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list artifacts of %s %s: %w", repo, name, err)
	}
	defer rows.Close()
	for rows.Next() {
		a := Artifact{ArtifactKey: ArtifactKey{Repo: repo}}
		a.Coordinates.Name = name
		var digest, sha1 []byte
		var created time.Time
		if err := rows.Scan(&a.Coordinates.Ecosystem, &a.Coordinates.Version, &a.Filename, &digest, &a.Size, &sha1, &a.UpstreamURL, &created); err != nil {
			return nil, fmt.Errorf("meta: list artifacts of %s %s: %w", repo, name, err)
		}
		if a.Digest, err = digestFromDB(digest); err != nil {
			return nil, fmt.Errorf("meta: list artifacts of %s %s: %w", repo, name, err)
		}
		a.SHA1, a.CreatedAt = sha1FromDB(sha1), fromDB(created)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: list artifacts of %s %s: %w", repo, name, err)
	}
	return out, nil
}

// ListVersionArtifacts implements Packages, on the artifacts' primary key.
func (s *Postgres) ListVersionArtifacts(ctx context.Context, repo string, c coord.Coordinates) ([]Artifact, error) {
	out := []Artifact{}
	if c.Version == "" || !storable(repo) || !storable(c.Ecosystem) || !storable(c.Name) || !storable(c.Version) {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT filename, digest, size, sha1, upstream_url, created_at
		FROM artifacts WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4
		ORDER BY filename COLLATE "C"`, repo, c.Ecosystem, c.Name, c.Version)
	if err != nil {
		return nil, fmt.Errorf("meta: list artifacts of %s %s: %w", repo, c, err)
	}
	out, err = collect(rows, func(row pgx.Row) (Artifact, error) {
		a := Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: c}}
		var digest, sha1 []byte
		var created time.Time
		if err := row.Scan(&a.Filename, &digest, &a.Size, &sha1, &a.UpstreamURL, &created); err != nil {
			return Artifact{}, err
		}
		var err error
		if a.Digest, err = digestFromDB(digest); err != nil {
			return Artifact{}, err
		}
		a.SHA1, a.CreatedAt = sha1FromDB(sha1), fromDB(created)
		return a, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list artifacts of %s %s: %w", repo, c, err)
	}
	if out == nil {
		out = []Artifact{}
	}
	return out, nil
}
