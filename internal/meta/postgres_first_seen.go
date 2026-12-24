package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// firstSeenSQL records a version's first-seen time unless it has one,
// seeded from the repository's artifact index (LEAST ignores the NULL of a
// version with no entry), and returns the row's time either way. The
// fallback SELECT is the row a concurrent writer committed first: ON
// CONFLICT DO NOTHING waits for it, and RETURNING then yields nothing, but
// the statement's snapshot may predate it, so FirstSeen asks again when
// both come back empty.
const firstSeenSQL = `WITH ins AS (
	INSERT INTO version_first_seen (repo, ecosystem, name, version, first_seen)
	SELECT $1, $2, $3, $4, LEAST($5::timestamptz, (SELECT min(created_at) FROM artifacts
		WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4))
	ON CONFLICT (repo, ecosystem, name, version) DO NOTHING
	RETURNING first_seen
)
SELECT first_seen FROM ins
UNION ALL
SELECT first_seen FROM version_first_seen WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4
LIMIT 1`

// FirstSeen implements meta.FirstSeen.
func (s *Postgres) FirstSeen(ctx context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error) {
	if err := ValidateFirstSeen(repo, c, now); err != nil {
		return time.Time{}, err
	}
	var t time.Time
	err := s.pool.QueryRow(ctx, firstSeenSQL, repo, c.Ecosystem, c.Name, c.Version, toDB(now)).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		// The race described at firstSeenSQL: the winner's row is
		// committed by now.
		err = s.pool.QueryRow(ctx, `SELECT first_seen FROM version_first_seen
			WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4`,
			repo, c.Ecosystem, c.Name, c.Version).Scan(&t)
	}
	if err != nil {
		return time.Time{}, wrapRead(err, "first seen %s in %s", c, repo)
	}
	return fromDB(t), nil
}

// firstSeenManySQL is the INSERT of firstSeenSQL for many versions of one
// ecosystem. They are written in key order, so that two replicas recording
// the same ones wait for each other rather than deadlock.
const firstSeenManySQL = `INSERT INTO version_first_seen (repo, ecosystem, name, version, first_seen)
	SELECT $1, $2, v.name, v.version, LEAST($5::timestamptz, (SELECT min(a.created_at) FROM artifacts a
		WHERE a.repo = $1 AND a.ecosystem = $2 AND a.name = v.name AND a.version = v.version))
	FROM unnest($3::text[], $4::text[]) AS v (name, version)
	WHERE NOT EXISTS (SELECT 1 FROM version_first_seen s
		WHERE s.repo = $1 AND s.ecosystem = $2 AND s.name = v.name AND s.version = v.version)
	ORDER BY v.name, v.version
	ON CONFLICT (repo, ecosystem, name, version) DO NOTHING`

// FirstSeenMany implements meta.FirstSeen. The times are read in a
// statement of its own, after the insert, so that it sees the rows a
// concurrent writer committed first.
func (s *Postgres) FirstSeenMany(ctx context.Context, repo string, cs []coord.Coordinates, now time.Time) (map[coord.Coordinates]time.Time, error) {
	byEcosystem := map[string][2][]string{}
	for _, c := range cs {
		if err := ValidateFirstSeen(repo, c, now); err != nil {
			return nil, err
		}
		l := byEcosystem[c.Ecosystem]
		l[0], l[1] = append(l[0], c.Name), append(l[1], c.Version)
		byEcosystem[c.Ecosystem] = l
	}
	out := make(map[coord.Coordinates]time.Time, len(cs))
	for eco, l := range byEcosystem {
		if _, err := s.pool.Exec(ctx, firstSeenManySQL, repo, eco, l[0], l[1], toDB(now)); err != nil {
			return nil, wrapRead(err, "record %d first-seen times in %s", len(l[0]), repo)
		}
		rows, err := s.pool.Query(ctx, `SELECT s.name, s.version, s.first_seen FROM version_first_seen s
			JOIN unnest($3::text[], $4::text[]) AS v (name, version) ON s.name = v.name AND s.version = v.version
			WHERE s.repo = $1 AND s.ecosystem = $2`, repo, eco, l[0], l[1])
		if err != nil {
			return nil, wrapRead(err, "first-seen times in %s", repo)
		}
		c := coord.Coordinates{Ecosystem: eco}
		var t time.Time
		if _, err := pgx.ForEachRow(rows, []any{&c.Name, &c.Version, &t}, func() error {
			out[c] = fromDB(t)
			return nil
		}); err != nil {
			return nil, wrapRead(err, "first-seen times in %s", repo)
		}
	}
	return out, nil
}

// PeekFirstSeen implements meta.FirstSeen.
func (s *Postgres) PeekFirstSeen(ctx context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error) {
	if err := ValidateFirstSeen(repo, c, now); err != nil {
		return time.Time{}, err
	}
	var t time.Time
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(
		(SELECT first_seen FROM version_first_seen WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4),
		LEAST($5::timestamptz, (SELECT min(created_at) FROM artifacts
			WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4)))`,
		repo, c.Ecosystem, c.Name, c.Version, toDB(now)).Scan(&t)
	if err != nil {
		return time.Time{}, wrapRead(err, "first seen %s in %s", c, repo)
	}
	return fromDB(t), nil
}

// ValidateFirstSeen checks FirstSeen's arguments, so every store refuses
// the same ones.
func ValidateFirstSeen(repo string, c coord.Coordinates, now time.Time) error {
	if err := validateVersioned(c); err != nil {
		return err
	}
	switch {
	case repo == "":
		return invalid("first seen %s: repo is required", c)
	case now.IsZero():
		return invalid("first seen %s in %s: no time", c, repo)
	}
	return checkStorable(fmt.Sprintf("first seen %s", c), "repo", repo, "name", c.Name, "version", c.Version)
}
