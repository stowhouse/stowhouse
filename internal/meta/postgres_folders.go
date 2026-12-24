package meta

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// hostedFolderQuery returns the query of one level. The recursive part jumps
// from entry to entry: each step is one descent of the primary key's index,
// (repo, path), to the first path after the file, or after everything below
// the folder, of the step before. So a level costs its entries and never the
// files below them. until bounds the level; it has to be a plain comparison,
// or a step past the last entry would read the rest of the repository.
//
// $1 is the repository, $2 the folder, $3 where to start, $4 the limit and,
// with until, $5 the folder's end.
func hostedFolderQuery(until string) string {
	// The path of the folder in $2 that the file is below, or NULL.
	const dir = `left(path, char_length($2::text) + nullif(strpos(substr(path, char_length($2::text) + 1), '/'), 0)) COLLATE "C"`
	return `WITH RECURSIVE entry (n, path, dir) AS (
		(SELECT 1::bigint, path, ` + dir + `
			FROM hosted_files WHERE repo = $1 AND path >= $3 ` + until + ` ORDER BY path LIMIT 1)
		UNION ALL
		SELECT entry.n + 1, next.path, next.dir
			FROM entry CROSS JOIN LATERAL (SELECT path, ` + dir + ` AS dir FROM hosted_files
				WHERE repo = $1 AND path >= CASE WHEN entry.dir IS NULL THEN entry.path || chr(1) ELSE left(entry.dir, -1) || '0' END ` + until + `
				ORDER BY path LIMIT 1) next
			WHERE entry.n < $4::bigint
	)
	SELECT entry.dir, below.files, file.* FROM entry
		LEFT JOIN LATERAL (SELECT count(*) AS files FROM (SELECT FROM hosted_files
			WHERE repo = $1 AND path >= entry.dir AND path < left(entry.dir, -1) || '0'
			LIMIT ` + strconv.Itoa(MaxFolderCount+1) + `) counted) below ON entry.dir IS NOT NULL
		LEFT JOIN LATERAL (SELECT ` + hostedFileColumns + ` FROM hosted_files
			WHERE repo = $1 AND path = entry.path AND entry.dir IS NULL) file ON true
		ORDER BY entry.n`
}

var (
	hostedRootQuery  = hostedFolderQuery("")
	hostedLevelQuery = hostedFolderQuery("AND path < $5")
)

// hostedFolderSettings keep the level query on the index for its
// transaction. The server does not know how many files a folder has when it
// plans a count, and for few it prefers a bitmap scan, which reads all of a
// folder before the LIMIT ends it.
const hostedFolderSettings = `SELECT set_config('enable_bitmapscan', 'off', true), set_config('enable_seqscan', 'off', true)`

// ListHostedFolder implements HostedFolders.
func (s *Postgres) ListHostedFolder(ctx context.Context, f HostedFolderFilter) ([]HostedEntry, error) {
	start, err := f.Start()
	if err != nil {
		return nil, err
	}
	if f.Repo == "" || !storable(f.Repo) || !storable(f.Folder) || !storable(f.After) {
		return []HostedEntry{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultArtifactLimit
	}
	query, args := hostedRootQuery, []any{f.Repo, f.Folder, start, int64(limit)}
	if f.Folder != "" {
		query, args = hostedLevelQuery, append(args, FolderEnd(f.Folder))
	}
	out, err := s.hostedFolder(ctx, f.Repo, query, args)
	if retryableRead(ctx, err) {
		// As for the component search.
		s.pool.retried()
		out, err = s.hostedFolder(retryContext(ctx), f.Repo, query, args)
	}
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted folder of %s: %w", f.Repo, err)
	}
	return out, nil
}

// hostedFolder runs a level query of repo.
func (s *Postgres) hostedFolder(ctx context.Context, repo, query string, args []any) (out []HostedEntry, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	if _, err := tx.Exec(ctx, hostedFolderSettings); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return collect(rows, func(row pgx.Row) (HostedEntry, error) {
		if rows.RawValues()[0] == nil {
			file, err := scanHostedFile(repo)(fileOfEntry{row})
			return HostedEntry{Path: file.Path, File: file}, err
		}
		e := HostedEntry{Folder: true}
		dest := make([]any, 2+strings.Count(hostedFileColumns, ",")+1)
		dest[0], dest[1] = &e.Path, &e.Files
		if err := row.Scan(dest...); err != nil {
			return HostedEntry{}, err
		}
		if e.Files > MaxFolderCount {
			e.Files, e.More = MaxFolderCount, true
		}
		return e, nil
	})
}

// fileOfEntry scans the columns of an entry's file.
type fileOfEntry struct{ pgx.Row }

func (r fileOfEntry) Scan(dest ...any) error { return r.Row.Scan(append([]any{nil, nil}, dest...)...) }
