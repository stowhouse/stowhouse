package meta

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// sbomReposCTE is the repositories of an index query as rows, from the
// three parallel arrays of sbomRepoColumns ($1 to $3).
const sbomReposCTE = `WITH r AS (
	SELECT * FROM unnest($1::text[], $2::text[], $3::text[]) AS r(repo, ecosystem, content)
)`

// sbomHeldCTE follows sbomReposCTE: held is each (repository, SBOM) pair
// where the repository holds the bytes the SBOM describes, with the path
// of RepositorySBOM.Path. Each branch joins sboms to what one kind of
// repository holds by an index of that table: hosted_files_repo_name, the
// artifacts primary key, the oci_manifests primary key.
const sbomHeldCTE = `, held AS (
		SELECT r.repo, s.id, min(h.path) AS path
			FROM r JOIN sboms s ON s.ecosystem = r.ecosystem
			JOIN hosted_files h ON h.repo = r.repo AND h.name = s.name AND h.version = s.version AND h.digest = s.artifact_digest
			WHERE r.content = 'hosted' GROUP BY r.repo, s.id
		UNION ALL
		SELECT r.repo, s.id, min(a.filename COLLATE "C")
			FROM r JOIN sboms s ON s.ecosystem = r.ecosystem
			JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = s.ecosystem AND a.name = s.name AND a.version = s.version
				AND a.digest = s.artifact_digest
			WHERE r.content = 'cached' GROUP BY r.repo, s.id
		UNION ALL
		SELECT r.repo, s.id, ''
			FROM r JOIN sboms s ON s.ecosystem = r.ecosystem AND s.version = 'sha256:' || encode(s.artifact_digest, 'hex')
			JOIN oci_manifests m ON m.repo = r.repo AND m.name = s.name AND m.digest = s.artifact_digest
			WHERE r.content = 'oci'
		UNION ALL
		SELECT r.repo, s.id, ''
			FROM r JOIN sboms s ON s.ecosystem = r.ecosystem AND s.version = 'sha256:' || encode(s.artifact_digest, 'hex')
			JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = s.ecosystem AND a.name = s.name AND a.version = s.version
				AND a.filename = '` + OCICachedManifestFilename + `' AND a.digest = s.artifact_digest
			WHERE r.content = 'oci-cached'
	)`

// sbomSortColumns are the columns of SBOMSorts.
var sbomSortColumns = map[ListSort]string{
	SortName: `name COLLATE "C"`, SortVersion: `version COLLATE "C"`, SortRepository: `held.repo COLLATE "C"`, SortCreated: `id`,
}

// ListRepositorySBOMs implements SBOMIndex. held is computed whole for any
// order, so one costs what another does.
func (s *Postgres) ListRepositorySBOMs(ctx context.Context, f RepositorySBOMFilter) ([]RepositorySBOM, error) {
	if err := checkSort(f.Sort, SBOMSorts); err != nil {
		return nil, err
	}
	_, names, ecosystems, contents := sbomRepoColumns(f.Repos)
	if len(names) == 0 || !storable(f.Format) || !storable(f.Source) {
		return []RepositorySBOM{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultSBOMLimit
	}
	rows, err := s.pool.Query(ctx, sbomReposCTE+sbomHeldCTE+`
	SELECT held.repo, held.path, `+sbomColumns+` FROM held JOIN sboms USING (id)
		WHERE ($4 = '' OR format = $4) AND ($5 = '' OR source = $5)
		ORDER BY `+sortSQL(f.Sort, f.Desc, sbomSortColumns, `id DESC, held.repo COLLATE "C"`)+` LIMIT $6 OFFSET $7`,
		names, ecosystems, contents, f.Format, f.Source, limit, max(f.Offset, 0))
	if err != nil {
		return nil, fmt.Errorf("meta: list repository sboms: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (RepositorySBOM, error) {
		var r RepositorySBOM
		var err error
		r.SBOM, err = scanSBOM(prefixRow{row: row, dst: []any{&r.Repo, &r.Path}})
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list repository sboms: %w", err)
	}
	return out, nil
}

// prefixRow scans dst before the columns its caller asks for, so a query
// that selects columns ahead of sbomColumns can reuse scanSBOM.
type prefixRow struct {
	row pgx.Row
	dst []any
}

func (p prefixRow) Scan(dest ...any) error {
	return p.row.Scan(append(append([]any{}, p.dst...), dest...)...)
}

// SBOMCoverage implements SBOMIndex. It reads every version each
// repository stores (an index scan of the repository's rows) and probes
// the sboms unique index once per file. A hosted oci manifest that a
// cosign fallback tag attaches to another manifest is evidence, not a
// version, as retention reads it (FallbackTagSubject).
func (s *Postgres) SBOMCoverage(ctx context.Context, repos []SBOMRepo) ([]SBOMCoverage, error) {
	kept, names, ecosystems, contents := sbomRepoColumns(repos)
	out := make([]SBOMCoverage, len(kept))
	if len(kept) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, sbomReposCTE+`, v AS (
		SELECT r.repo, h.name, h.version, bool_or(EXISTS (SELECT 1 FROM sboms s WHERE s.ecosystem = r.ecosystem
				AND s.name = h.name AND s.version = h.version AND s.artifact_digest = h.digest)) AS covered
			FROM r JOIN hosted_files h ON h.repo = r.repo AND h.version IS NOT NULL
			WHERE r.content = 'hosted' GROUP BY r.repo, h.name, h.version
		UNION ALL
		SELECT r.repo, a.name, a.version, bool_or(EXISTS (SELECT 1 FROM sboms s WHERE s.ecosystem = a.ecosystem
				AND s.name = a.name AND s.version = a.version AND s.artifact_digest = a.digest))
			FROM r JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = r.ecosystem
			WHERE r.content = 'cached' GROUP BY r.repo, a.name, a.version
		UNION ALL
		SELECT r.repo, m.name, encode(m.digest, 'hex'), EXISTS (SELECT 1 FROM sboms s WHERE s.ecosystem = r.ecosystem
				AND s.name = m.name AND s.version = 'sha256:' || encode(m.digest, 'hex') AND s.artifact_digest = m.digest)
			FROM r JOIN oci_manifests m ON m.repo = r.repo AND m.subject IS NULL
			WHERE r.content = 'oci' AND NOT EXISTS (SELECT 1 FROM oci_tags t WHERE t.repo = m.repo AND t.name = m.name
				AND t.digest = m.digest AND t.tag ~ '`+fallbackTagPattern+`' AND substr(t.tag, 8, 64) <> encode(m.digest, 'hex'))
		UNION ALL
		SELECT r.repo, a.name, a.version, EXISTS (SELECT 1 FROM sboms s WHERE s.ecosystem = a.ecosystem
				AND s.name = a.name AND s.version = a.version AND s.artifact_digest = a.digest)
			FROM r JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = r.ecosystem
				AND a.filename = '`+OCICachedManifestFilename+`'
				AND a.version = 'sha256:' || encode(a.digest, 'hex')
			WHERE r.content = 'oci-cached'
	)
	SELECT repo, count(*), count(*) FILTER (WHERE covered) FROM v GROUP BY repo`, names, ecosystems, contents)
	if err != nil {
		return nil, fmt.Errorf("meta: sbom coverage: %w", err)
	}
	counts, err := collect(rows, func(row pgx.Row) (SBOMCoverage, error) {
		var c SBOMCoverage
		return c, row.Scan(&c.Repo, &c.Versions, &c.WithSBOM)
	})
	if err != nil {
		return nil, fmt.Errorf("meta: sbom coverage: %w", err)
	}
	byRepo := make(map[string]SBOMCoverage, len(counts))
	for _, c := range counts {
		byRepo[c.Repo] = c
	}
	for i, r := range kept {
		out[i] = byRepo[r.Name]
		out[i].Repo = r.Name
	}
	return out, nil
}
