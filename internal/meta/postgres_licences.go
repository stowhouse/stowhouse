package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// licenceReportTimeout is how long one read of the licence report may take
// before it is given up.
const licenceReportTimeout = 10 * time.Second

// licenceKeySQL is LicenceKey.Key of the declaration x, a text expression:
// a hash, so that a key has a bounded length, and "" for NULL.
func licenceKeySQL(x string) string {
	return `COALESCE(encode(sha256(convert_to(` + x + `, 'UTF8')), 'hex'), '')`
}

// licenceMetadataSQL is the members of a hosted version's metadata that a
// format reads licences from, as one JSON object: of an ecosystem's own
// only, since each member read decompresses the whole document. Of a
// PyPI release's classifiers it is those about licences; the others would
// make a group of nearly every release. Of a NuGet version's licence URL it is
// one that names an expression, for the same reason.
const licenceMetadataSQL = `jsonb_strip_nulls(CASE $2::text
		WHEN 'npm' THEN jsonb_build_object('license', metadata->'license', 'licenses', metadata->'licenses')
		WHEN 'pypi' THEN jsonb_build_object('license_expression', metadata->'license_expression',
			'classifiers', jsonb_path_query_array(metadata, 'lax $.classifiers[*] ? (@ like_regex "^\\s*License ::")'))
		WHEN 'cargo' THEN jsonb_build_object('licences', metadata->'licences')
		WHEN 'conan' THEN jsonb_build_object('licences', metadata->'licences')
		WHEN 'rpm' THEN jsonb_build_object('license', metadata->'license')
		WHEN 'conda' THEN jsonb_build_object('license', metadata->'license')
		WHEN 'apk' THEN jsonb_build_object('license', metadata->'license')
		WHEN 'rubygems' THEN jsonb_build_object('licenses', metadata->'licenses')
		WHEN 'helm' THEN jsonb_build_object('annotations', jsonb_build_object('artifacthub.io/license', metadata->'annotations'->'artifacthub.io/license'))
		WHEN 'nuget' THEN jsonb_build_object('licenseExpression', metadata->'licenseExpression',
			'licenseUrl', CASE WHEN metadata->>'licenseUrl' ILIKE '%//licenses.nuget.org/%' THEN metadata->'licenseUrl' END)
		ELSE '{}'::jsonb END)::text`

// licensedVersionsSQL returns the versions of repository $1 of ecosystem
// $2 with their declaration: raw, a text, for the key, and what
// scanDeclaration reads. where is added to each table's conditions.
func licensedVersionsSQL(content, where string) string {
	if content == SBOMContentHosted {
		return `SELECT name, version, declared AS raw, NULL::text[] AS licences,
				CASE WHEN octet_length(declared) <= ` + strconv.Itoa(maxLicenceMetadataBytes) + ` THEN declared END AS metadata,
				octet_length(declared) > ` + strconv.Itoa(maxLicenceMetadataBytes) + ` AS oversized
			FROM (SELECT name, version, ` + licenceMetadataSQL + ` AS declared FROM hosted_versions WHERE repo = $1` + where + ` OFFSET 0) h`
	}
	// A version's files declare the same, and not each of them says what:
	// the greatest is one that does. A version counts once a package file
	// of it is cached, not metadata beside one (a PyPI file's core
	// metadata, a chart's provenance, what a repomd.xml lists, a
	// Conan manifest).
	return `SELECT name, version, max(licences)::text AS raw, max(licences) AS licences, NULL::text AS metadata, false AS oversized
			FROM artifacts WHERE repo = $1 AND ecosystem = $2` + where + `
			GROUP BY name, version
			HAVING CASE $2::text
				WHEN 'pypi' THEN bool_or(filename NOT LIKE '%.metadata')
				WHEN 'rpm' THEN bool_or(filename LIKE '%.rpm#%')
				WHEN 'helm' THEN bool_or(filename LIKE '%.tgz')
				WHEN 'conan' THEN bool_or(filename = 'files/conanfile.py')
				ELSE true END`
}

// declarationRow are the destinations of a row's declaration.
type declarationRow struct {
	licences  []string
	metadata  *string
	oversized bool
}

func (d *declarationRow) dst() []any { return []any{&d.licences, &d.metadata, &d.oversized} }

func (d *declarationRow) declaration() Declaration {
	out := Declaration{Licences: d.licences, Oversized: d.oversized}
	if d.metadata != nil {
		out.Metadata = []byte(*d.metadata)
	}
	return out
}

// ListLicenceGroups implements LicenceReport.
func (s *Postgres) ListLicenceGroups(ctx context.Context, repos []SBOMRepo) ([]LicenceGroup, error) {
	return licenceRead(ctx, s, "list licence groups", func(ctx context.Context, tx pgx.Tx) ([]LicenceGroup, error) {
		out := []LicenceGroup{}
		// Rows are read as they come, so that this ends the query early.
		size := 0
		fits := func(g LicenceGroup) error {
			size += len(g.Metadata)
			for _, l := range g.Licences {
				size += len(l)
			}
			if size > MaxLicenceGroupBytes {
				return ErrTooManyLicences
			}
			return nil
		}
		for _, r := range declaringRepos(repos) {
			rows, err := tx.Query(ctx, `SELECT `+licenceKeySQL("raw")+`, min(licences), min(metadata), bool_or(oversized), count(*)
				FROM (`+licensedVersionsSQL(r.Content, "")+`) v GROUP BY raw LIMIT $3`, r.Name, r.Ecosystem, MaxLicenceGroups+1-len(out))
			if err != nil {
				return nil, err
			}
			got, err := collect(rows, func(row pgx.Row) (LicenceGroup, error) {
				g := LicenceGroup{LicenceKey: LicenceKey{Repo: r.Name}, Ecosystem: r.Ecosystem}
				var d declarationRow
				err := row.Scan(append(append([]any{&g.Key}, d.dst()...), &g.Count)...)
				g.Declaration = d.declaration()
				return g, cmp.Or(err, fits(g))
			})
			if err != nil {
				return nil, err
			}
			if out = append(out, got...); len(out) > MaxLicenceGroups {
				return nil, ErrTooManyLicences
			}
		}
		_, names, ecosystems, contents := sbomRepoColumns(repos)
		if len(names) == 0 {
			return out, nil
		}
		rows, err := tx.Query(ctx, sbomReposCTE+sbomHeldCTE+`
			SELECT g.repo, r.ecosystem, `+licenceKeySQL("g.licences::text")+`, g.licences, g.components
				FROM (SELECT held.repo, l.licences, sum(l.components) AS components
					FROM held JOIN sbom_licences l ON l.sbom_id = held.id GROUP BY held.repo, l.licences LIMIT $4) g
				JOIN r USING (repo)`, names, ecosystems, contents, MaxLicenceGroups+1-len(out))
		if err != nil {
			return nil, err
		}
		got, err := collect(rows, func(row pgx.Row) (LicenceGroup, error) {
			g := LicenceGroup{SBOM: true}
			err := row.Scan(&g.Repo, &g.Ecosystem, &g.Key, &g.Licences, &g.Count)
			return g, cmp.Or(err, fits(g))
		})
		if err != nil {
			return nil, err
		}
		if out = append(out, got...); len(out) > MaxLicenceGroups {
			return nil, ErrTooManyLicences
		}
		return out, nil
	})
}

// ListLicensedVersions implements LicenceReport. It asks one repository
// after the other, each in the order of its table's primary key, so a page
// reads no more than it needs to fill itself.
func (s *Postgres) ListLicensedVersions(ctx context.Context, f LicensedVersionFilter) ([]LicensedVersion, error) {
	if a := f.After; a != nil && (!storable(a.Repo) || !storable(a.Name) || !storable(a.Version)) {
		return nil, invalid("licensed version cursor is not storable")
	}
	if !storable(f.Name) || !storable(f.Version) {
		return []LicensedVersion{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLicenceRowLimit
	}
	return licenceRead(ctx, s, "list licensed versions", func(ctx context.Context, tx pgx.Tx) ([]LicensedVersion, error) {
		out := []LicensedVersion{}
		for _, r := range declaringRepos(f.Repos) {
			if len(out) == limit {
				break
			}
			args := []any{r.Name, r.Ecosystem}
			arg := func(v any) string {
				args = append(args, v)
				return "$" + strconv.Itoa(len(args))
			}
			var where, keys string
			if f.Name != "" {
				where += ` AND name = ` + arg(f.Name)
			}
			if f.Version != "" {
				where += ` AND version = ` + arg(f.Version)
			}
			if f.After != nil {
				if r.Name < f.After.Repo {
					continue
				}
				if r.Name == f.After.Repo {
					where += ` AND (name, version) > (` + arg(f.After.Name) + `, ` + arg(f.After.Version) + `)`
				}
			}
			if f.Keys != nil {
				ks := keysOf(f.Keys, r.Name)
				if len(ks) == 0 {
					continue
				}
				keys = ` WHERE ` + licenceKeySQL("raw") + ` = ANY(` + arg(ks) + `::text[])`
			}
			rows, err := tx.Query(ctx, `SELECT name, version, licences, metadata, oversized
				FROM (`+licensedVersionsSQL(r.Content, where)+`) v`+keys+`
				ORDER BY name, version LIMIT `+arg(limit-len(out)), args...)
			if err != nil {
				return nil, err
			}
			got, err := collect(rows, func(row pgx.Row) (LicensedVersion, error) {
				v := LicensedVersion{Repo: r.Name, Ecosystem: r.Ecosystem}
				var d declarationRow
				err := row.Scan(append([]any{&v.Name, &v.Version}, d.dst()...)...)
				v.Declaration = d.declaration()
				return v, err
			})
			if err != nil {
				return nil, err
			}
			out = append(out, got...)
		}
		return out, nil
	})
}

// ListLicensedComponents implements LicenceReport. It walks the SBOMs
// newest first, passing over those without a selected licence by
// sbom_licences, and stops at the page's end.
func (s *Postgres) ListLicensedComponents(ctx context.Context, f LicensedComponentFilter) ([]RepositoryComponent, error) {
	if a := f.After; a != nil && !storable(a.Repo) {
		return nil, invalid("licensed component cursor is not storable")
	}
	_, names, ecosystems, contents := sbomRepoColumns(f.Repos)
	if len(names) == 0 || f.Keys != nil && len(f.Keys) == 0 || !storable(f.Name) || !storable(f.Version) {
		return []RepositoryComponent{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLicenceRowLimit
	}
	args := []any{names, ecosystems, contents}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	where, component := ``, ``
	if f.Name != "" {
		where += ` AND s.name = ` + arg(f.Name)
	}
	if f.Version != "" {
		where += ` AND s.version = ` + arg(f.Version)
	}
	if f.After != nil {
		id := arg(f.After.SBOMID) + `::bigint`
		where += ` AND s.id <= ` + id
		component += ` AND (s.id < ` + id + ` OR (c.ordinal, held.repo COLLATE "C") > (` + arg(f.After.Ordinal) + `::int, ` + arg(f.After.Repo) + `::text))`
	}
	if f.Keys != nil {
		keys := arg(keysOf(f.Keys, "")) + `::text[]`
		where += ` AND EXISTS (SELECT 1 FROM sbom_licences l WHERE l.sbom_id = s.id AND ` + licenceKeySQL("l.licences::text") + ` = ANY(` + keys + `))`
		component += ` AND ` + licenceKeySQL("c.licences::text") + ` = ANY(` + keys + `)`
	}
	sql := sbomReposCTE + `
	SELECT held.repo, held.path, c.ordinal, c.name, c.version, c.purl, c.licences, ` + qualifiedSBOMColumns + `
		FROM sboms s
		CROSS JOIN ` + findingHolders + `
		JOIN sbom_components c ON c.sbom_id = s.id
		WHERE s.ecosystem = ANY($2)` + where + component + `
			AND NOT EXISTS (SELECT 1 FROM sbom_components d
				WHERE ` + componentNameKey("d.name") + ` = ` + componentNameKey("c.name") + ` AND d.sbom_id = c.sbom_id AND d.ordinal < c.ordinal
					AND d.name = c.name AND d.version = c.version AND d.purl = c.purl AND d.licences = c.licences)
		ORDER BY s.id DESC, c.ordinal, held.repo COLLATE "C"
		LIMIT ` + arg(limit)
	return licenceRead(ctx, s, "list licensed components", func(ctx context.Context, tx pgx.Tx) ([]RepositoryComponent, error) {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		return collect(rows, scanRepositoryComponent)
	})
}

// licenceRead runs read in a read-only transaction that Postgres and the
// context bound with s.licenceTimeout.
func licenceRead[T any](ctx context.Context, s *Postgres, what string, read func(context.Context, pgx.Tx) ([]T, error)) ([]T, error) {
	once := func(ctx context.Context) (out []T, err error) {
		ctx, cancel := context.WithTimeout(ctx, s.licenceTimeout+time.Second)
		defer cancel()
		tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, rollback(tx)) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(s.licenceTimeout.Milliseconds(), 10)); err != nil {
			return nil, err
		}
		return read(ctx, tx)
	}
	out, err := once(ctx)
	if retryableRead(ctx, err) && !errors.Is(err, context.DeadlineExceeded) {
		// As for the component search.
		s.pool.retried()
		out, err = once(retryContext(ctx))
	}
	var pgErr *pgconn.PgError
	if ctx.Err() == nil && (errors.As(err, &pgErr) && pgErr.Code == "57014" || errors.Is(err, context.DeadlineExceeded)) {
		err = ErrLicenceReportTimeout
	}
	if err != nil {
		return nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	return out, nil
}

// SetArtifactLicences implements Artifacts.
func (s *Postgres) SetArtifactLicences(ctx context.Context, a Artifact) error {
	if err := a.validate(); err != nil {
		return err
	}
	c := a.Coordinates
	_, err := s.pool.Exec(ctx, `UPDATE artifacts SET licences = $7
		WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4 AND filename = $5 AND $6 = digest AND licences IS NULL`,
		a.Repo, c.Ecosystem, c.Name, c.Version, a.Filename, a.Digest[:], DeclaredLicences(a.Licences))
	if err != nil {
		return fmt.Errorf("meta: set licences of artifact %s %s %s: %w", a.Repo, c, a.Filename, err)
	}
	return nil
}

// nullLicences is an artifact's licences as stored: NULL for nil.
func nullLicences(l []string) []string {
	if l == nil {
		return nil
	}
	return DeclaredLicences(l)
}
