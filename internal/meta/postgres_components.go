package meta

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// componentSearchTimeout is how long Postgres works on one component
// search before it gives up. An indexed search takes milliseconds; what
// can run long is a short prefix whose matches are nearly all in
// repositories the caller did not name.
const componentSearchTimeout = 10 * time.Second

// componentNameKey, componentPURLKey and componentPURLVersion return the
// SQL that reads the text expression x (a column or a parameter) as
// SearchFold and normalizePURL do. The first two are the expressions of
// the indexes of migration sbom_component_search, byte for byte.
func componentNameKey(x string) string {
	return `left(lower(` + x + ` COLLATE "C"), ` + strconv.Itoa(componentKeyChars) + `)`
}

func componentPURLKey(x string) string {
	return `left(translate(rtrim(regexp_replace(` +
		purlDecodeSQL(`regexp_replace(`+purlBaseSQL(x)+`, '([^/])@.*$', '\1')`) + `, '/{2,}', '/', 'g'), '/'), ` +
		`CASE WHEN lower(` + x + ` COLLATE "C") ~ '^pkg:/*pypi/' THEN '_.' ELSE '' END, '--'), ` + strconv.Itoa(componentKeyChars) + `)`
}

func componentPURLVersion(x string) string {
	return purlDecodeSQL(`COALESCE(substring(` + purlBaseSQL(x) + ` from '[^/]@(.*)$'), '')`)
}

// purlBaseSQL is the purl x in lower case without qualifiers, subpath and
// slashes after the scheme.
func purlBaseSQL(x string) string {
	return `regexp_replace(lower(split_part(split_part(` + x + ` COLLATE "C", '#', 1), '?', 1)), '^pkg:/+', 'pkg:')`
}

// purlDecodeSQL applies purlDecoded to the expression x.
func purlDecodeSQL(x string) string {
	for _, d := range purlDecoded {
		x = `replace(` + x + `, '` + d[0] + `', '` + d[1] + `')`
	}
	return x
}

// componentWhere returns the conditions of f on sbom_components c, adding
// its parameters with arg.
func componentWhere(f RepositoryComponentFilter, arg func(any) string) string {
	var conds []string
	if f.Name != "" {
		key, want := componentNameKey("c.name"), arg(SearchFold(f.Name))+`::text`
		if f.NamePrefix {
			// A range, not LIKE: no character of the name is a wildcard,
			// and the index serves it whatever the plan.
			conds = append(conds, key+` >= `+want, key+` < `+want+` || chr(1114111)`)
		} else {
			conds = append(conds, key+` = `+want)
		}
	}
	if f.Version != "" {
		want := arg(SearchFold(f.Version)) + `::text`
		conds = append(conds, `(lower(c.version COLLATE "C") = `+want+` OR c.version = '' AND `+componentPURLVersion("c.purl")+` = `+want+`)`)
	}
	if f.PURL != "" {
		purl := arg(f.PURL) + `::text`
		conds = append(conds, `c.purl <> ''`, componentPURLKey("c.purl")+` = `+componentPURLKey(purl))
		if normalizePURL(f.PURL).Version != "" {
			have, want := componentPURLVersion("c.purl"), componentPURLVersion(purl)
			conds = append(conds, `(`+have+` = `+want+` OR `+have+` = '' AND lower(c.version COLLATE "C") = `+want+`)`)
		}
	}
	return strings.Join(conds, "\n\t\t\tAND ")
}

// componentSortColumns are the columns of ComponentSorts.
var componentSortColumns = map[ListSort]string{
	SortName: `c.name COLLATE "C"`, SortVersion: `c.version COLLATE "C"`, SortRepository: `held.repo COLLATE "C"`, SortCreated: `c.sbom_id`,
}

// componentSearchSQL returns the query of f and its arguments. It starts
// from the components an index of sbom_components finds, leaves out a
// component the same SBOM listed before (an image has a package once per
// place it is installed), and ties each SBOM to the repositories asked for
// as the findings listing does. Rows of any other repository are therefore
// neither returned nor counted by the offset.
func componentSearchSQL(f RepositoryComponentFilter) (string, []any) {
	_, names, ecosystems, contents := sbomRepoColumns(f.Repos)
	args := []any{names, ecosystems, contents}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultSBOMLimit
	}
	return sbomReposCTE + `
	SELECT held.repo, held.path, c.ordinal, c.name, c.version, c.purl, c.licences, ` + qualifiedSBOMColumns + `
		FROM sbom_components c
		JOIN sboms s ON s.id = c.sbom_id
		CROSS JOIN ` + findingHolders + `
		WHERE ` + componentWhere(f, arg) + `
			AND NOT EXISTS (SELECT 1 FROM sbom_components d
				WHERE ` + componentNameKey("d.name") + ` = ` + componentNameKey("c.name") + ` AND d.sbom_id = c.sbom_id AND d.ordinal < c.ordinal
					AND d.name = c.name AND d.version = c.version AND d.purl = c.purl)
		ORDER BY ` + sortSQL(f.Sort, f.Desc, componentSortColumns, `c.sbom_id DESC, c.ordinal, held.repo COLLATE "C"`) + `
		LIMIT ` + arg(limit) + ` OFFSET ` + arg(min(max(f.Offset, 0), MaxComponentOffset)), args
}

// ListRepositoryComponents implements SBOMIndex.
func (s *Postgres) ListRepositoryComponents(ctx context.Context, f RepositoryComponentFilter) ([]RepositoryComponent, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if _, names, _, _ := sbomRepoColumns(f.Repos); len(names) == 0 {
		return []RepositoryComponent{}, nil
	}
	out, err := s.searchComponents(ctx, f)
	if retryableRead(ctx, err) {
		// As for the trigram search: the transaction bypasses the pool's
		// retry of a read whose connection failed (ADR 0028).
		s.pool.retried()
		out, err = s.searchComponents(retryContext(ctx), f)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" && ctx.Err() == nil {
		return nil, fmt.Errorf("meta: list repository components: %w", ErrComponentSearchTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("meta: list repository components: %w", err)
	}
	return out, nil
}

// searchComponents runs the search of f in a transaction, which bounds it
// with s.componentTimeout.
func (s *Postgres) searchComponents(ctx context.Context, f RepositoryComponentFilter) (out []RepositoryComponent, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(s.componentTimeout.Milliseconds(), 10)); err != nil {
		return nil, err
	}
	sql, args := componentSearchSQL(f)
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return collect(rows, scanRepositoryComponent)
}

// scanRepositoryComponent reads the repository and path, the component's
// ordinal, name, version, purl and licences, and qualifiedSBOMColumns.
func scanRepositoryComponent(row pgx.Row) (RepositoryComponent, error) {
	var r RepositoryComponent
	var err error
	c := &r.Component
	r.SBOM, err = scanSBOM(prefixRow{row: row, dst: []any{&r.Repo, &r.Path, &r.Ordinal, &c.Name, &c.Version, &c.PURL, &c.Licences}})
	if len(c.Licences) == 0 {
		c.Licences = nil
	}
	return r, err
}
