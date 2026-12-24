package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// assetSearchTimeout is how long Postgres works on one asset search before
// it gives up. An indexed search takes milliseconds; what can run long is
// a short prefix or a large group.
const assetSearchTimeout = 10 * time.Second

// assetBaseKey and assetGroupKey return the SQL that splits the name x as
// SplitAssetName does and folds it as SearchFold does. They are the
// expressions of the indexes of migration asset_search, byte for byte.
func assetBaseKey(x string) string {
	return `left(lower(substring(` + x + ` COLLATE "C" from '[^/:]*$')), ` + strconv.Itoa(assetKeyChars) + `)`
}

func assetGroupKey(x string) string {
	return `left(lower(regexp_replace(` + x + ` COLLATE "C", '[/:]?[^/:]*$', '')), ` + strconv.Itoa(assetKeyChars) + `)`
}

// assetTable is one table SearchAssets reads: the SELECT of its rows as x,
// joined to the repositories r that keep their content in it.
type assetTable struct {
	content string
	table   string
	// version, path and size are its expressions, and sha1 its column or
	// NULL.
	version, path, size, sha1 string
	// where is the table's own condition, or "".
	where string
	// same is the condition that y, a row of an earlier member e of the
	// same group, is the same file as x.
	same string
	// tagged is the condition that a tag %s points at x, or "".
	tagged string
	// blobs marks the rows only a checksum finds.
	blobs bool
	// join is what else is joined to x, and properties the column of its
	// custom properties, "" for a table without any.
	join, properties string
}

const assetOCIVersion = `'sha256:' || encode(x.digest, 'hex')`

var assetTables = []assetTable{
	{content: SBOMContentHosted, table: "hosted_files", version: `COALESCE(x.version, '')`, path: `x.path`, size: `x.size`, sha1: `x.sha1`,
		same: `y.path = x.path`},
	// A generic proxy's files have the version "-", for having none.
	{content: SBOMContentCached, table: "artifacts", version: `CASE WHEN x.ecosystem = 'generic' AND x.version = '-' THEN '' ELSE x.version END`,
		path: `x.filename`, size: `x.size`, sha1: `x.sha1`, where: `x.ecosystem = r.ecosystem`,
		same: `y.ecosystem = x.ecosystem AND y.name = x.name AND y.version = x.version AND y.filename = x.filename`},
	{content: SBOMContentCachedOCI, table: "artifacts", version: `x.version`, path: `x.filename`, size: `x.size`, sha1: `x.sha1`,
		where: `x.ecosystem = r.ecosystem AND x.filename = '` + OCICachedManifestFilename + `'`,
		same:  `y.ecosystem = x.ecosystem AND y.name = x.name AND y.version = x.version AND y.filename = x.filename`,
		// The tag's cached document, whose digest is the manifest's.
		tagged: `EXISTS (SELECT 1 FROM documents t WHERE t.repo = x.repo AND t.key = 'manifests/' || x.name || ':' || %s AND t.digest = x.digest AND NOT t.not_found)`},
	{content: SBOMContentCachedOCI, table: "artifacts", version: `x.version`, path: `x.filename`, size: `x.size`, sha1: `x.sha1`,
		where: `x.ecosystem = r.ecosystem AND x.filename <> '` + OCICachedManifestFilename + `'`,
		same:  `y.ecosystem = x.ecosystem AND y.name = x.name AND y.version = x.version AND y.filename = x.filename`,
		blobs: true},
	{content: SBOMContentOCI, table: "oci_manifests", version: assetOCIVersion, path: `'` + OCICachedManifestFilename + `'`, size: `x.size`, sha1: `NULL::bytea`,
		same:   `y.name = x.name AND y.digest = x.digest`,
		tagged: `EXISTS (SELECT 1 FROM oci_tags t WHERE t.repo = x.repo AND t.name = x.name AND t.tag = %s AND t.digest = x.digest)`},
	{content: SBOMContentOCI, table: "oci_blob_links", version: assetOCIVersion, path: `'` + OCICachedBlobFilename + `'`, size: `COALESCE(x.size, 0)`, sha1: `NULL::bytea`,
		same: `y.name = x.name AND y.digest = x.digest`, blobs: true},
}

// hostedPropertyTables are what a search for properties reads instead of
// assetTables: the files of versions by their version's properties, and the
// files of none by their own. Two branches, so that each can start from the
// index of its properties (migration 0057).
var hostedPropertyTables = func() []assetTable {
	versioned := assetTables[0]
	versioned.version = `x.version`
	versioned.join = `JOIN hosted_versions v ON v.repo = x.repo AND v.name = x.name AND v.version = x.version`
	versioned.properties = `v.properties`
	loose := assetTables[0]
	loose.version, loose.where, loose.properties = `''`, `x.version IS NULL`, `x.properties`
	return []assetTable{versioned, loose}
}()

// assetReposCTE is the repositories of a search as rows, one for each name
// a repository is searched under (label): its own, or each group's, with
// its place among the group's members.
const assetReposCTE = `WITH r AS (
	SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::int[], $6::bool[])
		AS r(repo, ecosystem, content, label, ord, grouped)
)`

// assetServed is the condition that the group r serves x, the row of one
// member (AssetQuery.Repos): no earlier member has the same file, and a
// proxy's file has no name of a hosted member's, claimed or stored. Names
// are compared as the hosted repositories of the ecosystem do: npm's
// ignoring case, crates' ignoring it and with "_" as "-".
func assetServed(t assetTable) string {
	cond := `NOT EXISTS (SELECT 1 FROM r e JOIN ` + t.table + ` y ON y.repo = e.repo
				WHERE e.grouped AND e.label = r.label AND e.content = r.content AND e.ord < r.ord AND ` + t.same + `)`
	if t.content == SBOMContentCached || t.content == SBOMContentCachedOCI {
		cond += `
			AND NOT EXISTS (SELECT 1 FROM r e WHERE e.grouped AND e.label = r.label AND e.content IN ('` + SBOMContentHosted + `', '` + SBOMContentOCI + `') AND (
				EXISTS (SELECT 1 FROM hosted_names n WHERE n.repo = e.repo AND n.name IN (x.name, lower(x.name)))
				OR EXISTS (SELECT 1 FROM hosted_files n WHERE n.repo = e.repo AND n.name IN (x.name, lower(x.name)))
				OR r.ecosystem = 'cargo' AND EXISTS (SELECT 1 FROM hosted_names n WHERE n.repo = e.repo
					AND translate(lower(n.name), '_', '-') = translate(lower(x.name), '_', '-'))))`
	}
	return `(NOT r.grouped OR ` + cond + `)`
}

// assetWhere returns q's conditions on the rows x of t, adding its
// parameters with arg.
func assetWhere(q AssetQuery, t assetTable, arg func(any) string) string {
	var conds []string
	// A range, not LIKE: no character of the text is a wildcard, and an
	// index serves it whatever the plan.
	between := func(key, prefix string) {
		want := arg(prefix) + `::text`
		conds = append(conds, key+` >= `+want, key+` < `+want+` || chr(1114111)`)
	}
	if !q.SHA256.IsZero() {
		conds = append(conds, `x.digest = `+arg(q.SHA256[:]))
	}
	if !q.SHA1.IsZero() {
		conds = append(conds, t.sha1+` = `+arg(q.SHA1[:]))
	}
	if q.Name != "" {
		want := SearchFold(q.Name)
		group, base := SplitAssetName(want)
		qualified := strings.ContainsAny(want, "/:")
		switch key := assetBaseKey("x.name"); {
		case !q.NamePrefix && !qualified && pypiName(want) != want:
			spelled, normal := arg(want)+`::text`, arg(pypiName(want))+`::text`
			conds = append(conds, key+` = ANY(ARRAY[`+spelled+`, `+normal+`])`, `(`+key+` = `+spelled+` OR r.ecosystem = 'pypi')`)
		case !q.NamePrefix:
			conds = append(conds, key+` = `+arg(base)+`::text`)
		case base != "":
			between(key, base)
		}
		if qualified {
			whole := `lower(x.name COLLATE "C")`
			if q.NamePrefix {
				conds = append(conds, `starts_with(`+whole+`, `+arg(want)+`)`)
				if group != "" {
					conds = append(conds, assetGroupKey("x.name")+` = `+arg(group)+`::text`)
				}
			} else {
				conds = append(conds, whole+` = `+arg(want))
			}
		}
	}
	if q.Group != "" {
		key, want := assetGroupKey("x.name"), SearchFold(q.Group)
		if q.GroupPrefix {
			between(key, want)
		} else {
			conds = append(conds, key+` = `+arg(want)+`::text`)
		}
	}
	if q.Version != "" {
		have, want := `lower((`+t.version+`) COLLATE "C")`, arg(SearchFold(q.Version))
		switch {
		case q.VersionPrefix:
			conds = append(conds, `starts_with(`+have+`, `+want+`)`)
		case t.tagged != "":
			conds = append(conds, `(`+have+` = `+want+` OR `+fmt.Sprintf(t.tagged, arg(q.Version)+`::text`)+`)`)
		default:
			conds = append(conds, have+` = `+want)
		}
	}
	if len(q.Properties) > 0 {
		b, _ := json.Marshal(q.Properties) // A map of strings.
		conds = append(conds, t.properties+` @> `+arg(string(b))+`::jsonb`)
	}
	return strings.Join(conds, "\n\t\t\tAND ")
}

// assetSortKeys are the columns of an order, the first deciding and the
// rest breaking ties, and the cursor's values of them.
func assetSortKeys(s AssetSort, c AssetCursor) (cols []string, vals []any) {
	add := func(col string, v any) { cols, vals = append(cols, col), append(vals, v) }
	switch s {
	case AssetSortVersion:
		add(`version`, c.Version)
	case AssetSortRepository:
		add(`label`, c.Repo)
	case AssetSortCreated:
		add(`created_at`, toDB(c.CreatedAt))
	case AssetSortSize:
		add(`size`, c.Size)
	}
	add(`name`, c.Name)
	add(`version`, c.Version)
	add(`label`, c.Repo)
	add(`path`, c.Path)
	return cols, vals
}

// assetSearchSQL returns the query of q and its arguments, or "" when no
// table can hold what it asks for. Each branch starts from an index of its
// table and ties the rows found to the repositories asked for, so rows of
// any other are neither returned nor counted by the limit.
func assetSearchSQL(q AssetQuery) (string, []any) {
	var names, ecosystems, contents, labels []string
	var ords []int32
	var grouped []bool
	has := map[string]bool{}
	add := func(repos []SBOMRepo, group string) {
		kept, n, e, c := sbomRepoColumns(repos)
		names, ecosystems, contents = append(names, n...), append(ecosystems, e...), append(contents, c...)
		for i, r := range kept {
			has[r.Content] = true
			label := group
			if group == "" {
				label = r.Name
			}
			labels, ords, grouped = append(labels, label), append(ords, int32(i)), append(grouped, group != "") //nolint:gosec // A group's members.
		}
	}
	add(q.Repos, "")
	for _, g := range q.Groups {
		if g.Name != "" && storable(g.Name) {
			add(g.Members, g.Name)
		}
	}
	args := []any{names, ecosystems, contents, labels, ords, grouped}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	var branches []string
	tables := assetTables
	if len(q.Properties) > 0 {
		tables = hostedPropertyTables
	}
	for _, t := range tables {
		if !has[t.content] || t.blobs && q.SHA256.IsZero() && q.SHA1.IsZero() || !q.SHA1.IsZero() && strings.HasPrefix(t.sha1, "NULL") {
			continue
		}
		where := `r.content = '` + t.content + `'`
		if t.where != "" {
			where += ` AND ` + t.where
		}
		branches = append(branches, `SELECT r.label COLLATE "C" AS label, r.repo COLLATE "C" AS repo, r.grouped, r.ecosystem, x.name COLLATE "C" AS name,
			(`+t.version+`) COLLATE "C" AS version, (`+t.path+`) COLLATE "C" AS path, x.digest, `+t.sha1+` AS sha1, `+t.size+` AS size, x.created_at
		FROM r JOIN `+t.table+` x ON x.repo = r.repo `+t.join+`
		WHERE `+where+`
			AND `+assetWhere(q, t, arg)+`
			AND `+assetServed(t))
	}
	if len(branches) == 0 {
		return "", nil
	}
	sql := assetReposCTE + `, found AS (
		` + strings.Join(branches, "\n\t\tUNION ALL\n\t\t") + `
	)
	SELECT label, repo, grouped, ecosystem, name, version, path, digest, sha1, size, created_at FROM found`
	var after AssetCursor
	if q.After != nil {
		after = *q.After
	}
	cols, vals := assetSortKeys(q.Sort, after)
	op, dir := ">", ""
	if q.Desc {
		op, dir = "<", " DESC"
	}
	if q.After != nil {
		params := make([]string, len(vals))
		for i, v := range vals {
			params[i] = arg(v)
		}
		sql += "\n\tWHERE (" + strings.Join(cols, ", ") + ") " + op + " (" + strings.Join(params, ", ") + ")"
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultAssetLimit
	}
	return sql + "\n\tORDER BY " + strings.Join(cols, dir+", ") + dir + "\n\tLIMIT " + arg(int64(limit)), args
}

// SearchAssets implements Assets.
func (s *Postgres) SearchAssets(ctx context.Context, q AssetQuery) ([]Asset, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	sql, args := assetSearchSQL(q)
	if sql == "" {
		return []Asset{}, nil
	}
	out, err := s.searchAssets(ctx, sql, args)
	if retryableRead(ctx, err) {
		// As for the component search.
		s.pool.retried()
		out, err = s.searchAssets(retryContext(ctx), sql, args)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" && ctx.Err() == nil {
		return nil, fmt.Errorf("meta: search assets: %w", ErrAssetSearchTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("meta: search assets: %w", err)
	}
	return out, nil
}

// searchAssets runs a search in a transaction, which bounds it with
// s.searchTimeout.
func (s *Postgres) searchAssets(ctx context.Context, sql string, args []any) (out []Asset, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(s.searchTimeout.Milliseconds(), 10)); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return collect(rows, func(row pgx.Row) (Asset, error) {
		var a Asset
		var repo string
		var grouped bool
		var digest, sha1 []byte
		var created time.Time
		if err := row.Scan(&a.Repo, &repo, &grouped, &a.Ecosystem, &a.Name, &a.Version, &a.Path, &digest, &sha1, &a.Size, &created); err != nil {
			return Asset{}, err
		}
		if grouped {
			a.Member = repo
		}
		var err error
		if a.Digest, err = digestFromDB(digest); err != nil {
			return Asset{}, err
		}
		a.SHA1, a.CreatedAt = sha1FromDB(sha1), fromDB(created)
		return a, nil
	})
}

// ListUnindexedPackages implements Search.
func (s *Postgres) ListUnindexedPackages(ctx context.Context, repo, ecosystem, after string, limit int) ([]string, error) {
	if !storable(repo) || !storable(ecosystem) || !storable(after) {
		return []string{}, nil
	}
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT a.name COLLATE "C" FROM artifacts a
		WHERE a.repo = $1 AND a.ecosystem = $2 AND a.name COLLATE "C" > $3
			AND NOT EXISTS (SELECT 1 FROM package_search p WHERE p.repo = a.repo AND p.name = a.name)
		ORDER BY 1 LIMIT $4`, repo, ecosystem, after, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list unindexed packages of %s: %w", repo, err)
	}
	return collectUnindexed(rows, repo)
}

func collectUnindexed(rows pgx.Rows, repo string) ([]string, error) {
	out, err := collect(rows, func(row pgx.Row) (string, error) {
		var name string
		return name, row.Scan(&name)
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list unindexed packages of %s: %w", repo, err)
	}
	return out, nil
}

// ListUnindexedHosted implements Search.
func (s *Postgres) ListUnindexedHosted(ctx context.Context, repo, after string, limit int) ([]string, error) {
	if !storable(repo) || !storable(after) {
		return []string{}, nil
	}
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT h.name COLLATE "C" FROM (
			SELECT name, created_at FROM hosted_versions WHERE repo = $1 AND name > $2
			UNION ALL
			SELECT name, created_at FROM hosted_files WHERE repo = $1 AND name > $2 AND version IS NULL) h
		LEFT JOIN package_search p ON p.repo = $1 AND p.name = h.name
		WHERE p.name IS NULL OR h.created_at > p.updated_at
		ORDER BY 1 LIMIT $3`, repo, after, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list unindexed packages of %s: %w", repo, err)
	}
	return collectUnindexed(rows, repo)
}
