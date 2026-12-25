package meta

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// This file turns a Query into SQL (ADR 0145). The only SQL text it ever
// writes is in the tables of this file, chosen by a name that
// Query.Validate found in the model's own tables: no name, operator or
// value of a query becomes part of a statement. Values are parameters.

// querySource is one place a scope's records are read from: the SQL of each
// field, NULL where the source has none, and of each relation as an EXISTS
// whose %s is the condition on the related records.
type querySource struct {
	fields map[string]string
	// keyed is the SQL of a keyed field's value, whose %s is the key's
	// parameter, and contains the SQL that holds when the field's object
	// has the key with a value, whose %s is {"<key>": "<value>"} as jsonb:
	// what an index of the object answers.
	keyed, contains map[string]string
	scopes          map[string]string
}

// queryTextOf is x as text is compared: by bytes, "" as no value.
func queryTextOf(x string) string { return `NULLIF((` + x + `) COLLATE "C", '')` }

// queryBuildRefFields are the fields of a build b an artifact's relation
// leads to.
var queryBuildRefFields = map[string]string{
	"name": queryTextOf(`b.name`), "number": queryTextOf(`b.number`), "recorded": `b.created_at`, "started": `b.started_at`,
	"finished": `b.finished_at`, "revision": queryTextOf(`b.revision`), "branch": queryTextOf(`b.details->>'branch'`),
}

// queryVisibleBuild holds for a build b with an artifact in a repository
// read whole ($4 of an artifact query).
const queryVisibleBuild = `EXISTS (SELECT 1 FROM build_artifacts va WHERE va.build_id = b.id AND va.repo = ANY($4::text[]))`

// queryUsedBy is the relation from a file x to the builds that used its
// bytes.
const queryUsedBy = `EXISTS (SELECT 1 FROM build_dependencies bd JOIN builds b ON b.id = bd.build_id
				WHERE bd.sha256 = x.digest AND ` + queryVisibleBuild + ` AND (%s))`

// queryRecordedBy is the relation from the hosted file x of version to the
// builds that recorded exactly it.
func queryRecordedBy(version string) string {
	return `EXISTS (SELECT 1 FROM build_artifacts ba JOIN builds b ON b.id = ba.build_id
				WHERE ba.repo = x.repo AND ba.name = x.name AND ba.version = ` + version + `
					AND ba.files @> jsonb_build_array(jsonb_build_object('path', x.path, 'sha256', encode(x.digest, 'hex'))) AND (%s))`
}

func queryFileFields(version, publisher string) map[string]string {
	return map[string]string{
		"repository": queryTextOf(`x.repo`), "format": queryTextOf(`r.ecosystem`), "package": queryTextOf(`x.name`),
		"version": queryTextOf(version), "size": `x.size`, "sha256": `x.digest`, "published": `x.created_at`,
		"publisher": queryTextOf(publisher), "downloads": `COALESCE(acc.downloads, 0)`, "last_download": `acc.last_downloaded`,
	}
}

func withFields(m map[string]string, more ...string) map[string]string {
	for i := 0; i+1 < len(more); i += 2 {
		m[more[i]] = more[i+1]
	}
	return m
}

// queryArtifactSource is a table of files: what to read, and how its rows x
// are selected.
type queryArtifactSource struct {
	querySource
	// from is the FROM clause after the repositories r, and where the
	// source's own condition.
	from, where string
	// version, path, publisher and properties are its expressions.
	version, path, publisher, properties string
}

// queryArtifactSources are the tables an artifact query reads: the files of
// versions, the files of none, and what proxies cached. Three branches, so
// that each can start from an index of its own table.
var queryArtifactSources = []queryArtifactSource{
	{from: `hosted_files x JOIN hosted_versions v ON v.repo = x.repo AND v.name = x.name AND v.version = x.version
			LEFT JOIN access acc ON acc.repo = x.repo AND acc.name = x.name AND acc.version = x.version`,
		where: `r.content = '` + SBOMContentHosted + `'`, version: `x.version`, path: `x.path`, publisher: `x.created_by`, properties: `v.properties`,
		querySource: querySource{
			fields:   withFields(queryFileFields(`x.version`, `x.created_by`), "type", `'hosted'::text`, "path", queryTextOf(`x.path`)),
			keyed:    map[string]string{"properties": queryTextOf(`v.properties->>%s`)},
			contains: map[string]string{"properties": `v.properties @> %s`},
			scopes:   map[string]string{"build": queryRecordedBy(`x.version`), "used_by": queryUsedBy},
		}},
	{from: `hosted_files x LEFT JOIN access acc ON acc.repo = x.repo AND acc.name = x.name AND acc.version = ''`,
		where: `r.content = '` + SBOMContentHosted + `' AND x.version IS NULL`, version: `''::text`, path: `x.path`, publisher: `x.created_by`, properties: `x.properties`,
		querySource: querySource{
			fields:   withFields(queryFileFields(`NULL::text`, `x.created_by`), "type", `'hosted'::text`, "path", queryTextOf(`x.path`)),
			keyed:    map[string]string{"properties": queryTextOf(`x.properties->>%s`)},
			contains: map[string]string{"properties": `x.properties @> %s`},
			scopes:   map[string]string{"build": queryRecordedBy(`''`), "used_by": queryUsedBy},
		}},
	// A generic proxy's files have the version "-", for having none.
	{from: `artifacts x LEFT JOIN access acc ON acc.repo = x.repo AND acc.name = x.name AND acc.version = x.version`,
		where:   `r.content IN ('` + SBOMContentCached + `', '` + SBOMContentCachedOCI + `') AND x.ecosystem = r.ecosystem`,
		version: queryCachedVersion, path: `x.filename`, publisher: `''::text`, properties: `NULL::jsonb`,
		querySource: querySource{
			fields: withFields(queryFileFields(queryCachedVersion, `NULL::text`), "type", `'proxy'::text`, "path", queryTextOf(`x.filename`)),
			keyed:  map[string]string{"properties": `(NULL::text)`},
			scopes: map[string]string{"build": `EXISTS (SELECT 1 FROM builds b WHERE FALSE AND (%s))`, "used_by": queryUsedBy},
		}},
}

const queryCachedVersion = `CASE WHEN x.ecosystem = 'generic' AND x.version = '-' THEN '' ELSE x.version END`

// queryBuildSource is where a build query reads builds b. $1 are the
// repositories read whole.
var queryBuildSource = querySource{
	fields: map[string]string{
		"name": queryTextOf(`b.name`), "number": queryTextOf(`b.number`), "recorded": `b.created_at`, "started": `b.started_at`,
		"finished": `b.finished_at`, "duration": `floor(extract(epoch FROM (b.finished_at - b.started_at)))::bigint`,
		"revision": queryTextOf(`b.revision`), "branch": queryTextOf(`b.details->>'branch'`), "url": queryTextOf(`b.url`),
		"vcs_url": queryTextOf(`b.details->>'vcs_url'`), "agent": queryTextOf(`b.details->>'agent'`),
		"agent_version": queryTextOf(`b.details->>'agent_version'`),
	},
	keyed: map[string]string{"env": queryTextOf(`b.details->'environment'->>%s`)},
	scopes: map[string]string{
		"artifact":   `EXISTS (SELECT 1 FROM build_artifacts a WHERE a.build_id = b.id AND a.repo = ANY($1::text[]) AND (%s))`,
		"dependency": `EXISTS (SELECT 1 FROM build_dependencies d WHERE d.build_id = b.id AND (d.repo = '' OR d.repo = ANY($1::text[])) AND (%s))`,
	},
}

// queryRelated are the fields of the related records of each relation.
var queryRelated = map[string]map[string]string{
	queryScopeBuildRef: queryBuildRefFields,
	queryScopeArtifact: {"repository": queryTextOf(`a.repo`), "format": queryTextOf(`a.ecosystem`), "package": queryTextOf(`a.name`),
		"version": queryTextOf(`a.version`), "tag": queryTextOf(`a.tag`), "module": queryTextOf(`a.module`)},
	queryScopeDependency: {"repository": queryTextOf(`d.repo`), "package": queryTextOf(`d.name`), "version": queryTextOf(`d.version`),
		"sha256": `d.sha256`, "scope": queryTextOf(`d.scope`), "module": queryTextOf(`d.module`)},
}

// querySQLOps are the comparisons as SQL writes them.
var querySQLOps = map[QueryOp]string{QueryEq: "=", QueryNe: "<>", QueryLt: "<", QueryLe: "<=", QueryGt: ">", QueryGe: ">="}

// queryParam is v as the parameter a field of type t is compared with, and
// the cast of its placeholder.
func queryParam(t QueryType, v QueryValue) (any, string) {
	switch t {
	case QueryInt:
		return v.Int, "::bigint"
	case QueryTime:
		return toDB(v.Time), "::timestamptz"
	case QueryDigest:
		b, _ := hex.DecodeString(v.Text) // Validate parsed it.
		return b, "::bytea"
	}
	return v.Text, "::text"
}

// queryWhere returns the SQL of e, a valid condition on the records of
// scope that src reads, adding its parameters with arg. A condition without
// a value is NULL, which a WHERE reads as false and so does a negation: the
// answer is the one QueryExpr.Matches gives.
func queryWhere(e QueryExpr, scope string, src querySource, arg func(any) string) string {
	join := func(sep string) string {
		parts := make([]string, len(e.Args))
		for i, a := range e.Args {
			parts[i] = queryWhere(a, scope, src, arg)
		}
		return `(` + strings.Join(parts, sep) + `)`
	}
	switch e.Kind {
	case QueryAnd:
		return join(` AND `)
	case QueryOr:
		return join(` OR `)
	case QueryNot:
		return `NOT COALESCE(` + queryWhere(e.Args[0], scope, src, arg) + `, FALSE)`
	case QueryScope:
		inner, _ := QueryRelation(scope, e.Scope)
		return fmt.Sprintf(src.scopes[e.Scope], queryWhere(e.Args[0], inner, querySource{fields: queryRelated[inner]}, arg))
	}
	f, _ := QueryFieldOf(scope, e.Field)
	x := src.fields[e.Field]
	if f.Keyed {
		if contains := src.contains[e.Field]; contains != "" && e.Op == QueryEq {
			b, _ := json.Marshal(map[string]string{e.Key: e.Values[0].Text}) // A map of strings.
			return fmt.Sprintf(contains, arg(string(b))+`::jsonb`)
		}
		if x = src.keyed[e.Field]; strings.Contains(x, "%s") {
			x = fmt.Sprintf(x, arg(e.Key)+`::text`)
		}
	}
	if x == "" {
		return `FALSE` // No table of the model lacks a field; fail closed.
	}
	param := func(v QueryValue) string {
		p, cast := queryParam(f.Type, v)
		return arg(p) + cast
	}
	switch e.Op {
	case QueryExists:
		return `(` + x + ` IS NOT NULL)`
	case QueryIn:
		ps := make([]string, len(e.Values))
		for i, v := range e.Values {
			ps[i] = param(v)
		}
		return `(` + x + ` IN (` + strings.Join(ps, ", ") + `))`
	case QueryMatch:
		return `(` + x + ` LIKE ` + arg(queryLike(e.Values[0].Text)) + `::text ESCAPE '\')`
	case QueryNotMatch:
		return `(` + x + ` NOT LIKE ` + arg(queryLike(e.Values[0].Text)) + `::text ESCAPE '\')`
	}
	return `(` + x + ` ` + querySQLOps[e.Op] + ` ` + param(e.Values[0]) + `)`
}

// queryArtifactSorts are the columns of found an artifact query orders by.
var queryArtifactSorts = map[string]string{
	"repository": `repo`, "package": `name`, "version": `version`, "path": `path`, "size": `size`, "published": `created_at`,
	"downloads": `downloads`, "last_download": `COALESCE(last_downloaded, 'epoch'::timestamptz)`,
}

// queryBuildSorts are the expressions a build query orders by.
var queryBuildSorts = map[string]string{
	"name": `b.name`, "recorded": `b.created_at`, "started": `COALESCE(b.started_at, 'epoch'::timestamptz)`,
}

// queryRepoColumns are the repositories of q as the arrays a statement
// takes, and the names of those read whole.
func queryRepoColumns(q Query) (names, ecosystems, contents, whole []string) {
	whole = []string{}
	seen := map[string]bool{}
	for _, r := range q.Repos {
		if r.Name == "" || seen[r.Name] || !storable(r.Name) || !storable(r.Ecosystem) {
			continue
		}
		seen[r.Name] = true
		names, ecosystems, contents = append(names, r.Name), append(ecosystems, r.Ecosystem), append(contents, r.Content)
		if r.Whole {
			whole = append(whole, r.Name)
		}
	}
	return names, ecosystems, contents, whole
}

// queryArtifactsSQL returns the statement of q and its arguments. Each
// branch ties its rows to the repositories asked for, takes only the first
// of the page for itself, and the first of those are the page.
func queryArtifactsSQL(q Query) (string, []any) {
	names, ecosystems, contents, whole := queryRepoColumns(q)
	args := []any{names, ecosystems, contents, whole}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	sort := q.DefaultSort()
	f, _ := QueryFieldOf(QueryArtifacts, sort)
	cols := []string{queryArtifactSorts[sort], `repo`, `name`, `version`, `path`}
	op, dir := ">", ""
	if q.Desc {
		op, dir = "<", " DESC"
	}
	page := ""
	if c := q.After; c != nil {
		v, cast := queryParam(f.Type, sortValue(c.Value))
		page = "\n\t\tWHERE (" + strings.Join(cols, ", ") + ") " + op + " (" + arg(v) + cast + ", " + arg(c.Repo) + "::text, " + arg(c.Name) + "::text, " +
			arg(c.Version) + "::text, " + arg(c.Path) + "::text)"
	}
	limit := arg(int64(q.PageLimit()))
	page += "\n\t\tORDER BY " + strings.Join(cols, dir+", ") + dir + "\n\t\tLIMIT " + limit
	const columns = `repo, ecosystem, content, name, version, path, digest, size, created_at, created_by, downloads, last_downloaded, properties`
	branches := make([]string, len(queryArtifactSources))
	for i, src := range queryArtifactSources {
		where := src.where
		if q.Where != nil {
			where += "\n\t\t\tAND " + queryWhere(*q.Where, QueryArtifacts, src.querySource, arg)
		}
		branches[i] = `(SELECT ` + columns + ` FROM (
			SELECT x.repo COLLATE "C" AS repo, r.ecosystem, r.content, x.name COLLATE "C" AS name, (` + src.version + `) COLLATE "C" AS version,
				(` + src.path + `) COLLATE "C" AS path, x.digest, x.size, x.created_at, ` + src.publisher + ` AS created_by,
				COALESCE(acc.downloads, 0) AS downloads, acc.last_downloaded, ` + src.properties + ` AS properties
			FROM r CROSS JOIN ` + src.from + `
			WHERE x.repo = r.repo AND ` + where + `) s` + page + `)`
	}
	return `WITH r AS (
		SELECT * FROM unnest($1::text[], $2::text[], $3::text[]) AS r(repo, ecosystem, content)
	), whole AS (
		SELECT $4::text[] AS repos
	), found AS (
		` + strings.Join(branches, "\n\t\tUNION ALL\n\t\t") + `
	)
	SELECT ` + columns + ` FROM found` + "\n\tORDER BY " + strings.Join(cols, dir+", ") + dir + "\n\tLIMIT " + limit, args
}

// queryTx runs fn in a read-only transaction that Postgres gives up after
// s.searchTimeout, and names that ErrQueryTimeout.
func queryTx[T any](ctx context.Context, s *Postgres, fn func(tx pgx.Tx) (T, error)) (out T, err error) {
	run := func(ctx context.Context) (out T, err error) {
		tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			return out, err
		}
		defer func() { err = errors.Join(err, rollback(tx)) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(s.searchTimeout.Milliseconds(), 10)); err != nil {
			return out, err
		}
		return fn(tx)
	}
	out, err = run(ctx)
	if retryableRead(ctx, err) {
		s.pool.retried()
		out, err = run(retryContext(ctx))
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" && ctx.Err() == nil {
		return out, fmt.Errorf("meta: query: %w", ErrQueryTimeout)
	}
	if err != nil {
		return out, fmt.Errorf("meta: query: %w", err)
	}
	return out, nil
}

// QueryArtifacts implements Queries.
func (s *Postgres) QueryArtifacts(ctx context.Context, q Query) ([]QueryArtifact, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if q.Entity != QueryArtifacts {
		return nil, invalid("query: not a query for artifacts")
	}
	sql, args := queryArtifactsSQL(q)
	return queryTx(ctx, s, func(tx pgx.Tx) ([]QueryArtifact, error) {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		out, err := collect(rows, func(row pgx.Row) (QueryArtifact, error) {
			var a QueryArtifact
			var digest, properties []byte
			var created time.Time
			var last pgtype.Timestamptz
			if err := row.Scan(&a.Repo, &a.Ecosystem, &a.Content, &a.Name, &a.Version, &a.Path, &digest, &a.Size, &created, &a.CreatedBy,
				&a.Downloads, &last, &properties); err != nil {
				return a, err
			}
			var err error
			if a.Digest, err = digestFromDB(digest); err != nil {
				return a, err
			}
			a.CreatedAt, a.LastDownload = fromDB(created), timeOrZero(last)
			a.Properties, err = propertiesFromDB(properties)
			return a, err
		})
		if err != nil || !q.WithBuilds || len(out) == 0 {
			return out, err
		}
		return out, queryBuildRefs(ctx, tx, out)
	})
}

// queryBuildRefs sets the Builds of the hosted files among as.
func queryBuildRefs(ctx context.Context, tx pgx.Tx, as []QueryArtifact) error {
	var at []int32
	var repos, names, versions, paths, digests []string
	for i, a := range as {
		if a.Content == SBOMContentHosted {
			at = append(at, int32(i)) //nolint:gosec // A page of at most MaxQueryLimit.
			repos, names, versions, paths, digests = append(repos, a.Repo), append(names, a.Name), append(versions, a.Version), append(paths, a.Path), append(digests, a.Digest.Hex())
		}
	}
	if len(at) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT u.at, l.name, l.number
		FROM unnest($1::int[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS u(at, repo, name, version, path, sha256)
		CROSS JOIN LATERAL (SELECT b.id, b.name, b.number FROM build_artifacts ba JOIN builds b ON b.id = ba.build_id
			WHERE ba.repo = u.repo AND ba.name = u.name AND ba.version = u.version
				AND ba.files @> jsonb_build_array(jsonb_build_object('path', u.path, 'sha256', u.sha256))
			ORDER BY b.id DESC LIMIT `+strconv.Itoa(MaxQueryBuildRefs)+`) l
		ORDER BY u.at, l.id DESC`, at, repos, names, versions, paths, digests)
	if err != nil {
		return err
	}
	_, err = collect(rows, func(row pgx.Row) (struct{}, error) {
		var i int32
		var ref QueryBuildRef
		if err := row.Scan(&i, &ref.Name, &ref.Number); err != nil {
			return struct{}{}, err
		}
		as[i].Builds = append(as[i].Builds, ref)
		return struct{}{}, nil
	})
	return err
}

// queryBuildsSQL returns the statement of q and its arguments.
func queryBuildsSQL(q Query) (string, []any) {
	_, _, _, whole := queryRepoColumns(q)
	args := []any{whole}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	sort := q.DefaultSort()
	f, _ := QueryFieldOf(QueryBuilds, sort)
	cols := []string{queryBuildSorts[sort], `b.id`}
	op, dir := ">", ""
	if q.Desc {
		op, dir = "<", " DESC"
	}
	sql := `SELECT ` + buildColumns + `, b.finished_at, b.details FROM builds b
		WHERE EXISTS (SELECT 1 FROM build_artifacts va WHERE va.build_id = b.id AND va.repo = ANY($1::text[]))`
	if q.Where != nil {
		sql += "\n\t\t\tAND " + queryWhere(*q.Where, QueryBuilds, queryBuildSource, arg)
	}
	if c := q.After; c != nil {
		v, cast := queryParam(f.Type, sortValue(c.Value))
		sql += "\n\t\t\tAND (" + strings.Join(cols, ", ") + ") " + op + " (" + arg(v) + cast + ", " + arg(c.ID) + "::bigint)"
	}
	return sql + "\n\t\tORDER BY " + strings.Join(cols, dir+", ") + dir + "\n\t\tLIMIT " + arg(int64(q.PageLimit())), args
}

// QueryBuilds implements Queries.
func (s *Postgres) QueryBuilds(ctx context.Context, q Query) ([]Build, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if q.Entity != QueryBuilds {
		return nil, invalid("query: not a query for builds")
	}
	sql, args := queryBuildsSQL(q)
	return queryTx(ctx, s, func(tx pgx.Tx) ([]Build, error) {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		out, err := collect(rows, func(row pgx.Row) (Build, error) {
			var finished pgtype.Timestamptz
			var details []byte
			b, err := scanBuild(row, &finished, &details)
			if err != nil {
				return b, err
			}
			b.FinishedAt = timeOrZero(finished)
			return b, buildDetailsFromDB(details, &b.BuildDetails)
		})
		if err != nil || len(out) == 0 {
			return out, err
		}
		byID := make(map[int64]int, len(out))
		ids := make([]int64, len(out))
		for i, b := range out {
			ids[i], byID[b.ID] = b.ID, i
		}
		return out, listArtifacts(ctx, tx, "build_artifacts", "build_id", ids, func(id int64, a BuildArtifact) {
			b := &out[byID[id]]
			b.Artifacts = append(b.Artifacts, a)
		})
	})
}
