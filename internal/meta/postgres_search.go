package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Package search (ADR 0026) is Postgres full-text search over the
// package_search table (migration 0012). The words of names, keywords and
// descriptions are computed in Go (SearchTerms) and indexed with the
// "simple" configuration, so that the in-memory store can match exactly
// the same words; the description is also indexed stemmed as English, so
// "parsers" finds "parser". A query is the words of ParseSearchText, ANDed,
// tried under both configurations. Where the operator installed pg_trgm,
// names are also matched and ranked by trigram similarity (searchSQL).

// PutSearchEntry implements Search.
func (s *Postgres) PutSearchEntry(ctx context.Context, e SearchEntry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	keywords := e.Keywords
	if keywords == nil {
		keywords = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO package_search AS p
		(repo, name, ecosystem, version, description, keywords, updated_at, tsv, words)
		VALUES ($1, $2, $3, $4, $5::text, $6, $7,
			setweight(to_tsvector('simple', $8::text), 'A') ||
			setweight(to_tsvector('simple', $9::text), 'B') ||
			setweight(to_tsvector('english', $5::text), 'C') ||
			setweight(to_tsvector('simple', $10::text), 'D'),
			to_tsvector('simple', $8::text || ' ' || $9::text || ' ' || $10::text))
		ON CONFLICT (repo, name) DO UPDATE SET
			ecosystem = EXCLUDED.ecosystem,
			version = CASE WHEN EXCLUDED.version = '' THEN p.version ELSE EXCLUDED.version END,
			description = EXCLUDED.description,
			keywords = EXCLUDED.keywords,
			updated_at = EXCLUDED.updated_at,
			tsv = EXCLUDED.tsv,
			words = EXCLUDED.words`,
		e.Repo, e.Name, e.Ecosystem, e.Version, e.Description, keywords, toDB(e.UpdatedAt),
		SearchTerms(e.Name), SearchTerms(strings.Join(e.Keywords, " ")), SearchTerms(e.Description))
	if err != nil {
		return fmt.Errorf("meta: put search entry %s %q: %w", e.Repo, e.Name, err)
	}
	return nil
}

// DeleteSearchEntry implements Search.
func (s *Postgres) DeleteSearchEntry(ctx context.Context, repo, name string) error {
	if !storable(repo) || !storable(name) {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM package_search WHERE repo = $1 AND name = $2`, repo, name); err != nil {
		return fmt.Errorf("meta: delete search entry %s %q: %w", repo, name, err)
	}
	return nil
}

// tsQuery returns the to_tsquery text of the words, each a quoted lexeme,
// joined by op ("&" or "|"). The words come from SearchTerms, so they hold
// only letters and digits; a quote is escaped all the same.
func tsQuery(words []string, op string) string {
	terms := make([]string, len(words))
	for i, w := range words {
		terms[i] = "'" + strings.ReplaceAll(w, "'", "''") + "'"
	}
	return strings.Join(terms, " "+op+" ")
}

// DeleteSearchEntries implements Search.
func (s *Postgres) DeleteSearchEntries(ctx context.Context, repo string) error {
	if !storable(repo) {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM package_search WHERE repo = $1`, repo); err != nil {
		return fmt.Errorf("meta: delete search entries of %s: %w", repo, err)
	}
	return nil
}

// SearchPackages implements Search.
func (s *Postgres) SearchPackages(ctx context.Context, q SearchQuery) ([]SearchEntry, error) {
	out := []SearchEntry{}
	text := strings.TrimSpace(q.Text)
	if len(q.Repos) == 0 && len(q.Groups) == 0 || !storable(text) || !storable(q.Ecosystem) {
		return out, nil
	}
	for _, r := range q.Repos {
		if !storable(r) {
			return out, nil
		}
	}
	for _, g := range q.Groups {
		if !storable(g.Name) || slices.ContainsFunc(g.Members, func(m string) bool { return !storable(m) }) {
			return out, nil
		}
	}
	if err := ValidateSearchText(text); err != nil {
		return nil, err
	}
	if err := checkSort(q.Sort, SearchSorts); err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultSearchLimit
	}
	offset := max(q.Offset, 0)
	folded := SearchFold(text)
	include, exclude := ParseSearchText(text)
	substring := ""
	if len(folded) >= MinSubstringBytes {
		substring = likePattern(folded)
	}
	args := []any{q.Repos, q.Ecosystem, folded, tsQuery(include, "&"), tsQuery(exclude, "|"), substring, likePattern(folded),
		int64(limit), int64(offset)}
	grouped := len(q.Groups) > 0
	if grouped {
		labels, repos, order := searchLabels(q)
		args[0] = repos
		args = append(args, labels, order)
	}
	sort := searchSort(q, grouped)
	trgm, err := s.trgmSchema(ctx)
	if err != nil {
		return nil, fmt.Errorf("meta: search packages: %w", err)
	}
	if trgm == "" || substring == "" {
		rows, err := s.pool.Query(ctx, searchSQL("", grouped, sort), args...)
		if err != nil {
			return nil, fmt.Errorf("meta: search packages: %w", err)
		}
		return scanSearchEntries(rows, grouped)
	}
	out, err = s.searchTrigram(ctx, trgm, grouped, sort, args)
	if retryableRead(ctx, err) {
		// The transaction bypasses the pool's retry of a read whose
		// connection failed (pgPool, ADR 0028), which the search without
		// pg_trgm gets from pool.Query. It only reads and has handed out
		// no row, so it is sent again whole, once, on a pinged connection.
		s.pool.retried()
		out, err = s.searchTrigram(retryContext(ctx), trgm, grouped, sort, args)
	}
	if isUndefined(err) {
		// The extension was dropped since trgmSchema last looked: search
		// as without it, and look again on the next query.
		s.trgmMu.Lock()
		s.trgmChecked = time.Time{}
		s.trgmMu.Unlock()
		rows, err := s.pool.Query(ctx, searchSQL("", grouped, sort), args...)
		if err != nil {
			return nil, fmt.Errorf("meta: search packages: %w", err)
		}
		return scanSearchEntries(rows, grouped)
	}
	return out, err
}

// isUndefined reports whether err is Postgres not knowing a function,
// operator or schema a query names.
func isUndefined(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "42883" || pgErr.Code == "3F000")
}

// searchTrigram runs the search with pg_trgm, which lives in schema trgm
// (quoted). The trigram operators read their thresholds from settings an
// operator may have changed for the database; a transaction sets them for
// this query only, so every replica matches alike.
func (s *Postgres) searchTrigram(ctx context.Context, trgm string, grouped bool, sort string, args []any) (out []SearchEntry, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("meta: search packages: %w", err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('pg_trgm.similarity_threshold', $1, true),
			set_config('pg_trgm.word_similarity_threshold', $2, true)`,
		strconv.FormatFloat(SearchSimilarityThreshold, 'f', -1, 64),
		strconv.FormatFloat(SearchWordSimilarityThreshold, 'f', -1, 64)); err != nil {
		return nil, fmt.Errorf("meta: search packages: %w", err)
	}
	rows, err := tx.Query(ctx, searchSQL(trgm, grouped, sort), args...)
	if err != nil {
		return nil, fmt.Errorf("meta: search packages: %w", err)
	}
	return scanSearchEntries(rows, grouped)
}

// Thresholds of the trigram match (ADR 0026), where pg_trgm is installed:
// a name matches a query of at least MinSubstringBytes when the two are
// this similar.
const (
	// SearchSimilarityThreshold is the least similarity() of the whole
	// name and the query, pg_trgm's own default: it finds "reqeusts" as
	// "requests".
	SearchSimilarityThreshold = 0.3
	// SearchWordSimilarityThreshold is the least word_similarity() of the
	// query within the name, which finds a misspelt part of a longer
	// name: "widgit" in "@acme/widget-core".
	SearchWordSimilarityThreshold = 0.5
)

// searchSQL returns the search query. trgm is the quoted schema of the
// pg_trgm extension, or "" without it. With it, a name similar to the text
// ($3, when $6 says it is long enough) matches too unless an excluded word
// does, and matches that rank alike otherwise order by how well the
// text is found within the name (word_similarity), then by how similar
// the whole name is (similarity).
//
// Included words match under both configurations (the English one stems
// them); excluded words match the plain words only, exactly as the
// in-memory store matches them. A query with words matches when its
// included words all match (or it has none) and no excluded word does.
//
// grouped is for a query with Groups: $1 then holds a repository per pair
// of a label (the name a result shows, $10) and a repository, with its
// order in the label ($11), and a package found twice under one label is
// one row before the page is cut.
//
// sort is the ORDER BY of a query with a Sort (searchSort), or "" for the
// best match first. Every match is found before a page is cut, whatever the
// order, so no order costs more than the best match first.
func searchSQL(trgm string, grouped bool, sort string) string {
	fuzzy, score := "", ""
	if trgm != "" {
		// The operators, not the functions, decide the match, so that the
		// trigram index on lower(name) can serve it.
		fuzzy = `
				OR ($6::text <> '' AND ($5::text = '' OR NOT words @@ q.exc)
					AND (lower(name) OPERATOR(` + trgm + `.%) $3::text
						OR $3::text OPERATOR(` + trgm + `.<%) lower(name)))`
		score = `
			CASE WHEN $6::text = '' THEN 0 ELSE ` + trgm + `.word_similarity($3::text, lower(name)) END DESC,
			CASE WHEN $6::text = '' THEN 0 ELSE ` + trgm + `.similarity(lower(name), $3::text) END DESC,`
	}
	with := `WITH q AS (
			SELECT CASE WHEN $4::text = '' THEN NULL
					ELSE to_tsquery('simple', $4::text) || to_tsquery('english', $4::text) END AS inc,
				CASE WHEN $5::text = '' THEN NULL ELSE to_tsquery('simple', $5::text) END AS exc)`
	match := `($2::text = '' OR ecosystem = $2::text)
			AND ($3::text = ''
				OR (($4::text <> '' OR $5::text <> '')
					AND ($4::text = '' OR tsv @@ q.inc)
					AND ($5::text = '' OR NOT words @@ q.exc))
				OR ($6::text <> '' AND lower(name) LIKE '%' || $6::text || '%')` + fuzzy + `)`
	order := `lower(name) = $3::text DESC, lower(name) LIKE $7::text || '%' DESC,
			COALESCE(ts_rank_cd(tsv, q.inc), 0) DESC,` + score
	repo := "repo"
	if grouped {
		repo = `label COLLATE "C"`
	}
	order += ` name, ` + repo
	if sort != "" {
		// $7 is read by the best match first alone; naming it keeps the
		// arguments the same.
		order = sort + `, $7::text`
	}
	if !grouped {
		return with + `
		SELECT repo, name, ecosystem, version, description, keywords, updated_at
		FROM package_search, q
		WHERE repo = ANY($1::text[])
			AND ` + match + `
		ORDER BY ` + order + `
		LIMIT $8 OFFSET $9`
	}
	return with + `,
		hits AS (
			SELECT DISTINCT ON (l.label, name) l.label, p.*
			FROM unnest($1::text[], $10::text[], $11::bigint[]) AS l (repo, label, ord)
			JOIN package_search p ON p.repo = l.repo, q
			WHERE ` + match + `
			ORDER BY l.label, name, l.ord)
		SELECT label, name, ecosystem, version, description, keywords, updated_at, CASE WHEN label = repo THEN '' ELSE repo END
		FROM hits, q
		ORDER BY ` + order + `
		LIMIT $8 OFFSET $9`
}

// searchSort is the ORDER BY of q's Sort for searchSQL, or "" without one.
func searchSort(q SearchQuery, grouped bool) string {
	if q.Sort == "" {
		return ""
	}
	repo := "repo"
	if grouped {
		repo = `label COLLATE "C"`
	}
	return sortSQL(q.Sort, q.Desc, map[ListSort]string{SortName: "name", SortRepository: repo, SortUpdated: "updated_at"}, "name, "+repo)
}

// searchLabels returns q's repositories and the members of its groups as
// three parallel lists: the name each is shown under, the repository
// searched and its order under that name.
func searchLabels(q SearchQuery) (labels, repos []string, order []int64) {
	add := func(label, repo string, i int) {
		labels, repos, order = append(labels, label), append(repos, repo), append(order, int64(i))
	}
	for _, r := range q.Repos {
		add(r, r, 0)
	}
	for _, g := range q.Groups {
		for i, m := range g.Members {
			add(g.Name, m, i)
		}
	}
	return labels, repos, order
}

// trgmCheckInterval is how long trgmSchema trusts its last answer: an
// operator may install or drop the extension while replicas run.
const trgmCheckInterval = time.Minute

// trgmSchema returns the quoted name of the schema holding the pg_trgm
// extension, or "" when search must do without it: the extension is not
// installed, is older than 1.3 (no word_similarity), or lives in a schema
// this role may not use. stowhouse never installs it (ADR 0026).
func (s *Postgres) trgmSchema(ctx context.Context) (string, error) {
	s.trgmMu.Lock()
	defer s.trgmMu.Unlock()
	if !s.trgmChecked.IsZero() && time.Since(s.trgmChecked) < trgmCheckInterval {
		return s.trgm, nil
	}
	var schema string
	err := s.pool.QueryRow(ctx, `SELECT COALESCE((SELECT quote_ident(n.nspname)
		FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
		WHERE e.extname = 'pg_trgm' AND has_schema_privilege(n.oid, 'USAGE')
			AND EXISTS (SELECT 1 FROM pg_depend d JOIN pg_proc p ON p.oid = d.objid
				WHERE d.refclassid = 'pg_extension'::regclass AND d.refobjid = e.oid
					AND d.classid = 'pg_proc'::regclass AND d.deptype = 'e'
					AND p.proname = 'word_similarity')), '')`).Scan(&schema)
	if err != nil {
		return "", err
	}
	s.trgm, s.trgmChecked = schema, time.Now()
	return schema, nil
}

// scanSearchEntries reads and closes the rows of a search.
func scanSearchEntries(rows pgx.Rows, grouped bool) ([]SearchEntry, error) {
	out := []SearchEntry{}
	defer rows.Close()
	for rows.Next() {
		var e SearchEntry
		var updated time.Time
		into := []any{&e.Repo, &e.Name, &e.Ecosystem, &e.Version, &e.Description, &e.Keywords, &updated}
		if grouped {
			into = append(into, &e.Member)
		}
		if err := rows.Scan(into...); err != nil {
			return nil, fmt.Errorf("meta: search packages: %w", err)
		}
		if len(e.Keywords) == 0 {
			e.Keywords = nil
		}
		e.UpdatedAt = fromDB(updated)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: search packages: %w", err)
	}
	return out, nil
}
