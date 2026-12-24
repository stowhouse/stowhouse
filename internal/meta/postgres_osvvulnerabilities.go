package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var vulnerabilityTables = osvTables{what: "vulnerabilities", records: "osv_vulnerabilities",
	columns: []string{"ecosystem", "name", "id", "aliases", "severity", "summary", "modified", "versions", "ranges", "cvss_score", "cvss_version"},
	feeds:   "osv_vulnerability_feeds", lock: lockSpaceOSVVuln}

// ReplaceVulnerabilities implements Vulnerabilities, as ReplaceMalicious
// does its own records.
func (s *Postgres) ReplaceVulnerabilities(ctx context.Context, ecosystem string, records []VulnerabilityRecord, state FeedState) error {
	if state.Ecosystem != ecosystem {
		return invalid("feed state is for %q, not %q", state.Ecosystem, ecosystem)
	}
	type key struct{ name, id string }
	index := make(map[key]int, len(records))
	rows := make([][]any, 0, len(records))
	for _, r := range records {
		if err := r.validate(ecosystem); err != nil {
			return err
		}
		versions, ranges, err := encodeAffected(r.affected())
		if err != nil {
			return err
		}
		aliases := r.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		row := []any{r.Ecosystem, r.Name, r.ID, aliases, int16(SeverityRank(r.Severity)), r.Summary, nullTime(r.Modified), versions, ranges, r.CVSS.score(), r.CVSS.version()} //nolint:gosec // validate checked that the rank is 0 to 5.
		k := key{r.Name, r.ID}
		if i, dup := index[k]; dup {
			rows[i] = row
			continue
		}
		index[k] = len(rows)
		rows = append(rows, row)
	}
	return s.replaceOSV(ctx, vulnerabilityTables, ecosystem, rows, state)
}

// MaliciousNames implements Malicious.
func (s *Postgres) MaliciousNames(ctx context.Context, ecosystem string) ([]string, error) {
	return s.osvNames(ctx, "osv_malicious", ecosystem)
}

// VulnerableNames implements Vulnerabilities.
func (s *Postgres) VulnerableNames(ctx context.Context, ecosystem string) ([]string, error) {
	return s.osvNames(ctx, "osv_vulnerabilities", ecosystem)
}

// osvNames returns the names table has records of in ecosystem.
func (s *Postgres) osvNames(ctx context.Context, table, ecosystem string) ([]string, error) {
	if !storable(ecosystem) {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT name FROM `+table+` WHERE ecosystem = $1`, ecosystem)
	if err != nil {
		return nil, fmt.Errorf("meta: %s names of %s: %w", table, ecosystem, err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("meta: %s names of %s: %w", table, ecosystem, err)
	}
	return out, nil
}

// VulnerabilitiesFor implements Vulnerabilities.
func (s *Postgres) VulnerabilitiesFor(ctx context.Context, ecosystem, name string) ([]VulnerabilityRecord, error) {
	if !storable(ecosystem) || !storable(name) {
		return []VulnerabilityRecord{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, aliases, severity, summary, modified, versions, ranges, cvss_score, cvss_version,
			(SELECT min(k.since) FROM known_advisories k
				WHERE k.source = '`+knownByOSV+`' AND k.id = ANY(ARRAY(SELECT lower(i) FROM unnest(aliases || osv_vulnerabilities.id::text) AS i)))
		FROM osv_vulnerabilities
		WHERE ecosystem = $1 AND name = $2 ORDER BY id`, ecosystem, name)
	if err != nil {
		return nil, fmt.Errorf("meta: vulnerabilities %s %s: %w", ecosystem, name, err)
	}
	out, err := collect(rows, func(row pgx.Row) (VulnerabilityRecord, error) {
		r := VulnerabilityRecord{Ecosystem: ecosystem, Name: name}
		var sev int16
		var modified pgtype.Timestamptz
		var versions, ranges []byte
		var score pgtype.Float8
		var scoreVersion string
		var known pgtype.Timestamptz
		if err := row.Scan(&r.ID, &r.Aliases, &sev, &r.Summary, &modified, &versions, &ranges, &score, &scoreVersion, &known); err != nil {
			return r, err
		}
		if sev < 0 || int(sev) >= len(Severities) {
			return r, fmt.Errorf("%s has severity rank %d", r.ID, sev)
		}
		r.Severity, r.Aliases, r.Modified = Severities[sev], nilIfEmpty(r.Aliases), fromNullDB(modified)
		r.CVSS, r.KnownSince = cvssFromDB(score, scoreVersion), fromNullDB(known)
		if err := json.Unmarshal(versions, &r.Versions); err != nil {
			return r, fmt.Errorf("%s versions: %w", r.ID, err)
		}
		if err := json.Unmarshal(ranges, &r.Ranges); err != nil {
			return r, fmt.Errorf("%s ranges: %w", r.ID, err)
		}
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: vulnerabilities %s %s: %w", ecosystem, name, err)
	}
	return out, nil
}

// GetVulnerabilityFeed implements Vulnerabilities.
func (s *Postgres) GetVulnerabilityFeed(ctx context.Context, ecosystem string) (FeedState, error) {
	return s.getFeedState(ctx, vulnerabilityTables, ecosystem)
}

// PutVulnerabilityFeed implements Vulnerabilities.
func (s *Postgres) PutVulnerabilityFeed(ctx context.Context, state FeedState) error {
	if err := state.validate(); err != nil {
		return err
	}
	return putFeedState(ctx, s.pool, vulnerabilityTables, state, false)
}

// ListAdvisedCachedVersions implements Vulnerabilities.
func (s *Postgres) ListAdvisedCachedVersions(ctx context.Context, f AdvisedVersionFilter) ([]CachedVersion, error) {
	var names, ecosystems []string
	for _, r := range f.Repos {
		if storable(r.Name) && storable(r.OSVEcosystem) {
			names, ecosystems = append(names, r.Name), append(ecosystems, r.OSVEcosystem)
		}
	}
	rank := SeverityRank(f.Severity)
	if len(names) == 0 || f.Severity != "" && rank < 0 || !storable(f.Package) || !storable(f.Version) || !storable(f.Advisory) {
		return []CachedVersion{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultCachedVersionLimit
	}
	args := []any{names, ecosystems}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	var pkg, record string
	if f.Package != "" {
		pkg = ` AND a.name = ` + arg(f.Package)
	}
	var after string
	if f.Version != "" {
		v := arg(f.Version)
		pkg += ` AND a.version = ` + v
		after = ` AND a.version = ` + v
	}
	if f.Severity != "" {
		record += ` AND EXISTS (SELECT 1 FROM osv_vulnerabilities v WHERE v.ecosystem = n.osv AND v.name = n.osv_name AND v.severity = ` + arg(rank) + `)`
	}
	if f.Advisory != "" {
		id := `lower(` + arg(f.Advisory) + `::text)`
		record += ` AND EXISTS (SELECT 1 FROM osv_vulnerabilities v WHERE v.ecosystem = n.osv AND v.name = n.osv_name
			AND (lower(v.id) = ` + id + ` OR EXISTS (SELECT 1 FROM unnest(v.aliases) AS x WHERE lower(x) = ` + id + `)))`
	}
	if a := f.After; a != nil {
		c := a.Coordinates
		repo, name := arg(a.Repo), arg(c.Name)
		// In the collation of the ORDER BY: the database's own may order
		// names otherwise, and the next page would leave some out.
		pkg += ` AND (a.repo COLLATE "C", a.name COLLATE "C") >= (` + repo + `, ` + name + `)`
		after += ` AND (a.repo COLLATE "C", a.name COLLATE "C", a.version COLLATE "C", a.ecosystem COLLATE "C") > (` + repo + `, ` + name + `, ` + arg(c.Version) + `, ` + arg(c.Ecosystem) + `)`
	}
	// The package names come first: a repository holds far fewer of them
	// than files, and most have no record.
	rows, err := s.pool.Query(ctx, `WITH r AS (
		SELECT * FROM unnest($1::text[], $2::text[]) AS r(repo, osv)
	), n AS (
		SELECT DISTINCT a.repo, a.ecosystem, a.name, r.osv,
				CASE r.osv WHEN 'crates.io' THEN replace(lower(a.name), '_', '-') ELSE a.name END AS osv_name
			FROM r JOIN artifacts a ON a.repo = r.repo`+pkg+`
	), advised AS (
		SELECT n.repo, n.ecosystem, n.name FROM n
			WHERE EXISTS (SELECT 1 FROM osv_vulnerabilities v WHERE v.ecosystem = n.osv AND v.name = n.osv_name)`+record+`
	)
	SELECT a.repo, a.ecosystem, a.name, a.version, min(a.created_at)
		FROM advised JOIN artifacts a USING (repo, ecosystem, name)
		WHERE a.version <> ''`+after+`
		GROUP BY a.repo, a.ecosystem, a.name, a.version
		ORDER BY a.repo COLLATE "C", a.name COLLATE "C", a.version COLLATE "C", a.ecosystem COLLATE "C"
		LIMIT `+arg(limit)+` OFFSET `+arg(min(max(f.Offset, 0), MaxCachedVersionOffset)), args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list advised cached versions: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (CachedVersion, error) {
		var v CachedVersion
		var at time.Time
		c := &v.Coordinates
		if err := row.Scan(&v.Repo, &c.Ecosystem, &c.Name, &c.Version, &at); err != nil {
			return v, err
		}
		v.CachedAt = fromDB(at)
		return v, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list advised cached versions: %w", err)
	}
	return out, nil
}
