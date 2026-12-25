package meta

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// findingHolders is, for the SBOM s of the row beside it, each repository
// of r that holds the bytes s describes, with RepositorySBOM.Path: what
// sbomHeldCTE computes for every SBOM, asked of one. The listing reads
// findings in index order and asks this of each, so a page costs the
// findings it returns, not the SBOMs stored.
const findingHolders = `LATERAL (
		SELECT r.repo, min(h.path) AS path
			FROM r JOIN hosted_files h ON h.repo = r.repo AND h.name = s.name AND h.version = s.version AND h.digest = s.artifact_digest
			WHERE r.content = 'hosted' AND r.ecosystem = s.ecosystem GROUP BY r.repo
		UNION ALL
		SELECT r.repo, min(a.filename COLLATE "C")
			FROM r JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = s.ecosystem AND a.name = s.name AND a.version = s.version
				AND a.digest = s.artifact_digest
			WHERE r.content = 'cached' AND r.ecosystem = s.ecosystem GROUP BY r.repo
		UNION ALL
		SELECT r.repo, ''
			FROM r JOIN oci_manifests m ON m.repo = r.repo AND m.name = s.name AND m.digest = s.artifact_digest
			WHERE r.content = 'oci' AND r.ecosystem = s.ecosystem AND s.version = 'sha256:' || encode(s.artifact_digest, 'hex')
		UNION ALL
		SELECT r.repo, ''
			FROM r JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = s.ecosystem AND a.name = s.name AND a.version = s.version
				AND a.filename = '` + OCICachedManifestFilename + `' AND a.digest = s.artifact_digest
			WHERE r.content = 'oci-cached' AND r.ecosystem = s.ecosystem AND s.version = 'sha256:' || encode(s.artifact_digest, 'hex')
	) held`

// secretColumns are what a secret finding (ADR 0140) has beyond the columns
// of scan_findings, read from the result's own JSON by the finding's
// position. Only the results of secret detection are opened for it: they
// are small, where a vulnerability scan's findings can be megabytes that
// would be decompressed for every row of a page.
//
//nolint:gosec // G101: column names.
const secretColumns = `COALESCE(e.f->>'kind', ''), COALESCE(e.f->>'layer', ''), COALESCE((e.f->>'line')::int, 0), COALESCE(e.f->>'excerpt', '')`

// secretElement is the LATERAL that secretColumns reads from.
const secretElement = `LATERAL (SELECT CASE WHEN sr.driver = '` + ScanDriverSecrets + `' THEN sr.findings -> (f.ordinal - 1) END AS f) e`

// qualifiedSBOMColumns is sbomColumns of the table aliased s. The
// encoding column is an expression, so it is qualified by its own text
// rather than by prefixing a name.
var qualifiedSBOMColumns = func() string {
	plain := strings.TrimSuffix(strings.TrimSpace(sbomColumns), sbomEncodingColumn)
	cols := strings.Split(strings.TrimRight(strings.TrimSpace(plain), ","), ",")
	for i, c := range cols {
		cols[i] = "s." + strings.TrimSpace(c)
	}
	return strings.Join(cols, ", ") + ", " + strings.ReplaceAll(sbomEncodingColumn, "encoding", "s.encoding")
}()

// ListRepositoryFindings implements ScanFindings. Without a package or
// advisory filter it walks scan_findings_severity, which is the order
// asked for, and stops at the page's end; with one it starts from the
// SBOMs of that package (sboms_coordinates) or the findings naming that
// advisory (scan_findings_ids) and sorts those.
func (s *Postgres) ListRepositoryFindings(ctx context.Context, f RepositoryFindingFilter) ([]RepositoryFinding, error) {
	_, names, ecosystems, contents := sbomRepoColumns(f.Repos)
	scanners := storableOnly(f.Scanners)
	rank := SeverityRank(f.Severity)
	if len(names) == 0 || len(scanners) == 0 || f.Severity != "" && rank < 0 || !storable(f.Package) || !storable(f.Version) || !storable(f.Advisory) {
		return []RepositoryFinding{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultFindingLimit
	}
	args := []any{names, ecosystems, contents, scanners}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	where := `f.scanner = ANY($4)`
	if f.Severity != "" {
		where += ` AND f.severity = ` + arg(rank)
	}
	if f.Package != "" {
		where += ` AND s.name = ` + arg(f.Package)
	}
	if f.Version != "" {
		where += ` AND s.version = ` + arg(f.Version)
	}
	if f.Advisory != "" {
		where += ` AND f.ids @> ARRAY[lower(` + arg(f.Advisory) + `::text)]`
	}
	if f.Fixable {
		where += ` AND f.fixable`
	}
	if a := f.After; a != nil {
		at := `(` + arg(SeverityRank(a.Severity)) + `::smallint, ` + arg(a.SBOMID) + `::bigint)`
		where += ` AND (f.severity, f.sbom_id) <= ` + at + ` AND ((f.severity, f.sbom_id) < ` + at + `
			OR (f.scanner, f.ordinal, held.repo COLLATE "C") > (` + arg(a.Scanner) + `, ` + arg(a.Ordinal) + `::int, ` + arg(a.Repo) + `::text))`
	}
	q := sbomReposCTE + `
	SELECT held.repo, held.path, f.scanner, sr.scanner_version, sr.db_version, sr.scanned_at, f.ordinal, f.advisory, f.aliases,
			f.severity, f.package, f.version, f.purl, f.fixed_versions, f.detected_at,
			f.cvss_score, f.cvss_version, ` + secretColumns + `,
			(SELECT min(k.since) FROM known_advisories k WHERE k.source = '` + knownByScan + `' AND k.id = ANY(f.ids)), ` + qualifiedSBOMColumns + `
		FROM scan_findings f
		JOIN scan_results sr ON sr.sbom_id = f.sbom_id AND sr.scanner = f.scanner
		JOIN sboms s ON s.id = f.sbom_id
		CROSS JOIN ` + findingHolders + `
		CROSS JOIN ` + secretElement + `
		WHERE ` + where + `
		ORDER BY f.severity DESC, f.sbom_id DESC, f.scanner, f.ordinal, held.repo COLLATE "C"
		LIMIT ` + arg(limit) + ` OFFSET ` + arg(min(max(f.Offset, 0), MaxFindingOffset))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list repository findings: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (RepositoryFinding, error) {
		var (
			r       RepositoryFinding
			scanned pgtype.Timestamptz
			sev     int16
			det     time.Time
			score   pgtype.Float8
			version string
			known   pgtype.Timestamptz
			err     error
		)
		fd := &r.Finding
		r.SBOM, err = scanSBOM(prefixRow{row: row, dst: []any{&r.Repo, &r.Path, &r.Scanner, &r.ScannerVersion, &r.DBVersion, &scanned,
			&r.Ordinal, &fd.ID, &fd.Aliases, &sev, &fd.Package, &fd.Version, &fd.PURL, &fd.FixedVersions, &det, &score, &version,
			&fd.Kind, &fd.Layer, &fd.Line, &fd.Excerpt, &known}})
		if err != nil {
			return r, err
		}
		if sev < 0 || int(sev) >= len(Severities) {
			return r, fmt.Errorf("finding %d of sbom %d by %s has severity rank %d", r.Ordinal, r.SBOM.ID, r.Scanner, sev)
		}
		fd.Severity = Severities[sev]
		if len(fd.Aliases) == 0 {
			fd.Aliases = nil
		}
		if len(fd.FixedVersions) == 0 {
			fd.FixedVersions = nil
		}
		r.ScannedAt, r.DetectedAt = fromNullDB(scanned), fromDB(det)
		fd.CVSS, fd.KnownSince = cvssFromDB(score, version), fromNullDB(known)
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list repository findings: %w", err)
	}
	return out, nil
}

// storableOnly returns the strings of ss a text column can hold.
func storableOnly(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s != "" && storable(s) {
			out = append(out, s)
		}
	}
	return out
}

// SummarizeFindings implements ScanFindings. It reads the SBOMs the
// repositories hold (as the SBOM index does) and at most six count rows
// per result, never the findings.
func (s *Postgres) SummarizeFindings(ctx context.Context, repos []SBOMRepo, scanners []string) (FindingSummary, error) {
	sum := FindingSummary{}
	for _, name := range SeveritiesDescending() {
		sum.Severities = append(sum.Severities, SeverityCount{Severity: name})
	}
	_, names, ecosystems, contents := sbomRepoColumns(repos)
	scanners = storableOnly(scanners)
	if len(names) == 0 {
		return sum, nil
	}
	const sb = `, sb AS (SELECT DISTINCT id FROM held)`
	err := s.pool.QueryRow(ctx, sbomReposCTE+sbomHeldCTE+sb+`
		SELECT (SELECT count(*) FROM sb),
			(SELECT count(*) FROM sb WHERE cardinality($4::text[]) > 0 AND (SELECT count(*) FROM scan_results sr
				WHERE sr.sbom_id = sb.id AND sr.scanner = ANY($4) AND sr.scanned_at IS NOT NULL) = cardinality($4::text[])),
			(SELECT count(DISTINCT held.repo) FROM held WHERE EXISTS (SELECT 1 FROM scan_finding_counts c
				WHERE c.sbom_id = held.id AND c.scanner = ANY($4)))`,
		names, ecosystems, contents, scanners).Scan(&sum.SBOMs, &sum.Scanned, &sum.Repositories)
	if err != nil {
		return FindingSummary{}, fmt.Errorf("meta: summarize findings: %w", err)
	}
	rows, err := s.pool.Query(ctx, sbomReposCTE+sbomHeldCTE+sb+`
		SELECT c.severity, sum(c.findings), sum(c.fixable) FROM sb JOIN scan_finding_counts c ON c.sbom_id = sb.id
			WHERE c.scanner = ANY($4) GROUP BY c.severity`, names, ecosystems, contents, scanners)
	if err != nil {
		return FindingSummary{}, fmt.Errorf("meta: summarize findings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sev int16
		var n, fixable int64
		if err := rows.Scan(&sev, &n, &fixable); err != nil {
			return FindingSummary{}, fmt.Errorf("meta: summarize findings: %w", err)
		}
		if i := len(Severities) - 1 - int(sev); i >= 0 && i < len(sum.Severities) {
			sum.Severities[i].Findings, sum.Severities[i].Fixable = n, fixable
		}
	}
	if err := rows.Err(); err != nil {
		return FindingSummary{}, fmt.Errorf("meta: summarize findings: %w", err)
	}
	return sum, nil
}

// CountPromoteRefusals implements ScanFindings, by the partial index
// audit_log_promote_refuse.
func (s *Postgres) CountPromoteRefusals(ctx context.Context, repos, rules []string, since time.Time) (int64, error) {
	repos, rules = storableOnly(repos), storableOnly(rules)
	if len(repos) == 0 || len(rules) == 0 {
		return 0, nil
	}
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE action = '`+ActionPromoteRefuse+`' AND occurred_at >= $1 AND repo = ANY($2) AND rule = ANY($3)`,
		toDB(since), repos, rules).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("meta: count promote refusals: %w", err)
	}
	return n, nil
}

const rescanColumns = `rescan_requested_at, rescan_requested_by, rescan_finished_at`

func scanRescan(row pgx.Row) (Rescan, error) {
	var r Rescan
	var req, fin pgtype.Timestamptz
	if err := row.Scan(&req, &r.RequestedBy, &fin); err != nil {
		return Rescan{}, err
	}
	r.RequestedAt, r.FinishedAt = fromNullDB(req), fromNullDB(fin)
	return r, nil
}

// RequestRescan implements ScanFindings. The request's time is moved past
// the previous request's finish when the caller's clock is behind the
// rescanning replica's, so that it reads as pending.
func (s *Postgres) RequestRescan(ctx context.Context, actor string, at time.Time) (Rescan, bool, error) {
	if at.IsZero() || !storable(actor) {
		return Rescan{}, false, invalid("rescan request needs a time and a storable actor")
	}
	r, err := scanRescan(s.pool.QueryRow(ctx, `UPDATE scan_state SET rescan_requested_by = $2,
			rescan_requested_at = GREATEST($1::timestamptz, rescan_finished_at + interval '1 microsecond')
		WHERE rescan_requested_at IS NULL OR rescan_finished_at >= rescan_requested_at
		RETURNING `+rescanColumns, toDB(at), actor))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		cur, err := s.RescanState(ctx)
		return cur, false, err
	case err != nil:
		return Rescan{}, false, fmt.Errorf("meta: request rescan: %w", err)
	}
	return r, true, nil
}

// RescanState implements ScanFindings.
func (s *Postgres) RescanState(ctx context.Context) (Rescan, error) {
	r, err := scanRescan(s.pool.QueryRow(ctx, `SELECT `+rescanColumns+` FROM scan_state`))
	if err != nil {
		return Rescan{}, fmt.Errorf("meta: rescan state: %w", err)
	}
	return r, nil
}

// FinishRescan implements ScanFindings.
func (s *Postgres) FinishRescan(ctx context.Context, requestedAt, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE scan_state SET rescan_finished_at = GREATEST($2::timestamptz, rescan_requested_at)
		WHERE rescan_requested_at = $1`, toDB(requestedAt), toDB(at))
	if err != nil {
		return fmt.Errorf("meta: finish rescan: %w", err)
	}
	return nil
}
