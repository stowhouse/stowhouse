package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const scanResultColumns = `sbom_id, scanner, driver, scanner_version, db_version, findings, generation, scanned_at,
	attempted_at, attempt_db_version, error, failures`

func scanScanResult(row pgx.Row) (ScanResult, error) {
	var r ScanResult
	var findings []byte
	var scanned pgtype.Timestamptz
	if err := row.Scan(&r.SBOMID, &r.Scanner, &r.Driver, &r.ScannerVersion, &r.DBVersion, &findings, &r.Generation,
		&scanned, &r.AttemptedAt, &r.AttemptDBVersion, &r.Error, &r.Failures); err != nil {
		return ScanResult{}, err
	}
	if err := json.Unmarshal(findings, &r.Findings); err != nil {
		return ScanResult{}, fmt.Errorf("findings of sbom %d by %s: %w", r.SBOMID, r.Scanner, err)
	}
	if r.Findings == nil {
		r.Findings = []ScanFinding{}
	}
	r.ScannedAt, r.AttemptedAt = fromNullDB(scanned), fromDB(r.AttemptedAt)
	return r, nil
}

// notFoundSBOM turns a foreign-key violation on scan_results.sbom_id into
// ErrNotFound.
func notFoundSBOM(err error, id int64) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return fmt.Errorf("meta: sbom %d: %w", id, ErrNotFound)
	}
	return err
}

// PutScanResult implements Scans. The transaction first locks the SBOM
// (KEY SHARE, as the foreign key would) and then the scan_state row, the
// order a retention sweep takes them in (its delete cascades here and the
// trigger moves scan_state), so the two cannot deadlock; result writes
// serialise on scan_state. It compares the stored
// findings in SQL (jsonb equality, so key order and spacing do not count)
// and, when they changed, moves the generation in the same transaction as
// the result, so no reader sees the new generation with the old findings.
func (s *Postgres) PutScanResult(ctx context.Context, r ScanResult) (ScanResult, error) {
	findings, err := r.Validate()
	if err != nil {
		return ScanResult{}, err
	}
	what := fmt.Sprintf("put scan of sbom %d by %s", r.SBOMID, r.Scanner)
	var out ScanResult
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM sboms WHERE id = $1 FOR KEY SHARE`, r.SBOMID).Scan(&one); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
			}
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		var gen int64
		if err := tx.QueryRow(ctx, `SELECT generation FROM scan_state FOR UPDATE`).Scan(&gen); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		var same bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan_results
			WHERE sbom_id = $1 AND scanner = $2 AND scanned_at IS NOT NULL AND findings = $3::jsonb)`,
			r.SBOMID, r.Scanner, findings).Scan(&same); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if !same {
			if err := tx.QueryRow(ctx, `UPDATE scan_state SET generation = generation + 1 RETURNING generation`).Scan(&gen); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
		}
		at := toDB(r.ScannedAt)
		row, err := scanScanResult(tx.QueryRow(ctx, `INSERT INTO scan_results (`+scanResultColumns+`)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $8, $5, '', 0)
			ON CONFLICT (sbom_id, scanner) DO UPDATE SET
				driver = EXCLUDED.driver, scanner_version = EXCLUDED.scanner_version, db_version = EXCLUDED.db_version,
				findings = EXCLUDED.findings, scanned_at = EXCLUDED.scanned_at, attempted_at = EXCLUDED.attempted_at,
				generation = CASE WHEN $9 THEN scan_results.generation ELSE EXCLUDED.generation END,
				attempt_db_version = CASE WHEN EXCLUDED.db_version = '' THEN scan_results.attempt_db_version ELSE EXCLUDED.db_version END,
				error = '', failures = 0
			RETURNING `+scanResultColumns, r.SBOMID, r.Scanner, r.Driver, r.ScannerVersion, r.DBVersion, findings, gen, at, same))
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, notFoundSBOM(err, r.SBOMID))
		}
		out = row
		if same {
			return nil
		}
		return s.emitFindings(ctx, tx, r.SBOMID, r.Scanner, at)
	})
	if err != nil {
		return ScanResult{}, err
	}
	return out, nil
}

// RecordScanFailure implements Scans.
func (s *Postgres) RecordScanFailure(ctx context.Context, f ScanFailure) error {
	if err := f.Validate(); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_results (`+scanResultColumns+`)
		VALUES ($1, $2, $3, '', '', '[]'::jsonb, 0, NULL, $4, $5, $6, 1)
		ON CONFLICT (sbom_id, scanner) DO UPDATE SET
			attempted_at = EXCLUDED.attempted_at, error = EXCLUDED.error, failures = scan_results.failures + 1,
			attempt_db_version = CASE WHEN EXCLUDED.attempt_db_version = '' THEN scan_results.attempt_db_version
				ELSE EXCLUDED.attempt_db_version END`,
		f.SBOMID, f.Scanner, f.Driver, toDB(f.At), f.DBVersion, f.Error)
	if err != nil {
		return fmt.Errorf("meta: record failed scan of sbom %d by %s: %w", f.SBOMID, f.Scanner, notFoundSBOM(err, f.SBOMID))
	}
	return nil
}

// ListScanResults implements Scans.
func (s *Postgres) ListScanResults(ctx context.Context, ids []int64) ([]ScanResult, error) {
	if len(ids) == 0 {
		return []ScanResult{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+scanResultColumns+` FROM scan_results
		WHERE sbom_id = ANY($1) ORDER BY sbom_id, scanner`, ids)
	if err != nil {
		return nil, fmt.Errorf("meta: list scan results: %w", err)
	}
	out, err := collect(rows, scanScanResult)
	if err != nil {
		return nil, fmt.Errorf("meta: list scan results: %w", err)
	}
	return out, nil
}

// ScanQueue implements Scans.
func (s *Postgres) ScanQueue(ctx context.Context, q ScanQueueQuery) ([]SBOM, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultScanQueueLimit
	}
	var (
		rows pgx.Rows
		err  error
	)
	if q.Unscanned {
		rows, err = s.pool.Query(ctx, `SELECT `+sbomColumns+` FROM sboms
			WHERE id > $1 AND NOT EXISTS (SELECT 1 FROM scan_results r WHERE r.sbom_id = sboms.id AND r.scanner = $2)
			ORDER BY id LIMIT $3`, q.AfterID, q.Scanner, limit)
	} else {
		maxUS, baseUS := float64(q.Now.Sub(q.StaleBefore).Microseconds()), q.RetryBase.Microseconds()
		rows, err = s.pool.Query(ctx, `SELECT `+sbomColumns+` FROM sboms
			WHERE id > $1 AND EXISTS (SELECT 1 FROM scan_results r WHERE r.sbom_id = sboms.id AND r.scanner = $2
				AND CASE
					WHEN r.scanned_at IS NOT NULL OR $7::bigint <= 0 THEN
						($3 <> '' AND r.attempt_db_version <> $3) OR r.attempted_at < $4
					ELSE r.attempted_at < $5::timestamptz - LEAST($6::float8,
						$7::float8 * power(2, LEAST(GREATEST(r.failures - 1, 0), 40)))::bigint * interval '1 microsecond'
				END)
			ORDER BY id LIMIT $8`, q.AfterID, q.Scanner, q.DBVersion, toDB(q.StaleBefore), toDB(q.Now), maxUS, baseUS, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("meta: scan queue of %s: %w", q.Scanner, err)
	}
	out, err := collect(rows, scanSBOM)
	if err != nil {
		return nil, fmt.Errorf("meta: scan queue of %s: %w", q.Scanner, err)
	}
	return out, nil
}

// ScanGeneration implements Scans.
func (s *Postgres) ScanGeneration(ctx context.Context) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM scan_state`).Scan(&n); err != nil {
		return 0, fmt.Errorf("meta: scan generation: %w", err)
	}
	return n, nil
}
