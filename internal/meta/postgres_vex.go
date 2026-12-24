package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const vexColumns = `id, ecosystem, name, version, artifact_digest, format, spec_version, author, document_digest, document_size,
	statements, source, created_at, created_by, personal`

func scanVEX(row pgx.Row) (VEXDocument, error) {
	var d VEXDocument
	var artifact, document, statements []byte
	var created time.Time
	if err := row.Scan(&d.ID, &d.Coordinates.Ecosystem, &d.Coordinates.Name, &d.Coordinates.Version, &artifact, &d.Format, &d.SpecVersion,
		&d.Author, &document, &d.DocumentSize, &statements, &d.Source, &created, &d.CreatedBy, &d.Personal); err != nil {
		return VEXDocument{}, err
	}
	if err := json.Unmarshal(statements, &d.Statements); err != nil {
		return VEXDocument{}, fmt.Errorf("statements of vex document %d: %w", d.ID, err)
	}
	copy(d.ArtifactDigest[:], artifact)
	copy(d.DocumentDigest[:], document)
	d.CreatedAt = fromDB(created)
	return d, nil
}

// PutVEX implements VEXDocuments. Puts for one version serialise on a
// transaction-scoped advisory lock. The generation moves last, as with a scan
// result, so that what a rule reads under the new one includes d.
func (s *Postgres) PutVEX(ctx context.Context, d VEXDocument) (VEXDocument, bool, error) {
	if err := d.Validate(); err != nil {
		return VEXDocument{}, false, err
	}
	statements, err := json.Marshal(d.Statements)
	if err != nil {
		return VEXDocument{}, false, fmt.Errorf("meta: put vex: %w", err)
	}
	c := d.Coordinates
	what := fmt.Sprintf("put vex for %s %s", c, d.ArtifactDigest)
	var out VEXDocument
	var created bool
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		created = false
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey(lockSpaceVEX, s.schema, c.String())); err != nil {
			return fmt.Errorf("meta: %s: lock: %w", what, err)
		}
		const mine = ` FROM vex_documents WHERE ecosystem = $1 AND name = $2 AND version = $3 AND artifact_digest = $4 AND created_by = $5`
		args := []any{c.Ecosystem, c.Name, c.Version, d.ArtifactDigest[:], d.CreatedBy}
		newest, err := scanVEX(tx.QueryRow(ctx, `SELECT `+vexColumns+mine+` ORDER BY id DESC LIMIT 1`, args...))
		switch {
		case err == nil && newest.DocumentDigest == d.DocumentDigest && newest.Source == d.Source && newest.Personal == d.Personal:
			out = newest
			return nil
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if d.Source == VEXSourceUpload {
			if _, err := tx.Exec(ctx, `DELETE`+mine+` AND source = $6`, append(args, d.Source)...); err != nil {
				return fmt.Errorf("meta: %s: replace: %w", what, err)
			}
		} else {
			if _, err := tx.Exec(ctx, `DELETE FROM vex_documents WHERE id IN (SELECT id`+mine+` AND source = $6 ORDER BY id DESC OFFSET $7)`,
				append(args, d.Source, MaxVEXReferrers-1)...); err != nil {
				return fmt.Errorf("meta: %s: drop the oldest: %w", what, err)
			}
		}
		if out, err = scanVEX(tx.QueryRow(ctx, `INSERT INTO vex_documents (ecosystem, name, version, artifact_digest, created_by, format,
				spec_version, author, document_digest, document_size, statements, source, created_at, personal)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, $13, $14) RETURNING `+vexColumns,
			append(args, d.Format, d.SpecVersion, d.Author, d.DocumentDigest[:], d.DocumentSize, string(statements), d.Source, toDB(d.CreatedAt), d.Personal)...)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `UPDATE scan_state SET generation = generation + 1`); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		created = true
		return nil
	})
	if err != nil {
		return VEXDocument{}, false, err
	}
	return out, created, nil
}

// ListVEX implements VEXDocuments.
func (s *Postgres) ListVEX(ctx context.Context, f VEXFilter) ([]VEXDocument, error) {
	c := f.Coordinates
	if c.Version == "" || !storable(c.String()) || f.CreatedBy != nil && len(f.CreatedBy) == 0 {
		return []VEXDocument{}, nil
	}
	var artifact, limit any
	if !f.ArtifactDigest.IsZero() {
		artifact = f.ArtifactDigest[:]
	}
	if f.CreatedBy == nil {
		limit = MaxVEXListed
	}
	rows, err := s.pool.Query(ctx, `SELECT `+vexColumns+` FROM vex_documents
		WHERE ecosystem = $1 AND name = $2 AND version = $3 AND ($4::bytea IS NULL OR artifact_digest = $4)
			AND ($5::text[] IS NULL OR created_by = ANY ($5) AND NOT personal)
		ORDER BY id DESC LIMIT $6`, c.Ecosystem, c.Name, c.Version, artifact, f.CreatedBy, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list vex for %s: %w", c, err)
	}
	out, err := collect(rows, scanVEX)
	if err != nil {
		return nil, fmt.Errorf("meta: list vex for %s: %w", c, err)
	}
	return out, nil
}
