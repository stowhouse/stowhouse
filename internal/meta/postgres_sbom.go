package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// sbomColumns are the columns scanSBOM reads. The encoding column says
// 'json' where SBOM.Encoding is SBOMEncodingJSON, the zero value.
const sbomColumns = `id, ecosystem, name, version, artifact_digest, format, spec_version, document_name, tool,
	document_digest, document_size, components, source, created_at, created_by, ` + sbomEncodingColumn

// sbomEncodingColumn selects SBOM.Encoding from a row of sboms; insertSBOM
// stores the zero value as 'json'.
const sbomEncodingColumn = `CASE encoding WHEN 'json' THEN '' ELSE encoding END`

func scanSBOM(row pgx.Row) (SBOM, error) {
	var s SBOM
	var artifact, document []byte
	var created time.Time
	if err := row.Scan(&s.ID, &s.Coordinates.Ecosystem, &s.Coordinates.Name, &s.Coordinates.Version, &artifact,
		&s.Format, &s.SpecVersion, &s.Name, &s.Tool, &document, &s.DocumentSize, &s.Components, &s.Source,
		&created, &s.CreatedBy, &s.Encoding); err != nil {
		return SBOM{}, err
	}
	copy(s.ArtifactDigest[:], artifact)
	copy(s.DocumentDigest[:], document)
	s.CreatedAt = fromDB(created)
	return s, nil
}

// PutSBOM implements SBOMs. Puts for one version serialise on a
// transaction-scoped advisory lock, so the per-version cap holds under
// concurrent replicas and concurrent puts of the same document leave one
// row; the components are written with COPY in the same transaction. The
// blob guard runs first (TX-1) on the document's digest, with sb.Pin.
func (s *Postgres) PutSBOM(ctx context.Context, sb SBOM, components []SBOMComponent) (SBOM, bool, error) {
	if err := sb.Validate(components); err != nil {
		return SBOM{}, false, err
	}
	c := sb.Coordinates
	what := fmt.Sprintf("put sbom for %s %s", c, sb.ArtifactDigest)
	var out SBOM
	var created bool
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		created = false
		tok, err := s.guard(ctx, tx, BlobRef{Digest: sb.DocumentDigest, Pin: sb.Pin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey(lockSpaceSBOM, s.schema, c.String())); err != nil {
			return fmt.Errorf("meta: %s: lock: %w", what, err)
		}
		existing, err := scanSBOM(tx.QueryRow(ctx, `SELECT `+sbomColumns+` FROM sboms
			WHERE ecosystem = $1 AND name = $2 AND version = $3 AND artifact_digest = $4 AND document_digest = $5`,
			c.Ecosystem, c.Name, c.Version, sb.ArtifactDigest[:], sb.DocumentDigest[:]))
		switch {
		case err == nil && (existing.Trusted() || !sb.Trusted()):
			out = existing
			return nil
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		vouched := err == nil // The row is there, and gets a better source.
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sboms WHERE ecosystem = $1 AND name = $2 AND version = $3
				AND (source = $4) = $5`,
			c.Ecosystem, c.Name, c.Version, SBOMSourceUpstream, !sb.Trusted()).Scan(&n); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if n >= sb.PerVersionCap() {
			return errTooManySBOMs(sb)
		}
		if vouched {
			if out, err = scanSBOM(tx.QueryRow(ctx, `UPDATE sboms SET source = $2, created_at = $3, created_by = $4
				WHERE id = $1 RETURNING `+sbomColumns, existing.ID, sb.Source, toDB(sb.CreatedAt), sb.CreatedBy)); err != nil {
				return fmt.Errorf("meta: %s: source: %w", what, err)
			}
			// Its scan results count from now on, and no scan need follow.
			if _, err := tx.Exec(ctx, `UPDATE scan_state SET generation = generation + 1`); err != nil {
				return fmt.Errorf("meta: %s: generation: %w", what, err)
			}
			created = true
			return nil
		}
		if out, err = insertSBOM(ctx, tx, tok, sb); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		rows := make([][]any, len(components))
		for i, comp := range components {
			licences := comp.Licences
			if licences == nil {
				licences = []string{}
			}
			rows[i] = []any{out.ID, i, comp.Name, comp.Version, comp.PURL, licences}
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"sbom_components"},
			[]string{"sbom_id", "ordinal", "name", "version", "purl", "licences"}, pgx.CopyFromRows(rows)); err != nil {
			return fmt.Errorf("meta: %s: components: %w", what, err)
		}
		created = true
		return nil
	})
	if err != nil {
		return SBOM{}, false, err
	}
	return out, created, nil
}

// ListSBOMs implements SBOMs.
func (s *Postgres) ListSBOMs(ctx context.Context, f SBOMFilter) ([]SBOM, error) {
	limit, ok := f.listable()
	if !ok {
		return []SBOM{}, nil
	}
	c := f.Coordinates
	var artifact any
	if !f.ArtifactDigest.IsZero() {
		artifact = f.ArtifactDigest[:]
	}
	rows, err := s.pool.Query(ctx, `SELECT `+sbomColumns+` FROM sboms
		WHERE ecosystem = $1 AND name = $2 AND ($3 = '' OR version = $3)
			AND ($4::bytea IS NULL OR artifact_digest = $4)
		ORDER BY id LIMIT $5`, c.Ecosystem, c.Name, c.Version, artifact, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list sboms for %s: %w", c, err)
	}
	out, err := collect(rows, scanSBOM)
	if err != nil {
		return nil, fmt.Errorf("meta: list sboms for %s: %w", c, err)
	}
	return out, nil
}

// ListSBOMsByDigest implements SBOMs.
func (s *Postgres) ListSBOMsByDigest(ctx context.Context, artifactDigest blob.Digest) ([]SBOM, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sbomColumns+` FROM sboms WHERE artifact_digest = $1 ORDER BY id`,
		artifactDigest[:])
	if err != nil {
		return nil, fmt.Errorf("meta: list sboms for %s: %w", artifactDigest, err)
	}
	out, err := collect(rows, scanSBOM)
	if err != nil {
		return nil, fmt.Errorf("meta: list sboms for %s: %w", artifactDigest, err)
	}
	return out, nil
}

// ListSBOMComponents implements SBOMs.
func (s *Postgres) ListSBOMComponents(ctx context.Context, id int64) ([]SBOMComponent, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sboms WHERE id = $1)`, id).Scan(&exists); err != nil {
		return nil, fmt.Errorf("meta: components of sbom %d: %w", id, err)
	}
	if !exists {
		return nil, fmt.Errorf("meta: sbom %d: %w", id, ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, `SELECT name, version, purl, licences FROM sbom_components
		WHERE sbom_id = $1 ORDER BY ordinal`, id)
	if err != nil {
		return nil, fmt.Errorf("meta: components of sbom %d: %w", id, err)
	}
	out, err := collect(rows, func(row pgx.Row) (SBOMComponent, error) {
		var c SBOMComponent
		err := row.Scan(&c.Name, &c.Version, &c.PURL, &c.Licences)
		if len(c.Licences) == 0 {
			c.Licences = nil
		}
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: components of sbom %d: %w", id, err)
	}
	return out, nil
}
