package meta

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// InspectionQueue implements Inspections. Each branch reads what one kind
// of repository holds; the anti-join against inspections goes through its
// unique index. A hosted manifest that is attached to another (it has a
// subject, or a cosign fallback tag names another manifest) describes no
// image and is left out, as SBOMCoverage leaves it out.
//
// The query reads everything the repositories hold each time it runs, to
// find what has no record: its cost grows with the content, not with the
// backlog.
func (s *Postgres) InspectionQueue(ctx context.Context, q InspectionQueueQuery) ([]InspectionTarget, error) {
	var repos []SBOMRepo
	for _, r := range q.Repos {
		if InspectedContent(r.Content) {
			repos = append(repos, r)
		}
	}
	_, names, ecosystems, contents := sbomRepoColumns(repos)
	if len(names) == 0 {
		return []InspectionTarget{}, nil
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultInspectionQueueLimit
	}
	rows, err := s.pool.Query(ctx, sbomReposCTE+`, held AS (
		SELECT r.repo, r.content, r.ecosystem, h.name, h.version, h.path, h.digest, h.created_at
			FROM r JOIN hosted_files h ON h.repo = r.repo AND h.version IS NOT NULL
			WHERE r.content = 'hosted'
		UNION ALL
		SELECT r.repo, r.content, r.ecosystem, m.name, 'sha256:' || encode(m.digest, 'hex'), '', m.digest, m.created_at
			FROM r JOIN oci_manifests m ON m.repo = r.repo AND m.subject IS NULL
			WHERE r.content = 'oci' AND NOT EXISTS (SELECT 1 FROM oci_tags t WHERE t.repo = m.repo AND t.name = m.name
				AND t.digest = m.digest AND t.tag ~ '`+fallbackTagPattern+`' AND substr(t.tag, 8, 64) <> encode(m.digest, 'hex'))
		UNION ALL
		SELECT r.repo, r.content, r.ecosystem, a.name, a.version, '', a.digest, a.created_at
			FROM r JOIN artifacts a ON a.repo = r.repo AND a.ecosystem = r.ecosystem
				AND a.filename = '`+OCICachedManifestFilename+`' AND a.version = 'sha256:' || encode(a.digest, 'hex')
			WHERE r.content = 'oci-cached'
	), due AS (
		SELECT DISTINCT ON (h.ecosystem, h.name, h.version, h.digest) h.*
			FROM held h LEFT JOIN inspections i ON i.ecosystem = h.ecosystem AND i.name = h.name
				AND i.version = h.version AND i.artifact_digest = h.digest
			WHERE i.id IS NULL OR i.extractor < $4 OR (i.state = 'failed' AND i.attempts < $5
				AND i.inspected_at <= $6::timestamptz - ($7::bigint << LEAST(GREATEST(i.attempts - 1, 0), 20)) * interval '1 microsecond')
			ORDER BY h.ecosystem, h.name, h.version, h.digest, h.repo COLLATE "C", h.path COLLATE "C"
	)
	SELECT repo, content, ecosystem, name, version, path, digest FROM due
		ORDER BY created_at DESC, ecosystem, name, version, digest LIMIT $8`,
		names, ecosystems, contents, q.Extractor, q.MaxAttempts, toDB(q.Now), q.RetryBase.Microseconds(), limit)
	if err != nil {
		return nil, fmt.Errorf("meta: inspection queue: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (InspectionTarget, error) {
		var t InspectionTarget
		var digest []byte
		if err := row.Scan(&t.Repo, &t.Content, &t.Coordinates.Ecosystem, &t.Coordinates.Name, &t.Coordinates.Version, &t.Path, &digest); err != nil {
			return t, err
		}
		if len(digest) != len(t.Digest) {
			return t, fmt.Errorf("digest of %d bytes", len(digest))
		}
		copy(t.Digest[:], digest)
		return t, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: inspection queue: %w", err)
	}
	return out, nil
}

// PutInspection implements Inspections.
func (s *Postgres) PutInspection(ctx context.Context, i Inspection) error {
	if err := i.Validate(); err != nil {
		return err
	}
	c := i.Coordinates
	// A transaction, so that the event is written with the record.
	err := s.inTx(ctx, "put inspection", func(tx pgx.Tx) error {
		if err := putInspection(ctx, tx, i); err != nil {
			return err
		}
		if i.State != InspectionDone && i.State != InspectionFailed {
			return nil
		}
		return s.emitData(ctx, tx, EventInspectionDone, nil, AuditPrincipalSystem, InspectionEventData{Ecosystem: c.Ecosystem, Name: c.Name,
			Version: c.Version, SHA256: i.ArtifactDigest.Hex(), State: i.State, Detail: i.Detail, Components: i.Components,
			Secrets: i.Secrets, SecretFound: i.Secrets > 0})
	})
	if err != nil {
		return fmt.Errorf("meta: put inspection of %s: %w", c, err)
	}
	return nil
}

func putInspection(ctx context.Context, tx pgx.Tx, i Inspection) error {
	c := i.Coordinates
	_, err := tx.Exec(ctx, `INSERT INTO inspections (ecosystem, name, version, artifact_digest, state, extractor, detail,
			components, secrets, attempts, inspected_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $5 = 'failed' THEN 1 ELSE 0 END, $10)
		ON CONFLICT (ecosystem, name, version, artifact_digest) DO UPDATE SET
			state = EXCLUDED.state, extractor = EXCLUDED.extractor, detail = EXCLUDED.detail,
			components = EXCLUDED.components, secrets = EXCLUDED.secrets, inspected_at = EXCLUDED.inspected_at,
			attempts = CASE WHEN EXCLUDED.state <> 'failed' THEN 0
				WHEN inspections.state = 'failed' THEN inspections.attempts + 1 ELSE 1 END`,
		c.Ecosystem, c.Name, c.Version, i.ArtifactDigest[:], i.State, i.Extractor, i.Detail, i.Components, i.Secrets, toDB(i.InspectedAt))
	return err
}

// ListInspections implements Inspections.
func (s *Postgres) ListInspections(ctx context.Context, f InspectionFilter) ([]Inspection, error) {
	if !storable(f.State) {
		return []Inspection{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultInspectionLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT ecosystem, name, version, artifact_digest, state, extractor, detail, components,
			secrets, attempts, inspected_at FROM inspections
		WHERE $1 = '' OR state = $1 ORDER BY inspected_at DESC, id DESC LIMIT $2`, f.State, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list inspections: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (Inspection, error) {
		var i Inspection
		var digest []byte
		c := &i.Coordinates
		if err := row.Scan(&c.Ecosystem, &c.Name, &c.Version, &digest, &i.State, &i.Extractor, &i.Detail, &i.Components,
			&i.Secrets, &i.Attempts, &i.InspectedAt); err != nil {
			return i, err
		}
		if len(digest) != len(i.ArtifactDigest) {
			return i, fmt.Errorf("digest of %d bytes", len(digest))
		}
		copy(i.ArtifactDigest[:], digest)
		i.InspectedAt = fromDB(i.InspectedAt)
		return i, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list inspections: %w", err)
	}
	return out, nil
}

// CountInspections implements Inspections.
func (s *Postgres) CountInspections(ctx context.Context) (map[string]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT state, count(*) FROM inspections GROUP BY state`)
	if err != nil {
		return nil, fmt.Errorf("meta: count inspections: %w", err)
	}
	type count struct {
		state string
		n     int64
	}
	list, err := collect(rows, func(row pgx.Row) (count, error) {
		var c count
		return c, row.Scan(&c.state, &c.n)
	})
	if err != nil {
		return nil, fmt.Errorf("meta: count inspections: %w", err)
	}
	out := make(map[string]int64, len(list))
	for _, c := range list {
		out[c.state] = c.n
	}
	return out, nil
}

// DeleteGeneratedSBOMs implements Inspections. The delete cascades to the
// components and scan results, whose trigger moves the scan generation.
func (s *Postgres) DeleteGeneratedSBOMs(ctx context.Context, c coord.Coordinates, artifact, keep blob.Digest) (int64, error) {
	if c.Validate() != nil || !storable(c.String()) {
		return 0, nil //nolint:nilerr // No SBOM is stored under such coordinates.
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM sboms WHERE ecosystem = $1 AND name = $2 AND version = $3
			AND artifact_digest = $4 AND source = $5 AND document_digest <> $6`,
		c.Ecosystem, c.Name, c.Version, artifact[:], SBOMSourceGenerated, keep[:])
	if err != nil {
		return 0, fmt.Errorf("meta: delete generated sboms of %s: %w", c, err)
	}
	return tag.RowsAffected(), nil
}
