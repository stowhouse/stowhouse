package meta

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/stowhouse/stowhouse/internal/coord"
)

const attestationColumns = `id, ecosystem, name, version, artifact_digest, predicate_type, bundle_digest, bundle_size,
	source, verified, result, trusted_root_id, verified_at, created_at`

func scanAttestation(row pgx.Row) (Attestation, error) {
	var a Attestation
	var bundle, result []byte
	var root pgtype.Text
	var verified pgtype.Timestamptz
	var created time.Time
	if err := row.Scan(&a.ID, &a.Coordinates.Ecosystem, &a.Coordinates.Name, &a.Coordinates.Version, &a.ArtifactDigest,
		&a.PredicateType, &bundle, &a.BundleSize, &a.Source, &a.Verified, &result, &root, &verified, &created); err != nil {
		return Attestation{}, err
	}
	a.Result = result
	copy(a.BundleDigest[:], bundle)
	a.TrustedRootID = root.String
	a.VerifiedAt, a.CreatedAt = fromNullDB(verified), fromDB(created)
	return a, nil
}

// PutAttestation implements Attestations. Puts for one version serialise
// on a transaction-scoped advisory lock, so the per-version cap holds under
// concurrent replicas; the upsert makes concurrent puts of the same bundle
// leave one row.
func (s *Postgres) PutAttestation(ctx context.Context, a Attestation) (Attestation, error) {
	if err := a.Validate(); err != nil {
		return Attestation{}, err
	}
	c := a.Coordinates
	var root any
	if a.TrustedRootID != "" {
		root = a.TrustedRootID
	}
	what := fmt.Sprintf("put attestation for %s %s", c, a.ArtifactDigest)
	var out Attestation
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		// The guard is the transaction's first statement (TX-1); every
		// writer takes the digest's lock before the version's, so the
		// order is the same everywhere.
		tok, err := s.guard(ctx, tx, BlobRef{Digest: a.BundleDigest, Pin: a.Pin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey(lockSpaceAttest, s.schema, c.String())); err != nil {
			return fmt.Errorf("meta: %s: lock: %w", what, err)
		}
		var exists bool
		var n int
		if err := tx.QueryRow(ctx, `SELECT
			EXISTS (SELECT 1 FROM attestations WHERE ecosystem = $1 AND name = $2 AND version = $3
				AND artifact_digest = $4 AND bundle_digest = $5),
			(SELECT count(*) FROM attestations WHERE ecosystem = $1 AND name = $2 AND version = $3
				AND artifact_digest = $4)`,
			c.Ecosystem, c.Name, c.Version, a.ArtifactDigest, a.BundleDigest[:]).Scan(&exists, &n); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if !exists && n >= MaxAttestationsPerArtifact {
			return errTooManyAttestations(c, a.ArtifactDigest)
		}
		r, err := upsertAttestation(ctx, tx, tok, a, root)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if m := a.Metadata; m != nil {
			// Set only where absent, and only under an object: jsonb_set
			// creates the last key alone.
			parent := m.Path[:len(m.Path)-1]
			if _, err := tx.Exec(ctx, `UPDATE hosted_versions SET metadata = jsonb_set(metadata, $4::text[], $5::jsonb, true)
				WHERE repo = $1 AND name = $2 AND version = $3
				AND metadata #> $4::text[] IS NULL AND jsonb_typeof(metadata #> $6::text[]) = 'object'`,
				m.Repo, c.Name, c.Version, m.Path, string(m.Value), parent); err != nil {
				return fmt.Errorf("meta: %s: metadata: %w", what, err)
			}
		}
		if !exists {
			// New evidence about the version: a decision cached without
			// it (a remembered refusal, ADR 0034) must not outlive it.
			// Last, after hosted_versions: PutHosted and PromoteHosted
			// take a version's row before its decisions, and two orders
			// would deadlock. By key, so nothing is read or scanned.
			if _, err := tx.Exec(ctx, `DELETE FROM policy_decisions WHERE ecosystem = $1 AND name = $2 AND version = ANY($3)`,
				c.Ecosystem, c.Name, AttestedDecisionVersions(c)); err != nil {
				return fmt.Errorf("meta: %s: forget decisions: %w", what, err)
			}
		}
		out = r
		return nil
	})
	if err != nil {
		return Attestation{}, err
	}
	return out, nil
}

// ListAttestations implements Attestations.
func (s *Postgres) ListAttestations(ctx context.Context, c coord.Coordinates) ([]Attestation, error) {
	if !attestable(c) {
		return []Attestation{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+attestationColumns+` FROM attestations
		WHERE ecosystem = $1 AND name = $2 AND version = $3 ORDER BY id`, c.Ecosystem, c.Name, c.Version)
	if err != nil {
		return nil, fmt.Errorf("meta: list attestations for %s: %w", c, err)
	}
	out, err := collect(rows, scanAttestation)
	if err != nil {
		return nil, fmt.Errorf("meta: list attestations for %s: %w", c, err)
	}
	return out, nil
}

// ListPackageAttestations implements Attestations.
func (s *Postgres) ListPackageAttestations(ctx context.Context, ecosystem, name string) ([]Attestation, error) {
	c := coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: "0"}
	if !attestable(c) {
		return []Attestation{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, ecosystem, name, version, artifact_digest, predicate_type
		FROM attestations WHERE ecosystem = $1 AND name = $2 ORDER BY id`, ecosystem, name)
	if err != nil {
		return nil, fmt.Errorf("meta: list attestations for %s:%s: %w", ecosystem, name, err)
	}
	out, err := collect(rows, func(row pgx.Row) (Attestation, error) {
		var a Attestation
		err := row.Scan(&a.ID, &a.Coordinates.Ecosystem, &a.Coordinates.Name, &a.Coordinates.Version, &a.ArtifactDigest, &a.PredicateType)
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list attestations for %s:%s: %w", ecosystem, name, err)
	}
	return out, nil
}

// attestable reports whether an attestation can have coordinates c.
func attestable(c coord.Coordinates) bool {
	return validateVersioned(c) == nil && storable(c.String())
}

// ListAttestationsByDigest implements Attestations.
func (s *Postgres) ListAttestationsByDigest(ctx context.Context, artifactDigest string) ([]Attestation, error) {
	if !validArtifactDigest(artifactDigest) {
		return []Attestation{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+attestationColumns+` FROM attestations
		WHERE artifact_digest = $1 ORDER BY id`, artifactDigest)
	if err != nil {
		return nil, fmt.Errorf("meta: list attestations for %s: %w", artifactDigest, err)
	}
	out, err := collect(rows, scanAttestation)
	if err != nil {
		return nil, fmt.Errorf("meta: list attestations for %s: %w", artifactDigest, err)
	}
	return out, nil
}
