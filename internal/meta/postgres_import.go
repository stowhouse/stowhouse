package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ImportHostedClaim implements Imports.
func (s *Postgres) ImportHostedClaim(ctx context.Context, c HostedClaim) (bool, error) {
	if err := ValidateImportedClaim(c); err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO hosted_names (repo, name, claimed_at, claimed_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (repo, name) DO NOTHING`, c.Repo, c.Name, toDB(c.ClaimedAt), c.ClaimedBy)
	if err != nil {
		return false, fmt.Errorf("meta: hosted claim import %s %q: %w", c.Repo, c.Name, err)
	}
	return tag.RowsAffected() == 1, nil
}

// ReplaceHostedClaim implements Imports. The update waits for the oci
// writes in flight under the name, which hold the claim FOR SHARE
// (claimOCIName), and changes no row that says the same already, so a
// record sent again writes nothing to the replication feed.
func (s *Postgres) ReplaceHostedClaim(ctx context.Context, c HostedClaim) (created, replaced bool, err error) {
	if err := ValidateImportedClaim(c); err != nil {
		return false, false, err
	}
	// xmax is 0 in the row an INSERT wrote and the updating transaction's
	// in the one ON CONFLICT DO UPDATE wrote; no row comes back when the
	// claim is c's already.
	err = s.pool.QueryRow(ctx, `INSERT INTO hosted_names AS n (repo, name, claimed_at, claimed_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (repo, name) DO UPDATE SET claimed_at = EXCLUDED.claimed_at, claimed_by = EXCLUDED.claimed_by
		WHERE (n.claimed_at, n.claimed_by) IS DISTINCT FROM (EXCLUDED.claimed_at, EXCLUDED.claimed_by)
		RETURNING xmax = 0`, c.Repo, c.Name, toDB(c.ClaimedAt), c.ClaimedBy).Scan(&created)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, false, nil
	case err != nil:
		return false, false, fmt.Errorf("meta: hosted claim import %s %q: %w", c.Repo, c.Name, err)
	}
	return created, !created, nil
}

// ImportPromotion implements Imports.
func (s *Postgres) ImportPromotion(ctx context.Context, p Promotion) (bool, error) {
	if err := ValidateImportedPromotion(p); err != nil {
		return false, err
	}
	fj, err := encodePromotedFiles(p.Files)
	if err != nil {
		return false, fmt.Errorf("meta: promotion import %q: %w", p.Origin, err)
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO promotions
		(source_repo, target_repo, name, version, moved, replaced, files, promoted_at, promoted_by, origin)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (origin) WHERE origin IS NOT NULL DO NOTHING`,
		p.From, p.To, p.Name, p.Version, p.Move, p.Replaced, fj, toDB(p.Time), p.Actor, p.Origin)
	if err != nil {
		return false, fmt.Errorf("meta: promotion import %q: %w", p.Origin, err)
	}
	return tag.RowsAffected() == 1, nil
}

// importExists is the error for an imported runtime object that exists
// when the import does not replace it.
func importExists(what, name string) error {
	return fmt.Errorf("meta: %s import %q: already exists: %w", what, name, ErrConflict)
}

// ImportRuntimeRule implements Imports.
func (s *Postgres) ImportRuntimeRule(ctx context.Context, w RuntimeImport) (RuntimeRule, error) {
	if err := w.Validate(ruleTable.what); err != nil {
		return RuntimeRule{}, err
	}
	var out RuntimeRule
	err := s.runtimeWrite(ctx, ruleTable, ChangeImport, w.Name, w.Actor, w.Time, 0, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanRuntimeRule(tx.QueryRow(ctx, `INSERT INTO runtime_rules AS r
			(name, spec, version, created_by, created_at, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (name) DO UPDATE SET spec = EXCLUDED.spec, version = EXCLUDED.version,
				created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at,
				updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at, replicated = false
			WHERE $8::boolean
			RETURNING `+runtimeRuleColumns, w.Name, w.Spec, gen, w.CreatedBy, toDB(w.CreatedAt), w.UpdatedBy, toDB(w.UpdatedAt), w.Replace))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, importExists(ruleTable.what, w.Name)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime rule import %q: %w", w.Name, err)
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return RuntimeRule{}, err
	}
	return out, nil
}

// ImportRuntimeRepository implements Imports.
func (s *Postgres) ImportRuntimeRepository(ctx context.Context, w RuntimeImport) (RuntimeRepository, error) {
	if err := w.Validate(repoTable.what); err != nil {
		return RuntimeRepository{}, err
	}
	var out RuntimeRepository
	err := s.runtimeWrite(ctx, repoTable, ChangeImport, w.Name, w.Actor, w.Time, 0, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanRuntimeRepo(tx.QueryRow(ctx, `INSERT INTO runtime_repositories AS r
			(name, spec, version, rule_refs, created_by, created_at, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (name) DO UPDATE SET spec = EXCLUDED.spec, version = EXCLUDED.version, rule_refs = EXCLUDED.rule_refs,
				created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at,
				updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at, replicated = false
			WHERE $9::boolean
			RETURNING `+runtimeRepoColumns, w.Name, w.Spec, gen, ruleRefs(w.RuleRefs), w.CreatedBy, toDB(w.CreatedAt),
			w.UpdatedBy, toDB(w.UpdatedAt), w.Replace))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, importExists(repoTable.what, w.Name)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime repository import %q: %w", w.Name, err)
		}
		if err := checkRuleRefs(ctx, tx, ChangeImport, w.Name, w.RuleRefs); err != nil {
			return nil, err
		}
		if err := checkMemberRefs(ctx, tx, ChangeImport, w.Name, w.MemberRefs); err != nil {
			return nil, err
		}
		if err := checkGroupsAccept(ctx, tx, w.Name, w.Spec); err != nil {
			return nil, err
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return RuntimeRepository{}, err
	}
	return out, nil
}

// ImportFederationRule implements Imports.
func (s *Postgres) ImportFederationRule(ctx context.Context, w RuntimeImport) (FederationRule, error) {
	if err := w.Validate("federation rule"); err != nil {
		return FederationRule{}, err
	}
	var out FederationRule
	err := s.federationWrite(ctx, ChangeImport, w.Name, w.Actor, w.Time, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanFederationRule(tx.QueryRow(ctx, `INSERT INTO federation_rules AS r
			(name, spec, version, created_by, created_at, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (name) DO UPDATE SET spec = EXCLUDED.spec, version = EXCLUDED.version,
				created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at,
				updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
			WHERE $8::boolean
			RETURNING `+federationRuleColumns, w.Name, w.Spec, gen, w.CreatedBy, toDB(w.CreatedAt), w.UpdatedBy, toDB(w.UpdatedAt), w.Replace))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, importExists("federation rule", w.Name)
		case err != nil:
			return nil, fmt.Errorf("meta: federation rule import %q: %w", w.Name, err)
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return FederationRule{}, err
	}
	return out, nil
}

const bundleImportColumns = `id, bundle_id, manifest_digest, signature_digest, key_id, options, state, progress_kind,
	progress_records, counts, error, started_at, finished_at, actor`

func scanBundleImport(row pgx.Row) (BundleImport, error) {
	var b BundleImport
	var md, sd []byte
	var started time.Time
	var finished *time.Time
	if err := row.Scan(&b.ID, &b.BundleID, &md, &sd, &b.KeyID, &b.Options, &b.State, &b.ProgressKind,
		&b.ProgressRecords, &b.Counts, &b.Error, &started, &finished, &b.Actor); err != nil {
		return BundleImport{}, err
	}
	var err error
	if b.ManifestDigest, err = digestFromDB(md); err != nil {
		return BundleImport{}, err
	}
	if b.SignatureDigest, err = digestFromDB(sd); err != nil {
		return BundleImport{}, err
	}
	b.StartedAt = fromDB(started)
	if finished != nil {
		b.FinishedAt = fromDB(*finished)
	}
	return b, nil
}

// StartBundleImport implements Imports.
func (s *Postgres) StartBundleImport(ctx context.Context, b BundleImport) (int64, error) {
	if err := b.Validate(true); err != nil {
		return 0, err
	}
	what := fmt.Sprintf("bundle import %q", b.BundleID)
	var id int64
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		// The blob guard runs first: its locks precede every read (ADR
		// 0038 TX-1).
		tok, err := s.guard(ctx, tx, BlobRef{Digest: b.ManifestDigest, Pin: b.ManifestPin},
			BlobRef{Digest: b.SignatureDigest, Pin: b.SignaturePin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if id, err = insertBundleImport(ctx, tx, tok, b); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	return id, err
}

// UpdateBundleImport implements Imports.
func (s *Postgres) UpdateBundleImport(ctx context.Context, b BundleImport) error {
	if err := b.Validate(false); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE bundle_imports SET state = $2, progress_kind = $3, progress_records = $4,
		counts = $5, error = $6, finished_at = $7 WHERE id = $1`,
		b.ID, b.State, b.ProgressKind, b.ProgressRecords, []byte(importJSON(b.Counts)), b.Error, nullTime(b.FinishedAt))
	if err != nil {
		return fmt.Errorf("meta: bundle import %d: %w", b.ID, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: bundle import %d: %w", b.ID, ErrNotFound)
	}
	return nil
}

// ListBundleImports implements Imports.
func (s *Postgres) ListBundleImports(ctx context.Context, bundleID string, limit int) ([]BundleImport, error) {
	if !storable(bundleID) {
		return []BundleImport{}, nil
	}
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT `+bundleImportColumns+` FROM bundle_imports
		WHERE $1::text = '' OR bundle_id = $1 ORDER BY id DESC LIMIT $2`, bundleID, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list bundle imports: %w", err)
	}
	out, err := collect(rows, scanBundleImport)
	if err != nil {
		return nil, fmt.Errorf("meta: list bundle imports: %w", err)
	}
	return out, nil
}

// MarkImported implements Imports.
func (s *Postgres) MarkImported(ctx context.Context, touches []AccessTouch, onlyMissing bool) error {
	ts := SortTouches(touches)
	for start := 0; start < len(ts); start += AccessChunk {
		chunk := ts[start:min(start+AccessChunk, len(ts))]
		repos := make([]string, len(chunk))
		names := make([]string, len(chunk))
		versions := make([]string, len(chunk))
		ats := make([]time.Time, len(chunk))
		for i, t := range chunk {
			if !storable(t.Repo) || !storable(t.Name) || !storable(t.Version) {
				return invalid("mark imported %s %q %q: not storable", t.Repo, t.Name, t.Version)
			}
			repos[i], names[i], versions[i], ats[i] = t.Repo, t.Name, t.Version, toDB(t.At)
		}
		if _, err := s.pool.Exec(ctx, `INSERT INTO access (repo, name, version, last_accessed, imported_at)
			SELECT r, n, v, a, a FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[]) AS u(r, n, v, a)
			ON CONFLICT (repo, name, version) DO UPDATE SET
				last_accessed = greatest(access.last_accessed, EXCLUDED.last_accessed),
				imported_at = greatest(access.imported_at, EXCLUDED.imported_at)
			WHERE NOT $5 OR access.imported_at IS NULL`,
			repos, names, versions, ats, onlyMissing); err != nil {
			return fmt.Errorf("meta: mark imported: %w", err)
		}
	}
	return nil
}
