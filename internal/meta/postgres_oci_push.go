package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/blob"
)

const ociUploadColumns = `repo, name, size, chunks, created_by, created_at, expires_at, claimed_until`

func scanOCIUpload(id string) func(pgx.Row) (OCIUpload, error) {
	return func(row pgx.Row) (OCIUpload, error) {
		u := OCIUpload{ID: id}
		var chunks [][]byte
		var created, expires time.Time
		var claimed *time.Time
		if err := row.Scan(&u.Repo, &u.Name, &u.Size, &chunks, &u.CreatedBy, &created, &expires, &claimed); err != nil {
			return OCIUpload{}, err
		}
		u.Chunks = make([]blob.Digest, len(chunks))
		for i, c := range chunks {
			d, err := digestFromDB(c)
			if err != nil {
				return OCIUpload{}, err
			}
			u.Chunks[i] = d
		}
		u.CreatedAt, u.ExpiresAt = fromDB(created), fromDB(expires)
		if claimed != nil {
			u.ClaimedUntil = fromDB(*claimed)
		}
		return u, nil
	}
}

func chunksToDB(ds []blob.Digest) [][]byte {
	out := make([][]byte, len(ds))
	for i, d := range ds {
		out[i] = d[:]
	}
	return out
}

// ClaimOCIName implements OCIWrites.
func (s *Postgres) ClaimOCIName(ctx context.Context, c HostedClaim) error {
	if err := ValidateImportedClaim(c); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO hosted_names (repo, name, claimed_at, claimed_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (repo, name) DO NOTHING`, c.Repo, c.Name, toDB(c.ClaimedAt), c.ClaimedBy)
	if err != nil {
		return fmt.Errorf("meta: oci claim %s %q: %w", c.Repo, c.Name, err)
	}
	if tag.RowsAffected() > 0 {
		ReportClaimInserted(ctx)
	}
	return nil
}

// CreateOCIUpload implements OCIWrites. The count of the principal's open
// sessions is a subquery of the insert: two concurrent creates both see
// the count before either commits, so the cap is approximate.
func (s *Postgres) CreateOCIUpload(ctx context.Context, u OCIUpload, maxOpen int) error {
	u, err := u.Normalize()
	if err != nil {
		return err
	}
	var tag pgconn.CommandTag
	err = s.inTx(ctx, fmt.Sprintf("oci upload %q", u.ID), func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, existingRefs(u.Chunks)...)
		if err != nil {
			return fmt.Errorf("meta: oci upload %q: %w", u.ID, err)
		}
		if tag, err = insertOCIUpload(ctx, tx, tok, u, maxOpen); err != nil {
			return fmt.Errorf("meta: oci upload %q: %w", u.ID, err)
		}
		if tag.RowsAffected() == 0 {
			// No session, so no claim: the name is not held by a refused
			// create.
			return nil
		}
		// The session is what makes a first push's name internal before a
		// blob lands (ADR 0041, as amended).
		if err := claimOCIName(ctx, tx, u.Repo, u.Name, u.CreatedAt, u.CreatedBy); err != nil {
			return fmt.Errorf("meta: oci upload %q: %w", u.ID, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oci_uploads WHERE id = $1)`, u.ID).Scan(&exists); err != nil {
		return fmt.Errorf("meta: oci upload %q: %w", u.ID, err)
	}
	if exists {
		return fmt.Errorf("meta: oci upload %q: %w", u.ID, ErrExists)
	}
	return fmt.Errorf("meta: oci upload %q by %s: %w", u.ID, u.CreatedBy, ErrOCIUploadLimit)
}

// GetOCIUpload implements OCIWrites.
func (s *Postgres) GetOCIUpload(ctx context.Context, id string, now time.Time) (OCIUpload, error) {
	if !storable(id) {
		return OCIUpload{}, errOCIUploadNotFound(id)
	}
	u, err := scanOCIUpload(id)(s.pool.QueryRow(ctx, `SELECT `+ociUploadColumns+` FROM oci_uploads
		WHERE id = $1 AND expires_at > $2`, id, toDB(now)))
	if err != nil {
		return OCIUpload{}, wrapRead(err, "oci upload %q", id)
	}
	return u, nil
}

// ociUploadState reads the size and claim of a session that has not
// expired by now, after a conditional write matched no row, to tell why.
func (s *Postgres) ociUploadState(ctx context.Context, id string, now time.Time) (size int64, claimed bool, err error) {
	var until *time.Time
	err = s.pool.QueryRow(ctx, `SELECT size, claimed_until FROM oci_uploads WHERE id = $1 AND expires_at > $2`, id, now).Scan(&size, &until)
	if err != nil {
		return 0, false, wrapRead(err, "oci upload %q", id)
	}
	return size, until != nil && until.After(now), nil
}

// AppendOCIUpload implements OCIWrites. The append is one UPDATE whose
// WHERE clause checks the offset and the claim: of two concurrent appends
// at one offset the second waits for the first's row lock, re-reads the
// row and no longer matches.
func (s *Postgres) AppendOCIUpload(ctx context.Context, a OCIUploadAppend) (OCIUpload, error) {
	if err := a.validate(); err != nil {
		return OCIUpload{}, err
	}
	if !storable(a.ID) {
		return OCIUpload{}, errOCIUploadNotFound(a.ID)
	}
	now := toDB(a.Now)
	var u OCIUpload
	appended := false
	err := s.inTx(ctx, fmt.Sprintf("oci upload %q", a.ID), func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, BlobRef{Digest: a.Chunk, Pin: a.Pin})
		if err != nil {
			return fmt.Errorf("meta: oci upload %q: %w", a.ID, err)
		}
		u, err = appendOCIUploadChunk(ctx, tx, tok, a)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil
		case err != nil:
			return fmt.Errorf("meta: oci upload %q: %w", a.ID, err)
		}
		appended = true
		return nil
	})
	switch {
	case err != nil:
		return OCIUpload{}, err
	case appended:
		return u, nil
	}
	size, claimed, err := s.ociUploadState(ctx, a.ID, now)
	switch {
	case err != nil:
		return OCIUpload{}, err
	case claimed:
		return OCIUpload{}, fmt.Errorf("meta: oci upload %q: %w", a.ID, ErrOCIUploadClaimed)
	}
	return OCIUpload{}, fmt.Errorf("meta: %w", &OCIUploadOffsetError{ID: a.ID, Size: size})
}

// ClaimOCIUpload implements OCIWrites: one UPDATE whose WHERE clause finds
// no live claim, so of two concurrent claims the second waits for the
// first's row lock, re-reads the row and no longer matches.
func (s *Postgres) ClaimOCIUpload(ctx context.Context, c OCIUploadClaim) (OCIUpload, error) {
	if err := c.validate(); err != nil {
		return OCIUpload{}, err
	}
	if !storable(c.ID) {
		return OCIUpload{}, errOCIUploadNotFound(c.ID)
	}
	now, until := toDB(c.Now), toDB(c.Until)
	u, err := scanOCIUpload(c.ID)(s.pool.QueryRow(ctx, `UPDATE oci_uploads
		SET claim = $2, claimed_until = $3, expires_at = GREATEST(expires_at, $3)
		WHERE id = $1 AND expires_at > $4 AND (claimed_until IS NULL OR claimed_until <= $4)
		RETURNING `+ociUploadColumns, c.ID, c.Token, until, now))
	if !errors.Is(err, pgx.ErrNoRows) {
		if err != nil {
			return OCIUpload{}, fmt.Errorf("meta: oci upload %q: %w", c.ID, err)
		}
		return u, nil
	}
	if _, _, err := s.ociUploadState(ctx, c.ID, now); err != nil {
		return OCIUpload{}, err
	}
	return OCIUpload{}, fmt.Errorf("meta: oci upload %q: %w", c.ID, ErrOCIUploadClaimed)
}

// ReleaseOCIUpload implements OCIWrites.
func (s *Postgres) ReleaseOCIUpload(ctx context.Context, id, token string) error {
	if token == "" || !storable(id) || !storable(token) {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `UPDATE oci_uploads SET claim = '', claimed_until = NULL WHERE id = $1 AND claim = $2`, id, token); err != nil {
		return fmt.Errorf("meta: oci upload %q: release: %w", id, err)
	}
	return nil
}

// DeleteOCIUpload implements OCIWrites.
func (s *Postgres) DeleteOCIUpload(ctx context.Context, id, token string, now time.Time) error {
	if !storable(id) || !storable(token) {
		return errOCIUploadNotFound(id)
	}
	if token != "" {
		tag, err := s.pool.Exec(ctx, `DELETE FROM oci_uploads WHERE id = $1 AND claim = $2`, id, token)
		switch {
		case err != nil:
			return fmt.Errorf("meta: oci upload %q: %w", id, err)
		case tag.RowsAffected() == 0:
			return errOCIUploadNotFound(id)
		}
		return nil
	}
	n := toDB(now)
	tag, err := s.pool.Exec(ctx, `DELETE FROM oci_uploads
		WHERE id = $1 AND expires_at > $2 AND (claimed_until IS NULL OR claimed_until <= $2)`, id, n)
	if err != nil {
		return fmt.Errorf("meta: oci upload %q: %w", id, err)
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	if _, _, err := s.ociUploadState(ctx, id, n); err != nil {
		return err
	}
	return fmt.Errorf("meta: oci upload %q: %w", id, ErrOCIUploadClaimed)
}

// DeleteExpiredOCIUploads implements OCIWrites.
func (s *Postgres) DeleteExpiredOCIUploads(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM oci_uploads WHERE expires_at <= $1
		AND (claimed_until IS NULL OR claimed_until <= $1)`, toDB(now))
	if err != nil {
		return 0, fmt.Errorf("meta: expired oci uploads: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// DeleteOCIManifest implements OCIWrites. The manifest row is locked FOR
// UPDATE first: a PutOCIManifest that references it, or points a tag at
// it, holds the row FOR SHARE to its commit, so the delete waits for it
// and then, in statements of its own (READ COMMITTED takes a fresh
// snapshot for each), sees the reference or tag it added; a put that
// comes later waits for the delete and then finds the row gone.
func (s *Postgres) DeleteOCIManifest(ctx context.Context, d OCIManifestDelete) ([]string, error) {
	what := fmt.Sprintf("oci manifest %s %q %s", d.Repo, d.Name, d.Digest)
	if !storable(d.Repo) || !storable(d.Name) || d.Digest.IsZero() {
		return nil, errOCINotFound("%s", what)
	}
	var tags []string
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR UPDATE`,
			d.Repo, d.Name, d.Digest[:]).Scan(&one)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		if err := ociReferenced(ctx, tx, d.Repo, d.Name, OCIRefManifest, d.Digest); err != nil {
			return err
		}
		if err := lockOCITagsOf(ctx, tx, d.Repo, d.Name, d.Digest); err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		rows, err := tx.Query(ctx, `DELETE FROM oci_tags WHERE repo = $1 AND name = $2 AND digest = $3 RETURNING tag`,
			d.Repo, d.Name, d.Digest[:])
		if err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		tags, err = collect(rows, func(row pgx.Row) (string, error) {
			var t string
			err := row.Scan(&t)
			return t, err
		})
		if err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		for _, t := range tags {
			if MatchOCITag(d.Immutable, t) {
				return fmt.Errorf("meta: %w", &OCITagImmutableError{Repo: d.Repo, Name: d.Name, Tag: t})
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND parent = $3`,
			d.Repo, d.Name, d.Digest[:]); err != nil {
			return fmt.Errorf("meta: %s: references: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3`,
			d.Repo, d.Name, d.Digest[:]); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := deleteAccess(ctx, tx, d.Repo, d.Name, OCIDigestVersion(d.Digest)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		slices.Sort(tags)
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{d.Repo}, Name: d.Name, Version: OCIDigestVersion(d.Digest),
			Tags: tags, VersionDeleted: true})
	})
	if err != nil {
		return nil, err
	}
	return tags, nil
}

// ociReferenced returns an *OCIReferencedError when a manifest of image
// name references the content d of kind.
func ociReferenced(ctx context.Context, tx pgx.Tx, repo, name, kind string, d blob.Digest) error {
	var parent []byte
	err := tx.QueryRow(ctx, `SELECT parent FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND kind = $3 AND child = $4
		ORDER BY parent LIMIT 1`, repo, name, kind, d[:]).Scan(&parent)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("meta: oci %s %s of %s %q: references: %w", kind, d, repo, name, err)
	}
	by, err := digestFromDB(parent)
	if err != nil {
		return fmt.Errorf("meta: oci %s %s of %s %q: references: %w", kind, d, repo, name, err)
	}
	return fmt.Errorf("meta: %w", &OCIReferencedError{Repo: repo, Name: name, Digest: d, By: by})
}

// DeleteOCITag implements OCIWrites.
func (s *Postgres) DeleteOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error) {
	if !storable(repo) || !storable(name) || !storable(tag) {
		return blob.Digest{}, errOCINotFound("oci tag %s %s:%s", repo, name, tag)
	}
	what := fmt.Sprintf("oci tag %s %s:%s", repo, name, tag)
	var d blob.Digest
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var b []byte
		err := tx.QueryRow(ctx, `DELETE FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3 RETURNING digest`,
			repo, name, tag).Scan(&b)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		if d, err = digestFromDB(b); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{repo}, Name: name, Version: OCIDigestVersion(d), Tags: []string{tag}})
	})
	if err != nil {
		return blob.Digest{}, err
	}
	return d, nil
}

// DeleteOCIBlobLink implements OCIWrites. Like DeleteOCIManifest, it locks
// the link FOR UPDATE before it looks for references, so a concurrent put
// referencing the blob (which holds the link FOR SHARE) is either seen or
// refused.
func (s *Postgres) DeleteOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) error {
	what := fmt.Sprintf("oci blob link %s %q %s", repo, name, d)
	if !storable(repo) || !storable(name) || d.IsZero() {
		return errOCINotFound("%s", what)
	}
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3 FOR UPDATE`,
			repo, name, d[:]).Scan(&one)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		if err := ociReferenced(ctx, tx, repo, name, OCIRefBlob, d); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3`, repo, name, d[:]); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// ListOCIReferrers implements OCIWrites.
func (s *Postgres) ListOCIReferrers(ctx context.Context, f OCIReferrerFilter) ([]OCIManifest, error) {
	if f.Repo == "" || f.Name == "" || f.Subject.IsZero() || !storable(f.Repo) || !storable(f.Name) || !storable(f.ArtifactType) {
		return []OCIManifest{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	after := []byte{} // sorts before every digest; nil would be NULL
	if !f.After.IsZero() {
		after = f.After[:]
	}
	rows, err := s.pool.Query(ctx, `SELECT `+ociManifestColumns+` FROM oci_manifests
		WHERE repo = $1 AND name = $2 AND subject = $3 AND ($4 = '' OR artifact_type = $4) AND digest > $6
		ORDER BY digest LIMIT $5`, f.Repo, f.Name, f.Subject[:], f.ArtifactType, int64(limit), after)
	if err != nil {
		return nil, fmt.Errorf("meta: oci referrers of %s %q %s: %w", f.Repo, f.Name, f.Subject, err)
	}
	out, err := collect(rows, scanOCIManifest(f.Repo, f.Name))
	if err != nil {
		return nil, fmt.Errorf("meta: oci referrers of %s %q %s: %w", f.Repo, f.Name, f.Subject, err)
	}
	return out, nil
}
