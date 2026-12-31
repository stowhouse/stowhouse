package meta

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// The only SQL that inserts or updates a registered blob reference column
// (BlobRefColumns) lives in this file, and every helper takes the
// blobguard.Token of its transaction and checks it covers each digest it
// writes (G-5, G-6). TestRegisteredWritesUseHelpers fails if such SQL
// appears in any other file of the package.

// guard runs the blob guard in tx for refs (a zero digest is skipped: a
// negative document has none).
func (s *Postgres) guard(ctx context.Context, tx pgx.Tx, refs ...BlobRef) (*blobguard.Token, error) {
	kept := refs[:0:0]
	for _, r := range refs {
		if !r.Digest.IsZero() {
			kept = append(kept, r)
		}
	}
	return blobguard.Guard(ctx, tx, s.guardSpec(), kept)
}

// upsertDocument writes d (insert, or replace the row of its key).
func upsertDocument(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, d Document) error {
	if !d.Digest.IsZero() {
		if err := tok.Check(tx, d.Digest); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO documents
		(repo, key, etag, last_modified, content_type, fetched_at, not_found, digest, size)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (repo, key) DO UPDATE SET
			etag = EXCLUDED.etag, last_modified = EXCLUDED.last_modified,
			content_type = EXCLUDED.content_type, fetched_at = EXCLUDED.fetched_at,
			not_found = EXCLUDED.not_found, digest = EXCLUDED.digest, size = EXCLUDED.size`,
		d.Repo, d.Key, raw(d.ETag), raw(d.LastModified), raw(d.ContentType), toDB(d.FetchedAt),
		d.NotFound, nullDigest(d.Digest), d.Size)
	return err
}

// upsertArtifact writes a (insert, or replace the row of its key keeping
// its created_at).
func upsertArtifact(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, a Artifact) error {
	if err := tok.Check(tx, a.Digest); err != nil {
		return err
	}
	c := a.Coordinates
	_, err := tx.Exec(ctx, `INSERT INTO artifacts
		(repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at, sha1, licences)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (repo, ecosystem, name, version, filename) DO UPDATE SET
			digest = EXCLUDED.digest, size = EXCLUDED.size, upstream_url = EXCLUDED.upstream_url,
			sha1 = COALESCE(EXCLUDED.sha1, CASE WHEN artifacts.digest = EXCLUDED.digest THEN artifacts.sha1 END),
			licences = COALESCE(EXCLUDED.licences, CASE WHEN artifacts.digest = EXCLUDED.digest THEN artifacts.licences END)`,
		a.Repo, c.Ecosystem, c.Name, c.Version, a.Filename, a.Digest[:], a.Size, a.UpstreamURL, toDB(a.CreatedAt), nullSHA1(a.SHA1), nullLicences(a.Licences))
	return err
}

// hostedFileArgs are the arguments of insertHostedFile and
// replaceHostedFile, in their placeholders' order. The file's time and
// actor are the publish's (Normalize sets them) unless it keeps its own
// (KeepFileTimes).
func hostedFileArgs(p HostedPublish, f HostedFile) ([]any, error) {
	properties, err := propertiesToDB(f.Properties)
	return []any{p.Repo, f.Path, p.Name, nullString(f.Version), f.Digest[:], f.Size, f.ContentType, f.SHA1, f.SHA512, f.CreatedAt, f.CreatedBy, properties}, err
}

// insertHostedFile inserts f unless its path exists (ON CONFLICT DO
// NOTHING); the tag tells which.
func insertHostedFile(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p HostedPublish, f HostedFile) (pgconn.CommandTag, error) {
	if err := tok.Check(tx, f.Digest); err != nil {
		return pgconn.CommandTag{}, err
	}
	args, err := hostedFileArgs(p, f)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return tx.Exec(ctx, `INSERT INTO hosted_files (repo, `+hostedFileColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (repo, path) DO NOTHING`, args...)
}

// replaceHostedFile overwrites the file at f's path (a redeploy), whose
// row the caller locked. With p.KeepNewerFileTimes the stored time stays
// when it is later than f's.
func replaceHostedFile(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p HostedPublish, f HostedFile) error {
	if err := tok.Check(tx, f.Digest); err != nil {
		return err
	}
	createdAt := "$10"
	if p.KeepNewerFileTimes {
		createdAt = "GREATEST(created_at, $10)"
	}
	args, err := hostedFileArgs(p, f)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE hosted_files SET name = $3, version = $4, digest = $5, size = $6,
		content_type = $7, sha1 = $8, sha512 = $9, created_at = `+createdAt+`, created_by = $11, properties = $12
		WHERE repo = $1 AND path = $2`, args...)
	return err
}

// insertOCIManifest inserts m unless the image holds it (ON CONFLICT DO
// NOTHING); the tag tells which.
func insertOCIManifest(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, m OCIManifest) (pgconn.CommandTag, error) {
	if err := tok.Check(tx, m.Digest); err != nil {
		return pgconn.CommandTag{}, err
	}
	return tx.Exec(ctx, `INSERT INTO oci_manifests (repo, name, `+ociManifestColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (repo, name, digest) DO NOTHING`,
		m.Repo, m.Name, m.Digest[:], m.MediaType, m.ArtifactType, nullDigest(m.Subject), m.Annotations, m.Size, m.CreatedAt, m.CreatedBy)
}

// emptyBlob is the digest of the blob of no bytes.
var emptyBlob = blob.Sum(nil)

// insertOCIBlobLink links l, keeping an existing link. A Size of 0 is
// stored as NULL (unmeasured), so the usage reconcile measures it: a writer
// that does not know the size (a bundle import) leaves it 0 (ADR 0044,
// section 5).
func insertOCIBlobLink(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, l OCIBlobLink) error {
	b := &pgx.Batch{}
	if err := queueOCIBlobLink(b, tx, tok, l); err != nil {
		return err
	}
	return tx.SendBatch(ctx, b).Close()
}

// queueOCIBlobLink queues insertOCIBlobLink's statement in b, a batch to
// send in tx.
func queueOCIBlobLink(b *pgx.Batch, tx pgx.Tx, tok *blobguard.Token, l OCIBlobLink) error {
	if err := tok.Check(tx, l.Digest); err != nil {
		return err
	}
	// Size 0 is unknown and stored unmeasured, except for the empty blob,
	// whose size its digest tells.
	var size *int64
	if l.Size > 0 || l.Digest == emptyBlob {
		size = &l.Size
	}
	b.Queue(`INSERT INTO oci_blob_links (repo, name, digest, created_at, created_by, size)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (repo, name, digest) DO NOTHING`,
		l.Repo, l.Name, l.Digest[:], l.CreatedAt, l.CreatedBy, size)
	return nil
}

// insertOCIUpload inserts session u, within its principal's cap of
// maxOpen open sessions; the tag tells whether it did.
func insertOCIUpload(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, u OCIUpload, maxOpen int) (pgconn.CommandTag, error) {
	if err := tok.Check(tx, u.Chunks...); err != nil {
		return pgconn.CommandTag{}, err
	}
	return tx.Exec(ctx, `INSERT INTO oci_uploads (id, repo, name, size, chunks, created_by, created_at, expires_at)
		SELECT $1::text, $2::text, $3::text, $4::bigint, $5::bytea[], $6::text, $7::timestamptz, $8::timestamptz
		WHERE $9::int <= 0 OR (SELECT count(*) FROM oci_uploads WHERE created_by = $6 AND expires_at > $7) < $9::int
		ON CONFLICT (id) DO NOTHING`, u.ID, u.Repo, u.Name, u.Size, chunksToDB(u.Chunks), u.CreatedBy, u.CreatedAt, u.ExpiresAt, maxOpen)
}

// appendOCIUploadChunk appends a's chunk to its session if the offset
// matches and no claim is live; no row means it did not.
func appendOCIUploadChunk(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, a OCIUploadAppend) (OCIUpload, error) {
	if err := tok.Check(tx, a.Chunk); err != nil {
		return OCIUpload{}, err
	}
	now := toDB(a.Now)
	return scanOCIUpload(a.ID)(tx.QueryRow(ctx, `UPDATE oci_uploads
		SET size = size + $3, chunks = array_append(chunks, $4::bytea), expires_at = $5
		WHERE id = $1 AND size = $2 AND expires_at > $6 AND (claimed_until IS NULL OR claimed_until <= $6)
		RETURNING `+ociUploadColumns, a.ID, a.Offset, a.Size, a.Chunk[:], toDB(a.ExpiresAt), now))
}

// upsertAttestation writes a, or updates the row of its identity.
func upsertAttestation(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, a Attestation, root any) (Attestation, error) {
	if err := tok.Check(tx, a.BundleDigest); err != nil {
		return Attestation{}, err
	}
	c := a.Coordinates
	return scanAttestation(tx.QueryRow(ctx, `INSERT INTO attestations
		(ecosystem, name, version, artifact_digest, predicate_type, bundle_digest, bundle_size, source, verified,
		 result, trusted_root_id, verified_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (ecosystem, name, version, artifact_digest, bundle_digest) DO UPDATE SET
			predicate_type = EXCLUDED.predicate_type, source = EXCLUDED.source, verified = EXCLUDED.verified,
			result = EXCLUDED.result, trusted_root_id = EXCLUDED.trusted_root_id, verified_at = EXCLUDED.verified_at
		RETURNING `+attestationColumns,
		c.Ecosystem, c.Name, c.Version, a.ArtifactDigest, a.PredicateType, a.BundleDigest[:], a.BundleSize, a.Source,
		a.Verified, []byte(a.Result), root, nullTime(a.VerifiedAt), toDB(a.CreatedAt)))
}

// existingRefs are refs claiming existing references for ds.
func existingRefs(ds []blob.Digest) []BlobRef {
	refs := make([]BlobRef, len(ds))
	for i, d := range ds {
		refs[i] = BlobRef{Digest: d}
	}
	return refs
}

// promotedFileArgs are the arguments of insertPromotedFile and
// replacePromotedFile, in their placeholders' order: f as the target is to
// hold it, with the source's publish time and publisher. Only a file of no
// version has properties of its own.
func promotedFileArgs(f HostedFile) ([]any, error) {
	var properties any
	if f.Version == "" {
		var err error
		if properties, err = propertiesToDB(f.Properties); err != nil {
			return nil, err
		}
	}
	return []any{f.Repo, f.Path, f.Name, nullString(f.Version), f.Digest[:], f.Size, f.ContentType, f.SHA1, f.SHA512, toDB(f.CreatedAt), f.CreatedBy, properties}, nil
}

// insertPromotedFile inserts f, a promotion's copy, unless its path exists
// (ON CONFLICT DO NOTHING); the tag tells which.
func insertPromotedFile(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, f HostedFile) (pgconn.CommandTag, error) {
	if err := tok.Check(tx, f.Digest); err != nil {
		return pgconn.CommandTag{}, err
	}
	args, err := promotedFileArgs(f)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return tx.Exec(ctx, `INSERT INTO hosted_files (repo, `+hostedFileColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (repo, path) DO NOTHING`, args...)
}

// replacePromotedFile overwrites the file at f's path with f, a promotion's
// copy (one that redeploys).
func replacePromotedFile(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, f HostedFile) error {
	if err := tok.Check(tx, f.Digest); err != nil {
		return err
	}
	args, err := promotedFileArgs(f)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE hosted_files SET name = $3, version = $4, digest = $5, size = $6,
		content_type = $7, sha1 = $8, sha512 = $9, created_at = $10, created_by = $11, properties = $12
		WHERE repo = $1 AND path = $2`, args...)
	return err
}

// insertSBOM inserts sb's row and returns it as stored.
func insertSBOM(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, sb SBOM) (SBOM, error) {
	if err := tok.Check(tx, sb.DocumentDigest); err != nil {
		return SBOM{}, err
	}
	c := sb.Coordinates
	return scanSBOM(tx.QueryRow(ctx, `INSERT INTO sboms
		(ecosystem, name, version, artifact_digest, format, spec_version, document_name, tool, document_digest,
		 document_size, components, source, created_at, created_by, encoding)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, COALESCE(NULLIF($15::text, ''), 'json'))
		RETURNING `+sbomColumns,
		c.Ecosystem, c.Name, c.Version, sb.ArtifactDigest[:], sb.Format, sb.SpecVersion, sb.Name, sb.Tool,
		sb.DocumentDigest[:], sb.DocumentSize, sb.Components, sb.Source, toDB(sb.CreatedAt), sb.CreatedBy, sb.Encoding))
}

// insertBundleImport inserts the run b and returns its id.
func insertBundleImport(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, b BundleImport) (int64, error) {
	if err := tok.Check(tx, b.ManifestDigest, b.SignatureDigest); err != nil {
		return 0, err
	}
	var id int64
	err := tx.QueryRow(ctx, `INSERT INTO bundle_imports
		(bundle_id, manifest_digest, signature_digest, key_id, options, state, progress_kind, progress_records,
		 counts, error, started_at, finished_at, actor)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id`,
		b.BundleID, b.ManifestDigest[:], b.SignatureDigest[:], b.KeyID, []byte(importJSON(b.Options)), b.State,
		b.ProgressKind, b.ProgressRecords, []byte(importJSON(b.Counts)), b.Error, toDB(b.StartedAt), nullTime(b.FinishedAt),
		b.Actor).Scan(&id)
	return id, err
}

// insertTrashEntry writes e, an entry of the trash (ADR 0137), with the
// rows that reference its files' blobs, and returns its id. The token
// must cover every one of them: a delete proves each by the reference of
// the hosted_files row it is about to remove.
func insertTrashEntry(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, e TrashEntry) (int64, error) {
	ds := e.Content.Digests()
	if err := tok.Check(tx, ds...); err != nil {
		return 0, err
	}
	content, err := encodeTrashContent(e.Content)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO trash_entries
		(repo, kind, name, version, deleted_at, deleted_by, cause, expires_at, files, size, content)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
		e.Repo, e.Kind, e.Name, e.Version, toDB(e.DeletedAt), e.DeletedBy, e.Cause, toDB(e.ExpiresAt), e.Files, e.Size, content).Scan(&id)
	if err != nil {
		return 0, err
	}
	raw := make([][]byte, len(ds))
	for i, d := range ds {
		raw[i] = d[:]
	}
	_, err = tx.Exec(ctx, `INSERT INTO trash_blobs (entry, repo, digest) SELECT $1, $2, unnest($3::bytea[])`, id, e.Repo, raw)
	return id, err
}
