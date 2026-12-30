package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// OCI content is keyed and ordered in byte order: migration 0008 declares
// names and tags COLLATE "C".

const ociManifestColumns = `digest, media_type, artifact_type, subject, annotations, size, created_at, created_by`

func scanOCIManifest(repo, name string) func(pgx.Row) (OCIManifest, error) {
	return func(row pgx.Row) (OCIManifest, error) {
		m := OCIManifest{Repo: repo, Name: name}
		var digest, subject []byte
		var created time.Time
		if err := row.Scan(&digest, &m.MediaType, &m.ArtifactType, &subject, &m.Annotations, &m.Size, &created, &m.CreatedBy); err != nil {
			return OCIManifest{}, err
		}
		var err error
		if m.Digest, err = digestFromDB(digest); err != nil {
			return OCIManifest{}, err
		}
		if subject != nil {
			if m.Subject, err = digestFromDB(subject); err != nil {
				return OCIManifest{}, err
			}
		}
		m.CreatedAt = fromDB(created)
		return m, nil
	}
}

// PutOCIManifest implements OCI. Each reference is checked with its row
// locked FOR SHARE to the commit, in sorted order, so a concurrent delete
// of a referenced blob link or manifest waits for this transaction and
// then sees the reference. The manifest and tag rows are inserted with ON
// CONFLICT DO NOTHING: of two transactions inserting the same key the
// second waits for the first, then finds the row and decides from it.
func (s *Postgres) PutOCIManifest(ctx context.Context, p OCIManifestPut) (OCIPutResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return OCIPutResult{}, err
	}
	m := p.Manifest
	what := fmt.Sprintf("oci manifest %s %q %s", m.Repo, m.Name, m.Digest)
	var res OCIPutResult
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res = OCIPutResult{}
		// The blob guard runs first: its locks precede every read (ADR
		// 0038 TX-1).
		tok, err := s.guard(ctx, tx, BlobRef{Digest: m.Digest, Pin: p.Pin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := setQuota(ctx, tx, m.Repo, p.MaxBytes); err != nil {
			return err
		}
		if err := claimOCIName(ctx, tx, m.Repo, m.Name, p.Time, p.Actor); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := setNamespaceQuotas(ctx, tx, m.Repo, p.NamespaceMaxBytes); err != nil {
			return err
		}
		if err := lockOCIRefs(ctx, tx, m, p.Refs, what); err != nil {
			return err
		}
		tag, err := insertOCIManifest(ctx, tx, tok, m)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if res.Created = tag.RowsAffected() == 1; res.Created {
			if err := insertOCIRefs(ctx, tx, m, p.Refs, what); err != nil {
				return err
			}
		} else if err := lockOCIManifest(ctx, tx, m, what); err != nil {
			return err
		}
		// Tag takes its place among Tags, so that every put locks tag rows
		// in byte order whichever field names them.
		tags := p.Tags
		if p.Tag != "" {
			i, _ := slices.BinarySearchFunc(tags, p.Tag, func(t OCITagPut, tag string) int { return cmp.Compare(t.Tag, tag) })
			tags = slices.Insert(slices.Clone(tags), i, OCITagPut{Tag: p.Tag, Move: p.MoveTag})
		}
		for _, t := range tags {
			old, err := putOCITag(ctx, tx, p, t.Tag, t.Move)
			switch {
			case err != nil:
				return err
			case t.Tag == p.Tag:
				res.Moved = old
			case !old.IsZero():
				res.MovedTags = append(res.MovedTags, OCITagMove{Tag: t.Tag, From: old})
			}
		}
		if !res.Created && len(tags) == 0 {
			return nil // The manifest was there: nothing changed.
		}
		e := StoreEvent{Type: EventPublished, Repos: []string{m.Repo}, Name: m.Name, Version: OCIDigestVersion(m.Digest),
			Replaced: !res.Moved.IsZero() || len(res.MovedTags) > 0, Actor: p.Actor}
		for _, t := range tags {
			e.Tags = append(e.Tags, t.Tag)
		}
		return s.emit(ctx, tx, e)
	})
	if err != nil {
		return OCIPutResult{}, err
	}
	return res, nil
}

// lockOCIRefs checks that the image of m holds each of refs, in their order,
// and locks its row FOR SHARE to the commit.
func lockOCIRefs(ctx context.Context, tx pgx.Tx, m OCIManifest, refs []OCIRef, what string) error {
	b := &pgx.Batch{}
	for _, r := range refs {
		if r.Kind == OCIRefManifest {
			b.Queue(`SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`, m.Repo, m.Name, r.Digest[:])
		} else {
			b.Queue(shareOCIBlobLinkSQL, m.Repo, m.Name, r.Digest[:])
		}
	}
	return sendBatch(ctx, tx, b, what, func(res pgx.BatchResults, n int) error {
		r := refs[n]
		var one int
		err := res.QueryRow().Scan(&one)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("meta: %w", &OCIRefUnknownError{Repo: m.Repo, Name: m.Name, Ref: r})
		case err != nil:
			return fmt.Errorf("meta: %s: reference %s %s: %w", what, r.Kind, r.Digest, err)
		}
		return nil
	})
}

// shareOCIBlobLinkSQL locks the link of blob $3 to image $2 of repository $1
// FOR SHARE to the commit, which a delete of it waits for. It returns a row
// if there is such a link.
const shareOCIBlobLinkSQL = `SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`

// insertOCIRefs records refs as what m, just inserted, references.
func insertOCIRefs(ctx context.Context, tx pgx.Tx, m OCIManifest, refs []OCIRef, what string) error {
	b := &pgx.Batch{}
	for _, r := range refs {
		b.Queue(`INSERT INTO oci_manifest_refs (repo, name, parent, kind, child)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, m.Repo, m.Name, m.Digest[:], r.Kind, r.Digest[:])
	}
	return sendBatch(ctx, tx, b, what, func(res pgx.BatchResults, n int) error {
		if _, err := res.Exec(); err != nil {
			return fmt.Errorf("meta: %s: reference %s %s: %w", what, refs[n].Kind, refs[n].Digest, err)
		}
		return nil
	})
}

// lockOCIManifest locks the existing row of m FOR SHARE to the commit, so
// that a concurrent DeleteOCIManifest, which locks it FOR UPDATE, cannot
// remove it while this transaction points a tag at it. When that delete
// committed first the row is gone, and the put fails with an error
// wrapping ErrConflict for the client to retry.
func lockOCIManifest(ctx context.Context, tx pgx.Tx, m OCIManifest, what string) error {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
		m.Repo, m.Name, m.Digest[:]).Scan(&one)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("meta: %s: deleted by a concurrent request: %w", what, ErrConflict)
	case err != nil:
		return fmt.Errorf("meta: %s: %w", what, err)
	}
	return nil
}

// putOCITagAttempts bounds how often putOCITag starts over after a
// concurrent delete removed the tag row it was about to read.
const putOCITagAttempts = 4

// putOCITag points tag at p's manifest within the put's transaction, moving
// it from another manifest when move allows. It returns the manifest the
// tag pointed at before when the put moved it, or zero.
//
// An insert that finds the tag's row does nothing and the row is then
// read FOR UPDATE. A delete of the manifest the tag points at (or of the
// tag) may hold that row and remove it at its commit: the read waits,
// then finds no row, and the insert is tried again, which now succeeds
// unless another put got there first.
func putOCITag(ctx context.Context, tx pgx.Tx, p OCIManifestPut, tag string, move bool) (blob.Digest, error) {
	m := p.Manifest
	what := fmt.Sprintf("oci tag %s %s:%s", m.Repo, m.Name, tag)
	var b []byte
	for attempt := 1; ; attempt++ {
		ins, err := tx.Exec(ctx, `INSERT INTO oci_tags (repo, name, tag, digest, updated_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (repo, name, tag) DO NOTHING`, m.Repo, m.Name, tag, m.Digest[:], p.Time)
		if err != nil {
			return blob.Digest{}, fmt.Errorf("meta: %s: %w", what, err)
		}
		if ins.RowsAffected() == 1 {
			return blob.Digest{}, nil
		}
		err = tx.QueryRow(ctx, `SELECT digest FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3 FOR UPDATE`,
			m.Repo, m.Name, tag).Scan(&b)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return blob.Digest{}, fmt.Errorf("meta: %s: %w", what, err)
		}
		if attempt == putOCITagAttempts {
			return blob.Digest{}, fmt.Errorf("meta: %s: deleted by concurrent requests %d times: %w", what, attempt, ErrConflict)
		}
	}
	old, err := digestFromDB(b)
	switch {
	case err != nil:
		return blob.Digest{}, fmt.Errorf("meta: %s: %w", what, err)
	case old == m.Digest:
		// Pushed again: a push is what keep_last_tags ranks by (ADR 0040).
		if _, err := tx.Exec(ctx, `UPDATE oci_tags SET updated_at = GREATEST(updated_at, $4) WHERE repo = $1 AND name = $2 AND tag = $3`,
			m.Repo, m.Name, tag, p.Time); err != nil {
			return blob.Digest{}, fmt.Errorf("meta: %s: %w", what, err)
		}
		return blob.Digest{}, nil
	case !move:
		return blob.Digest{}, fmt.Errorf("meta: %w", &OCITagExistsError{Repo: m.Repo, Name: m.Name, Tag: tag, Digest: old})
	}
	if _, err := tx.Exec(ctx, `UPDATE oci_tags SET digest = $4, updated_at = $5 WHERE repo = $1 AND name = $2 AND tag = $3`,
		m.Repo, m.Name, tag, m.Digest[:], p.Time); err != nil {
		return blob.Digest{}, fmt.Errorf("meta: %s: %w", what, err)
	}
	return old, nil
}

// lockOCITagsOf locks the tags of image name that point at manifest d FOR
// UPDATE in byte order, the order a put sets its tags in. A delete of the manifest calls it before it deletes those tags: a
// put moving several of them elsewhere then waits for the delete or is
// waited for, where a DELETE taking them in scan order could hold one the
// put wants while wanting one the put holds. The repository's usage row
// is locked first: a put of a new manifest holds it (the usage trigger of
// its insert) before it sets a tag, and the delete's own trigger would
// otherwise take it after the tags.
func lockOCITagsOf(ctx context.Context, tx pgx.Tx, repo, name string, d blob.Digest) error {
	if err := lockUsage(ctx, tx, repo); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT tag FROM oci_tags WHERE repo = $1 AND name = $2 AND digest = $3 ORDER BY tag FOR UPDATE`,
		repo, name, d[:])
	if err != nil {
		return err
	}
	rows.Close()
	return rows.Err()
}

// GetOCIManifest implements OCI.
func (s *Postgres) GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (OCIManifest, error) {
	if !storable(repo) || !storable(name) || d.IsZero() {
		return OCIManifest{}, errOCINotFound("oci manifest %s %q %s", repo, name, d)
	}
	m, err := scanOCIManifest(repo, name)(s.pool.QueryRow(ctx, `SELECT `+ociManifestColumns+`
		FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3`, repo, name, d[:]))
	if err != nil {
		return OCIManifest{}, wrapRead(err, "oci manifest %s %q %s", repo, name, d)
	}
	return m, nil
}

// GetOCITag implements OCI.
func (s *Postgres) GetOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error) {
	if !storable(repo) || !storable(name) || !storable(tag) {
		return blob.Digest{}, errOCINotFound("oci tag %s %s:%s", repo, name, tag)
	}
	var b []byte
	err := s.pool.QueryRow(ctx, `SELECT digest FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3`, repo, name, tag).Scan(&b)
	if err != nil {
		return blob.Digest{}, wrapRead(err, "oci tag %s %s:%s", repo, name, tag)
	}
	d, err := digestFromDB(b)
	if err != nil {
		return blob.Digest{}, fmt.Errorf("meta: oci tag %s %s:%s: %w", repo, name, tag, err)
	}
	return d, nil
}

// ListOCITags implements OCI.
func (s *Postgres) ListOCITags(ctx context.Context, f OCITagFilter) ([]string, error) {
	if f.Repo == "" || f.Name == "" || !storable(f.Repo) || !storable(f.Name) || !storable(f.After) {
		return []string{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT tag FROM oci_tags WHERE repo = $1 AND name = $2 AND tag > $3
		ORDER BY tag LIMIT $4`, f.Repo, f.Name, f.After, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: oci tags of %s %q: %w", f.Repo, f.Name, err)
	}
	out, err := collect(rows, func(row pgx.Row) (string, error) {
		var tag string
		err := row.Scan(&tag)
		return tag, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: oci tags of %s %q: %w", f.Repo, f.Name, err)
	}
	return out, nil
}

// claimOCIName claims image name of repo in hosted_names, as the first
// publish of an npm or PyPI name does (ADR 0041, as amended): every write
// that makes a name exist (an upload session, a blob link, a manifest)
// calls it in its transaction, and it reports the claim it inserts
// (ReportClaimInserted). The claim of an earlier write is kept, with
// its time and actor, and share-locked to the commit, so a concurrent
// DeleteHostedClaim is ordered with the write: the release either sees
// what this transaction wrote and fails, or commits first, and the claim
// is then inserted anew. A share lock, not PutHosted's update, because the
// layers of one image are pushed in parallel and must not queue on the
// claim, nor write a change of it to the replication feed each.
func claimOCIName(ctx context.Context, tx pgx.Tx, repo, name string, at time.Time, by string) error {
	return claimOCINameLocked(ctx, tx, repo, name, at, by, "FOR SHARE")
}

// claimOCINameLocked is claimOCIName with the claim locked as lock says:
// "FOR SHARE" as every push takes it, or "FOR UPDATE", which waits for
// the pushes of the image in flight and holds later ones off to the
// commit (PromoteOCI, for its check of the target).
func claimOCINameLocked(ctx context.Context, tx pgx.Tx, repo, name string, at time.Time, by, lock string) error {
	// A release that commits between the insert and the lock leaves no
	// row to lock: claim again. Twice is the release and one retry;
	// a third miss means releases keep interleaving, which the caller's
	// transaction retry handles no better.
	for range 3 {
		if tag, err := tx.Exec(ctx, `INSERT INTO hosted_names (repo, name, claimed_at, claimed_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT (repo, name) DO NOTHING`, repo, name, toDB(at), by); err != nil {
			return fmt.Errorf("claim: %w", err)
		} else if tag.RowsAffected() > 0 {
			ReportClaimInserted(ctx)
		}
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM hosted_names WHERE repo = $1 AND name = $2 `+lock, repo, name).Scan(&one)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("claim: %w", err)
		}
	}
	return fmt.Errorf("claim: the name was released three times while it was claimed: %w", ErrConflict)
}

// catalogOCINamesSQL walks the distinct names of a table's (repo, name) index
// one probe at a time, so that a name with many rows costs as much as one
// with a single row, and stops at the first name past the prefix. $1 is the
// repository, $2 the cursor, $3 the prefix and $4 the limit.
func catalogOCINamesSQL(table, manifests string) string {
	next := func(after string) string {
		return `SELECT t.name COLLATE "C" AS name FROM ` + table + ` t WHERE t.repo = $1 AND ` + after + ` ORDER BY t.name COLLATE "C" LIMIT 1`
	}
	return `WITH RECURSIVE names(name, i) AS (
			SELECT f.name, 1::bigint FROM (` + next(`t.name COLLATE "C" > $2 AND t.name COLLATE "C" >= $3`) + `) f
			UNION ALL
			SELECT (` + next(`t.name COLLATE "C" > n.name`) + `), n.i + 1
				FROM names n WHERE starts_with(n.name, $3) AND n.i < $4
		)
		SELECT n.name, EXISTS (` + manifests + `) FROM names n WHERE starts_with(n.name, $3) ORDER BY n.i`
}

var (
	// Every write of an oci repository claims its image name, so
	// hosted_names holds every name there is.
	catalogHostedOCINames = catalogOCINamesSQL("hosted_names", `SELECT 1 FROM oci_manifests m WHERE m.repo = $1 AND m.name = n.name`)
	// The primary key orders names by the default collation, so the
	// comparison has to use it for the key to find them.
	catalogCachedOCINames = catalogOCINamesSQL("artifacts", `SELECT 1 FROM artifacts a WHERE a.repo = $1 AND a.ecosystem = 'oci'
			AND a.name = n.name COLLATE "default" AND a.filename = '`+OCICachedManifestFilename+`'`)
)

// CatalogOCINames implements OCI.
func (s *Postgres) CatalogOCINames(ctx context.Context, f OCICatalogFilter) ([]OCICatalogName, error) {
	out := []OCICatalogName{}
	if f.Repo == "" || !storable(f.Repo) || !storable(f.Prefix) || !storable(f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	q := catalogHostedOCINames
	if f.Cached {
		q = catalogCachedOCINames
	}
	rows, err := s.pool.Query(ctx, q, f.Repo, f.After, f.Prefix, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: catalog names of %s: %w", f.Repo, err)
	}
	defer rows.Close()
	for rows.Next() {
		var n OCICatalogName
		if err := rows.Scan(&n.Name, &n.Manifests); err != nil {
			return nil, fmt.Errorf("meta: catalog names of %s: %w", f.Repo, err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: catalog names of %s: %w", f.Repo, err)
	}
	return out, nil
}

// HasOCIName implements OCI.
func (s *Postgres) HasOCIName(ctx context.Context, repo, name string) (bool, error) {
	if !storable(repo) || !storable(name) {
		return false, nil
	}
	var found bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2)
		OR EXISTS (SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2)
		OR EXISTS (SELECT 1 FROM hosted_names WHERE repo = $1 AND name = $2)`, repo, name).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("meta: oci image %s %q: %w", repo, name, err)
	}
	return found, nil
}

// LinkOCIBlob implements OCI.
func (s *Postgres) LinkOCIBlob(ctx context.Context, l OCIBlobLink) error {
	l, err := l.Normalize()
	if err != nil {
		return err
	}
	what := fmt.Sprintf("oci blob link %s %q %s", l.Repo, l.Name, l.Digest)
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, BlobRef{Digest: l.Digest, Pin: l.Pin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := setQuota(ctx, tx, l.Repo, l.MaxBytes); err != nil {
			return err
		}
		if err := claimOCIName(ctx, tx, l.Repo, l.Name, l.CreatedAt, l.CreatedBy); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := setNamespaceQuotas(ctx, tx, l.Repo, l.NamespaceMaxBytes); err != nil {
			return err
		}
		if err := insertOCIBlobLink(ctx, tx, tok, l); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// GetOCIBlobLink implements OCI.
func (s *Postgres) GetOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (OCIBlobLink, error) {
	if !storable(repo) || !storable(name) || d.IsZero() {
		return OCIBlobLink{}, errOCINotFound("oci blob link %s %q %s", repo, name, d)
	}
	l := OCIBlobLink{Repo: repo, Name: name, Digest: d}
	var created time.Time
	var size pgtype.Int8
	err := s.pool.QueryRow(ctx, `SELECT created_at, created_by, size FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3`,
		repo, name, d[:]).Scan(&created, &l.CreatedBy, &size)
	if err != nil {
		return OCIBlobLink{}, wrapRead(err, "oci blob link %s %q %s", repo, name, d)
	}
	l.CreatedAt = fromDB(created)
	l.Size = size.Int64
	return l, nil
}

// ListOCIIndexes implements OCI.
func (s *Postgres) ListOCIIndexes(ctx context.Context, repo, name string, child blob.Digest, limit int) ([]blob.Digest, error) {
	out := []blob.Digest{}
	if !storable(repo) || !storable(name) || child.IsZero() {
		return out, nil
	}
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	what := fmt.Sprintf("oci indexes listing %s in %s %q", child, repo, name)
	rows, err := s.pool.Query(ctx, `SELECT parent FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND kind = $3 AND child = $4
		ORDER BY parent LIMIT $5`, repo, name, OCIRefManifest, child[:], int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, fmt.Errorf("meta: %s: %w", what, err)
		}
		d, err := digestFromDB(b)
		if err != nil {
			return nil, fmt.Errorf("meta: %s: %w", what, err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	return out, nil
}
