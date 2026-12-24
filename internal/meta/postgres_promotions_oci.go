package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// PromoteOCI implements Promotions. The blob guard runs first (TX-1) on
// every digest p copies, each proved by the source's rows, as for
// PromoteHosted. The source rows are then locked FOR SHARE, which a
// DeleteOCIManifest, DeleteOCIBlobLink or DeleteOCITag of them waits for,
// links and manifests in digest order as PutOCIManifest locks its
// references, then the tags. The target's rows are inserted with ON
// CONFLICT DO NOTHING; one the target held already is locked FOR SHARE as
// PutOCIManifest locks its references, so a concurrent delete in the
// target cannot remove what a copied manifest references. Before anything
// is written the target is compared with what the promotion was judged
// against (checkOCIPromotionTarget).
func (s *Postgres) PromoteOCI(ctx context.Context, p OCIPromotion) (OCIPromoteResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return OCIPromoteResult{}, err
	}
	what := fmt.Sprintf("oci promotion %s %q %s to %s", p.From, p.Name, p.Version, p.To)
	var res OCIPromoteResult
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res = OCIPromoteResult{}
		tok, err := s.guard(ctx, tx, existingRefs(p.Digests())...)
		if err != nil {
			if errors.Is(err, ErrBlobUnpinned) {
				return fmt.Errorf("meta: %s: %w: %w", what, ErrSourceChanged, err)
			}
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := setQuota(ctx, tx, p.To, p.MaxBytes); err != nil {
			return err
		}
		// The promotion makes the name exist in the target, so it claims it
		// as a push does (ADR 0041, as amended): the target's proxies and
		// groups then treat the name as internal.
		// The claim is locked FOR UPDATE, where a push share-locks it: the
		// pushes of the image to the target in flight commit first and
		// later ones wait for this transaction, so nothing is added to the
		// image between the check of what was judged
		// (checkOCIPromotionTarget) and the commit.
		if err := claimOCINameLocked(ctx, tx, p.To, p.Name, p.Time, p.Actor, "FOR UPDATE"); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := setNamespaceQuotas(ctx, tx, p.To, p.NamespaceMaxBytes); err != nil {
			return err
		}
		if err := lockOCIPromotionSource(ctx, tx, p); err != nil {
			return err
		}
		if err := checkOCIPromotionTarget(ctx, tx, p); err != nil {
			return err
		}
		if res, err = writeOCIPromotion(ctx, tx, tok, p, what); err != nil {
			return err
		}
		return s.emit(ctx, tx, ociPromotedEvent(p, res.Promotion))
	})
	if err != nil {
		return OCIPromoteResult{}, err
	}
	return res, nil
}

// writeOCIPromotion copies what p names, locked and compared, into p.To, with
// the log row.
func writeOCIPromotion(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p OCIPromotion, what string) (OCIPromoteResult, error) {
	var res OCIPromoteResult
	for _, l := range p.Links {
		l.Repo = p.To
		if err := insertOCIBlobLink(ctx, tx, tok, l); err != nil {
			return res, fmt.Errorf("meta: %s: link %s: %w", what, l.Digest, err)
		}
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
			p.To, p.Name, l.Digest[:]).Scan(&one)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return res, fmt.Errorf("meta: %s: link %s deleted from %s by a concurrent request: %w", what, l.Digest, p.To, ErrConflict)
		case err != nil:
			return res, fmt.Errorf("meta: %s: link %s: %w", what, l.Digest, err)
		}
	}
	for _, pm := range p.Manifests {
		m := pm.Manifest
		m.Repo = p.To
		tag, err := insertOCIManifest(ctx, tx, tok, m)
		if err != nil {
			return res, fmt.Errorf("meta: %s: manifest %s: %w", what, m.Digest, err)
		}
		if tag.RowsAffected() == 0 {
			if err := lockOCIManifest(ctx, tx, m, what); err != nil {
				return res, err
			}
			continue
		}
		res.Created++
		for _, r := range pm.Refs {
			if _, err := tx.Exec(ctx, `INSERT INTO oci_manifest_refs (repo, name, parent, kind, child)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, p.To, p.Name, m.Digest[:], r.Kind, r.Digest[:]); err != nil {
				return res, fmt.Errorf("meta: %s: manifest %s: reference %s %s: %w", what, m.Digest, r.Kind, r.Digest, err)
			}
		}
	}
	for _, t := range p.Tags {
		put := OCIManifestPut{Manifest: OCIManifest{Repo: p.To, Name: p.Name, Digest: t.Digest}, Time: p.Time}
		old, err := putOCITag(ctx, tx, put, t.Tag, t.MoveTag)
		if err != nil {
			return res, err
		}
		if !old.IsZero() {
			res.Moved = append(res.Moved, t.Tag)
		}
	}
	if err := touchOCIPromotion(ctx, tx, p, what); err != nil {
		return res, err
	}
	for _, c := range p.Forget {
		if _, err := tx.Exec(ctx, `DELETE FROM policy_decisions WHERE ecosystem = $1 AND name = $2 AND version = $3`,
			c.Ecosystem, c.Name, c.Version); err != nil {
			return res, fmt.Errorf("meta: %s: forget decisions of %s: %w", what, c, err)
		}
	}
	var err error
	res.Promotion, err = logPromotion(ctx, tx, what, p.Record(res.Moved))
	return res, err
}

// touchOCIPromotion records the use of p's manifests in p.To.
func touchOCIPromotion(ctx context.Context, tx pgx.Tx, p OCIPromotion, what string) error {
	// The promotion is a use of each manifest in the target: the copies
	// keep the source's age, and without it retention's untagged_after
	// could delete an old image promoted by digest before its first
	// pull. In TouchAccess's row order.
	touches := make([]AccessTouch, 0, len(p.Manifests))
	for _, pm := range p.Manifests {
		touches = append(touches, AccessTouch{Repo: p.To, Name: p.Name, Version: OCIDigestVersion(pm.Manifest.Digest), At: p.Time})
	}
	touches = SortTouches(touches)
	versions := make([]string, len(touches))
	for i, t := range touches {
		versions[i] = t.Version
	}
	if _, err := tx.Exec(ctx, `INSERT INTO access (repo, name, version, last_accessed)
		SELECT $1, $2, v, $4 FROM unnest($3::text[]) AS v
		ON CONFLICT (repo, name, version) DO UPDATE SET last_accessed = EXCLUDED.last_accessed
		WHERE access.last_accessed < EXCLUDED.last_accessed`, p.To, p.Name, versions, p.Time); err != nil {
		return fmt.Errorf("meta: %s: access: %w", what, err)
	}
	return nil
}

func ociPromotedEvent(p OCIPromotion, rec Promotion) StoreEvent {
	tags := make([]string, len(p.Tags))
	for i, t := range p.Tags {
		tags[i] = t.Tag
	}
	return promotedEvent(rec, tags)
}

// lockOCIPromotionSource locks p's source rows FOR SHARE and checks them
// against p: every link and manifest held (each manifest with the creation
// time and creator p judged), every tag at the digest p names.
func lockOCIPromotionSource(ctx context.Context, tx pgx.Tx, p OCIPromotion) error {
	if p.Cache != nil {
		return lockOCIPromotionCache(ctx, tx, p)
	}
	refs := make([]OCIRef, 0, len(p.Links)+len(p.Manifests))
	manifests := map[OCIRef]OCIManifest{}
	for _, l := range p.Links {
		refs = append(refs, OCIRef{Kind: OCIRefBlob, Digest: l.Digest})
	}
	for _, m := range p.Manifests {
		r := OCIRef{Kind: OCIRefManifest, Digest: m.Manifest.Digest}
		refs = append(refs, r)
		manifests[r] = m.Manifest
	}
	// PutOCIManifest's order (OCIManifestPut.Normalize), so the two lock
	// source rows alike.
	slices.SortFunc(refs, func(a, b OCIRef) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), slices.Compare(a.Digest[:], b.Digest[:]))
	})
	for _, r := range refs {
		if r.Kind == OCIRefBlob {
			var one int
			err := tx.QueryRow(ctx, `SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
				p.From, p.Name, r.Digest[:]).Scan(&one)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				return errOCISourceChanged(p, "blob "+r.Digest.String()+" is no longer linked")
			case err != nil:
				return fmt.Errorf("meta: oci promotion %s %q: source link %s: %w", p.From, p.Name, r.Digest, err)
			}
			continue
		}
		var created time.Time
		var by string
		err := tx.QueryRow(ctx, `SELECT created_at, created_by FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
			p.From, p.Name, r.Digest[:]).Scan(&created, &by)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errOCISourceChanged(p, "manifest "+r.Digest.String()+" is no longer held")
		case err != nil:
			return fmt.Errorf("meta: oci promotion %s %q: source manifest %s: %w", p.From, p.Name, r.Digest, err)
		}
		if m := manifests[r]; !fromDB(created).Equal(m.CreatedAt) || by != m.CreatedBy {
			return errOCISourceChanged(p, "manifest "+r.Digest.String()+" was pushed again")
		}
	}
	for _, t := range p.Tags {
		var b []byte
		err := tx.QueryRow(ctx, `SELECT digest FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3 FOR SHARE`,
			p.From, p.Name, t.Tag).Scan(&b)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errOCISourceChanged(p, "tag "+t.Tag+" was deleted")
		case err != nil:
			return fmt.Errorf("meta: oci promotion %s %q: source tag %s: %w", p.From, p.Name, t.Tag, err)
		}
		d, err := digestFromDB(b)
		if err != nil {
			return fmt.Errorf("meta: oci promotion %s %q: source tag %s: %w", p.From, p.Name, t.Tag, err)
		}
		if d != t.Digest {
			return errOCISourceChanged(p, "tag "+t.Tag+" moved")
		}
	}
	return nil
}

// checkOCIPromotionTarget compares the target with p.Judged, what the
// caller read from it while it judged the promotion, and fails with
// ErrTargetChanged on any difference. A row found as judged is locked FOR
// SHARE, which a delete of it waits for; the image's claim is locked FOR
// UPDATE already, which every push of the image waits for. So what was
// judged is what the target holds until the promotion commits.
func checkOCIPromotionTarget(ctx context.Context, tx pgx.Tx, p OCIPromotion) error {
	j := p.Judged
	fail := func(what string, err error) error {
		return fmt.Errorf("meta: oci promotion %s %q %s: target %s: %w", p.From, p.Name, p.Version, what, err)
	}
	for _, l := range j.Links {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
			p.To, p.Name, l.Digest[:]).Scan(&one)
		switch {
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return fail("link "+l.Digest.String(), err)
		case (err == nil) != l.Held:
			return errOCITargetChanged(p, "blob "+l.Digest.String()+" was linked or unlinked")
		}
	}
	for _, m := range j.Manifests {
		var created time.Time
		var by string
		err := tx.QueryRow(ctx, `SELECT created_at, created_by FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
			p.To, p.Name, m.Digest[:]).Scan(&created, &by)
		switch {
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return fail("manifest "+m.Digest.String(), err)
		case (err == nil) != m.Held:
			return errOCITargetChanged(p, "manifest "+m.Digest.String()+" was pushed or deleted")
		case m.Held && (!fromDB(created).Equal(m.CreatedAt) || by != m.CreatedBy):
			return errOCITargetChanged(p, "manifest "+m.Digest.String()+" was pushed again")
		}
	}
	list := func(q string, args ...any) ([]blob.Digest, error) {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		return collect(rows, func(row pgx.Row) (blob.Digest, error) {
			var b []byte
			if err := row.Scan(&b); err != nil {
				return blob.Digest{}, err
			}
			return digestFromDB(b)
		})
	}
	for _, l := range j.Referrers {
		got, err := list(`SELECT digest FROM oci_manifests WHERE repo = $1 AND name = $2 AND subject = $3
			ORDER BY digest LIMIT $4 FOR SHARE`, p.To, p.Name, l.Of[:], int64(l.Limit))
		switch {
		case err != nil:
			return fail("referrers of "+l.Of.String(), err)
		case !slices.Equal(got, l.Digests):
			return errOCITargetChanged(p, "the referrers of "+l.Of.String()+" changed")
		}
	}
	for _, l := range j.Indexes {
		got, err := list(`SELECT parent FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND kind = $3 AND child = $4
			ORDER BY parent LIMIT $5`, p.To, p.Name, OCIRefManifest, l.Of[:], int64(l.Limit))
		switch {
		case err != nil:
			return fail("indexes listing "+l.Of.String(), err)
		case !slices.Equal(got, l.Digests):
			return errOCITargetChanged(p, "the indexes listing "+l.Of.String()+" changed")
		}
		// The reference rows go with their index: its row is what a delete
		// locks.
		for _, d := range got {
			var one int
			err := tx.QueryRow(ctx, `SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
				p.To, p.Name, d[:]).Scan(&one)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				return errOCITargetChanged(p, "the indexes listing "+l.Of.String()+" changed")
			case err != nil:
				return fail("index "+d.String(), err)
			}
		}
	}
	for _, t := range j.Tags {
		var b []byte
		err := tx.QueryRow(ctx, `SELECT digest FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3 FOR SHARE`,
			p.To, p.Name, t.Tag).Scan(&b)
		var d blob.Digest
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fail("tag "+t.Tag, err)
		default:
			if d, err = digestFromDB(b); err != nil {
				return fail("tag "+t.Tag, err)
			}
		}
		if d != t.Digest {
			return errOCITargetChanged(p, "tag "+t.Tag+" moved, was set or was deleted")
		}
	}
	return nil
}

// lockOCIPromotionCache is lockOCIPromotionSource for a promotion out of
// a proxy's cache (p.Cache): the artifact index entries of the links and
// manifests are locked FOR SHARE, in the order of their file name and
// digest, and each must hold its digest's bytes, a manifest's with the
// creation time judged; the cached document of each tag is locked and
// must still name the tag's manifest. The cache's writers (a refetch, a
// tag's revalidation, retention, a purge) ran before, and the promotion
// then fails with ErrSourceChanged, or wait for it.
func lockOCIPromotionCache(ctx context.Context, tx pgx.Tx, p OCIPromotion) error {
	type entry struct {
		file    string
		d       blob.Digest
		created time.Time
	}
	entries := make([]entry, 0, len(p.Links)+len(p.Manifests))
	for _, l := range p.Links {
		entries = append(entries, entry{file: OCICachedBlobFilename, d: l.Digest})
	}
	for _, m := range p.Manifests {
		entries = append(entries, entry{file: OCICachedManifestFilename, d: m.Manifest.Digest, created: m.Manifest.CreatedAt})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.file, b.file), slices.Compare(a.d[:], b.d[:]))
	})
	for _, e := range entries {
		what := e.file + " " + e.d.String()
		var digest []byte
		var created time.Time
		err := tx.QueryRow(ctx, `SELECT digest, created_at FROM artifacts
			WHERE repo = $1 AND ecosystem = 'oci' AND name = $2 AND version = $3 AND filename = $4 FOR SHARE`,
			p.From, p.Cache.Name, e.d.String(), e.file).Scan(&digest, &created)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errOCISourceChanged(p, what+" is no longer cached")
		case err != nil:
			return fmt.Errorf("meta: oci promotion %s %q: cached %s: %w", p.From, p.Name, what, err)
		}
		d, err := digestFromDB(digest)
		if err != nil {
			return fmt.Errorf("meta: oci promotion %s %q: cached %s: %w", p.From, p.Name, what, err)
		}
		if d != e.d || e.file == OCICachedManifestFilename && !fromDB(created).Equal(e.created) {
			return errOCISourceChanged(p, what+" was cached again")
		}
	}
	tags := slices.Clone(p.Tags)
	slices.SortFunc(tags, func(a, b OCIPromotedTag) int { return cmp.Compare(p.Cache.TagKeys[a.Tag], p.Cache.TagKeys[b.Tag]) })
	for _, t := range tags {
		var digest []byte
		err := tx.QueryRow(ctx, `SELECT digest FROM documents WHERE repo = $1 AND key = $2 FOR SHARE`,
			p.From, p.Cache.TagKeys[t.Tag]).Scan(&digest)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errOCISourceChanged(p, "tag "+t.Tag+" is no longer cached")
		case err != nil:
			return fmt.Errorf("meta: oci promotion %s %q: cached tag %s: %w", p.From, p.Name, t.Tag, err)
		}
		// A remembered 404 has no digest.
		if d, err := digestFromDB(digest); err != nil || d != t.Digest {
			return errOCISourceChanged(p, "tag "+t.Tag+" moved")
		}
	}
	return nil
}
