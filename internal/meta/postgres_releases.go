package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReleaseNameClaim implements Releases.
func (s *Postgres) ReleaseNameClaim(ctx context.Context, name string) (BuildClaim, error) {
	if !storable(name) {
		return BuildClaim{}, fmt.Errorf("meta: release name %q: %w", name, ErrNotFound)
	}
	var c BuildClaim
	err := s.pool.QueryRow(ctx, `SELECT repo, package FROM release_names WHERE name = $1`, name).Scan(&c.Repo, &c.Package)
	if err != nil {
		return BuildClaim{}, wrapRead(err, "release name %q", name)
	}
	return c, nil
}

// PutRelease implements Releases. The locks are PutBuild's: the name's row,
// so of two requests for one release the second finds the first's, then the
// entries' rows FOR SHARE, so what is pinned and signed is what is stored at
// the commit.
func (s *Postgres) PutRelease(ctx context.Context, r Release, claim BuildClaim, seal SealRelease) (Release, bool, error) {
	r, err := r.Normalize()
	if err != nil {
		return Release{}, false, err
	}
	if claim.Repo == "" || claim.Package == "" || !storable(claim.Repo) || !storable(claim.Package) {
		return Release{}, false, invalid("release %q: the claim needs a repository and a package", r.Name)
	}
	what := fmt.Sprintf("put release %q %q", r.Name, r.Version)
	var out Release
	var created bool
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		out, created = r, false
		out.Entries = slices.Clone(r.Entries)
		var held BuildClaim
		// An update that changes nothing locks the row and returns it.
		if err := tx.QueryRow(ctx, `INSERT INTO release_names AS n (name, repo, package, claimed_at, claimed_by) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET name = n.name RETURNING repo, package`,
			r.Name, claim.Repo, claim.Package, r.CreatedAt, r.CreatedBy).Scan(&held.Repo, &held.Package); err != nil {
			return fmt.Errorf("meta: %s: name: %w", what, err)
		}
		if held != claim {
			return fmt.Errorf("meta: %s: %w", what, ErrReleaseClaimed)
		}
		existing, err := getRelease(ctx, tx, r.Name, r.Version)
		switch {
		case err == nil:
			out = existing
			return nil
		case !errors.Is(err, ErrNotFound):
			return err
		}
		if err := lockBuildArtifacts(ctx, tx, out.Entries, MaxReleaseFiles); err != nil {
			return err
		}
		if err := CheckReleaseEntries(out.Entries); err != nil {
			return err
		}
		var installID string
		if err := tx.QueryRow(ctx, `SELECT install_id FROM gc_state`).Scan(&installID); err != nil {
			return fmt.Errorf("meta: %s: installation id: %w", what, err)
		}
		if out.Manifest, out.Signatures, err = seal(out, installID); err != nil {
			return fmt.Errorf("meta: %s: manifest: %w", what, err)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO releases (name, version, created_at, created_by, manifest, signatures)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			r.Name, r.Version, r.CreatedAt, r.CreatedBy, out.Manifest, out.Signatures).Scan(&out.ID); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := insertArtifacts(ctx, tx, "release_entries", "release_id", out.ID, out.Entries); err != nil {
			return fmt.Errorf("meta: %s: entries: %w", what, err)
		}
		out.Promotions = []ReleasePromoted{}
		created = true
		return s.emitData(ctx, tx, EventReleaseCreated, artifactRepos(out.Entries), r.CreatedBy,
			ReleaseEventData{Name: r.Name, Version: r.Version, Units: len(out.Entries)})
	})
	if err != nil {
		return Release{}, false, err
	}
	return out, created, nil
}

func scanRelease(row pgx.Row, more ...any) (Release, error) {
	var r Release
	var created time.Time
	if err := row.Scan(append([]any{&r.ID, &r.Name, &r.Version, &created, &r.CreatedBy}, more...)...); err != nil {
		return Release{}, err
	}
	r.CreatedAt = fromDB(created)
	return r, nil
}

func getRelease(ctx context.Context, q queryer, name, version string) (Release, error) {
	var manifest, signatures []byte
	r, err := scanRelease(q.QueryRow(ctx, `SELECT id, name, version, created_at, created_by, manifest, signatures
		FROM releases WHERE name = $1 AND version = $2`, name, version), &manifest, &signatures)
	if err != nil {
		return Release{}, wrapRead(err, "release %q %q", name, version)
	}
	r.Manifest, r.Signatures = manifest, signatures
	if r.Entries, err = getArtifacts(ctx, q, "release_entries", "release_id", r.ID); err != nil {
		return Release{}, fmt.Errorf("meta: release %q %q: entries: %w", name, version, err)
	}
	if r.Promotions, err = releasePromotions(ctx, q, r.ID); err != nil {
		return Release{}, fmt.Errorf("meta: release %q %q: promotions: %w", name, version, err)
	}
	return r, nil
}

func releasePromotions(ctx context.Context, q queryer, id int64) ([]ReleasePromoted, error) {
	rows, err := q.Query(ctx, `SELECT id, promoted_at, promoted_by, entries FROM release_promotions
		WHERE release_id = $1 ORDER BY id DESC LIMIT $2`, id, int64(maxReleasePromotions))
	if err != nil {
		return nil, err
	}
	return collect(rows, func(row pgx.Row) (ReleasePromoted, error) {
		var p ReleasePromoted
		var at time.Time
		var entries []byte
		if err := row.Scan(&p.ID, &at, &p.Actor, &entries); err != nil {
			return p, err
		}
		p.Time = fromDB(at)
		var err error
		p.Targets, err = decodeReleaseTargets(entries)
		return p, err
	})
}

// GetRelease implements Releases.
func (s *Postgres) GetRelease(ctx context.Context, name, version string) (Release, error) {
	if !storable(name) || !storable(version) {
		return Release{}, errReleaseNotFound(name, version)
	}
	return getRelease(ctx, s.pool, name, version)
}

// ListReleases implements Releases.
func (s *Postgres) ListReleases(ctx context.Context, f ReleaseFilter) ([]Release, error) {
	var readable []string // nil is SQL's NULL: no filter
	if f.Readable != nil {
		if readable = storableOnly(f.Readable); len(readable) == 0 {
			return []Release{}, nil
		}
	}
	if !storable(f.Name) {
		return []Release{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT r.id, r.name, r.version, r.created_at, r.created_by FROM releases r
		WHERE ($1::text = '' OR r.name = $1) AND ($2::bigint = 0 OR r.id < $2)
			AND ($3::text[] IS NULL OR EXISTS (SELECT 1 FROM release_entries e WHERE e.release_id = r.id AND e.repo = ANY($3)))
		ORDER BY r.id DESC LIMIT $4`, f.Name, f.BeforeID, readable, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list releases: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (Release, error) { return scanRelease(row) })
	if err != nil {
		return nil, fmt.Errorf("meta: list releases: %w", err)
	}
	byID := make(map[int64]int, len(out))
	ids := make([]int64, len(out))
	for i, r := range out {
		ids[i], byID[r.ID] = r.ID, i
	}
	if err := listArtifacts(ctx, s.pool, "release_entries", "release_id", ids, func(id int64, a BuildArtifact) {
		r := &out[byID[id]]
		r.Entries = append(r.Entries, a)
	}); err != nil {
		return nil, fmt.Errorf("meta: list releases: entries: %w", err)
	}
	return out, nil
}

// lockedUnit is a unit of PromoteRelease once its rows are locked.
type lockedUnit struct {
	what      string
	version   HostedVersion
	files     []HostedFile // Of the source.
	unchanged bool
}

// PromoteRelease implements Releases. Its locks follow the single
// promotions': the blob guard on every digest first, then the release's row
// (promotions of one release take turns), the claims, the source and target
// rows, and only then the writes, whose triggers lock the usage rows. Within
// each step the units go by target, name and version. Two releases that meet
// in another order can still deadlock; the one Postgres aborts is run again.
func (s *Postgres) PromoteRelease(ctx context.Context, p ReleasePromotion) (ReleasePromoteResult, error) {
	p, order, err := p.Normalize()
	if err != nil {
		return ReleasePromoteResult{}, err
	}
	what := fmt.Sprintf("promotion of release %d", p.ReleaseID)
	var res ReleasePromoteResult
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res = ReleasePromoteResult{Units: make([]ReleaseUnitResult, len(p.Units))}
		tok, err := s.guard(ctx, tx, existingRefs(p.Digests())...)
		if err != nil {
			return guardRefused(what, err)
		}
		rel, err := scanRelease(tx.QueryRow(ctx, `SELECT id, name, version, created_at, created_by FROM releases
			WHERE id = $1 FOR UPDATE`, p.ReleaseID))
		if err != nil {
			return wrapRead(err, "release %d", p.ReleaseID)
		}
		if rel.Entries, err = getArtifacts(ctx, tx, "release_entries", "release_id", rel.ID); err != nil {
			return fmt.Errorf("meta: %s: entries: %w", what, err)
		}
		if err := p.CheckPins(rel.Entries); err != nil {
			return err
		}
		if err := setReleaseQuotas(ctx, tx, p.Units); err != nil {
			return err
		}
		for _, i := range order {
			if err := claimReleaseUnit(ctx, tx, p.Units[i]); err != nil {
				return &ReleaseUnitError{i, fmt.Errorf("meta: %s: claim: %w", what, err)}
			}
		}
		locked := make([]lockedUnit, len(p.Units))
		for _, i := range order {
			if locked[i], err = lockReleaseUnit(ctx, tx, p.Units[i]); err != nil {
				return &ReleaseUnitError{i, err}
			}
		}
		var events []StoreEvent
		for _, i := range order {
			l, u := locked[i], p.Units[i]
			if l.unchanged {
				res.Units[i].Unchanged = true
				if u.OCI != nil {
					if err := touchOCIPromotion(ctx, tx, *u.OCI, l.what); err != nil {
						return &ReleaseUnitError{i, err}
					}
				}
				continue
			}
			var e StoreEvent
			switch {
			case u.Hosted != nil:
				var r HostedPromoteResult
				r, err = writeHostedPromotion(ctx, tx, tok, *u.Hosted, l.what, l.version, l.files)
				res.Units[i].Promotion, e = r.Promotion, promotedEvent(r.Promotion, nil)
			case u.File != nil:
				var replaced bool
				if replaced, err = copyPromotedFile(ctx, tx, tok, *u.File, u.File.Copy(l.files[0])); err == nil {
					res.Units[i].Promotion, err = logPromotion(ctx, tx, l.what, u.File.Record(l.files[0], replaced))
				}
				e = promotedEvent(res.Units[i].Promotion, nil)
			default:
				var r OCIPromoteResult
				r, err = writeOCIPromotion(ctx, tx, tok, *u.OCI, l.what)
				res.Units[i].Promotion, e = r.Promotion, ociPromotedEvent(*u.OCI, r.Promotion)
			}
			if err != nil {
				return &ReleaseUnitError{i, err}
			}
			events = append(events, e)
		}
		if res.Record, err = recordReleasePromotion(ctx, tx, p, res.Units); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if res.Record.ID != 0 {
			events = append(events, rel.event(p))
		}
		for _, e := range events {
			if err := s.emit(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return ReleasePromoteResult{}, err
	}
	return res, nil
}

// setReleaseQuotas sets the quotas of every target at once: each setting
// replaces the one before.
func setReleaseQuotas(ctx context.Context, tx pgx.Tx, units []ReleaseUnit) error {
	limits, namespaces := map[string]int64{}, map[string]map[string]int64{}
	for _, u := range units {
		switch {
		case u.Hosted != nil:
			limits[u.Hosted.To], namespaces[u.Hosted.To] = u.Hosted.MaxBytes, u.Hosted.NamespaceMaxBytes
		case u.File != nil:
			limits[u.File.To], namespaces[u.File.To] = u.File.MaxBytes, u.File.NamespaceMaxBytes
		default:
			limits[u.OCI.To], namespaces[u.OCI.To] = u.OCI.MaxBytes, u.OCI.NamespaceMaxBytes
		}
	}
	if err := setQuotas(ctx, tx, limits); err != nil {
		return err
	}
	return setAllNamespaceQuotas(ctx, tx, namespaces)
}

// claimReleaseUnit claims the name u writes to as its own promotion does.
func claimReleaseUnit(ctx context.Context, tx pgx.Tx, u ReleaseUnit) error {
	switch {
	case u.OCI != nil:
		return claimOCINameLocked(ctx, tx, u.OCI.To, u.OCI.Name, u.OCI.Time, u.OCI.Actor, "FOR UPDATE")
	case u.File != nil:
		return claimPromotedName(ctx, tx, u.File.To, u.File.ToPath, u.File.Time, u.File.Actor)
	case u.Hosted.Claim:
		return claimPromotedName(ctx, tx, u.Hosted.To, u.Hosted.Name, u.Hosted.Time, u.Hosted.Actor)
	}
	return nil
}

// lockReleaseUnit locks the source and target rows of u, compares them with
// what was judged, and finds out whether the target holds the content.
func lockReleaseUnit(ctx context.Context, tx pgx.Tx, u ReleaseUnit) (lockedUnit, error) {
	from, to, name, version := u.key()
	l := lockedUnit{what: fmt.Sprintf("promotion %s %q %q to %s", from, name, version, to)}
	var err error
	switch {
	case u.Hosted != nil:
		if l.version, l.files, err = lockHostedPromotion(ctx, tx, *u.Hosted, l.what); err != nil {
			return l, err
		}
		held, err := hostedVersionFiles(ctx, tx, to, name, version)
		if err != nil {
			return l, fmt.Errorf("meta: %s: target files: %w", l.what, err)
		}
		l.unchanged = u.Hosted.SameFiles(held)
	case u.File != nil:
		src, held, err := lockPromotionFiles(ctx, tx, *u.File)
		if err != nil {
			return l, fmt.Errorf("meta: %s: %w", l.what, err)
		}
		if !u.File.Matches(src) {
			return l, errFileChanged(*u.File)
		}
		l.files = []HostedFile{src}
		l.unchanged = held != nil && held.Version == "" && held.Digest == src.Digest
	default:
		if err := lockOCIPromotionSource(ctx, tx, *u.OCI); err != nil {
			return l, err
		}
		if err := checkOCIPromotionTarget(ctx, tx, *u.OCI); err != nil {
			return l, err
		}
		if l.unchanged, err = ociPromotionHeld(ctx, tx, *u.OCI); err != nil {
			return l, fmt.Errorf("meta: %s: target: %w", l.what, err)
		}
	}
	return l, nil
}

// ociPromotionHeld reports whether p.To holds everything p copies. The
// image's claim is locked, so nothing is pushed to it meanwhile.
func ociPromotionHeld(ctx context.Context, tx pgx.Tx, p OCIPromotion) (bool, error) {
	manifests, links := make([][]byte, len(p.Manifests)), make([][]byte, len(p.Links))
	for i, m := range p.Manifests {
		manifests[i] = m.Manifest.Digest[:]
	}
	for i, l := range p.Links {
		links[i] = l.Digest[:]
	}
	tags, digests := make([]string, len(p.Tags)), make([][]byte, len(p.Tags))
	for i, t := range p.Tags {
		tags[i], digests[i] = t.Tag, t.Digest[:]
	}
	var held bool
	err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = ANY($3::bytea[])) = cardinality($3::bytea[])
		AND (SELECT count(*) FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = ANY($4::bytea[])) = cardinality($4::bytea[])
		AND (SELECT count(*) FROM oci_tags t JOIN unnest($5::text[], $6::bytea[]) AS w (tag, digest) ON t.tag = w.tag AND t.digest = w.digest
			WHERE t.repo = $1 AND t.name = $2) = cardinality($5::text[])`,
		p.To, p.Name, manifests, links, tags, digests).Scan(&held)
	return held, err
}

// recordReleasePromotion writes the row of p, which did units, unless there is
// nothing new to say.
func recordReleasePromotion(ctx context.Context, tx pgx.Tx, p ReleasePromotion, units []ReleaseUnitResult) (ReleasePromoted, error) {
	rec := p.Record(units)
	earlier, err := releasePromotions(ctx, tx, p.ReleaseID)
	if err != nil {
		return rec, fmt.Errorf("earlier promotions: %w", err)
	}
	if Recorded(earlier, rec.Targets) {
		return rec, nil
	}
	b, err := json.Marshal(rec.Targets)
	if err != nil {
		return rec, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO release_promotions (release_id, promoted_at, promoted_by, entries)
		VALUES ($1, $2, $3, $4) RETURNING id`, p.ReleaseID, rec.Time, rec.Actor, b).Scan(&rec.ID)
	return rec, err
}
