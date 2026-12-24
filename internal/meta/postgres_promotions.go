package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// promotedFileJSON is a PromotedFile in the promotions.files column.
type promotedFileJSON struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// SourcePath is absent where it is Path.
	SourcePath string `json:"source_path,omitempty"`
}

func encodePromotedFiles(files []PromotedFile) ([]byte, error) {
	out := make([]promotedFileJSON, len(files))
	for i, f := range files {
		out[i] = promotedFileJSON{Path: f.Path, SHA256: f.Digest.Hex(), Size: f.Size, SourcePath: f.SourcePath}
	}
	return json.Marshal(out)
}

func decodePromotedFiles(b []byte) ([]PromotedFile, error) {
	var in []promotedFileJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	out := make([]PromotedFile, len(in))
	for i, f := range in {
		d, err := blob.ParseHex(f.SHA256)
		if err != nil {
			return nil, err
		}
		out[i] = PromotedFile{Path: f.Path, Digest: d, Size: f.Size, SourcePath: f.SourcePath}
	}
	return out, nil
}

// PromoteHosted implements Promotions. Its locks follow PutHosted's order,
// so the two cannot deadlock: the target's claim row first, then the
// version rows, then file rows in path order. The two version rows (the
// source's, and the target's when it exists) are locked in repository name
// order, so two promotions between the same repositories in opposite
// directions cannot deadlock either. The source row is locked FOR SHARE
// (FOR UPDATE for a move), which a publish adding to it, a redeploy and a
// delete all wait for, so the source files read next stay what the
// promotion copies until it commits.
//
// The blob guard runs first (TX-1) on the digests p expects, each proved
// by an existing reference: the source's hosted_files rows. Its shared
// L(d) is held to commit, so GC's A, which takes L(d) exclusive, either
// ran before (and a digest it is deleting refuses the promotion with
// ErrBlobUnpinned) or runs after and sees the copies; a move deletes the
// source rows only under that lock, after the copies are written.
func (s *Postgres) PromoteHosted(ctx context.Context, p HostedPromotion) (HostedPromoteResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return HostedPromoteResult{}, err
	}
	what := fmt.Sprintf("hosted promotion %s %q %q to %s", p.From, p.Name, p.Version, p.To)
	var res HostedPromoteResult
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res = HostedPromoteResult{}
		tok, err := s.guard(ctx, tx, existingRefs(expectedDigests(p))...)
		if err != nil {
			return guardRefused(what, err)
		}
		if err := setQuota(ctx, tx, p.To, p.MaxBytes); err != nil {
			return err
		}
		if err := setNamespaceQuotas(ctx, tx, p.To, p.NamespaceMaxBytes); err != nil {
			return err
		}
		if p.Claim {
			if err := claimPromotedName(ctx, tx, p.To, p.Name, p.Time, p.Actor); err != nil {
				return fmt.Errorf("meta: %s: claim: %w", what, err)
			}
		}
		if p.Cache != nil {
			return s.promoteCached(ctx, tx, tok, p, what, &res)
		}
		src, files, err := lockHostedPromotion(ctx, tx, p, what)
		if err != nil {
			return err
		}
		if res, err = writeHostedPromotion(ctx, tx, tok, p, what, src, files); err != nil {
			return err
		}
		return s.emit(ctx, tx, promotedEvent(res.Promotion, res.DistTags))
	})
	if err != nil {
		return HostedPromoteResult{}, err
	}
	return res, nil
}

// lockHostedPromotion locks the version rows of p, compares the source with
// what p expects and returns it with its files.
func lockHostedPromotion(ctx context.Context, tx pgx.Tx, p HostedPromotion, what string) (HostedVersion, []HostedFile, error) {
	src, err := lockPromotionVersions(ctx, tx, p)
	if err != nil {
		return src, nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	if p.Move {
		// Both repositories' usage changes: lock both rows in name
		// order before writing, so two moves cannot deadlock. Usage
		// rows come last, after the version rows, as in every other
		// writer (whose triggers take them at its writes): taking them
		// first would deadlock a move against a delete of its source.
		if err := lockUsage(ctx, tx, p.From, p.To); err != nil {
			return src, nil, err
		}
	}
	files, err := hostedVersionFiles(ctx, tx, p.From, p.Name, p.Version)
	if err != nil {
		return src, nil, fmt.Errorf("meta: %s: source files: %w", what, err)
	}
	if !p.Matches(files) || !p.MatchesVersion(src) {
		return src, nil, errSourceChanged(p)
	}
	return src, files, nil
}

// hostedVersionFiles are the files of a version in repo, by path.
func hostedVersionFiles(ctx context.Context, tx pgx.Tx, repo, name, version string) ([]HostedFile, error) {
	rows, err := tx.Query(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
		WHERE repo = $1 AND name = $2 AND version = $3 ORDER BY path`, repo, name, version)
	if err != nil {
		return nil, err
	}
	return collect(rows, scanHostedFile(repo))
}

// writeHostedPromotion copies src and files, as lockHostedPromotion returned
// them, into p.To, with a move's removal and the log row.
func writeHostedPromotion(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p HostedPromotion, what string, src HostedVersion, files []HostedFile) (HostedPromoteResult, error) {
	replaced, superseded, err := copyPromotedVersion(ctx, tx, tok, p, src, files)
	if err != nil {
		return HostedPromoteResult{}, err
	}
	var tags []string
	if p.CopyDistTags {
		// Read before a move removes them, with the source version
		// locked.
		if tags, err = sourceDistTags(ctx, tx, p); err != nil {
			return HostedPromoteResult{}, fmt.Errorf("meta: %s: %w", what, err)
		}
	}
	var removed []HostedFile
	if p.Move {
		if removed, err = removePromotedVersion(ctx, tx, p); err != nil {
			return HostedPromoteResult{}, fmt.Errorf("meta: %s: move: %w", what, err)
		}
	}
	rec, err := finishPromotion(ctx, tx, p, what, files, replaced, tags)
	if err != nil {
		return HostedPromoteResult{}, err
	}
	res := promoteResult(p, rec, src, files, superseded, removed)
	res.DistTags = tags
	return res, nil
}

// claimPromotedName claims name in repo for a promotion, unless it is
// already, and locks the claim.
func claimPromotedName(ctx context.Context, tx pgx.Tx, repo, name string, at time.Time, actor string) error {
	_, err := tx.Exec(ctx, `INSERT INTO hosted_names AS n (repo, name, claimed_at, claimed_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (repo, name) DO UPDATE SET repo = n.repo`, repo, name, at, actor)
	return err
}

// finishPromotion is the end of a hosted promotion's transaction, once
// files are copied into p.To: it forgets the cached decisions p names,
// points tags at the version in p.To and writes the log row, which it
// returns.
func finishPromotion(ctx context.Context, tx pgx.Tx, p HostedPromotion, what string, files []HostedFile, replaced bool, tags []string) (Promotion, error) {
	// The copy is new or replaces the target's: either way no decision
	// cached under its coordinates was reached on these bytes.
	for _, c := range p.Forget {
		if _, err := tx.Exec(ctx, `DELETE FROM policy_decisions WHERE ecosystem = $1 AND name = $2 AND version = $3`,
			c.Ecosystem, c.Name, c.Version); err != nil {
			return Promotion{}, fmt.Errorf("meta: %s: forget decisions of %s: %w", what, c, err)
		}
	}
	for _, tag := range tags {
		if _, err := tx.Exec(ctx, `INSERT INTO hosted_dist_tags (repo, name, tag, version) VALUES ($1, $2, $3, $4)
			ON CONFLICT (repo, name, tag) DO UPDATE SET version = EXCLUDED.version`, p.To, p.Name, tag, p.Version); err != nil {
			return Promotion{}, fmt.Errorf("meta: %s: dist-tag %q: %w", what, tag, err)
		}
	}
	return logPromotion(ctx, tx, what, p.Record(files, replaced))
}

// logPromotion writes the log row rec and returns it with its ID.
func logPromotion(ctx context.Context, tx pgx.Tx, what string, rec Promotion) (Promotion, error) {
	fj, err := encodePromotedFiles(rec.Files)
	if err != nil {
		return Promotion{}, fmt.Errorf("meta: %s: log: %w", what, err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO promotions (source_repo, target_repo, name, version, moved, replaced, files, promoted_at, promoted_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		rec.From, rec.To, rec.Name, rec.Version, rec.Move, rec.Replaced, fj, rec.Time, rec.Actor).Scan(&rec.ID); err != nil {
		return Promotion{}, fmt.Errorf("meta: %s: log: %w", what, err)
	}
	return rec, nil
}

// sourceDistTags are the dist-tags of p.From that name p's version, in
// byte order.
func sourceDistTags(ctx context.Context, tx pgx.Tx, p HostedPromotion) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT tag FROM hosted_dist_tags WHERE repo = $1 AND name = $2 AND version = $3 ORDER BY tag`,
		p.From, p.Name, p.Version)
	if err != nil {
		return nil, fmt.Errorf("source dist-tags: %w", err)
	}
	tags, err := collect(rows, func(row pgx.Row) (string, error) {
		var t string
		return t, row.Scan(&t)
	})
	if err != nil {
		return nil, fmt.Errorf("source dist-tags: %w", err)
	}
	return tags, nil
}

// promoteCached is PromoteHosted's transaction, after the guard, the
// quotas and the claim, for a promotion out of a proxy's cache (p.Cache).
// The target's version row is locked as for any promotion. Each artifact
// index entry p.Cache names is then locked FOR SHARE, in the files' path
// order, and compared with the file built from it: the cache's writers
// (a refetch that replaces an entry, retention and an admin's purge that
// delete one) wait for the promotion or ran before it, and then it fails
// with ErrSourceChanged. The guard has proved each digest by those
// entries, and holds its lock to the commit.
func (s *Postgres) promoteCached(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p HostedPromotion, what string, res *HostedPromoteResult) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR UPDATE`,
		p.To, p.Name, p.Version); err != nil {
		return fmt.Errorf("meta: %s: target version: %w", what, err)
	}
	for _, f := range p.Cache.Files {
		var a Artifact
		var digest []byte
		c := f.Key.Coordinates
		err := tx.QueryRow(ctx, `SELECT digest, size FROM artifacts
			WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4 AND filename = $5 FOR SHARE`,
			p.From, c.Ecosystem, c.Name, c.Version, f.Key.Filename).Scan(&digest, &a.Size)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errSourceChanged(p)
		case err != nil:
			return fmt.Errorf("meta: %s: cached artifact %s %q: %w", what, c, f.Key.Filename, err)
		}
		if a.Digest, err = digestFromDB(digest); err != nil {
			return fmt.Errorf("meta: %s: cached artifact %s %q: %w", what, c, f.Key.Filename, err)
		}
		if !f.CachedMatches(a) {
			return errSourceChanged(p)
		}
	}
	files := p.Cache.HostedFiles()
	replaced, superseded, err := copyPromotedVersion(ctx, tx, tok, p, p.Cache.Version, files)
	if err != nil {
		return err
	}
	var tags []string
	if p.CopyDistTags {
		tags = p.Cache.DistTags
	}
	rec, err := finishPromotion(ctx, tx, p, what, files, replaced, tags)
	if err != nil {
		return err
	}
	*res = promoteResult(p, rec, p.Cache.Version, files, superseded, nil)
	res.DistTags = tags
	return s.emit(ctx, tx, promotedEvent(rec, tags))
}

// promotedEvent is the event of the promotion rec, which set tags in its
// target.
func promotedEvent(rec Promotion, tags []string) StoreEvent {
	e := StoreEvent{Type: EventPromoted, Repos: []string{rec.To, rec.From}, Name: rec.Name, Version: rec.Version, Tags: tags,
		Replaced: rec.Replaced, Moved: rec.Move, Actor: rec.Actor}
	for _, f := range rec.Files {
		e.Files = append(e.Files, EventFile(f))
	}
	return e
}

// guardRefused is the error of a promotion whose guard failed with err.
// A digest the source's rows reference always passes the guard (it is
// referenced, and GC deletes nothing referenced), so an ErrBlobUnpinned
// means the source no longer holds a file p expects: ErrSourceChanged,
// a conflict to retry, wrapping the guard's error.
func guardRefused(what string, err error) error {
	if errors.Is(err, ErrBlobUnpinned) {
		return fmt.Errorf("meta: %s: %w: %w", what, ErrSourceChanged, err)
	}
	return fmt.Errorf("meta: %s: %w", what, err)
}

// expectedDigests are the digests of the files p expects to copy.
func expectedDigests(p HostedPromotion) []blob.Digest {
	if p.Cache != nil {
		ds := make([]blob.Digest, len(p.Cache.Files))
		for i, f := range p.Cache.Files {
			ds[i] = f.File.Digest
		}
		return ds
	}
	ds := make([]blob.Digest, len(p.Expect))
	for i, f := range p.Expect {
		ds[i] = f.Digest
	}
	return ds
}

// promoteResult assembles the result of p, which wrote rec copying src and
// files into p.To.
func promoteResult(p HostedPromotion, rec Promotion, src HostedVersion, files, superseded, removed []HostedFile) HostedPromoteResult {
	v := src
	v.Repo = p.To
	copied := make([]HostedFile, len(files))
	for i, f := range files {
		f.Repo = p.To
		copied[i] = f
	}
	return HostedPromoteResult{Promotion: rec, Version: v, Files: copied, Superseded: superseded, Removed: removed}
}

// lockPromotionVersions locks the source version row of p (FOR SHARE, or
// FOR UPDATE for a move) and the target's when it exists (FOR UPDATE), in
// repository name order, and returns the source version. A missing source
// version wraps ErrNotFound.
func lockPromotionVersions(ctx context.Context, tx pgx.Tx, p HostedPromotion) (HostedVersion, error) {
	srcLock := "FOR SHARE"
	if p.Move {
		srcLock = "FOR UPDATE"
	}
	var src HostedVersion
	for _, repo := range slices.Sorted(slices.Values([]string{p.From, p.To})) {
		if repo != p.From {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR UPDATE`,
				p.To, p.Name, p.Version); err != nil {
				return HostedVersion{}, fmt.Errorf("target version: %w", err)
			}
			continue
		}
		var err error
		src, err = scanHostedVersion(p.From, p.Name)(tx.QueryRow(ctx, `SELECT `+hostedVersionColumns+`
			FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 `+srcLock, p.From, p.Name, p.Version))
		if err != nil {
			return HostedVersion{}, wrapRead(err, "source version")
		}
	}
	return src, nil
}

// copyPromotedVersion writes src and files into p.To, keeping their
// publish time and publisher, and reports whether it replaced what p.To
// held and the files of p.To's version it removed (Redeploy).
func copyPromotedVersion(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p HostedPromotion, src HostedVersion, files []HostedFile) (replaced bool, superseded []HostedFile, err error) {
	what := fmt.Sprintf("hosted promotion %s %q %q to %s", p.From, p.Name, p.Version, p.To)
	at := toDB(src.CreatedAt)
	properties, err := propertiesToDB(src.Properties)
	if err != nil {
		return false, nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	tag, err := tx.Exec(ctx, `INSERT INTO hosted_versions (repo, name, version, metadata, deprecated, created_at, created_by, properties)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (repo, name, version) DO NOTHING`,
		p.To, p.Name, p.Version, src.Metadata, src.Deprecated, at, src.CreatedBy, properties)
	if err != nil {
		return false, nil, fmt.Errorf("meta: %s: version: %w", what, err)
	}
	if tag.RowsAffected() == 0 {
		if !p.Redeploy {
			return false, nil, fmt.Errorf("meta: %w", &ExistsError{Repo: p.To, Name: p.Name, Version: p.Version})
		}
		if _, err := tx.Exec(ctx, `UPDATE hosted_versions SET metadata = $4, deprecated = $5, created_at = $6, created_by = $7, properties = $8
			WHERE repo = $1 AND name = $2 AND version = $3`,
			p.To, p.Name, p.Version, src.Metadata, src.Deprecated, at, src.CreatedBy, properties); err != nil {
			return false, nil, fmt.Errorf("meta: %s: version: %w", what, err)
		}
		paths := make([]string, len(files))
		for i, f := range files {
			paths[i] = f.Path
		}
		if superseded, err = deleteHostedFiles(ctx, tx, p.To, `name = $2 AND version = $3 AND NOT (path = ANY($4))`,
			p.Name, p.Version, paths); err != nil {
			return false, nil, fmt.Errorf("meta: %s: replaced files: %w", what, err)
		}
		replaced = true
	}
	for _, f := range files {
		f.Repo, f.Name, f.Version = p.To, p.Name, p.Version
		tag, err := insertPromotedFile(ctx, tx, tok, f)
		if err != nil {
			return false, nil, fmt.Errorf("meta: %s: file %q: %w", what, f.Path, err)
		}
		if tag.RowsAffected() == 1 {
			continue
		}
		if !p.Redeploy {
			return false, nil, fmt.Errorf("meta: %w", &ExistsError{Repo: p.To, Name: p.Name, Version: p.Version, Path: f.Path})
		}
		if err := replacePromotedFile(ctx, tx, tok, f); err != nil {
			return false, nil, fmt.Errorf("meta: %s: file %q: %w", what, f.Path, err)
		}
		replaced = true
	}
	return replaced, superseded, nil
}

// removePromotedVersion deletes p's version, its files and the dist-tags
// naming it from p.From, and returns the files.
func removePromotedVersion(ctx context.Context, tx pgx.Tx, p HostedPromotion) ([]HostedFile, error) {
	files, err := deleteHostedFiles(ctx, tx, p.From, `name = $2 AND version = $3`, p.Name, p.Version)
	if err != nil {
		return nil, fmt.Errorf("files: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3`, p.From, p.Name, p.Version); err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM hosted_dist_tags WHERE repo = $1 AND name = $2 AND version = $3`, p.From, p.Name, p.Version); err != nil {
		return nil, fmt.Errorf("dist-tags: %w", err)
	}
	if err := deleteAccess(ctx, tx, p.From, p.Name, p.Version); err != nil {
		return nil, err
	}
	return files, nil
}

// ListPromotions implements Promotions.
func (s *Postgres) ListPromotions(ctx context.Context, f PromotionFilter) ([]Promotion, error) {
	if !storable(f.Repo) || !storable(f.Name) {
		return []Promotion{}, nil
	}
	var readable []string // nil is SQL's NULL: no filter
	if f.Readable != nil {
		if readable = storableOnly(f.Readable); len(readable) == 0 {
			return []Promotion{}, nil
		}
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT id, source_repo, target_repo, name, version, moved, replaced, files, promoted_at, promoted_by,
		coalesce(origin, '')
		FROM promotions
		WHERE ($1::text = '' OR source_repo = $1 OR target_repo = $1) AND ($2::text = '' OR name = $2) AND ($3::bigint = 0 OR id < $3)
			AND ($5::text[] IS NULL OR source_repo = ANY($5) AND target_repo = ANY($5))
		ORDER BY id DESC LIMIT $4`, f.Repo, f.Name, f.BeforeID, int64(limit), readable)
	if err != nil {
		return nil, fmt.Errorf("meta: list promotions: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (Promotion, error) {
		var p Promotion
		var files []byte
		var at time.Time
		if err := row.Scan(&p.ID, &p.From, &p.To, &p.Name, &p.Version, &p.Move, &p.Replaced, &files, &at, &p.Actor, &p.Origin); err != nil {
			return Promotion{}, err
		}
		var err error
		if p.Files, err = decodePromotedFiles(files); err != nil {
			return Promotion{}, err
		}
		p.Time = fromDB(at)
		return p, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list promotions: %w", err)
	}
	return out, nil
}
