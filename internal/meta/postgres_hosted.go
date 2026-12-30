package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// Hosted content is compared and ordered in byte order: migration 0007
// declares its names, versions and paths COLLATE "C", so ORDER BY and the
// keyset comparisons need no COLLATE of their own.

const hostedFileColumns = `path, name, version, digest, size, content_type, sha1, sha512, created_at, created_by, properties`

func scanHostedFile(repo string) func(pgx.Row) (HostedFile, error) {
	return func(row pgx.Row) (HostedFile, error) {
		f := HostedFile{Repo: repo}
		var version *string
		var digest, properties []byte
		var created time.Time
		if err := row.Scan(&f.Path, &f.Name, &version, &digest, &f.Size, &f.ContentType, &f.SHA1, &f.SHA512, &created, &f.CreatedBy, &properties); err != nil {
			return HostedFile{}, err
		}
		if version != nil {
			f.Version = *version
		}
		var err error
		if f.Digest, err = digestFromDB(digest); err != nil {
			return HostedFile{}, err
		}
		if f.Properties, err = propertiesFromDB(properties); err != nil {
			return HostedFile{}, err
		}
		f.CreatedAt = fromDB(created)
		return f, nil
	}
}

const hostedVersionColumns = `version, metadata, deprecated, created_at, created_by, properties`

func scanHostedVersion(repo, name string) func(pgx.Row) (HostedVersion, error) {
	return func(row pgx.Row) (HostedVersion, error) {
		v := HostedVersion{Repo: repo, Name: name}
		var created time.Time
		var properties []byte
		err := row.Scan(&v.Version, &v.Metadata, &v.Deprecated, &created, &v.CreatedBy, &properties)
		if err != nil {
			return HostedVersion{}, err
		}
		if v.Properties, err = propertiesFromDB(properties); err != nil {
			return HostedVersion{}, err
		}
		v.CreatedAt = fromDB(created)
		return v, nil
	}
}

// nullString returns the text parameter for s: NULL for "".
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// inTx runs fn in a transaction, committing when it returns nil; what
// names the operation in errors.
func (s *Postgres) inTx(ctx context.Context, what string, fn func(tx pgx.Tx) error) (err error) {
	raw, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("meta: %s: %w", what, err)
	}
	// Tracked, so blob guard tokens taken in fn refuse once it has ended.
	tx := blobguard.Track(raw)
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	if err := fn(tx); err != nil {
		return asQuotaError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return asQuotaError(fmt.Errorf("meta: %s: %w", what, err))
	}
	return nil
}

// sendBatch sends the statements of b in tx in one round trip and calls read
// for each, in order, to read its result (the nth statement's, from 0) from
// res. The server runs them one after the other, each with a snapshot of its
// own under READ COMMITTED, as if they were sent one by one; but it runs all
// of them, so when read returns an error the caller must roll tx back. what
// names the operation in errors.
func sendBatch(ctx context.Context, tx pgx.Tx, b *pgx.Batch, what string, read func(res pgx.BatchResults, n int) error) error {
	if b.Len() == 0 {
		return nil
	}
	res := tx.SendBatch(ctx, b)
	var err error
	for n := 0; n < b.Len() && err == nil; n++ {
		err = read(res, n)
	}
	// Closed whatever err is: tx is usable, if only to roll back, only then.
	if closeErr := res.Close(); err == nil && closeErr != nil {
		err = fmt.Errorf("meta: %s: %w", what, closeErr)
	}
	return err
}

// txAttempts is how many times inTxRetry runs a transaction.
const txAttempts = 3

// inTxRetry is inTx for writers whose fn can run again: it sets every
// result it returns afresh, has no effect outside the transaction, and
// takes its blob guard (whose pins outlive a rolled back transaction)
// anew. A transaction Postgres aborts as a deadlock victim (40P01) or a
// serialization failure (40001), during fn or at commit, where the
// replication feed's deferred triggers run (ADR 0045), is run again, up
// to txAttempts times.
func (s *Postgres) inTxRetry(ctx context.Context, what string, fn func(tx pgx.Tx) error) error {
	for attempt := 1; ; attempt++ {
		err := s.inTx(ctx, what, fn)
		if err == nil || attempt == txAttempts || !retryableTx(err) || ctx.Err() != nil {
			return err
		}
	}
}

// retryableTx reports whether err aborted a transaction that may simply
// be run again.
func retryableTx(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40P01" || pgErr.Code == "40001")
}

// PutHosted implements Hosted. Each row is inserted with ON CONFLICT DO
// NOTHING: of two transactions inserting the same key, the second waits
// for the first and then inserts nothing, so it sees the row exist and,
// without Redeploy, fails. Files are written in path order, so two
// publishes lock rows in the same order.
//
// The version row is locked first (lockHostedVersion) and stays locked to
// the commit, so every writer of a version's files takes that lock before
// any file lock, in the same order as the deletes: no deadlock, and under
// READ COMMITTED a delete that finds the version empty cannot race a file
// being added to it (see DeleteHostedFile).
func (s *Postgres) PutHosted(ctx context.Context, p HostedPublish) (HostedPutResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return HostedPutResult{}, err
	}
	what := fmt.Sprintf("hosted publish %s %q", p.Repo, p.Name)
	var res HostedPutResult
	refs := make([]BlobRef, len(p.Files))
	for i, f := range p.Files {
		refs[i] = BlobRef{Digest: f.Digest, Pin: f.Pin}
	}
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		// The blob guard runs first: its locks precede every read (ADR
		// 0038 TX-1).
		tok, err := s.guard(ctx, tx, refs...)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if res, err = putHostedTx(ctx, tx, tok, p, what); err != nil {
			return err
		}
		return s.emit(ctx, tx, publishedEvent(p, res, p.Actor))
	})
	if err != nil {
		return HostedPutResult{}, err
	}
	return res, nil
}

// publishedEvent is the event of p, written with res, made by actor.
func publishedEvent(p HostedPublish, res HostedPutResult, actor string) StoreEvent {
	e := StoreEvent{Type: EventPublished, Repos: []string{p.Repo}, Name: p.Name, Files: eventFiles(p.Files),
		Tags: slices.Sorted(maps.Keys(p.DistTags)), Replaced: res.Replaced, Actor: actor}
	if p.Version != nil {
		e.Version = p.Version.Version
	}
	return e
}

// putHostedTx writes p, normalized, in tx, whose guard returned tok for
// p's files: everything PutHosted does between its guard and its event. A
// restore from the trash writes through it too (RestoreTrash).
func putHostedTx(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p HostedPublish, what string) (HostedPutResult, error) {
	var res HostedPutResult
	// moved are the replaced files as they were, for ForgetMoved.
	var moved []HostedFile
	created := false
	// rebuilt is whether a file the version already had now has other
	// bytes.
	rebuilt := false
	// keep is whether a version published again keeps its properties if
	// its files are the same, and changed whether they are not.
	keep, changed := false, false
	var properties any
	if p.Version != nil {
		var err error
		if properties, err = propertiesToDB(p.Version.Properties); err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: %w", what, err)
		}
	}
	if err := setQuota(ctx, tx, p.Repo, p.MaxBytes); err != nil {
		return HostedPutResult{}, err
	}
	if err := setNamespaceQuotas(ctx, tx, p.Repo, p.NamespaceMaxBytes); err != nil {
		return HostedPutResult{}, err
	}
	if p.Claim {
		// Claimed first, and locked to the commit, so a concurrent
		// DeleteHostedClaim is ordered with this publish (see it).
		if _, err := tx.Exec(ctx, `INSERT INTO hosted_names AS n (repo, name, claimed_at, claimed_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT (repo, name) DO UPDATE SET repo = n.repo`, p.Repo, p.Name, p.Time, p.Actor); err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: claim: %w", what, err)
		}
	}
	if v := p.Version; v != nil {
		inserted, err := lockHostedVersion(ctx, tx, p, v, properties)
		if err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: version: %w", what, err)
		}
		created = inserted
		switch {
		case inserted || p.AddToVersion:
		case !p.Redeploy:
			return HostedPutResult{}, fmt.Errorf("meta: %w", &ExistsError{Repo: p.Repo, Name: p.Name, Version: v.Version})
		default:
			keep = v.Properties == nil
			if _, err := tx.Exec(ctx, `UPDATE hosted_versions SET metadata = $4, deprecated = $5, created_at = $6, created_by = $7,
					properties = CASE WHEN $9 THEN properties ELSE $8 END
				WHERE repo = $1 AND name = $2 AND version = $3`,
				p.Repo, p.Name, v.Version, v.Metadata, v.Deprecated, p.Time, p.Actor, properties, keep); err != nil {
				return HostedPutResult{}, fmt.Errorf("meta: %s: version: %w", what, err)
			}
			res.Replaced = true
			if p.ExactFiles {
				// Before the publish's own files: the usage triggers
				// then judge the quota on what the version ends with.
				paths := make([]string, len(p.Files))
				for i, f := range p.Files {
					paths[i] = f.Path
				}
				if res.Removed, err = deleteHostedFiles(ctx, tx, p.Repo, `name = $2 AND version = $3 AND NOT (path = ANY($4))`,
					p.Name, v.Version, paths); err != nil {
					return HostedPutResult{}, fmt.Errorf("meta: %s: files the publish does not list: %w", what, err)
				}
				changed = len(res.Removed) > 0
			}
		}
		if p.CheckVersion != nil && !inserted {
			existing, err := scanHostedVersion(p.Repo, p.Name)(tx.QueryRow(ctx, `SELECT version, metadata, deprecated, created_at, created_by, properties
				FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3`, p.Repo, p.Name, v.Version))
			if err != nil {
				return HostedPutResult{}, fmt.Errorf("meta: %s: version: %w", what, err)
			}
			if err := p.CheckVersion(existing); err != nil {
				return HostedPutResult{}, fmt.Errorf("meta: %s: version %q: %w", what, v.Version, err)
			}
		}
		if p.SameFile != nil {
			if err := supersede(ctx, tx, p, &res); err != nil {
				return HostedPutResult{}, err
			}
			rebuilt = len(res.Superseded) > 0
		}
	}
	for _, f := range p.Files {
		tag, err := insertHostedFile(ctx, tx, tok, p, f)
		if err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: file %q: %w", what, f.Path, err)
		}
		if tag.RowsAffected() == 1 {
			changed = true
			continue
		}
		if !p.Redeploy {
			return HostedPutResult{}, fmt.Errorf("meta: %w", &ExistsError{Repo: p.Repo, Name: p.Name, Version: f.Version, Path: f.Path})
		}
		// The file it replaces may belong to another version (an apt
		// or rpm redeploy whose package names a new version at the
		// same path): that version's decisions go too.
		var old HostedFile
		if old, err = scanHostedFile(p.Repo)(tx.QueryRow(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files WHERE repo = $1 AND path = $2 FOR UPDATE`,
			p.Repo, f.Path)); err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: file %q: %w", what, f.Path, err)
		}
		moved = append(moved, old)
		rebuilt = rebuilt || old.Digest != f.Digest
		f.Properties = f.CarriedProperties(old)
		if err := replaceHostedFile(ctx, tx, tok, p, f); err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: file %q: %w", what, f.Path, err)
		}
		res.Replaced = true
	}
	if rebuilt && p.AddToVersion || keep && (rebuilt || changed) {
		if _, err := tx.Exec(ctx, `UPDATE hosted_versions SET properties = $4 WHERE repo = $1 AND name = $2 AND version = $3
			AND properties IS DISTINCT FROM $4`, p.Repo, p.Name, p.Version.Version, properties); err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: properties: %w", what, err)
		}
	}
	for _, tag := range slices.Sorted(maps.Keys(p.DistTags)) {
		if _, err := tx.Exec(ctx, `INSERT INTO hosted_dist_tags (repo, name, tag, version) VALUES ($1, $2, $3, $4)
			ON CONFLICT (repo, name, tag) DO UPDATE SET version = EXCLUDED.version`,
			p.Repo, p.Name, tag, p.DistTags[tag]); err != nil {
			return HostedPutResult{}, fmt.Errorf("meta: %s: dist-tag %q: %w", what, tag, err)
		}
	}
	if res.Replaced || created || p.ForgetAdded {
		for _, c := range p.ForgetMoved(append(append(moved, res.Superseded...), res.Removed...)) {
			if _, err := tx.Exec(ctx, `DELETE FROM policy_decisions WHERE ecosystem = $1 AND name = $2 AND version = $3`,
				c.Ecosystem, c.Name, c.Version); err != nil {
				return HostedPutResult{}, fmt.Errorf("meta: %s: forget decisions of %s: %w", what, c, err)
			}
		}
	}
	return res, nil
}

// lockHostedVersion inserts p's version v, or finds it, and returns with
// its row locked in tx until the commit, reporting whether it inserted it.
//
// A new publish (not AddToVersion) inserts with ON CONFLICT DO NOTHING:
// the row it inserts is its own, and a conflict either fails the publish
// or is followed by the redeploy's UPDATE, which locks the row.
//
// Adding to a version upserts with a no-op DO UPDATE instead. Under READ
// COMMITTED, ON CONFLICT DO UPDATE always ends in an insert or a locked
// row, even when a concurrent transaction deletes the row: once that
// commits, the insert is retried. DO NOTHING would neither lock an
// existing row nor see a concurrent delete, so a file could be inserted
// for a version a concurrent DeleteHostedFile was removing as empty. The
// upsert's row has xmax 0 only when it was inserted: DO UPDATE locks the
// existing row, which sets it.
func lockHostedVersion(ctx context.Context, tx pgx.Tx, p HostedPublish, v *HostedVersion, properties any) (inserted bool, err error) {
	if !p.AddToVersion {
		tag, err := tx.Exec(ctx, `INSERT INTO hosted_versions (repo, name, version, metadata, deprecated, created_at, created_by, properties)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (repo, name, version) DO NOTHING`,
			p.Repo, p.Name, v.Version, v.Metadata, v.Deprecated, p.Time, p.Actor, properties)
		return err == nil && tag.RowsAffected() == 1, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO hosted_versions AS v (repo, name, version, metadata, deprecated, created_at, created_by, properties)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (repo, name, version) DO UPDATE SET repo = v.repo
		RETURNING xmax = 0`,
		p.Repo, p.Name, v.Version, v.Metadata, v.Deprecated, p.Time, p.Actor, properties).Scan(&inserted)
	return inserted, err
}

// supersede applies p.SameFile to the files of p's version stored at other
// paths, with the version locked: without Redeploy a match fails the
// publish with an *ExistsError, with it the match is deleted and added to
// res.Superseded.
func supersede(ctx context.Context, tx pgx.Tx, p HostedPublish, res *HostedPutResult) error {
	what := fmt.Sprintf("hosted publish %s %q", p.Repo, p.Name)
	rows, err := tx.Query(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
		WHERE repo = $1 AND name = $2 AND version = $3 ORDER BY path`, p.Repo, p.Name, p.Version.Version)
	if err != nil {
		return fmt.Errorf("meta: %s: files of the version: %w", what, err)
	}
	existing, err := collect(rows, scanHostedFile(p.Repo))
	if err != nil {
		return fmt.Errorf("meta: %s: files of the version: %w", what, err)
	}
	for _, e := range p.Supersedes(existing) {
		if !p.Redeploy {
			return fmt.Errorf("meta: %w", &ExistsError{Repo: p.Repo, Name: p.Name, Version: e.Version, Path: e.Path})
		}
		if _, err := tx.Exec(ctx, `DELETE FROM hosted_files WHERE repo = $1 AND path = $2`, p.Repo, e.Path); err != nil {
			return fmt.Errorf("meta: %s: superseded file %q: %w", what, e.Path, err)
		}
		res.Superseded = append(res.Superseded, e)
		res.Replaced = true
	}
	return nil
}

// GetHostedVersion implements Hosted.
func (s *Postgres) GetHostedVersion(ctx context.Context, repo, name, version string) (HostedVersion, error) {
	if !storable(repo) || !storable(name) || !storable(version) {
		return HostedVersion{}, errHostedNotFound("hosted version %s %q %q", repo, name, version)
	}
	v, err := scanHostedVersion(repo, name)(s.pool.QueryRow(ctx, `SELECT `+hostedVersionColumns+`
		FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3`, repo, name, version))
	if err != nil {
		return HostedVersion{}, wrapRead(err, "hosted version %s %q %q", repo, name, version)
	}
	return v, nil
}

// ListHostedVersions implements Hosted.
func (s *Postgres) ListHostedVersions(ctx context.Context, repo, name string) ([]HostedVersion, error) {
	if !storable(repo) || !storable(name) {
		return []HostedVersion{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+hostedVersionColumns+`
		FROM hosted_versions WHERE repo = $1 AND name = $2 ORDER BY created_at, version`, repo, name)
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted versions of %s %q: %w", repo, name, err)
	}
	out, err := collect(rows, scanHostedVersion(repo, name))
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted versions of %s %q: %w", repo, name, err)
	}
	return out, nil
}

// ListHostedVersionSummaries implements Hosted.
func (s *Postgres) ListHostedVersionSummaries(ctx context.Context, repo, name string) ([]HostedVersionSummary, error) {
	if !storable(repo) || !storable(name) {
		return []HostedVersionSummary{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT version, deprecated, created_at
		FROM hosted_versions WHERE repo = $1 AND name = $2 ORDER BY created_at, version`, repo, name)
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted version summaries of %s %q: %w", repo, name, err)
	}
	out, err := collect(rows, func(row pgx.Row) (HostedVersionSummary, error) {
		var v HostedVersionSummary
		var created time.Time
		err := row.Scan(&v.Version, &v.Deprecated, &created)
		v.CreatedAt = fromDB(created)
		return v, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted version summaries of %s %q: %w", repo, name, err)
	}
	return out, nil
}

// ListHostedVersionSummariesOf implements Hosted.
func (s *Postgres) ListHostedVersionSummariesOf(ctx context.Context, repo string, names []string) (map[string][]HostedVersionSummary, error) {
	out := map[string][]HostedVersionSummary{}
	if names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !storable(n) }); len(names) == 0 || !storable(repo) {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT name, version, deprecated, created_at
		FROM hosted_versions WHERE repo = $1 AND name = ANY($2::text[]) ORDER BY name, created_at, version`, repo, names)
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted version summaries of %d packages of %s: %w", len(names), repo, err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var v HostedVersionSummary
		var created time.Time
		if err := rows.Scan(&name, &v.Version, &v.Deprecated, &created); err != nil {
			return nil, fmt.Errorf("meta: list hosted version summaries of %d packages of %s: %w", len(names), repo, err)
		}
		v.CreatedAt = fromDB(created)
		out[name] = append(out[name], v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: list hosted version summaries of %d packages of %s: %w", len(names), repo, err)
	}
	return out, nil
}

// ListHostedNames implements Hosted.
func (s *Postgres) ListHostedNames(ctx context.Context, f HostedNameFilter) ([]string, error) {
	if f.Repo == "" || !storable(f.Repo) || !storable(f.Prefix) || !storable(f.After) {
		return []string{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT name FROM (
			SELECT name FROM hosted_versions WHERE repo = $1 AND name > $2 AND name >= $3 AND starts_with(name, $3)
			UNION
			SELECT name FROM hosted_files WHERE repo = $1 AND name > $2 AND name >= $3 AND starts_with(name, $3)
		) n ORDER BY name LIMIT $4`, f.Repo, f.After, f.Prefix, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted packages of %s: %w", f.Repo, err)
	}
	out, err := collect(rows, func(row pgx.Row) (string, error) {
		var n string
		return n, row.Scan(&n)
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted packages of %s: %w", f.Repo, err)
	}
	return out, nil
}

// GetHostedFile implements Hosted.
func (s *Postgres) GetHostedFile(ctx context.Context, repo, path string) (HostedFile, error) {
	if !storable(repo) || !storable(path) {
		return HostedFile{}, errHostedNotFound("hosted file %s %q", repo, path)
	}
	f, err := scanHostedFile(repo)(s.pool.QueryRow(ctx, `SELECT `+hostedFileColumns+`
		FROM hosted_files WHERE repo = $1 AND path = $2`, repo, path))
	if err != nil {
		return HostedFile{}, wrapRead(err, "hosted file %s %q", repo, path)
	}
	return f, nil
}

// HostedRevision implements Hosted. The marker is kept by the triggers of
// migration 0037 on hosted_files, so every statement that changes a
// repository's files advances it, in this store or not.
func (s *Postgres) HostedRevision(ctx context.Context, repo string) (time.Time, error) {
	if !storable(repo) {
		return time.Time{}, nil
	}
	var at time.Time
	err := s.pool.QueryRow(ctx, `SELECT changed_at FROM hosted_revisions WHERE repo = $1`, repo).Scan(&at)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return time.Time{}, nil
	case err != nil:
		return time.Time{}, fmt.Errorf("meta: hosted revision of %s: %w", repo, err)
	}
	return at, nil
}

// ListHostedFiles implements Hosted.
func (s *Postgres) ListHostedFiles(ctx context.Context, f HostedFileFilter) ([]HostedFile, error) {
	if f.Repo == "" || !storable(f.Repo) || !storable(f.Name) || !storable(f.Version) || !storable(f.Prefix) || !storable(f.After) {
		return []HostedFile{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultArtifactLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
		WHERE repo = $1 AND ($2::text = '' OR name = $2) AND ($6::text = '' OR version = $6)
			AND path > $3 AND path >= $4 AND starts_with(path, $4)
		ORDER BY path LIMIT $5`, f.Repo, f.Name, f.After, f.Prefix, int64(limit), f.Version)
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted files of %s: %w", f.Repo, err)
	}
	out, err := collect(rows, scanHostedFile(f.Repo))
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted files of %s: %w", f.Repo, err)
	}
	return out, nil
}

// GetHostedDistTags implements Hosted.
func (s *Postgres) GetHostedDistTags(ctx context.Context, repo, name string) (map[string]string, error) {
	out := map[string]string{}
	if !storable(repo) || !storable(name) {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT tag, version FROM hosted_dist_tags WHERE repo = $1 AND name = $2`, repo, name)
	if err != nil {
		return nil, fmt.Errorf("meta: dist-tags of %s %q: %w", repo, name, err)
	}
	defer rows.Close()
	for rows.Next() {
		var tag, version string
		if err := rows.Scan(&tag, &version); err != nil {
			return nil, fmt.Errorf("meta: dist-tags of %s %q: %w", repo, name, err)
		}
		out[tag] = version
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: dist-tags of %s %q: %w", repo, name, err)
	}
	return out, nil
}

// SetHostedDistTag implements Hosted. The version row is read FOR SHARE,
// so a concurrent DeleteHostedVersion either commits first (and the tag is
// refused) or waits until the tag is written (and deletes it).
func (s *Postgres) SetHostedDistTag(ctx context.Context, repo, name, tag, version string) error {
	if err := CheckHostedTag(repo, name, tag, version); err != nil {
		return err
	}
	what := fmt.Sprintf("set dist-tag %s %q %q", repo, name, tag)
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR SHARE`,
			repo, name, version).Scan(&one)
		if err != nil {
			return wrapRead(err, "%s: version %q", what, version)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO hosted_dist_tags (repo, name, tag, version) VALUES ($1, $2, $3, $4)
			ON CONFLICT (repo, name, tag) DO UPDATE SET version = EXCLUDED.version`, repo, name, tag, version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// DeleteHostedDistTag implements Hosted.
func (s *Postgres) DeleteHostedDistTag(ctx context.Context, repo, name, tag string) error {
	if err := CheckHostedTag(repo, name, tag, ""); err != nil {
		return errHostedNotFound("dist-tag %s %q %q", repo, name, tag)
	}
	res, err := s.pool.Exec(ctx, `DELETE FROM hosted_dist_tags WHERE repo = $1 AND name = $2 AND tag = $3`, repo, name, tag)
	if err != nil {
		return fmt.Errorf("meta: delete dist-tag %s %q %q: %w", repo, name, tag, err)
	}
	if res.RowsAffected() == 0 {
		return errHostedNotFound("dist-tag %s %q %q", repo, name, tag)
	}
	return nil
}

// SetHostedDeprecated implements Hosted.
func (s *Postgres) SetHostedDeprecated(ctx context.Context, repo, name, version, message string) error {
	if !storable(repo) || !storable(name) || !storable(version) {
		return errHostedNotFound("hosted version %s %q %q", repo, name, version)
	}
	if err := checkStorable("hosted deprecation", "message", message); err != nil {
		return err
	}
	res, err := s.pool.Exec(ctx, `UPDATE hosted_versions SET deprecated = $4 WHERE repo = $1 AND name = $2 AND version = $3`,
		repo, name, version, message)
	if err != nil {
		return fmt.Errorf("meta: deprecate %s %q %q: %w", repo, name, version, err)
	}
	if res.RowsAffected() == 0 {
		return errHostedNotFound("hosted version %s %q %q", repo, name, version)
	}
	return nil
}

// ChangeHostedProperties implements HostedProperties. The row is locked
// from the read to the commit, so of two changes at once neither is lost,
// and a redeploy or a deletion comes before or after the change, never
// between.
func (s *Postgres) ChangeHostedProperties(ctx context.Context, repo, name, version string, c PropertyChange) (PropertyResult, error) {
	what := fmt.Sprintf("properties of %s %q %q", repo, name, version)
	if !storable(repo) || !storable(name) || !storable(version) {
		return PropertyResult{}, errHostedNotFound("%s", what)
	}
	table, where, key := "hosted_versions", `repo = $1 AND name = $2 AND version = $3`, []any{repo, name, version}
	if version == "" {
		table, where, key = "hosted_files", `repo = $1 AND path = $2 AND name = $2 AND version IS NULL`, []any{repo, name}
	}
	var res PropertyResult
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res = PropertyResult{}
		var b []byte
		if err := tx.QueryRow(ctx, `SELECT properties FROM `+table+` WHERE `+where+` FOR UPDATE`, key...).Scan(&b); err != nil {
			return wrapRead(err, "%s", what)
		}
		var err error
		if res.Before, err = propertiesFromDB(b); err != nil {
			return err
		}
		if res.Before == nil {
			res.Before = Properties{}
		}
		if res.Properties, res.Changed, err = c.Apply(res.Before); err != nil || !res.Changed {
			return err
		}
		stored, err := propertiesToDB(res.Properties)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET properties = $%d WHERE %s`, table, len(key)+1, where), append(key, stored)...); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emitData(ctx, tx, EventPropertiesChanged, []string{repo}, "", propertiesEvent(name, version, res.Before, res.Properties))
	})
	if err != nil {
		return PropertyResult{}, err
	}
	return res, nil
}

// deleteHostedFiles deletes the files of repo matching where (over $1 =
// repo, then args) in tx and returns them by path.
func deleteHostedFiles(ctx context.Context, tx pgx.Tx, repo, where string, args ...any) ([]HostedFile, error) {
	rows, err := tx.Query(ctx, `DELETE FROM hosted_files WHERE repo = $1 AND `+where+` RETURNING `+hostedFileColumns,
		append([]any{repo}, args...)...)
	if err != nil {
		return nil, err
	}
	files, err := collect(rows, scanHostedFile(repo))
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	return files, nil
}

// DeleteHostedVersion implements Hosted.
func (s *Postgres) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]HostedFile, error) {
	if !storable(repo) || !storable(name) || !storable(version) {
		return nil, errHostedNotFound("hosted version %s %q %q", repo, name, version)
	}
	what := fmt.Sprintf("delete hosted version %s %q %q", repo, name, version)
	var files []HostedFile
	err := s.withTrashPlan(ctx, what, repo, `name = $2 AND version = $3`, []any{name, version}, func(plan trashPlan) error {
		return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
			// The guard proves the blobs a delete moves to the trash (ADR
			// 0137); without the trash it has nothing to prove and sends
			// nothing.
			tok, err := s.guard(ctx, tx, plan.refs()...)
			if err != nil {
				return plan.guardErr(what, err)
			}
			versions, err := plan.versions(ctx, tx, repo, `name = $2 AND version = $3`, name, version)
			if err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			res, err := tx.Exec(ctx, `DELETE FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3`, repo, name, version)
			switch {
			case err != nil:
				return fmt.Errorf("meta: %s: %w", what, err)
			case res.RowsAffected() == 0:
				return errHostedNotFound("hosted version %s %q %q", repo, name, version)
			}
			if files, err = deleteHostedFiles(ctx, tx, repo, `name = $2 AND version = $3`, name, version); err != nil {
				return fmt.Errorf("meta: %s: files: %w", what, err)
			}
			tags, err := deleteDistTags(ctx, tx, repo, name, &version)
			if err != nil {
				return fmt.Errorf("meta: %s: dist-tags: %w", what, err)
			}
			// A version published again under the same number starts anew.
			if err := deleteAccess(ctx, tx, repo, name, version); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			if err := plan.write(ctx, tx, tok, repo, versions, true, files, tags); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{repo}, Name: name, Version: version,
				Files: eventFiles(files), VersionDeleted: true})
		})
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// DeleteHostedFile implements Hosted. It locks the file's version row
// before it deletes the file, as PutHosted locks it before adding one, and
// only then asks whether any file of the version is left: under READ
// COMMITTED each statement sees what committed before it began, so a
// publish adding to the version has either committed (its file is seen
// and the version kept) or not yet locked the row (it waits, and finds the
// version gone or kept once this commits). Locking the version before the
// file keeps the lock order of PutHosted, so the two cannot deadlock.
func (s *Postgres) DeleteHostedFile(ctx context.Context, repo, path string) (HostedFile, error) {
	if !storable(repo) || !storable(path) {
		return HostedFile{}, errHostedNotFound("hosted file %s %q", repo, path)
	}
	what := fmt.Sprintf("delete hosted file %s %q", repo, path)
	var f HostedFile
	err := s.withTrashPlan(ctx, what, repo, `path = $2`, []any{path}, func(plan trashPlan) error {
		return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
			tok, err := s.guard(ctx, tx, plan.refs()...)
			if err != nil {
				return plan.guardErr(what, err)
			}
			if f, err = deleteLockingVersion(ctx, tx, repo, path); err != nil {
				return wrapRead(err, "%s", what)
			}
			e := StoreEvent{Type: EventDeleted, Repos: []string{repo}, Name: f.Name, Version: f.Version, Files: eventFiles([]HostedFile{f})}
			if f.Version == "" {
				if err := deleteAccess(ctx, tx, repo, f.Path, ""); err != nil {
					return fmt.Errorf("meta: %s: %w", what, err)
				}
				if err := plan.write(ctx, tx, tok, repo, nil, false, []HostedFile{f}, nil); err != nil {
					return fmt.Errorf("meta: %s: %w", what, err)
				}
				return s.emit(ctx, tx, e)
			}
			// The version's row, which deleteLockingVersion locked, as it
			// is before it may go.
			versions, err := plan.versions(ctx, tx, repo, `name = $2 AND version = $3`, f.Name, f.Version)
			if err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			res, err := tx.Exec(ctx, `DELETE FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3
				AND NOT EXISTS (SELECT 1 FROM hosted_files WHERE repo = $1 AND name = $2 AND version = $3)`, repo, f.Name, f.Version)
			if err != nil {
				return fmt.Errorf("meta: %s: its empty version: %w", what, err)
			}
			if res.RowsAffected() == 0 {
				if err := plan.write(ctx, tx, tok, repo, versions, false, []HostedFile{f}, nil); err != nil {
					return fmt.Errorf("meta: %s: %w", what, err)
				}
				return s.emit(ctx, tx, e)
			}
			tags, err := deleteDistTags(ctx, tx, repo, f.Name, &f.Version)
			if err != nil {
				return fmt.Errorf("meta: %s: dist-tags: %w", what, err)
			}
			if err := deleteAccess(ctx, tx, repo, f.Name, f.Version); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			if err := plan.write(ctx, tx, tok, repo, versions, true, []HostedFile{f}, tags); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			e.VersionDeleted = true
			return s.emit(ctx, tx, e)
		})
	})
	if err != nil {
		return HostedFile{}, err
	}
	return f, nil
}

// deleteLockingVersion deletes the file at path in tx after locking its
// version's row, and returns it. The row read to find the version may
// change before the delete (a concurrent redeploy of the path under
// another version): the delete then matches nothing and is tried again
// with the version now there, a few times.
func deleteLockingVersion(ctx context.Context, tx pgx.Tx, repo, path string) (HostedFile, error) {
	for range 5 {
		var name string
		var version *string
		err := tx.QueryRow(ctx, `SELECT name, version FROM hosted_files WHERE repo = $1 AND path = $2`, repo, path).Scan(&name, &version)
		if err != nil {
			return HostedFile{}, err
		}
		if version != nil {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR UPDATE`,
				repo, name, *version); err != nil {
				return HostedFile{}, fmt.Errorf("locking its version: %w", err)
			}
		}
		f, err := scanHostedFile(repo)(tx.QueryRow(ctx, `DELETE FROM hosted_files
			WHERE repo = $1 AND path = $2 AND name = $3 AND version IS NOT DISTINCT FROM $4::text
			RETURNING `+hostedFileColumns, repo, path, name, version))
		if !errors.Is(err, pgx.ErrNoRows) {
			return f, err
		}
	}
	return HostedFile{}, errors.New("the file kept changing under the delete")
}

// DeleteHostedPackage implements Hosted.
func (s *Postgres) DeleteHostedPackage(ctx context.Context, repo, name string) ([]HostedFile, error) {
	if !storable(repo) || !storable(name) {
		return nil, errHostedNotFound("hosted package %s %q", repo, name)
	}
	what := fmt.Sprintf("delete hosted package %s %q", repo, name)
	var files []HostedFile
	err := s.withTrashPlan(ctx, what, repo, `name = $2`, []any{name}, func(plan trashPlan) error {
		return s.deleteHostedPackage(ctx, what, repo, name, plan, &files)
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// deleteHostedPackage is DeleteHostedPackage's transaction under plan.
func (s *Postgres) deleteHostedPackage(ctx context.Context, what, repo, name string, plan trashPlan, files *[]HostedFile) error {
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, plan.refs()...)
		if err != nil {
			return plan.guardErr(what, err)
		}
		versions, err := plan.versions(ctx, tx, repo, `name = $2`, name)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		res, err := tx.Exec(ctx, `DELETE FROM hosted_versions WHERE repo = $1 AND name = $2`, repo, name)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if *files, err = deleteHostedFiles(ctx, tx, repo, `name = $2`, name); err != nil {
			return fmt.Errorf("meta: %s: files: %w", what, err)
		}
		if res.RowsAffected() == 0 && len(*files) == 0 {
			return errHostedNotFound("hosted package %s %q", repo, name)
		}
		tags, err := deleteDistTags(ctx, tx, repo, name, nil)
		if err != nil {
			return fmt.Errorf("meta: %s: dist-tags: %w", what, err)
		}
		// Locked in the order a flush writes them (SortTouches), so that the
		// two cannot deadlock.
		if _, err := tx.Exec(ctx, `WITH a AS MATERIALIZED (SELECT version FROM access WHERE repo = $1 AND name = $2
				ORDER BY version COLLATE "C" FOR UPDATE)
			DELETE FROM access USING a WHERE access.repo = $1 AND access.name = $2 AND access.version = a.version`, repo, name); err != nil {
			return fmt.Errorf("meta: %s: access: %w", what, err)
		}
		if err := plan.write(ctx, tx, tok, repo, versions, true, *files, tags); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{repo}, Name: name, Files: eventFiles(*files), VersionDeleted: true})
	})
}

func scanHostedClaim(repo string) func(pgx.Row) (HostedClaim, error) {
	return func(row pgx.Row) (HostedClaim, error) {
		c := HostedClaim{Repo: repo}
		var at time.Time
		if err := row.Scan(&c.Name, &at, &c.ClaimedBy); err != nil {
			return HostedClaim{}, err
		}
		c.ClaimedAt = fromDB(at)
		return c, nil
	}
}

// GetHostedClaim implements Hosted.
func (s *Postgres) GetHostedClaim(ctx context.Context, repo, name string) (HostedClaim, error) {
	if !storable(repo) || !storable(name) {
		return HostedClaim{}, errHostedNotFound("hosted claim %s %q", repo, name)
	}
	c, err := scanHostedClaim(repo)(s.pool.QueryRow(ctx, `SELECT name, claimed_at, claimed_by
		FROM hosted_names WHERE repo = $1 AND name = $2`, repo, name))
	if err != nil {
		return HostedClaim{}, wrapRead(err, "hosted claim %s %q", repo, name)
	}
	return c, nil
}

// ListHostedClaims implements Hosted.
func (s *Postgres) ListHostedClaims(ctx context.Context, f HostedNameFilter) ([]HostedClaim, error) {
	if f.Repo == "" || !storable(f.Repo) || !storable(f.Prefix) || !storable(f.After) {
		return []HostedClaim{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT name, claimed_at, claimed_by FROM hosted_names
		WHERE repo = $1 AND name > $2 AND name >= $3 AND starts_with(name, $3) ORDER BY name LIMIT $4`,
		f.Repo, f.After, f.Prefix, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted claims of %s: %w", f.Repo, err)
	}
	out, err := collect(rows, scanHostedClaim(f.Repo))
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted claims of %s: %w", f.Repo, err)
	}
	return out, nil
}

// ListHostedClaimsIn implements Hosted. The claims' primary key (repo,
// name) serves the repo = ANY lookup, one index probe per repository.
func (s *Postgres) ListHostedClaimsIn(ctx context.Context, repos []string) ([]HostedClaim, error) {
	keep := make([]string, 0, len(repos))
	for _, r := range repos {
		if r != "" && storable(r) {
			keep = append(keep, r)
		}
	}
	if len(keep) == 0 {
		return []HostedClaim{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT repo, name, claimed_at, claimed_by FROM hosted_names
		WHERE repo = ANY($1) ORDER BY name, repo`, keep)
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted claims of %d repositories: %w", len(keep), err)
	}
	out, err := collect(rows, func(row pgx.Row) (HostedClaim, error) {
		var c HostedClaim
		var at time.Time
		if err := row.Scan(&c.Repo, &c.Name, &at, &c.ClaimedBy); err != nil {
			return HostedClaim{}, err
		}
		c.ClaimedAt = fromDB(at)
		return c, nil
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list hosted claims of %d repositories: %w", len(keep), err)
	}
	return out, nil
}

// DeleteHostedClaim implements Hosted. The claim row is locked first: a
// PutHosted claiming the name waits on it (its upsert locks the row), as
// does an oci write (claimOCIName share-locks it), and,
// once the release commits, inserts the claim anew; a release that waits
// on a publish's lock reads the package afterwards, in a statement of its
// own (READ COMMITTED), and so sees the version the publish committed.
func (s *Postgres) DeleteHostedClaim(ctx context.Context, repo, name string) (HostedClaim, error) {
	if !storable(repo) || !storable(name) {
		return HostedClaim{}, errHostedNotFound("hosted claim %s %q", repo, name)
	}
	what := fmt.Sprintf("release hosted claim %s %q", repo, name)
	var c HostedClaim
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var err error
		c, err = scanHostedClaim(repo)(tx.QueryRow(ctx, `SELECT name, claimed_at, claimed_by
			FROM hosted_names WHERE repo = $1 AND name = $2 FOR UPDATE`, repo, name))
		if err != nil {
			return wrapRead(err, "hosted claim %s %q", repo, name)
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2)
			OR EXISTS (SELECT 1 FROM hosted_files WHERE repo = $1 AND name = $2)
			OR EXISTS (SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2)
			OR EXISTS (SELECT 1 FROM oci_blob_links WHERE repo = $1 AND name = $2)
			OR EXISTS (SELECT 1 FROM oci_uploads WHERE repo = $1 AND name = $2)`, repo, name).Scan(&used); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if used {
			return fmt.Errorf("meta: %s: %w", what, ErrClaimInUse)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM hosted_names WHERE repo = $1 AND name = $2`, repo, name); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return HostedClaim{}, err
	}
	return c, nil
}
