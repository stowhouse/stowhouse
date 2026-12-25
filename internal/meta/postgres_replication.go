package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// feedLock is the feed's advisory lock key (migration 0022): triggers take
// it shared at commit, a reader fixing its snapshot or an enable takes it
// exclusively for an instant.
const feedLock = `hashtext('stowhouse.repository_changes'), hashtext(current_schema())`

// feedSnapshot begins a REPEATABLE READ, read-only transaction whose
// snapshot holds every change up to the highest it sees: it takes the
// feed's lock exclusively on its connection, so every writer that took a
// sequence number has committed, fixes the snapshot with first (the
// transaction's first statement, whose row it scans into dest), and
// releases the lock. Writers wait for at most that instant. release ends
// the transaction's connection; call it after the transaction ends.
func (s *Postgres) feedSnapshot(ctx context.Context, first string, args []any, dest ...any) (_ pgx.Tx, release func(), err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			// Closing the session releases the lock and lock_timeout,
			// whatever state the failure left them in.
			closeConn(conn)
		}
	}()
	if err := lockFeed(ctx, conn); err != nil {
		return nil, nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, nil, err
	}
	if err := tx.QueryRow(ctx, first, args...).Scan(dest...); err != nil {
		_ = rollback(tx)
		return nil, nil, err
	}
	var unlocked bool
	if err := tx.QueryRow(ctx, `SELECT pg_advisory_unlock(`+feedLock+`)`).Scan(&unlocked); err != nil || !unlocked {
		_ = rollback(tx)
		return nil, nil, errors.Join(err, errors.New("the feed lock was not held"))
	}
	return tx, conn.Release, nil
}

// feedLockTimeout bounds the wait for the feed's lock taken exclusively.
// While a request for it waits, every new request for it shared (every
// writer's commit) queues behind it, so it must not wait long for a long
// commit: past this it gives up with ErrFeedBusy.
var feedLockTimeout = 2 * time.Second

// lockFeed takes the feed's lock exclusively, as a session lock on conn,
// waiting at most feedLockTimeout.
func lockFeed(ctx context.Context, conn *pgxpool.Conn) error {
	if _, err := conn.Exec(ctx, fmt.Sprintf(`SET lock_timeout = %d`, feedLockTimeout.Milliseconds())); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(`+feedLock+`)`); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
			return fmt.Errorf("%w: %w", ErrFeedBusy, err)
		}
		return err
	}
	_, err := conn.Exec(ctx, `RESET lock_timeout`)
	return err
}

// closeConn closes conn's session instead of returning it to the pool.
func closeConn(conn *pgxpool.Conn) {
	closeCtx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
	defer cancel()
	_ = conn.Hijack().Close(closeCtx)
}

// ReplicationFeed implements Replication with one REPEATABLE READ,
// read-only transaction fixed by feedSnapshot: the changes and every row
// fn looks up are read as of its first statement, and the snapshot holds
// every change up to the highest one it sees.
func (s *Postgres) ReplicationFeed(ctx context.Context, repo string, after int64, limit int,
	fn func(FeedHead, []Change, FeedSnapshot) error,
) (err error) {
	if err := checkFeedPage(repo, after, limit); err != nil {
		return err
	}
	var head FeedHead
	var enabled bool
	tx, release, err := s.feedSnapshot(ctx, `SELECT (SELECT install_id FROM gc_state),
		greatest((SELECT coalesce(max(seq), 0) FROM repository_changes WHERE repo = $1),
			coalesce((SELECT horizon FROM repository_change_horizons WHERE repo = $1), 0)),
		(SELECT enabled AND backfilled FROM replication_source),
		(SELECT greatest(reltuples, 0)::bigint FROM pg_class WHERE oid = 'repository_changes'::regclass),
		coalesce((SELECT horizon FROM repository_change_horizons WHERE repo = $1), 0)`,
		[]any{repo}, &head.InstallID, &head.Head, &enabled, &head.Keys, &head.Horizon)
	if err != nil {
		return fmt.Errorf("meta: replication feed of %s: %w", repo, err)
	}
	defer release()
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	if !enabled {
		return fmt.Errorf("meta: replication feed of %s: %w", repo, ErrReplicationDisabled)
	}
	rows, err := tx.Query(ctx, `SELECT seq, kind, key FROM repository_changes WHERE repo = $1 AND seq > $2 ORDER BY seq LIMIT $3`,
		repo, after, limit)
	if err != nil {
		return fmt.Errorf("meta: replication feed of %s: %w", repo, err)
	}
	changes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Change, error) {
		var c Change
		err := row.Scan(&c.Seq, &c.Kind, &c.Key)
		return c, err
	})
	if err != nil {
		return fmt.Errorf("meta: replication feed of %s: %w", repo, err)
	}
	if err := fn(head, changes, &pgFeed{tx: tx, repo: repo, cache: map[string]any{}}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("meta: replication feed of %s: %w", repo, err)
	}
	return nil
}

// pruneTombstones examines the feed's changes above $2 in sequence order,
// at most $4 of them, stopping before the first one changed at or after $1
// (everything below it is old enough), removes up to $3 of the examined
// tombstones, lowest sequence numbers first, and raises their
// repositories' horizons, in one statement and so one snapshot. A change
// is a tombstone when the row its key names does not exist, the test the
// feed makes when it reads the change (pgFeed); a change of a kind it does
// not know is never one, nor one whose digest is not a digest's text form
// (the CASE keeps decode from ever seeing it), so the lookups use each
// table's whole primary key. It also returns the position reached (the
// highest sequence number examined, or removed when the limit cut the
// batch short) and whether the feed was read to its end. It needs no feed
// lock: a writer that changes a doomed key first gives its change a new
// sequence number, above any position (the sequence only grows, and a
// change older than the cutoff has long committed), and the DELETE removes
// only the change it chose (READ COMMITTED re-evaluates c.seq = d.seq on a
// concurrently updated row; the time alone would not do, a new change can
// still be older than a cutoff in the future), and a writer that comes
// second records its change afresh. Feed readers see the tombstones and
// the horizon change together.
const pruneTombstones = `WITH scan AS (
	SELECT repo, kind, key, seq, changed_at FROM repository_changes
	WHERE seq > $2 ORDER BY seq LIMIT $4
), bound AS (
	SELECT min(seq) AS seq FROM scan WHERE changed_at >= $1
), eligible AS (
	SELECT c.* FROM scan c WHERE c.seq < coalesce((SELECT seq FROM bound), 9223372036854775807)
), tomb AS (
	SELECT c.repo, c.kind, c.key, c.seq FROM eligible c
	WHERE CASE c.kind
		WHEN 'hosted_name' THEN NOT EXISTS (SELECT 1 FROM hosted_names t WHERE t.repo = c.key[1] AND t.name = c.key[2])
		WHEN 'hosted_version' THEN NOT EXISTS (SELECT 1 FROM hosted_versions t
			WHERE t.repo = c.key[1] AND t.name = c.key[2] AND t.version = c.key[3])
		WHEN 'hosted_file' THEN NOT EXISTS (SELECT 1 FROM hosted_files t
			WHERE t.repo = c.key[1] AND t.path = c.key[2] AND t.version IS NULL)
		WHEN 'hosted_dist_tag' THEN NOT EXISTS (SELECT 1 FROM hosted_dist_tags t
			WHERE t.repo = c.key[1] AND t.name = c.key[2] AND t.tag = c.key[3])
		WHEN 'oci_blob_link' THEN c.key[3] ~ '^sha256:[0-9a-f]{64}$' AND NOT EXISTS (SELECT 1 FROM oci_blob_links t
			WHERE t.repo = c.key[1] AND t.name = c.key[2]
				AND t.digest = CASE WHEN c.key[3] ~ '^sha256:[0-9a-f]{64}$' THEN decode(substr(c.key[3], 8), 'hex') END)
		WHEN 'oci_manifest' THEN c.key[3] ~ '^sha256:[0-9a-f]{64}$' AND NOT EXISTS (SELECT 1 FROM oci_manifests t
			WHERE t.repo = c.key[1] AND t.name = c.key[2]
				AND t.digest = CASE WHEN c.key[3] ~ '^sha256:[0-9a-f]{64}$' THEN decode(substr(c.key[3], 8), 'hex') END)
		WHEN 'oci_tag' THEN NOT EXISTS (SELECT 1 FROM oci_tags t WHERE t.repo = c.key[1] AND t.name = c.key[2] AND t.tag = c.key[3])
		ELSE false END
), doomed AS (
	SELECT repo, kind, key, seq FROM tomb ORDER BY seq LIMIT $3
), gone AS (
	DELETE FROM repository_changes c USING doomed d
	WHERE c.repo = d.repo AND c.kind = d.kind AND c.key = d.key AND c.seq = d.seq
	RETURNING c.repo, c.seq
), raised AS (
	INSERT INTO repository_change_horizons AS h (repo, horizon, pruned_at)
	SELECT repo, max(seq), clock_timestamp() FROM gone GROUP BY repo
	ON CONFLICT (repo) DO UPDATE SET horizon = greatest(h.horizon, EXCLUDED.horizon), pruned_at = EXCLUDED.pruned_at
	RETURNING 1
), cut AS (
	SELECT (SELECT count(*) FROM tomb) > $3 AS cut
)
SELECT (SELECT count(*) FROM gone), (SELECT count(*) FROM raised),
	CASE WHEN (SELECT cut FROM cut) THEN (SELECT max(seq) FROM doomed)
		ELSE coalesce((SELECT max(seq) FROM eligible), $2) END,
	NOT (SELECT cut FROM cut) AND ((SELECT seq FROM bound) IS NOT NULL OR (SELECT count(*) FROM scan) < $4)`

// PruneTombstones implements Replication.
func (s *Postgres) PruneTombstones(ctx context.Context, before time.Time, limit int) (int, error) {
	step, err := s.PruneTombstonesAfter(ctx, before, 0, limit)
	return step.Pruned, err
}

// PruneTombstonesAfter implements Replication.
func (s *Postgres) PruneTombstonesAfter(ctx context.Context, before time.Time, after int64, limit int) (TombstonePrune, error) {
	if err := CheckTombstonePrune(before, limit); err != nil {
		return TombstonePrune{}, err
	}
	if after < 0 {
		return TombstonePrune{}, invalid("prune tombstones: position %d is negative", after)
	}
	var pruned, raised int64
	step := TombstonePrune{}
	if err := s.pool.QueryRow(ctx, pruneTombstones, before, after, limit, TombstoneScanWindow).Scan(&pruned, &raised, &step.Next, &step.Done); err != nil {
		return TombstonePrune{}, fmt.Errorf("meta: prune tombstones: %w", err)
	}
	step.Pruned = int(pruned)
	return step, nil
}

// PruneSchedule implements Replication.
func (s *Postgres) PruneSchedule(ctx context.Context) (PruneSchedule, error) {
	var sc PruneSchedule
	err := s.pool.QueryRow(ctx, `SELECT next_run, scanned FROM replication_prune_state`).Scan(&sc.NextRun, &sc.Scanned)
	if errors.Is(err, pgx.ErrNoRows) {
		return PruneSchedule{}, nil
	}
	if err != nil {
		return PruneSchedule{}, fmt.Errorf("meta: prune schedule: %w", err)
	}
	sc.NextRun = fromDB(sc.NextRun)
	return sc, nil
}

// SetPruneSchedule implements Replication.
func (s *Postgres) SetPruneSchedule(ctx context.Context, sc PruneSchedule) error {
	if sc.Scanned < 0 {
		return invalid("prune schedule: position %d is negative", sc.Scanned)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO replication_prune_state (next_run, scanned) VALUES ($1, $2)
		ON CONFLICT (singleton) DO UPDATE SET next_run = EXCLUDED.next_run, scanned = EXCLUDED.scanned`, sc.NextRun, sc.Scanned); err != nil {
		return fmt.Errorf("meta: set prune schedule: %w", err)
	}
	return nil
}

// ReplicationHorizon implements Replication.
func (s *Postgres) ReplicationHorizon(ctx context.Context, repo string) (RepoHorizon, error) {
	var h RepoHorizon
	var at time.Time
	err := s.pool.QueryRow(ctx, `SELECT horizon, pruned_at FROM repository_change_horizons WHERE repo = $1`, repo).Scan(&h.Horizon, &at)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return RepoHorizon{}, nil
	case err != nil:
		return RepoHorizon{}, fmt.Errorf("meta: replication horizon of %s: %w", repo, err)
	}
	h.PrunedAt = fromDB(at)
	return h, nil
}

// PreHorizonSessions implements Replication.
func (s *Postgres) PreHorizonSessions(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT application_name FROM pg_stat_activity
		WHERE datname = current_database() AND application_name LIKE 'stowhouse%'
		AND application_name NOT LIKE '%`+sessionTag+`' ORDER BY application_name`)
	if err != nil {
		return nil, fmt.Errorf("meta: replication: sessions: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("meta: replication: sessions: %w", err)
	}
	return names, nil
}

// backfillBatch is how many keys one backfill transaction records.
var backfillBatch = 1000

// backfills insert a batch of existing rows that have no change row yet,
// one statement per kind, in the order records depend on each other.
var backfills = []string{
	`SELECT repo, 'hosted_name', ARRAY[repo, name] FROM hosted_names`,
	`SELECT repo, 'hosted_version', ARRAY[repo, name, version] FROM hosted_versions`,
	`SELECT repo, 'hosted_file', ARRAY[repo, path] FROM hosted_files WHERE version IS NULL`,
	`SELECT repo, 'hosted_dist_tag', ARRAY[repo, name, tag] FROM hosted_dist_tags`,
	`SELECT repo, 'oci_blob_link', ARRAY[repo, name, digest_text(digest)] FROM oci_blob_links`,
	`SELECT repo, 'oci_manifest', ARRAY[repo, name, digest_text(digest)] FROM oci_manifests`,
	`SELECT repo, 'oci_tag', ARRAY[repo, name, tag] FROM oci_tags`,
}

// enableLock serialises enables: one backfill runs at a time.
const enableLock = `hashtext('stowhouse.replication_enable'), hashtext(current_schema())`

// EnableReplicationSource implements Replication: it turns the feed's
// triggers on, under the feed's exclusive lock so that no READ COMMITTED
// writer that read the flag as off commits after the backfill's
// snapshots, then records every existing key in batches of
// backfillBatch, each a transaction holding the feed's lock shared like
// any writer. One enable runs at a time (a session lock of its own); a
// call while another runs returns false at once.
func (s *Postgres) EnableReplicationSource(ctx context.Context) (_ bool, err error) {
	var enabled, backfilled bool
	if err := s.pool.QueryRow(ctx, `SELECT enabled, backfilled FROM replication_source`).Scan(&enabled, &backfilled); err != nil {
		return false, fmt.Errorf("meta: replication source: %w", err)
	}
	if backfilled {
		return true, nil
	}
	// The connection holds a session lock for the whole backfill, which
	// queries the pool, so it comes from the lock pool.
	conn, err := s.locks.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("meta: enable the replication source: %w", err)
	}
	// Closing the session releases both locks on every path.
	defer closeConn(conn)
	var mine bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(`+enableLock+`)`).Scan(&mine); err != nil {
		return false, fmt.Errorf("meta: enable the replication source: %w", err)
	}
	if !mine {
		return false, nil
	}
	if err := conn.QueryRow(ctx, `SELECT enabled, backfilled FROM replication_source`).Scan(&enabled, &backfilled); err != nil {
		return false, fmt.Errorf("meta: replication source: %w", err)
	}
	if backfilled {
		return true, nil
	}
	if !enabled {
		if err := lockFeed(ctx, conn); err != nil {
			return false, fmt.Errorf("meta: enable the replication source: %w", err)
		}
		if _, err := conn.Exec(ctx, `UPDATE replication_source SET enabled = true, enabled_at = clock_timestamp() WHERE NOT enabled`); err != nil {
			return false, fmt.Errorf("meta: enable the replication source: %w", err)
		}
		var unlocked bool
		if err := conn.QueryRow(ctx, `SELECT pg_advisory_unlock(`+feedLock+`)`).Scan(&unlocked); err != nil || !unlocked {
			return false, fmt.Errorf("meta: enable the replication source: %w", errors.Join(err, errors.New("the feed lock was not held")))
		}
	}
	for _, sel := range backfills {
		for {
			n, err := s.backfillOnce(ctx, sel)
			if err != nil {
				return false, fmt.Errorf("meta: replication backfill: %w", err)
			}
			if n == 0 {
				break
			}
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE replication_source SET backfilled = true`); err != nil {
		return false, fmt.Errorf("meta: replication backfill: %w", err)
	}
	return true, nil
}

// backfillOnce records up to backfillBatch keys sel selects that have no
// change row, and returns how many.
func (s *Postgres) backfillOnce(ctx context.Context, sel string) (int64, error) {
	var n int64
	err := s.inTx(ctx, "replication backfill", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT repository_changes_enabled()`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO repository_changes (repo, kind, key, seq, changed_at)
			SELECT repo, kind, key, nextval('repository_changes_seq'), clock_timestamp() FROM (
				SELECT k.repo, k.kind, k.key FROM (`+sel+`) AS k (repo, kind, key)
				WHERE NOT EXISTS (SELECT 1 FROM repository_changes c WHERE c.repo = k.repo AND c.kind = k.kind AND c.key = k.key)
				ORDER BY k.repo, k.key LIMIT $1) b
			ON CONFLICT (repo, kind, key) DO NOTHING`, backfillBatch)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// pgFeed implements FeedSnapshot and FeedPrefetcher over
// ReplicationFeed's transaction. Prefetch loads the rows of a page's
// changes with one query per kind; a lookup answers from what it loaded
// and queries only what it did not.
type pgFeed struct {
	tx   pgx.Tx
	repo string
	// cache holds rows by feedKey: the row, or nil when it was looked
	// for and is absent.
	cache map[string]any
}

// feedKey is a cache key: a change kind (or "facts") and a key.
func feedKey(kind string, key ...string) string {
	return kind + "\x00" + strings.Join(key, "\x00")
}

// factsKey is the cache key of the facts of a version or manifest.
func factsKey(oci bool, name, version string) string {
	return feedKey("facts", strconv.FormatBool(oci), name, version)
}

type feedVersion struct {
	v     HostedVersion
	files []HostedFile
}

type feedManifest struct {
	m    OCIManifest
	refs []OCIRef
}

type feedFacts struct {
	atts  []Attestation
	sboms []FeedSBOM
}

// one runs q, which selects at most one row, and scans it; found is false
// for no row.
func (p *pgFeed) one(ctx context.Context, what, q string, args []any, scan func(pgx.Row) error) (bool, error) {
	err := scan(p.tx.QueryRow(ctx, q, args...))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("meta: replication feed %s: %w", what, err)
	}
	return true, nil
}

// load marks keys as looked for, then runs q and hands each row to scan,
// which stores what it found in the cache.
func (p *pgFeed) load(ctx context.Context, what string, keys []string, q string, args []any, scan func(pgx.Rows) error) error {
	if len(keys) == 0 {
		return nil
	}
	for _, k := range keys {
		if _, ok := p.cache[k]; !ok {
			p.cache[k] = nil
		}
	}
	rows, err := p.tx.Query(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("meta: replication feed %s: %w", what, err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return fmt.Errorf("meta: replication feed %s: %w", what, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("meta: replication feed %s: %w", what, err)
	}
	return nil
}

// Prefetch implements FeedPrefetcher: one query per kind for the rows of
// changes, the claims of their versions' and dist-tags' names and of
// their oci content's image names, and the facts of their versions and
// manifests. Changes of another repository
// or with malformed keys are left to the lookups.
func (p *pgFeed) Prefetch(ctx context.Context, changes []Change) error {
	repo := p.repo
	var claims, files []string
	var claimKeys, fileKeys []string
	var versions, distTags, tags pairs
	var links, manifests digestPairs
	var facts struct {
		names, versions []string
		oci             []bool
		keys            []string
	}
	seenClaim := map[string]bool{}
	claim := func(name string) {
		if !seenClaim[name] {
			seenClaim[name] = true
			claims = append(claims, name)
			claimKeys = append(claimKeys, feedKey(ChangeHostedName, repo, name))
		}
	}
	fact := func(oci bool, name, version string) {
		facts.names, facts.versions, facts.oci = append(facts.names, name), append(facts.versions, version), append(facts.oci, oci)
		facts.keys = append(facts.keys, factsKey(oci, name, version))
	}
	for _, c := range changes {
		k := c.Key
		if len(k) == 0 || k[0] != repo {
			continue
		}
		switch {
		case c.Kind == ChangeHostedName && len(k) == 2:
			claim(k[1])
		case c.Kind == ChangeHostedVersion && len(k) == 3:
			claim(k[1])
			versions.add(ChangeHostedVersion, repo, k[1], k[2])
			fact(false, k[1], k[2])
		case c.Kind == ChangeHostedFile && len(k) == 2:
			files = append(files, k[1])
			fileKeys = append(fileKeys, feedKey(ChangeHostedFile, repo, k[1]))
		case c.Kind == ChangeHostedDistTag && len(k) == 3:
			claim(k[1])
			distTags.add(ChangeHostedDistTag, repo, k[1], k[2])
		case c.Kind == ChangeOCITag && len(k) == 3:
			claim(k[1])
			tags.add(ChangeOCITag, repo, k[1], k[2])
		case (c.Kind == ChangeOCIBlobLink || c.Kind == ChangeOCIManifest) && len(k) == 3:
			d, err := blob.ParseDigest(k[2])
			if err != nil || d.String() != k[2] {
				continue
			}
			claim(k[1])
			if c.Kind == ChangeOCIBlobLink {
				links.add(ChangeOCIBlobLink, repo, k[1], d)
			} else {
				manifests.add(ChangeOCIManifest, repo, k[1], d)
				fact(true, k[1], k[2])
			}
		}
	}
	steps := []func() error{
		func() error {
			return p.load(ctx, "hosted claims", claimKeys, hostedClaimSQL+` WHERE repo = $1 AND name = ANY($2::text[])`,
				[]any{repo, claims}, func(rows pgx.Rows) error {
					c, err := scanFeedClaim(rows)
					p.cache[feedKey(ChangeHostedName, c.Repo, c.Name)] = c
					return err
				})
		},
		func() error {
			return p.load(ctx, "hosted versions", versions.keys, hostedVersionRowsSQL+
				` WHERE v.repo = $1 AND (v.name, v.version) IN (SELECT * FROM unnest($2::text[], $3::text[]))`,
				[]any{repo, versions.a, versions.b}, func(rows pgx.Rows) error {
					v, fs, err := scanHostedVersionRow(rows)
					p.cache[feedKey(ChangeHostedVersion, v.Repo, v.Name, v.Version)] = feedVersion{v, fs}
					return err
				})
		},
		func() error {
			return p.load(ctx, "hosted files", fileKeys, `SELECT repo, `+hostedFileColumns+` FROM hosted_files
				WHERE repo = $1 AND path = ANY($2::text[]) AND version IS NULL`,
				[]any{repo, files}, func(rows pgx.Rows) error {
					f, err := scanVersionlessFile(rows)
					p.cache[feedKey(ChangeHostedFile, f.Repo, f.Path)] = f
					return err
				})
		},
		func() error {
			return p.load(ctx, "hosted dist-tags", distTags.keys, hostedDistTagSQL+
				` WHERE repo = $1 AND (name, tag) IN (SELECT * FROM unnest($2::text[], $3::text[]))`,
				[]any{repo, distTags.a, distTags.b}, func(rows pgx.Rows) error {
					t, err := scanHostedDistTag(rows)
					p.cache[feedKey(ChangeHostedDistTag, t.Repo, t.Name, t.Tag)] = t
					return err
				})
		},
		func() error {
			return p.load(ctx, "oci blob links", links.keys, ociBlobLinkSQL+
				` WHERE repo = $1 AND (name, digest) IN (SELECT * FROM unnest($2::text[], $3::bytea[]))`,
				[]any{repo, links.names, links.digests}, func(rows pgx.Rows) error {
					l, err := scanOCIBlobLink(rows)
					p.cache[feedKey(ChangeOCIBlobLink, l.Repo, l.Name, l.Digest.String())] = l
					return err
				})
		},
		func() error {
			return p.load(ctx, "oci manifests", manifests.keys, manifestRowsSQL+
				` WHERE m.repo = $1 AND (m.name, m.digest) IN (SELECT * FROM unnest($2::text[], $3::bytea[]))`,
				[]any{repo, manifests.names, manifests.digests}, func(rows pgx.Rows) error {
					m, refs, err := scanManifestRow(rows)
					p.cache[feedKey(ChangeOCIManifest, m.Repo, m.Name, m.Digest.String())] = feedManifest{m, refs}
					return err
				})
		},
		func() error {
			return p.load(ctx, "oci tags", tags.keys, ociTagSQL+
				` WHERE repo = $1 AND (name, tag) IN (SELECT * FROM unnest($2::text[], $3::text[]))`,
				[]any{repo, tags.a, tags.b}, func(rows pgx.Rows) error {
					t, err := scanOCITag(rows)
					p.cache[feedKey(ChangeOCITag, t.Repo, t.Name, t.Tag)] = t
					return err
				})
		},
		func() error {
			return p.load(ctx, "attestations", facts.keys, `SELECT `+attestationColumns+` FROM attestations x
				WHERE (x.name, x.version, x.ecosystem = 'oci') IN (SELECT * FROM unnest($1::text[], $2::text[], $3::bool[]))
				ORDER BY ecosystem, name, version, artifact_digest, bundle_digest`,
				[]any{facts.names, facts.versions, facts.oci}, func(rows pgx.Rows) error {
					a, err := scanAttestation(rows)
					a.ID = 0
					c := a.Coordinates
					k := factsKey(c.Ecosystem == "oci", c.Name, c.Version)
					f, _ := p.cache[k].(feedFacts)
					f.atts = append(f.atts, a)
					p.cache[k] = f
					return err
				})
		},
		func() error {
			// The attestations' load marked every key; it is not marked
			// again.
			return p.load(ctx, "sboms", facts.keys, sbomRowsSQL+`
				WHERE (s.name, s.version, s.ecosystem = 'oci') IN (SELECT * FROM unnest($1::text[], $2::text[], $3::bool[]))
				ORDER BY s.ecosystem, s.name, s.version, s.artifact_digest, s.document_digest`,
				[]any{facts.names, facts.versions, facts.oci}, func(rows pgx.Rows) error {
					sb, comps, err := scanSBOMRow(rows)
					c := sb.Coordinates
					k := factsKey(c.Ecosystem == "oci", c.Name, c.Version)
					f, _ := p.cache[k].(feedFacts)
					f.sboms = append(f.sboms, FeedSBOM{SBOM: sb, Components: comps})
					p.cache[k] = f
					return err
				})
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return p.prefetchPromotions(ctx, facts.oci, facts.names, facts.versions)
}

// promotionsKey is the cache key of the promotions of a version or
// manifest.
func promotionsKey(oci bool, name, version string) string {
	return feedKey("promotions", strconv.FormatBool(oci), name, version)
}

const promotionRowsSQL = `SELECT id, source_repo, target_repo, name, version, moved, replaced, files, promoted_at, promoted_by,
	coalesce(origin, '') FROM promotions`

func scanPromotion(row pgx.Row) (Promotion, error) {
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
}

// PromotedManifests returns the text form of the digests of the OCI
// manifests p lists.
func PromotedManifests(p Promotion) []string {
	var out []string
	for _, f := range p.Files {
		if d, ok := strings.CutPrefix(f.Path, OCIPromotedManifestPrefix); ok && d == f.Digest.String() {
			out = append(out, d)
		}
	}
	return out
}

// newestPromotions returns the newest MaxFeedPromotions of ps, which are
// in ID order.
func newestPromotions(ps []Promotion) []Promotion {
	if len(ps) > MaxFeedPromotions {
		ps = ps[len(ps)-MaxFeedPromotions:]
	}
	return ps
}

// prefetchPromotions loads the promotions of the versions and manifests
// (oci[i], names[i], versions[i]) with one query for the hosted versions
// and one for the manifests' image names.
func (p *pgFeed) prefetchPromotions(ctx context.Context, oci []bool, names, versions []string) error {
	var hn, hv, hostedKeys, images, imageKeys []string
	seen := map[string]bool{}
	for i := range names {
		k := promotionsKey(oci[i], names[i], versions[i])
		if oci[i] {
			imageKeys = append(imageKeys, k)
			if !seen[names[i]] {
				seen[names[i]] = true
				images = append(images, names[i])
			}
			continue
		}
		hn, hv, hostedKeys = append(hn, names[i]), append(hv, versions[i]), append(hostedKeys, k)
	}
	add := func(k string, pr Promotion) {
		if v, ok := p.cache[k]; ok {
			ps, _ := v.([]Promotion)
			p.cache[k] = append(ps, pr)
		}
	}
	err := p.load(ctx, "promotions", hostedKeys, promotionRowsSQL+`
		WHERE (source_repo = $1 OR target_repo = $1) AND (name, version) IN (SELECT * FROM unnest($2::text[], $3::text[]))
		ORDER BY id`, []any{p.repo, hn, hv}, func(rows pgx.Rows) error {
		pr, err := scanPromotion(rows)
		add(promotionsKey(false, pr.Name, pr.Version), pr)
		return err
	})
	if err != nil {
		return err
	}
	return p.load(ctx, "image promotions", imageKeys, promotionRowsSQL+`
		WHERE (source_repo = $1 OR target_repo = $1) AND name = ANY($2::text[]) ORDER BY id`,
		[]any{p.repo, images}, func(rows pgx.Rows) error {
			pr, err := scanPromotion(rows)
			for _, d := range PromotedManifests(pr) {
				add(promotionsKey(true, pr.Name, d), pr)
			}
			return err
		})
}

// Promotions implements FeedSnapshot.
func (p *pgFeed) Promotions(ctx context.Context, repo string, oci bool, name, version string) ([]Promotion, error) {
	if repo == p.repo {
		if v, ok := p.cache[promotionsKey(oci, name, version)]; ok {
			ps, _ := v.([]Promotion)
			return newestPromotions(ps), nil
		}
	}
	// The newest rows, then in ID order.
	q := promotionRowsSQL + ` WHERE (source_repo = $1 OR target_repo = $1) AND name = $2 AND version = $3`
	arg := version
	if oci {
		q = promotionRowsSQL + ` WHERE (source_repo = $1 OR target_repo = $1) AND name = $2
			AND files @> jsonb_build_array(jsonb_build_object('path', $3::text))`
		arg = OCIPromotedManifestPrefix + version
	}
	rows, err := p.tx.Query(ctx, q+` ORDER BY id DESC LIMIT $4`, repo, name, arg, MaxFeedPromotions)
	if err != nil {
		return nil, fmt.Errorf("meta: replication feed promotions: %w", err)
	}
	ps, err := collect(rows, scanPromotion)
	if err != nil {
		return nil, fmt.Errorf("meta: replication feed promotions: %w", err)
	}
	slices.Reverse(ps)
	if oci {
		// The containment matched the path alone; the row must list the
		// manifest as PromotedManifests reads it.
		ps = slices.DeleteFunc(ps, func(pr Promotion) bool { return !slices.Contains(PromotedManifests(pr), version) })
	}
	return ps, nil
}

// pairs collects two-column keys of one kind, with their cache keys.
type pairs struct {
	a, b, keys []string
}

func (f *pairs) add(kind, repo, a, b string) {
	f.a, f.b, f.keys = append(f.a, a), append(f.b, b), append(f.keys, feedKey(kind, repo, a, b))
}

// digestPairs collects name and digest keys of one kind, with their cache
// keys.
type digestPairs struct {
	names   []string
	digests [][]byte
	keys    []string
}

func (f *digestPairs) add(kind, repo, name string, d blob.Digest) {
	f.names, f.digests, f.keys = append(f.names, name), append(f.digests, d[:]), append(f.keys, feedKey(kind, repo, name, d.String()))
}

const (
	hostedClaimSQL   = `SELECT repo, name, claimed_at, claimed_by FROM hosted_names`
	hostedDistTagSQL = `SELECT repo, name, tag, version FROM hosted_dist_tags`
	ociBlobLinkSQL   = `SELECT repo, name, digest, created_at, created_by FROM oci_blob_links`
	ociTagSQL        = `SELECT repo, name, tag, digest, updated_at FROM oci_tags`
)

func scanFeedClaim(row pgx.Row) (HostedClaim, error) {
	var c HostedClaim
	var at time.Time
	if err := row.Scan(&c.Repo, &c.Name, &at, &c.ClaimedBy); err != nil {
		return HostedClaim{}, err
	}
	c.ClaimedAt = fromDB(at)
	return c, nil
}

func scanHostedDistTag(row pgx.Row) (HostedDistTag, error) {
	var t HostedDistTag
	err := row.Scan(&t.Repo, &t.Name, &t.Tag, &t.Version)
	return t, err
}

func scanOCIBlobLink(row pgx.Row) (OCIBlobLink, error) {
	var l OCIBlobLink
	var digest []byte
	var created time.Time
	if err := row.Scan(&l.Repo, &l.Name, &digest, &created, &l.CreatedBy); err != nil {
		return OCIBlobLink{}, err
	}
	var err error
	l.Digest, err = digestFromDB(digest)
	l.CreatedAt = fromDB(created)
	return l, err
}

func scanOCITag(row pgx.Row) (OCITag, error) {
	var t OCITag
	var digest []byte
	var at time.Time
	if err := row.Scan(&t.Repo, &t.Name, &t.Tag, &digest, &at); err != nil {
		return OCITag{}, err
	}
	t.UpdatedAt = fromDB(at)
	var err error
	t.Digest, err = digestFromDB(digest)
	return t, err
}

func (p *pgFeed) HostedClaim(ctx context.Context, repo, name string) (HostedClaim, bool, error) {
	if v, ok := p.cache[feedKey(ChangeHostedName, repo, name)]; ok {
		c, found := v.(HostedClaim)
		return c, found, nil
	}
	var c HostedClaim
	found, err := p.one(ctx, "hosted claim", hostedClaimSQL+` WHERE repo = $1 AND name = $2`,
		[]any{repo, name}, func(row pgx.Row) (err error) {
			c, err = scanFeedClaim(row)
			return err
		})
	return c, found, err
}

func (p *pgFeed) HostedVersion(ctx context.Context, repo, name, version string) (HostedVersion, []HostedFile, bool, error) {
	if v, ok := p.cache[feedKey(ChangeHostedVersion, repo, name, version)]; ok {
		r, found := v.(feedVersion)
		return r.v, r.files, found, nil
	}
	var v HostedVersion
	var files []HostedFile
	found, err := p.one(ctx, "hosted version", hostedVersionRowsSQL+` WHERE v.repo = $1 AND v.name = $2 AND v.version = $3`,
		[]any{repo, name, version}, func(row pgx.Row) (err error) {
			v, files, err = scanHostedVersionRow(row)
			return err
		})
	return v, files, found, err
}

func (p *pgFeed) HostedFile(ctx context.Context, repo, path string) (HostedFile, bool, error) {
	if v, ok := p.cache[feedKey(ChangeHostedFile, repo, path)]; ok {
		f, found := v.(HostedFile)
		return f, found, nil
	}
	var f HostedFile
	found, err := p.one(ctx, "hosted file", `SELECT repo, `+hostedFileColumns+` FROM hosted_files
		WHERE repo = $1 AND path = $2 AND version IS NULL`, []any{repo, path}, func(row pgx.Row) (err error) {
		f, err = scanVersionlessFile(row)
		return err
	})
	return f, found, err
}

func (p *pgFeed) HostedDistTag(ctx context.Context, repo, name, tag string) (HostedDistTag, bool, error) {
	if v, ok := p.cache[feedKey(ChangeHostedDistTag, repo, name, tag)]; ok {
		t, found := v.(HostedDistTag)
		return t, found, nil
	}
	var t HostedDistTag
	found, err := p.one(ctx, "hosted dist-tag", hostedDistTagSQL+` WHERE repo = $1 AND name = $2 AND tag = $3`,
		[]any{repo, name, tag}, func(row pgx.Row) (err error) {
			t, err = scanHostedDistTag(row)
			return err
		})
	return t, found, err
}

func (p *pgFeed) OCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (OCIBlobLink, bool, error) {
	if v, ok := p.cache[feedKey(ChangeOCIBlobLink, repo, name, d.String())]; ok {
		l, found := v.(OCIBlobLink)
		return l, found, nil
	}
	var l OCIBlobLink
	found, err := p.one(ctx, "oci blob link", ociBlobLinkSQL+` WHERE repo = $1 AND name = $2 AND digest = $3`,
		[]any{repo, name, d[:]}, func(row pgx.Row) (err error) {
			l, err = scanOCIBlobLink(row)
			return err
		})
	return l, found, err
}

func (p *pgFeed) OCIManifest(ctx context.Context, repo, name string, d blob.Digest) (OCIManifest, []OCIRef, bool, error) {
	if v, ok := p.cache[feedKey(ChangeOCIManifest, repo, name, d.String())]; ok {
		r, found := v.(feedManifest)
		return r.m, r.refs, found, nil
	}
	var m OCIManifest
	var refs []OCIRef
	found, err := p.one(ctx, "oci manifest", manifestRowsSQL+` WHERE m.repo = $1 AND m.name = $2 AND m.digest = $3`,
		[]any{repo, name, d[:]}, func(row pgx.Row) (err error) {
			m, refs, err = scanManifestRow(row)
			return err
		})
	return m, refs, found, err
}

func (p *pgFeed) OCITag(ctx context.Context, repo, name, tag string) (OCITag, bool, error) {
	if v, ok := p.cache[feedKey(ChangeOCITag, repo, name, tag)]; ok {
		t, found := v.(OCITag)
		return t, found, nil
	}
	var t OCITag
	found, err := p.one(ctx, "oci tag", ociTagSQL+` WHERE repo = $1 AND name = $2 AND tag = $3`,
		[]any{repo, name, tag}, func(row pgx.Row) (err error) {
			t, err = scanOCITag(row)
			return err
		})
	return t, found, err
}

// factsWhere is the coordinates predicate of Facts on the table aliased
// a: $1 the name, $2 the version, $3 whether the ecosystem is oci.
func factsWhere(a string) string {
	return ` WHERE ` + a + `.name = $1 AND ` + a + `.version = $2 AND (` + a + `.ecosystem = 'oci') = $3`
}

func (p *pgFeed) Facts(ctx context.Context, oci bool, name, version string) ([]Attestation, []FeedSBOM, error) {
	if v, ok := p.cache[factsKey(oci, name, version)]; ok {
		f, _ := v.(feedFacts)
		return f.atts, f.sboms, nil
	}
	args := []any{name, version, oci}
	rows, err := p.tx.Query(ctx, `SELECT `+attestationColumns+` FROM attestations x`+factsWhere("x")+`
		ORDER BY ecosystem, name, version, artifact_digest, bundle_digest`, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("meta: replication feed attestations: %w", err)
	}
	atts, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Attestation, error) {
		a, err := scanAttestation(row)
		a.ID = 0
		return a, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("meta: replication feed attestations: %w", err)
	}
	rows, err = p.tx.Query(ctx, sbomRowsSQL+factsWhere("s")+`
		ORDER BY s.ecosystem, s.name, s.version, s.artifact_digest, s.document_digest`, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("meta: replication feed sboms: %w", err)
	}
	sboms, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (FeedSBOM, error) {
		sb, comps, err := scanSBOMRow(row)
		return FeedSBOM{SBOM: sb, Components: comps}, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("meta: replication feed sboms: %w", err)
	}
	return atts, sboms, nil
}

// RepoHoldsBlob implements Replication: one indexed EXISTS per column
// that may reference d from repo.
func (s *Postgres) RepoHoldsBlob(ctx context.Context, repo string, d blob.Digest) (bool, error) {
	if d.IsZero() || !storable(repo) {
		return false, nil
	}
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM hosted_files WHERE digest = $2 AND repo = $1)
		OR EXISTS (SELECT 1 FROM oci_manifests WHERE digest = $2 AND repo = $1)
		OR EXISTS (SELECT 1 FROM oci_blob_links WHERE digest = $2 AND repo = $1)
		OR EXISTS (SELECT 1 FROM attestations a WHERE a.bundle_digest = $2 AND (
			(a.ecosystem <> 'oci' AND EXISTS (SELECT 1 FROM hosted_versions v WHERE v.repo = $1 AND v.name = a.name AND v.version = a.version))
			OR (a.ecosystem = 'oci' AND EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repo = $1 AND m.name = a.name
				AND 'sha256:' || encode(m.digest, 'hex') = a.version))))
		OR EXISTS (SELECT 1 FROM sboms b WHERE b.document_digest = $2 AND (
			(b.ecosystem <> 'oci' AND EXISTS (SELECT 1 FROM hosted_versions v WHERE v.repo = $1 AND v.name = b.name AND v.version = b.version))
			OR (b.ecosystem = 'oci' AND EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repo = $1 AND m.name = b.name
				AND 'sha256:' || encode(m.digest, 'hex') = b.version))))`, repo, d[:]).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("meta: does %s hold %s: %w", repo, d, err)
	}
	return ok, nil
}

// ReplicationHeads implements Replication. Each head is one backward step
// in the feed's (repo, seq) index.
func (s *Postgres) ReplicationHeads(ctx context.Context, repos []string) (map[string]RepoHead, error) {
	if err := checkReplicationHeads(repos); err != nil {
		return nil, err
	}
	out := make(map[string]RepoHead, len(repos))
	if len(repos) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT r.repo, coalesce(c.seq, 0), c.changed_at,
			coalesce((SELECT horizon FROM repository_change_horizons h WHERE h.repo = r.repo), 0)
		FROM unnest($1::text[]) AS r(repo)
		LEFT JOIN LATERAL (SELECT seq, changed_at FROM repository_changes c WHERE c.repo = r.repo ORDER BY seq DESC LIMIT 1) c ON true`, repos)
	if err != nil {
		return nil, fmt.Errorf("meta: replication heads: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var repo string
		var h RepoHead
		var at pgtype.Timestamptz
		var horizon int64
		if err := rows.Scan(&repo, &h.Head, &at, &horizon); err != nil {
			return nil, fmt.Errorf("meta: replication heads: %w", err)
		}
		h.ChangedAt, h.Head = fromNullDB(at), max(h.Head, horizon)
		out[repo] = h
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: replication heads: %w", err)
	}
	return out, nil
}

// GetReplicationState implements Replication.
func (s *Postgres) GetReplicationState(ctx context.Context, repo string) (ReplicationState, error) {
	var st ReplicationState
	var last, caught pgtype.Timestamptz
	var updated time.Time
	err := s.pool.QueryRow(ctx, `SELECT repo, source_url, source_repo, source_install_id, cursor, last_success, last_error, updated_at,
		bootstrap_horizon, source_head, caught_up_at FROM replication_state WHERE repo = $1`, repo).Scan(&st.Repo, &st.SourceURL, &st.SourceRepo, &st.SourceInstallID,
		&st.Cursor, &last, &st.LastError, &updated, &st.BootstrapHorizon, &st.SourceHead, &caught)
	if err != nil {
		return ReplicationState{}, wrapRead(err, "replication state of %s", repo)
	}
	st.LastSuccess, st.UpdatedAt, st.CaughtUpAt = fromNullDB(last), fromDB(updated), fromNullDB(caught)
	return st, nil
}

// PutReplicationState implements Replication.
func (s *Postgres) PutReplicationState(ctx context.Context, st ReplicationState) error {
	if err := st.validate(); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO replication_state
		(repo, source_url, source_repo, source_install_id, cursor, last_success, last_error, updated_at, bootstrap_horizon,
			source_head, caught_up_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (repo) DO UPDATE SET source_url = $2, source_repo = $3, source_install_id = $4, cursor = $5,
			last_success = $6, last_error = $7, updated_at = $8, bootstrap_horizon = $9, source_head = $10, caught_up_at = $11`,
		st.Repo, st.SourceURL, st.SourceRepo, st.SourceInstallID, st.Cursor, nullTime(st.LastSuccess), st.LastError, toDB(st.UpdatedAt),
		st.BootstrapHorizon, st.SourceHead, nullTime(st.CaughtUpAt))
	if err != nil {
		return fmt.Errorf("meta: put replication state of %s: %w", st.Repo, err)
	}
	return nil
}

// PutReplicationProgress implements Replication.
func (s *Postgres) PutReplicationProgress(ctx context.Context, st ReplicationState, refusals []ReplicationRefusal) error {
	if err := checkRefusals(st, refusals); err != nil {
		return err
	}
	return s.inTx(ctx, "put replication progress of "+st.Repo, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO replication_state
			(repo, source_url, source_repo, source_install_id, cursor, last_success, last_error, updated_at, bootstrap_horizon,
				source_head, caught_up_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (repo) DO UPDATE SET source_url = $2, source_repo = $3, source_install_id = $4, cursor = $5,
				last_success = $6, last_error = $7, updated_at = $8, bootstrap_horizon = $9, source_head = $10, caught_up_at = $11`,
			st.Repo, st.SourceURL, st.SourceRepo, st.SourceInstallID, st.Cursor, nullTime(st.LastSuccess), st.LastError, toDB(st.UpdatedAt),
			st.BootstrapHorizon, st.SourceHead, nullTime(st.CaughtUpAt)); err != nil {
			return err
		}
		// A puller writes its progress every round; while its policy
		// refuses the same records, the list is as stored and is left
		// alone rather than deleted and copied in again.
		stored, err := queryRefusals(ctx, tx, st.Repo)
		if err != nil {
			return err
		}
		if slices.EqualFunc(stored, refusals, sameRefusal) {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM replication_refusals WHERE repo = $1`, st.Repo); err != nil {
			return err
		}
		rows := make([][]any, len(refusals))
		for i, r := range refusals {
			rows[i] = []any{st.Repo, int32(i), r.Kind, r.Key, r.Seq, string(r.Line), r.Reason, toDB(r.FirstRefusedAt),
				nullTime(r.ParkedAt), nullTime(r.ParkedUntil)}
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"replication_refusals"},
			[]string{"repo", "ord", "kind", "key", "seq", "line", "reason", "first_refused_at", "parked_at", "parked_until"},
			pgx.CopyFromRows(rows))
		return err
	})
}

// sameRefusal reports whether stored is r as the store keeps it.
func sameRefusal(stored, r ReplicationRefusal) bool {
	return stored.Kind == r.Kind && slices.Equal(stored.Key, r.Key) && stored.Seq == r.Seq && string(stored.Line) == string(r.Line) &&
		stored.Reason == r.Reason && stored.FirstRefusedAt.Equal(toDB(r.FirstRefusedAt)) &&
		stored.ParkedAt.Equal(toDB(r.ParkedAt)) && stored.ParkedUntil.Equal(toDB(r.ParkedUntil))
}

// queryRefusals reads repo's refusals in order.
func queryRefusals(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, repo string,
) ([]ReplicationRefusal, error) {
	rows, err := q.Query(ctx, `SELECT kind, key, seq, line, reason, first_refused_at, parked_at, parked_until FROM replication_refusals
		WHERE repo = $1 ORDER BY ord`, repo)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReplicationRefusal, error) {
		var r ReplicationRefusal
		var line string
		var at time.Time
		var parked, until pgtype.Timestamptz
		err := row.Scan(&r.Kind, &r.Key, &r.Seq, &line, &r.Reason, &at, &parked, &until)
		r.Line, r.FirstRefusedAt, r.ParkedAt, r.ParkedUntil = []byte(line), fromDB(at), fromNullDB(parked), fromNullDB(until)
		return r, err
	})
}

// GetReplicationRefusals implements Replication.
func (s *Postgres) GetReplicationRefusals(ctx context.Context, repo string) ([]ReplicationRefusal, error) {
	out, err := queryRefusals(ctx, s.pool, repo)
	if err != nil {
		return nil, fmt.Errorf("meta: replication refusals of %s: %w", repo, err)
	}
	return out, nil
}

// ReplicationAccessReported implements Replication.
func (s *Postgres) ReplicationAccessReported(ctx context.Context, repo string) (time.Time, error) {
	var at pgtype.Timestamptz
	err := s.pool.QueryRow(ctx, `SELECT access_reported_at FROM replication_state WHERE repo = $1`, repo).Scan(&at)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return time.Time{}, nil
	case err != nil:
		return time.Time{}, fmt.Errorf("meta: reported access of %s: %w", repo, err)
	}
	return fromNullDB(at), nil
}

// SetReplicationAccessReported implements Replication.
func (s *Postgres) SetReplicationAccessReported(ctx context.Context, repo string, t time.Time) error {
	if t.IsZero() {
		return invalid("reported access of %s: no time", repo)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE replication_state
		SET access_reported_at = greatest(access_reported_at, $2) WHERE repo = $1`, repo, toDB(t))
	switch {
	case err != nil:
		return fmt.Errorf("meta: reported access of %s: %w", repo, err)
	case tag.RowsAffected() == 0:
		return fmt.Errorf("meta: reported access of %s: %w", repo, ErrNotFound)
	}
	return nil
}

// ReplicationAccess implements Replication. It reads the repository's
// access rows by their primary key's prefix and sorts the ones after the
// cursor: last_accessed is in no index (migration 0016), and the puller
// asks at most once per report interval.
func (s *Postgres) ReplicationAccess(ctx context.Context, repo string, after AccessTouch, limit int) ([]AccessTouch, error) {
	if err := CheckReplicationAccess(repo, limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT name, version, last_accessed FROM access
		WHERE repo = $1 AND (imported_at IS NULL OR last_accessed > imported_at)
			AND (last_accessed, name, version) > ($2::timestamptz, $3::text COLLATE "C", $4::text COLLATE "C")
		ORDER BY last_accessed, name, version LIMIT $5`, repo, toDB(after.At), after.Name, after.Version, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: replication access of %s: %w", repo, err)
	}
	out, err := collect(rows, func(row pgx.Row) (AccessTouch, error) {
		t := AccessTouch{Repo: repo}
		var at time.Time
		err := row.Scan(&t.Name, &t.Version, &at)
		t.At = fromDB(at)
		return t, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: replication access of %s: %w", repo, err)
	}
	return out, nil
}

// TouchHeldAccess implements Replication.
func (s *Postgres) TouchHeldAccess(ctx context.Context, repo string, touches []AccessTouch, resolution time.Duration) (int64, error) {
	var mine []AccessTouch
	for _, t := range touches {
		if t.Repo == repo {
			mine = append(mine, t)
		}
	}
	ts := SortTouches(mine)
	var total int64
	for start := 0; start < len(ts); start += AccessChunk {
		chunk := ts[start:min(start+AccessChunk, len(ts))]
		names := make([]string, len(chunk))
		versions := make([]string, len(chunk))
		ats := make([]time.Time, len(chunk))
		for i, t := range chunk {
			names[i], versions[i], ats[i] = t.Name, t.Version, toDB(t.At)
		}
		tag, err := s.pool.Exec(ctx, `INSERT INTO access (repo, name, version, last_accessed)
			SELECT $1, u.n, u.v, u.a FROM unnest($2::text[], $3::text[], $4::timestamptz[]) AS u(n, v, a)
			WHERE EXISTS (SELECT 1 FROM hosted_versions h WHERE h.repo = $1 AND h.name = u.n AND h.version = u.v)
				OR (u.v = '' AND EXISTS (SELECT 1 FROM hosted_files f WHERE f.repo = $1 AND f.path = u.n AND f.version IS NULL))
				OR (u.v ~ '^sha256:[0-9a-f]{64}$' AND EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repo = $1 AND m.name = u.n
					AND m.digest = CASE WHEN u.v ~ '^sha256:[0-9a-f]{64}$' THEN decode(substr(u.v, 8), 'hex') END))
			ON CONFLICT (repo, name, version) DO UPDATE SET last_accessed = EXCLUDED.last_accessed
			WHERE access.last_accessed < EXCLUDED.last_accessed - make_interval(secs => $5)`,
			repo, names, versions, ats, resolution.Seconds())
		if err != nil {
			return total, fmt.Errorf("meta: touch held access of %s: %w", repo, err)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
