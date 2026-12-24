package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// ErrInvalidDSN is wrapped by the error from OpenPostgres for a connection
// string that does not parse. The error never contains the string itself,
// which may hold a password.
var ErrInvalidDSN = errors.New("invalid Postgres connection string")

// Postgres is the Store backed by PostgreSQL through a pgx connection pool.
//
// Every replica of a deployment opens its own Postgres on the same database
// and schema. Correctness across replicas rests on the database alone:
// writes are single statements or transactions, upserts resolve races
// between replicas, and work that must run once per cluster uses TryLock.
type Postgres struct {
	pool *pgPool
	// locks holds the connections that session advisory locks pin, as
	// large as pool but separate from it: a held lock never takes a
	// connection a query needs, so any number of jobs holding locks
	// leaves pool's full capacity to the queries they run.
	locks  *pgxpool.Pool
	schema string
	// lockCheck is how often a lock taken with TryLockWatched checks its
	// session is alive (lockCheckInterval; tests shorten it).
	lockCheck time.Duration
	// componentTimeout bounds one component search
	// (componentSearchTimeout; tests shorten it).
	componentTimeout time.Duration
	// searchTimeout bounds one asset search (assetSearchTimeout; tests
	// shorten it).
	searchTimeout time.Duration
	// licenceTimeout bounds one read of the licence report
	// (licenceReportTimeout; tests shorten it).
	licenceTimeout time.Duration
	// latest is the newest migration this binary carries.
	latest int
	// pinWait, when set, is called once per PinBlob that waited out a
	// deletion (PinWaitObserver).
	pinWait func()
	// webhooks, when set, says which webhook deliveries a change causes
	// (WebhookOutbox).
	webhooks WebhookSource
	// trgm caches where the optional pg_trgm extension lives, as of
	// trgmChecked (trgmSchema); trgmMu guards both.
	trgmMu      sync.Mutex
	trgm        string
	trgmChecked time.Time
}

var _ Store = (*Postgres)(nil)

// OpenPostgres connects to the database named by dsn, creates cfg.Schema if
// it does not exist and applies any pending migrations. Zero fields of cfg
// take pgx's defaults, and an empty Schema means "public"; Open passes a
// validated config, so zero fields arise only in tests.
//
// The returned errors never contain dsn. Connection errors may name the
// host, user and database, never the password.
func OpenPostgres(ctx context.Context, dsn string, cfg config.PostgresMetadata) (*Postgres, error) {
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		return nil, err
	}
	schema := cfg.Schema
	if schema == "" {
		schema = "public"
	}
	if !config.IsPostgresSchemaName(schema) {
		return nil, fmt.Errorf("meta: invalid schema name %q", schema)
	}
	pc, err := postgresPoolConfig(dsn, cfg, schema)
	if err != nil {
		return nil, fmt.Errorf("meta: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("meta: postgres pool: %w", err)
	}
	if err := migrate(ctx, pool, schema, ms); err != nil {
		pool.Close()
		return nil, err
	}
	lc := pc.Copy()
	lc.MinConns = 0
	lc.MaxConnIdleTime = lockConnIdleTime
	locks, err := pgxpool.NewWithConfig(ctx, lc)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("meta: postgres lock pool: %w", err)
	}
	return &Postgres{pool: &pgPool{Pool: pool}, locks: locks, schema: schema, lockCheck: lockCheckInterval, componentTimeout: componentSearchTimeout, searchTimeout: assetSearchTimeout, licenceTimeout: licenceReportTimeout, latest: len(ms)}, nil
}

// Ping implements Store.
func (s *Postgres) Ping(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("meta: ping: %w", err)
	}
	return nil
}

// Close implements Store. It waits for connections in use to be returned,
// so every unlock function from TryLock must have been called first.
func (s *Postgres) Close() error {
	s.locks.Close()
	s.pool.Close()
	return nil
}

// GetDocument implements Documents.
func (s *Postgres) GetDocument(ctx context.Context, repo, key string) (Document, error) {
	if !storable(repo) || !storable(key) {
		return Document{}, fmt.Errorf("meta: document %s %q: %w", repo, key, ErrNotFound)
	}
	d := Document{Repo: repo, Key: key}
	var etag, lastModified, contentType, digest []byte
	var fetched time.Time
	err := s.pool.QueryRow(ctx, `SELECT etag, last_modified, content_type, fetched_at, not_found, digest, size
		FROM documents WHERE repo = $1 AND key = $2`, repo, key).
		Scan(&etag, &lastModified, &contentType, &fetched, &d.NotFound, &digest, &d.Size)
	if err != nil {
		return Document{}, wrapRead(err, "document %s %q", repo, key)
	}
	d.ETag, d.LastModified, d.ContentType = string(etag), string(lastModified), string(contentType)
	d.FetchedAt = fromDB(fetched)
	if digest != nil {
		if d.Digest, err = digestFromDB(digest); err != nil {
			return Document{}, fmt.Errorf("meta: document %s %q: %w", repo, key, err)
		}
	}
	return d, nil
}

// PutDocument implements Documents.
func (s *Postgres) PutDocument(ctx context.Context, d Document) error {
	if err := d.validate(); err != nil {
		return err
	}
	what := fmt.Sprintf("put document %s %q", d.Repo, d.Key)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, BlobRef{Digest: d.Digest, Pin: d.Pin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := upsertDocument(ctx, tx, tok, d); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// DeleteDocument implements Documents.
func (s *Postgres) DeleteDocument(ctx context.Context, repo, key string) error {
	if !storable(repo) || !storable(key) {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM documents WHERE repo = $1 AND key = $2`, repo, key); err != nil {
		return fmt.Errorf("meta: delete document %s %q: %w", repo, key, err)
	}
	return nil
}

// DeleteDocumentIf implements Documents. The comparison and the delete are
// one statement, so a document written by another transaction is either
// compared as written or not deleted.
func (s *Postgres) DeleteDocumentIf(ctx context.Context, d Document) (bool, error) {
	if !storable(d.Repo) || !storable(d.Key) {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM documents WHERE repo = $1 AND key = $2
		AND etag = $3 AND last_modified = $4 AND content_type = $5 AND fetched_at = $6
		AND not_found = $7 AND digest IS NOT DISTINCT FROM $8 AND size = $9`,
		d.Repo, d.Key, raw(d.ETag), raw(d.LastModified), raw(d.ContentType), toDB(d.FetchedAt),
		d.NotFound, nullDigest(d.Digest), d.Size)
	if err != nil {
		return false, fmt.Errorf("meta: delete document %s %q: %w", d.Repo, d.Key, err)
	}
	return tag.RowsAffected() > 0, nil
}

// deleteExpiredNegativesSQL is the negative-cache sweep. A test EXPLAINs it
// to check it uses documents_negative_fetched.
const deleteExpiredNegativesSQL = `DELETE FROM documents WHERE not_found AND fetched_at < $1`

// DeleteExpiredNegatives implements Documents. Its WHERE clause matches the
// partial index documents_negative_fetched (fetched_at WHERE not_found), so
// the sweep never scans positive documents.
func (s *Postgres) DeleteExpiredNegatives(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, deleteExpiredNegativesSQL, toDB(before))
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired negative documents: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListDocumentKeys implements Documents.
func (s *Postgres) ListDocumentKeys(ctx context.Context, repo, after string, limit int) ([]DocumentKey, error) {
	if !storable(repo) || !storable(after) {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT key, not_found FROM documents WHERE repo = $1 AND key > $2 ORDER BY key LIMIT $3`, repo, after, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list document keys of %s: %w", repo, err)
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k DocumentKey, err error) {
		err = row.Scan(&k.Key, &k.NotFound)
		return k, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list document keys of %s: %w", repo, err)
	}
	return keys, nil
}

// ExpireDocuments implements Documents. It writes no digest, so the blob
// guard has nothing to check.
func (s *Postgres) ExpireDocuments(ctx context.Context, repo string, keys []string, to time.Time) (expired, negatives int64, err error) {
	what := "expire documents of " + repo
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM documents WHERE repo = $1 AND key = ANY($2) AND not_found`, repo, keys)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		negatives = tag.RowsAffected()
		tag, err = tx.Exec(ctx, `UPDATE documents SET fetched_at = LEAST(fetched_at, $3)
			WHERE repo = $1 AND key = ANY($2) AND NOT not_found`, repo, keys, toDB(to))
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		expired = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return expired, negatives, nil
}

// GetArtifact implements Artifacts.
func (s *Postgres) GetArtifact(ctx context.Context, k ArtifactKey) (Artifact, error) {
	if err := k.validate(); err != nil {
		return Artifact{}, err
	}
	a := Artifact{ArtifactKey: k}
	var digest, sha1 []byte
	var created time.Time
	c := k.Coordinates
	err := s.pool.QueryRow(ctx, `SELECT digest, size, sha1, upstream_url, created_at, licences FROM artifacts
		WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4 AND filename = $5`,
		k.Repo, c.Ecosystem, c.Name, c.Version, k.Filename).
		Scan(&digest, &a.Size, &sha1, &a.UpstreamURL, &created, &a.Licences)
	if err != nil {
		return Artifact{}, wrapRead(err, "artifact %s %s %s", k.Repo, c, k.Filename)
	}
	if a.Digest, err = digestFromDB(digest); err != nil {
		return Artifact{}, fmt.Errorf("meta: artifact %s %s %s: %w", k.Repo, c, k.Filename, err)
	}
	a.SHA1, a.CreatedAt = sha1FromDB(sha1), fromDB(created)
	return a, nil
}

// PutArtifact implements Artifacts.
func (s *Postgres) PutArtifact(ctx context.Context, a Artifact) error {
	if err := a.validate(); err != nil {
		return err
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now()
	}
	what := fmt.Sprintf("put artifact %s %s %s", a.Repo, a.Coordinates, a.Filename)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, BlobRef{Digest: a.Digest, Pin: a.Pin})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := upsertArtifact(ctx, tx, tok, a); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// DigestReferenced implements Artifacts.
func (s *Postgres) DigestReferenced(ctx context.Context, d blob.Digest) (bool, error) {
	if d.IsZero() {
		return false, invalid("zero digest")
	}
	var found bool
	err := s.pool.QueryRow(ctx, `SELECT `+refExistsSQL("$1::bytea"), d[:]).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("meta: digest references %s: %w", d, err)
	}
	return found, nil
}

// GetDecision implements Decisions.
func (s *Postgres) GetDecision(ctx context.Context, c coord.Coordinates, ruleSetHash string, now time.Time) (Decision, error) {
	if err := validateVersioned(c); err != nil {
		return Decision{}, err
	}
	if !storable(ruleSetHash) {
		return Decision{}, fmt.Errorf("meta: decision for %s: %w", c, ErrNotFound)
	}
	d := Decision{Coordinates: c, RuleSetHash: ruleSetHash}
	var decided, expires time.Time
	err := s.pool.QueryRow(ctx, `SELECT verdict, rule, reason, dry_run_findings, decided_at, expires_at FROM policy_decisions
		WHERE ecosystem = $1 AND name = $2 AND version = $3 AND rule_set = $4 AND expires_at > $5`,
		c.Ecosystem, c.Name, c.Version, ruleSetHash, toDB(now)).
		Scan(&d.Verdict, &d.Rule, &d.Reason, &d.DryRunFindings, &decided, &expires)
	if err != nil {
		return Decision{}, wrapRead(err, "decision for %s", c)
	}
	d.DecidedAt, d.ExpiresAt = fromDB(decided), fromDB(expires)
	d.DryRunFindings = nilIfEmpty(d.DryRunFindings)
	return d, nil
}

// GetDecisions implements Decisions. The coordinates go to the server as
// three parallel text arrays, unnested into a key relation and joined with
// the primary key, so the lookup is one statement whatever the count.
func (s *Postgres) GetDecisions(ctx context.Context, cs []coord.Coordinates, ruleSetHash string, now time.Time) (map[coord.Coordinates]Decision, error) {
	out := make(map[coord.Coordinates]Decision, len(cs))
	ecosystems := make([]string, 0, len(cs))
	names := make([]string, 0, len(cs))
	versions := make([]string, 0, len(cs))
	seen := make(map[coord.Coordinates]struct{}, len(cs))
	for _, c := range cs {
		if err := validateVersioned(c); err != nil {
			return nil, err
		}
		if _, dup := seen[c]; dup || !storable(c.Ecosystem) || !storable(c.Name) || !storable(c.Version) {
			continue
		}
		seen[c] = struct{}{}
		ecosystems = append(ecosystems, c.Ecosystem)
		names = append(names, c.Name)
		versions = append(versions, c.Version)
	}
	if len(ecosystems) == 0 || !storable(ruleSetHash) {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT d.ecosystem, d.name, d.version, d.verdict, d.rule, d.reason,
			d.dry_run_findings, d.decided_at, d.expires_at
		FROM unnest($1::text[], $2::text[], $3::text[]) AS k(ecosystem, name, version)
		JOIN policy_decisions d
			ON d.ecosystem = k.ecosystem AND d.name = k.name AND d.version = k.version
		WHERE d.rule_set = $4 AND d.expires_at > $5`,
		ecosystems, names, versions, ruleSetHash, toDB(now))
	if err != nil {
		return nil, fmt.Errorf("meta: decisions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		d := Decision{RuleSetHash: ruleSetHash}
		var decided, expires time.Time
		c := &d.Coordinates
		if err := rows.Scan(&c.Ecosystem, &c.Name, &c.Version, &d.Verdict, &d.Rule, &d.Reason,
			&d.DryRunFindings, &decided, &expires); err != nil {
			return nil, fmt.Errorf("meta: decisions: %w", err)
		}
		d.DecidedAt, d.ExpiresAt = fromDB(decided), fromDB(expires)
		d.DryRunFindings = nilIfEmpty(d.DryRunFindings)
		out[d.Coordinates] = d
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: decisions: %w", err)
	}
	return out, nil
}

// GetDecisionsKeyed implements Decisions: GetDecisions with the rule set
// hash as a fourth parallel array.
func (s *Postgres) GetDecisionsKeyed(ctx context.Context, keys []DecisionKey, now time.Time) (map[DecisionKey]Decision, error) {
	out := make(map[DecisionKey]Decision, len(keys))
	ecosystems := make([]string, 0, len(keys))
	names := make([]string, 0, len(keys))
	versions := make([]string, 0, len(keys))
	hashes := make([]string, 0, len(keys))
	seen := make(map[DecisionKey]struct{}, len(keys))
	for _, k := range keys {
		c := k.Coordinates
		if err := validateVersioned(c); err != nil {
			return nil, err
		}
		if _, dup := seen[k]; dup || !storable(c.Ecosystem) || !storable(c.Name) || !storable(c.Version) || !storable(k.RuleSetHash) {
			continue
		}
		seen[k] = struct{}{}
		ecosystems = append(ecosystems, c.Ecosystem)
		names = append(names, c.Name)
		versions = append(versions, c.Version)
		hashes = append(hashes, k.RuleSetHash)
	}
	if len(ecosystems) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT d.ecosystem, d.name, d.version, d.rule_set, d.verdict, d.rule, d.reason,
			d.dry_run_findings, d.decided_at, d.expires_at
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS k(ecosystem, name, version, rule_set)
		JOIN policy_decisions d
			ON d.ecosystem = k.ecosystem AND d.name = k.name AND d.version = k.version AND d.rule_set = k.rule_set
		WHERE d.expires_at > $5`,
		ecosystems, names, versions, hashes, toDB(now))
	if err != nil {
		return nil, fmt.Errorf("meta: decisions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var d Decision
		var decided, expires time.Time
		c := &d.Coordinates
		if err := rows.Scan(&c.Ecosystem, &c.Name, &c.Version, &d.RuleSetHash, &d.Verdict, &d.Rule, &d.Reason,
			&d.DryRunFindings, &decided, &expires); err != nil {
			return nil, fmt.Errorf("meta: decisions: %w", err)
		}
		d.DecidedAt, d.ExpiresAt = fromDB(decided), fromDB(expires)
		d.DryRunFindings = nilIfEmpty(d.DryRunFindings)
		out[DecisionKey{Coordinates: d.Coordinates, RuleSetHash: d.RuleSetHash}] = d
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: decisions: %w", err)
	}
	return out, nil
}

// putDecisionSQL upserts one decision.
const putDecisionSQL = `INSERT INTO policy_decisions
		(ecosystem, name, version, rule_set, verdict, rule, reason, dry_run_findings, decided_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (ecosystem, name, version, rule_set) DO UPDATE SET
			verdict = EXCLUDED.verdict, rule = EXCLUDED.rule, reason = EXCLUDED.reason,
			dry_run_findings = EXCLUDED.dry_run_findings,
			decided_at = EXCLUDED.decided_at, expires_at = EXCLUDED.expires_at`

func putDecisionArgs(d Decision) []any {
	c := d.Coordinates
	findings := d.DryRunFindings
	if findings == nil {
		findings = []string{}
	}
	return []any{c.Ecosystem, c.Name, c.Version, d.RuleSetHash, d.Verdict, d.Rule, d.Reason,
		findings, toDB(d.DecidedAt), toDB(d.ExpiresAt)}
}

// PutDecision implements Decisions.
func (s *Postgres) PutDecision(ctx context.Context, d Decision) error {
	if err := d.validate(); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, putDecisionSQL, putDecisionArgs(d)...); err != nil {
		return fmt.Errorf("meta: put decision for %s: %w", d.Coordinates, err)
	}
	return nil
}

// PutDecisions implements Decisions. The upserts are queued as one pgx
// batch, which pgx sends in one round trip and Postgres runs in one implicit
// transaction. Separate statements, rather than one multi-row upsert, keep
// "the later of two equal keys wins" without deduplicating, which a single
// INSERT ... ON CONFLICT DO UPDATE cannot do (it refuses to touch a row
// twice).
func (s *Postgres) PutDecisions(ctx context.Context, ds []Decision) error {
	for _, d := range ds {
		if err := d.validate(); err != nil {
			return err
		}
	}
	if len(ds) == 0 {
		return nil
	}
	var b pgx.Batch
	for _, d := range ds {
		b.Queue(putDecisionSQL, putDecisionArgs(d)...)
	}
	if err := s.pool.SendBatch(ctx, &b).Close(); err != nil {
		return fmt.Errorf("meta: put %d decisions: %w", len(ds), err)
	}
	return nil
}

// DeleteExpiredDecisions implements Decisions. Run it under TryLock so that
// one replica collects at a time; it is safe, only wasteful, without.
func (s *Postgres) DeleteExpiredDecisions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM policy_decisions WHERE expires_at <= $1`, toDB(now))
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired decisions: %w", err)
	}
	return tag.RowsAffected(), nil
}

// osvColumns are the osv_malicious columns ReplaceMalicious copies, in order.
var osvColumns = []string{"ecosystem", "name", "id", "summary", "modified", "versions", "ranges"}

// ReplaceMalicious implements Malicious.
//
// The delete, the bulk COPY of the new records and the feed state update are
// one transaction. Under MVCC a reader never waits for it and never sees its
// intermediate states: until it commits, readers see the old records, and
// from the commit on, the new ones. So no staging table is needed for
// readers. Writers are another matter: two replicas replacing the same
// ecosystem at once could interleave their deletes and inserts, so each
// replacement first takes a transaction-scoped advisory lock for its
// ecosystem and the second waits for the first, then replaces its data.
//
// A record repeated in records (same name and ID) is stored once, as its
// last occurrence.
func (s *Postgres) ReplaceMalicious(ctx context.Context, ecosystem string, records []MaliciousRecord, state FeedState) error {
	if state.Ecosystem != ecosystem {
		return invalid("feed state is for %q, not %q", state.Ecosystem, ecosystem)
	}
	rows, err := maliciousRows(ecosystem, records)
	if err != nil {
		return err
	}
	return s.replaceOSV(ctx, maliciousTables, ecosystem, rows, state)
}

// osvTables names the two tables of one kind of OSV record.
type osvTables struct {
	// what names the kind in errors.
	what string
	// records holds the records, columns those replaceOSV copies, in order.
	records string
	columns []string
	// feeds holds their feed state.
	feeds string
	// key is the column of both that holds FeedState.Ecosystem; empty means
	// "ecosystem".
	key string
	// lock is the namespace of the advisory lock a replacement takes.
	lock string
}

func (t osvTables) keyColumn() string {
	if t.key == "" {
		return "ecosystem"
	}
	return t.key
}

var maliciousTables = osvTables{what: "malicious", records: "osv_malicious", columns: osvColumns, feeds: "osv_feeds", lock: lockSpaceOSV}

// replaceOSV replaces the records of ecosystem in t with rows, and its feed
// state with state, in one transaction (see ReplaceMalicious).
func (s *Postgres) replaceOSV(ctx context.Context, t osvTables, ecosystem string, rows [][]any, state FeedState) (err error) {
	state.Records = len(rows)
	if err := state.validate(); err != nil {
		return err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("meta: replace %s %s: %w", t.what, ecosystem, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey(t.lock, s.schema, ecosystem)); err != nil {
		return fmt.Errorf("meta: replace %s %s: lock: %w", t.what, ecosystem, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM `+t.records+` WHERE `+t.keyColumn()+` = $1`, ecosystem); err != nil {
		return fmt.Errorf("meta: replace %s %s: %w", t.what, ecosystem, err)
	}
	n, err := tx.CopyFrom(ctx, pgx.Identifier{t.records}, t.columns, pgx.CopyFromRows(rows))
	if err != nil {
		return fmt.Errorf("meta: replace %s %s: copy: %w", t.what, ecosystem, err)
	}
	if n != int64(len(rows)) {
		return fmt.Errorf("meta: replace %s %s: copied %d of %d records", t.what, ecosystem, n, len(rows))
	}
	if err := putFeedState(ctx, tx, t, state, true); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("meta: replace %s %s: %w", t.what, ecosystem, err)
	}
	return nil
}

// maliciousRows validates records and turns them into COPY rows, keeping the
// last occurrence of each (name, ID).
func maliciousRows(ecosystem string, records []MaliciousRecord) ([][]any, error) {
	type key struct{ name, id string }
	index := make(map[key]int, len(records))
	rows := make([][]any, 0, len(records))
	for _, r := range records {
		if err := r.validate(ecosystem); err != nil {
			return nil, err
		}
		versions, ranges, err := encodeAffected(r)
		if err != nil {
			return nil, err
		}
		row := []any{r.Ecosystem, r.Name, r.ID, r.Summary, nullTime(r.Modified), versions, ranges}
		if i, dup := index[key{r.Name, r.ID}]; dup {
			rows[i] = row
			continue
		}
		index[key{r.Name, r.ID}] = len(rows)
		rows = append(rows, row)
	}
	return rows, nil
}

// MaliciousFor implements Malicious.
func (s *Postgres) MaliciousFor(ctx context.Context, ecosystem, name string) ([]MaliciousRecord, error) {
	out := []MaliciousRecord{}
	if !storable(ecosystem) || !storable(name) {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, summary, modified, versions, ranges FROM osv_malicious
		WHERE ecosystem = $1 AND name = $2 ORDER BY id`, ecosystem, name)
	if err != nil {
		return nil, fmt.Errorf("meta: malicious %s %s: %w", ecosystem, name, err)
	}
	defer rows.Close()
	for rows.Next() {
		r := MaliciousRecord{Ecosystem: ecosystem, Name: name}
		var modified pgtype.Timestamptz
		var versions, ranges []byte
		if err := rows.Scan(&r.ID, &r.Summary, &modified, &versions, &ranges); err != nil {
			return nil, fmt.Errorf("meta: malicious %s %s: %w", ecosystem, name, err)
		}
		r.Modified = fromNullDB(modified)
		if err := json.Unmarshal(versions, &r.Versions); err != nil {
			return nil, fmt.Errorf("meta: malicious %s %s versions: %w", r.ID, name, err)
		}
		if err := json.Unmarshal(ranges, &r.Ranges); err != nil {
			return nil, fmt.Errorf("meta: malicious %s %s ranges: %w", r.ID, name, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: malicious %s %s: %w", ecosystem, name, err)
	}
	return out, nil
}

// GetFeedState implements Malicious.
func (s *Postgres) GetFeedState(ctx context.Context, ecosystem string) (FeedState, error) {
	return s.getFeedState(ctx, maliciousTables, ecosystem)
}

// getFeedState reads the feed state of ecosystem from t.
func (s *Postgres) getFeedState(ctx context.Context, t osvTables, ecosystem string) (FeedState, error) {
	if !storable(ecosystem) {
		return FeedState{}, fmt.Errorf("meta: feed state %s: %w", ecosystem, ErrNotFound)
	}
	st := FeedState{Ecosystem: ecosystem}
	var etag, lastModified []byte
	var attempt, success pgtype.Timestamptz
	err := s.pool.QueryRow(ctx, `SELECT etag, last_modified, last_attempt, last_success, last_error, records
		FROM `+t.feeds+` WHERE `+t.keyColumn()+` = $1`, ecosystem).
		Scan(&etag, &lastModified, &attempt, &success, &st.LastError, &st.Records)
	if err != nil {
		return FeedState{}, wrapRead(err, "feed state %s", ecosystem)
	}
	st.ETag, st.LastModified = string(etag), string(lastModified)
	st.LastAttempt, st.LastSuccess = fromNullDB(attempt), fromNullDB(success)
	return st, nil
}

// PutFeedState implements Malicious.
func (s *Postgres) PutFeedState(ctx context.Context, state FeedState) error {
	if err := state.validate(); err != nil {
		return err
	}
	return putFeedState(ctx, s.pool, maliciousTables, state, false)
}

// execer is what putFeedState needs; *pgxpool.Pool and pgx.Tx satisfy it.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// putFeedState upserts state in t. The record count is written only with
// setRecords, so that it always matches the stored records.
func putFeedState(ctx context.Context, db execer, t osvTables, st FeedState, setRecords bool) error {
	q := `INSERT INTO ` + t.feeds + ` (` + t.keyColumn() + `, etag, last_modified, last_attempt, last_success, last_error, records)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (` + t.keyColumn() + `) DO UPDATE SET
			etag = EXCLUDED.etag, last_modified = EXCLUDED.last_modified,
			last_attempt = EXCLUDED.last_attempt, last_success = EXCLUDED.last_success,
			last_error = EXCLUDED.last_error`
	if setRecords {
		q += `, records = EXCLUDED.records`
	} else {
		st.Records = 0
	}
	_, err := db.Exec(ctx, q, st.Ecosystem, raw(st.ETag), raw(st.LastModified),
		nullTime(st.LastAttempt), nullTime(st.LastSuccess), st.LastError, st.Records)
	if err != nil {
		return fmt.Errorf("meta: put feed state %s: %w", st.Ecosystem, err)
	}
	return nil
}

// AppendAudit implements AuditLog.
func (s *Postgres) AppendAudit(ctx context.Context, e AuditEvent) (int64, error) {
	if err := e.validate(); err != nil {
		return 0, err
	}
	c := e.Coordinates
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO audit_log
		(occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip, principal, owner_user_id, listed, agent_run, agent_name, run_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULLIF($13::bigint, 0), $14, NULLIF($15::bigint, 0), NULLIF($16, ''), NULLIF($17, '')) RETURNING id`,
		toDB(e.Time), e.Repo, e.Action, c.Ecosystem, c.Name, c.Version, e.Decision, e.Rule, e.Reason, e.DryRun, e.ClientIP, e.Principal, e.OwnerUserID, listedColumn(e.Asked),
		e.AgentRun, e.AgentName, e.RunID).
		Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("meta: append audit event: %w", err)
	}
	return id, nil
}

// auditColumns are the audit_log columns AppendAuditBatch copies, in order;
// id is generated by the identity sequence.
var auditColumns = []string{"occurred_at", "repo", "action", "ecosystem", "name", "version",
	"decision", "rule", "reason", "dry_run", "client_ip", "principal", "owner_user_id", "listed",
	"agent_run", "agent_name", "run_id"}

// AppendAuditBatch implements AuditLog with one COPY, which is a single
// statement and so stores every row or none. The identity sequence assigns
// IDs in row order.
func (s *Postgres) AppendAuditBatch(ctx context.Context, es []AuditEvent) error {
	rows := make([][]any, 0, len(es))
	for _, e := range es {
		if err := e.validate(); err != nil {
			return err
		}
		c := e.Coordinates
		var agent, run any // NULL for an event of no agent run.
		if e.AgentRun != 0 {
			agent, run = e.AgentName, e.RunID
		}
		rows = append(rows, []any{toDB(e.Time), e.Repo, e.Action, c.Ecosystem, c.Name, c.Version,
			e.Decision, e.Rule, e.Reason, e.DryRun, e.ClientIP, e.Principal, nullID(e.OwnerUserID), listedColumn(e.Asked),
			nullID(e.AgentRun), agent, run})
	}
	if len(rows) == 0 {
		return nil
	}
	n, err := s.pool.CopyFrom(ctx, pgx.Identifier{"audit_log"}, auditColumns, pgx.CopyFromRows(rows))
	if err != nil {
		return fmt.Errorf("meta: append %d audit events: %w", len(rows), err)
	}
	if n != int64(len(rows)) {
		return fmt.Errorf("meta: append audit events: copied %d of %d", n, len(rows))
	}
	return nil
}

// ListAudit implements AuditLog.
func (s *Postgres) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	out := []AuditEvent{}
	if !storable(f.Repo) || !storable(f.Name) || !storable(f.Action) || !storable(f.Decision) || !storable(f.Version) || !storable(f.Principal) ||
		!storable(f.AgentName) || !storable(f.RunID) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	q := `SELECT id, occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip, principal,
		COALESCE(owner_user_id, 0), CASE WHEN listed THEN '` + AskedListing + `' WHEN NOT listed THEN '` + AskedVersion + `' ELSE '' END,
		COALESCE(agent_run, 0), COALESCE(agent_name, ''), COALESCE(run_id, '')
		FROM audit_log`
	// The events of agent runs are read from the table that has only those,
	// in the order of its index.
	id := `id`
	args := []any{f.AfterID}
	if f.AgentRun != 0 || f.AgentName != "" || f.RunID != "" {
		id = `e.audit_id`
		q += ` JOIN (SELECT audit_id, agent_run AS e_run, agent_name AS e_name, run_id AS e_run_id FROM audit_agent_events) e ON id = e.audit_id`
	}
	q += ` WHERE ` + id + ` > $1`
	if f.AgentRun != 0 {
		args = append(args, f.AgentRun)
		q += ` AND e_run = $` + strconv.Itoa(len(args))
	}
	if f.BeforeID != 0 {
		args = append(args, f.BeforeID)
		q += ` AND ` + id + ` < $` + strconv.Itoa(len(args))
	}
	if !f.Since.IsZero() {
		args = append(args, toDB(f.Since))
		q += ` AND occurred_at >= $` + strconv.Itoa(len(args))
	}
	if !f.Until.IsZero() {
		args = append(args, toDB(f.Until))
		q += ` AND occurred_at < $` + strconv.Itoa(len(args))
	}
	for _, c := range []struct{ col, v string }{
		{"repo", f.Repo}, {"name", f.Name}, {"action", f.Action}, {"decision", f.Decision},
		{"version", f.Version}, {"principal", f.Principal}, {"e_name", f.AgentName}, {"e_run_id", f.RunID},
	} {
		if c.v != "" {
			args = append(args, c.v)
			q += ` AND ` + c.col + ` = $` + strconv.Itoa(len(args))
		}
	}
	args = append(args, int64(limit))
	order := ` ORDER BY ` + id
	if f.Newest {
		order = ` ORDER BY ` + id + ` DESC`
	}
	q += order + ` LIMIT $` + strconv.Itoa(len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list audit: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e AuditEvent
		var t time.Time
		c := &e.Coordinates
		if err := rows.Scan(&e.ID, &t, &e.Repo, &e.Action, &c.Ecosystem, &c.Name, &c.Version,
			&e.Decision, &e.Rule, &e.Reason, &e.DryRun, &e.ClientIP, &e.Principal, &e.OwnerUserID, &e.Asked,
			&e.AgentRun, &e.AgentName, &e.RunID); err != nil {
			return nil, fmt.Errorf("meta: list audit: %w", err)
		}
		e.Time = fromDB(t)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: list audit: %w", err)
	}
	return out, nil
}

// TryLock implements Locker. The lock is a session-level
// pg_try_advisory_lock held on a connection taken from the lock pool for as
// long as the lock is held, keyed by the schema and name.
func (s *Postgres) TryLock(ctx context.Context, name string) (unlock func(), ok bool, err error) {
	conn, key, ok, err := s.tryLock(ctx, name)
	if !ok {
		return nil, false, err
	}
	var once sync.Once
	return func() { once.Do(func() { releaseSessionLock(conn, key) }) }, true, nil
}

// tryLock takes the session advisory lock for name on a connection of its
// own. When ok is true the caller owns conn and must release it with
// releaseSessionLock(conn, key).
func (s *Postgres) tryLock(ctx context.Context, name string) (conn *pgxpool.Conn, key int64, ok bool, err error) {
	if name == "" || !storable(name) {
		return nil, 0, false, invalid("lock name %q must be non-empty valid UTF-8 without NUL", name)
	}
	conn, err = s.locks.Acquire(ctx)
	if err != nil {
		return nil, 0, false, fmt.Errorf("meta: lock %s: %w", name, err)
	}
	key = lockKey(lockSpaceUser, s.schema, name)
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&ok); err != nil {
		// The lock may or may not have been granted before the error;
		// closing the session releases it either way.
		closeCtx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
		defer cancel()
		_ = conn.Hijack().Close(closeCtx)
		return nil, 0, false, fmt.Errorf("meta: lock %s: %w", name, err)
	}
	if !ok {
		conn.Release()
		return nil, 0, false, nil
	}
	return conn, key, true, nil
}

// wrapRead turns pgx.ErrNoRows into ErrNotFound and wraps other errors.
func wrapRead(err error, format string, args ...any) error {
	what := fmt.Sprintf(format, args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
	}
	return fmt.Errorf("meta: %s: %w", what, err)
}

// encodeAffected encodes a record's versions and ranges as JSON arrays for
// the jsonb columns; nil slices become empty arrays.
func encodeAffected(r MaliciousRecord) (versions, ranges []byte, err error) {
	v := r.Versions
	if v == nil {
		v = []string{}
	}
	rg := r.Ranges
	if rg == nil {
		rg = []Range{}
	}
	if versions, err = json.Marshal(v); err != nil {
		return nil, nil, fmt.Errorf("meta: malicious %s versions: %w", r.ID, err)
	}
	if ranges, err = json.Marshal(rg); err != nil {
		return nil, nil, fmt.Errorf("meta: malicious %s ranges: %w", r.ID, err)
	}
	return versions, ranges, nil
}

// nilIfEmpty returns nil for an empty slice, so that a text[] read back
// compares equal to a nil field written.
func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// raw returns s as a non-nil byte slice, so that an empty string is stored
// as an empty bytea rather than NULL.
func raw(s string) []byte { return append([]byte{}, s...) }

// nullDigest returns the bytea parameter for d: NULL for the zero digest.
func nullDigest(d blob.Digest) any {
	if d.IsZero() {
		return nil
	}
	return d[:]
}

// digestFromDB converts a bytea digest read back from the database.
func digestFromDB(b []byte) (blob.Digest, error) {
	var d blob.Digest
	if len(b) != len(d) {
		return blob.Digest{}, fmt.Errorf("%w: stored digest has %d bytes", blob.ErrInvalidDigest, len(b))
	}
	copy(d[:], b)
	if d.IsZero() {
		return blob.Digest{}, fmt.Errorf("%w: stored digest is all zero", blob.ErrInvalidDigest)
	}
	return d, nil
}

// toDB returns t as stored: UTC, truncated to the microsecond, which is
// timestamptz's precision. pgx would truncate the same way; doing it here
// states the invariant rather than relying on the driver.
func toDB(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// fromDB returns a time read back in UTC; pgx returns timestamptz in the
// local zone.
func fromDB(t time.Time) time.Time { return t.UTC() }

// nullTime returns the timestamptz parameter for t: NULL for the zero time.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return toDB(t)
}

func fromNullDB(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return fromDB(t.Time)
}
