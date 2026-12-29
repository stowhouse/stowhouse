package meta

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/pgtest"
)

// testDSNEnv names the environment variable holding the connection string of
// a Postgres the integration tests may create and drop schemas in. CI sets
// it; when it is unset the tests skip. When it is set, failing to connect is
// a test failure, never a skip, so CI cannot silently stop running them.
const testDSNEnv = pgtest.DSNEnv

func testDSN(tb testing.TB) string {
	tb.Helper()
	dsn := os.Getenv(testDSNEnv)
	if dsn == "" {
		tb.Skipf("%s is not set; the Postgres integration tests run in CI", testDSNEnv)
	}
	return dsn
}

// newTestSchema returns the name of a schema unique to this test, which the
// store creates on open, and drops it with everything in it at cleanup. Each
// test owning its schema lets tests and packages run in parallel against one
// database.
func newTestSchema(tb testing.TB, dsn string) string {
	tb.Helper()
	var b [8]byte
	_, _ = rand.Read(b[:])
	schema := "stowhouse_test_" + hex.EncodeToString(b[:])
	tb.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			tb.Errorf("drop schema %s: %v", schema, err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, `DROP SCHEMA IF EXISTS `+pgx.Identifier{schema}.Sanitize()+` CASCADE`); err != nil {
			tb.Errorf("drop schema %s: %v", schema, err)
		}
	})
	return schema
}

func openTestPostgres(tb testing.TB, dsn, schema string) *Postgres {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: schema, MaxConns: 8})
	if err != nil {
		tb.Fatalf("OpenPostgres: %v", err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	return s
}

// testTemplate is the database newTestPostgres copies: one store's schema,
// migrated once per test binary by OpenPostgres itself. TestMain drops it.
var testTemplate = pgtest.Template{Migrate: func(ctx context.Context, dsn string) error {
	s, err := OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: pgtest.Schema})
	if err != nil {
		return err
	}
	return s.Close()
}}

func TestMain(m *testing.M) {
	code := m.Run()
	if err := testTemplate.Drop(); err != nil {
		fmt.Fprintf(os.Stderr, "drop template database: %v\n", err)
		code = max(code, 1)
	}
	os.Exit(code)
}

// newTestPostgres returns a store of this test's own, at the latest schema
// version. It is a copy of a database migrated once, which costs a fraction
// of running every migration again, and being a database, not a schema,
// keeps what is per database (advisory locks, the sessions a GC or
// retention run looks for) apart from tests running at the same time. Tests
// of the migrations themselves use newTestSchema. A role that may not
// create databases gets a schema, migrated from nothing.
func newTestPostgres(tb testing.TB) *Postgres {
	tb.Helper()
	dsn := testDSN(tb)
	copied, ok := testTemplate.Database(tb, dsn)
	if !ok {
		return openTestPostgres(tb, dsn, newTestSchema(tb, dsn))
	}
	return openTestPostgres(tb, copied, pgtest.Schema)
}

func TestPostgresStore(t *testing.T) {
	testDSN(t)
	testStore(t, func(t *testing.T) Store { return newTestPostgres(t) })
}

func schemaVersion(t *testing.T, s *Postgres) (rows, version int) {
	t.Helper()
	err := s.pool.QueryRow(context.Background(), `SELECT COUNT(*), COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&rows, &version)
	if err != nil {
		t.Fatal(err)
	}
	return rows, version
}

func TestPostgresReopenKeepsDataAndSchema(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	s := openTestPostgres(t, dsn, schema)
	doc := Document{Repo: "npm", Key: "/a", FetchedAt: t0, Digest: blob.Sum([]byte("a"))}
	if err := autoPin(s).PutDocument(ctx, doc); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = openTestPostgres(t, dsn, schema)
	if _, err := s.GetDocument(ctx, "npm", "/a"); err != nil {
		t.Fatalf("document lost on reopen: %v", err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	if n, v := schemaVersion(t, s); n != len(ms) || v != len(ms) {
		t.Fatalf("schema_migrations has %d rows, max %d; want %d", n, v, len(ms))
	}
}

func TestPostgresRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	s := openTestPostgres(t, dsn, schema)
	if _, err := s.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES (1000, 'future.sql')`); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: schema}); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("err = %v, want ErrSchemaTooNew", err)
	}
	// The refused open left the data alone: every embedded migration plus the
	// future row, and nothing else.
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	if n, v := schemaVersion(t, s); v != 1000 || n != len(ms)+1 {
		t.Fatalf("schema_migrations = %d rows, max %d after refused open; want %d rows, max 1000", n, v, len(ms)+1)
	}
}

// TestPostgresConcurrentOpen starts several replicas on a schema that does
// not exist yet. The migration lock must make exactly one of them create the
// schema and apply each migration once, and all of them must succeed.
func TestPostgresConcurrentOpen(t *testing.T) {
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	const replicas = 6
	stores := make([]*Postgres, replicas)
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range replicas {
		wg.Go(func() {
			stores[i], errs[i] = OpenPostgres(context.Background(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 2})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("replica %d: %v", i, err)
			continue
		}
		t.Cleanup(func() { _ = stores[i].Close() })
	}
	if t.Failed() {
		return
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	if n, v := schemaVersion(t, stores[0]); n != len(ms) || v != len(ms) {
		t.Fatalf("schema_migrations has %d rows, max %d; want %d", n, v, len(ms))
	}
}

func TestPostgresLockAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	a, b := openTestPostgres(t, dsn, schema), openTestPostgres(t, dsn, schema)
	other := openTestPostgres(t, dsn, newTestSchema(t, dsn))

	unlock, ok, err := a.TryLock(ctx, LockOSVSync)
	if err != nil || !ok {
		t.Fatalf("replica a TryLock = %v, %v", ok, err)
	}
	if _, ok, err := b.TryLock(ctx, LockOSVSync); err != nil || ok {
		t.Fatalf("replica b took a lock replica a holds: %v, %v", ok, err)
	}
	// A deployment in another schema of the same database is independent.
	u, ok, err := other.TryLock(ctx, LockOSVSync)
	if err != nil || !ok {
		t.Fatalf("other schema TryLock = %v, %v", ok, err)
	}
	u()
	unlock()
	u, ok, err = b.TryLock(ctx, LockOSVSync)
	if err != nil || !ok {
		t.Fatalf("replica b TryLock after a released = %v, %v", ok, err)
	}
	u()
}

// TestPostgresReplaceMaliciousConcurrent runs replacements of one ecosystem
// from two replicas at once. Whatever the interleaving, the result must be
// exactly one of the sets, never a mix, and the feed count must match it.
func TestPostgresReplaceMaliciousConcurrent(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	a, b := openTestPostgres(t, dsn, schema), openTestPostgres(t, dsn, schema)
	set := func(prefix string, n int) []MaliciousRecord {
		rs := make([]MaliciousRecord, n)
		for i := range rs {
			rs[i] = MaliciousRecord{Ecosystem: "npm", Name: "evil", ID: prefix + hex.EncodeToString([]byte{byte(i)})}
		}
		return rs
	}
	setA, setB := set("MAL-A-", 50), set("MAL-B-", 30)
	for range 5 {
		var wg sync.WaitGroup
		var errA, errB error
		wg.Go(func() { errA = a.ReplaceMalicious(ctx, "npm", setA, FeedState{Ecosystem: "npm"}) })
		wg.Go(func() { errB = b.ReplaceMalicious(ctx, "npm", setB, FeedState{Ecosystem: "npm"}) })
		wg.Wait()
		if errA != nil || errB != nil {
			t.Fatalf("ReplaceMalicious: %v, %v", errA, errB)
		}
		got, err := a.MaliciousFor(ctx, "npm", "evil")
		if err != nil {
			t.Fatal(err)
		}
		st, err := a.GetFeedState(ctx, "npm")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(setA) && len(got) != len(setB) || st.Records != len(got) {
			t.Fatalf("after concurrent replace: %d records, feed count %d", len(got), st.Records)
		}
		for _, r := range got[1:] {
			if r.ID[:6] != got[0].ID[:6] {
				t.Fatalf("records from both sets: %s and %s", got[0].ID, r.ID)
			}
		}
	}
}

func TestMigrateAppliesPendingInOrder(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	base, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := len(base)
	// The store's own schema is already at the latest embedded version, so
	// only the extra test migration is pending: replacing an applied one
	// with a CREATE TABLE t1 must not create t1.
	ms := slices.Clone(base)
	ms[0].sql = `CREATE TABLE t1 (x integer)`
	ms = append(ms, migration{version: n + 1, name: "t2.sql", sql: `CREATE TABLE t2 (x integer); INSERT INTO t2 VALUES (1)`})
	if err := migrate(ctx, s.pool.Pool, s.schema, ms); err != nil {
		t.Fatal(err)
	}
	var got int
	if err := s.pool.QueryRow(ctx, `SELECT x FROM t2`).Scan(&got); err != nil || got != 1 {
		t.Fatalf("pending migration not applied: %d, %v", got, err)
	}
	if _, err := s.pool.Exec(ctx, `SELECT * FROM t1`); err == nil {
		t.Fatal("an applied migration ran again")
	}

	// A failing migration leaves the version and the schema unchanged.
	ms = append(ms, migration{version: n + 2, name: "bad.sql", sql: `CREATE TABLE t3 (x integer); NOT SQL`})
	if err := migrate(ctx, s.pool.Pool, s.schema, ms); err == nil {
		t.Fatal("bad migration succeeded")
	}
	if _, v := schemaVersion(t, s); v != n+1 {
		t.Fatalf("version after failed migration = %d, want %d", v, n+1)
	}
	if _, err := s.pool.Exec(ctx, `SELECT * FROM t3`); err == nil {
		t.Fatal("failed migration left a table behind")
	}
	// The failed migration released its lock: a later migrate proceeds.
	if err := migrate(ctx, s.pool.Pool, s.schema, ms[:n+1]); err != nil {
		t.Fatalf("migrate after a failure: %v", err)
	}
}

// TestMigrateAuditPrincipal upgrades an audit log written at schema version
// 1 (M1, before authentication) and checks its rows read back with an
// empty principal while new rows keep theirs.
func TestMigrateAuditPrincipal(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	// Put the schema back at version 1 with one M1-era row.
	if _, err := s.pool.Exec(ctx, `ALTER TABLE audit_log DROP COLUMN principal;
		DELETE FROM schema_migrations WHERE version >= 2;
		INSERT INTO audit_log (occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip)
		VALUES (now(), 'npm', 'serve', 'npm', 'old', '1.0.0', '', '', '', false, '10.0.0.1')`); err != nil {
		t.Fatal(err)
	}
	base, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	// Only up to version 2: the later migrations' tables still exist.
	if err := migrate(ctx, s.pool.Pool, s.schema, base[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendAudit(ctx, AuditEvent{Time: time.Now(), Repo: "npm", Action: ActionServe,
		Coordinates: mustCoord(t, "npm:new@1.0.0"), Principal: "ci"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(got) != 2 {
		t.Fatalf("ListAudit = %+v, %v", got, err)
	}
	if got[0].Principal != "" || got[1].Principal != "ci" {
		t.Errorf("principals = %q, %q; want \"\", \"ci\"", got[0].Principal, got[1].Principal)
	}
}

func TestOpenFromConfigPostgres(t *testing.T) {
	dsn := testDSN(t)
	const env = "STOWHOUSE_TEST_OPEN_DSN"
	t.Setenv(env, dsn)
	cfg := config.Metadata{Type: config.MetadataPostgres, Postgres: &config.PostgresMetadata{
		DSNEnv: env, MaxConns: 4, MinConns: 1, ConnMaxLifetime: config.Duration(time.Minute), Schema: newTestSchema(t, dsn),
	}}
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

// TestPostgresNegativeSweepUsesIndex checks the negative-cache sweep's
// WHERE clause matches the partial index's predicate, so the planner can
// use documents_negative_fetched instead of scanning every document.
func TestPostgresNegativeSweepUsesIndex(t *testing.T) {
	s := newTestPostgres(t)
	ctx := context.Background()
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(ctx, `RESET enable_seqscan`) }()
	rows, err := conn.Query(ctx, `EXPLAIN `+deleteExpiredNegativesSQL, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "documents_negative_fetched") {
		t.Errorf("sweep does not use the partial index:\n%s", plan.String())
	}
}
