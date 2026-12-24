package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
)

// connectSchema opens one plain connection whose search path is schema.
func connectSchema(t *testing.T, dsn, schema string) *pgx.Conn {
	t.Helper()
	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cc.RuntimeParams["search_path"] = schema
	conn, err := pgx.ConnectConfig(context.Background(), cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// schemaContents describes everything a status could have written: whether
// the schema exists, its relations with their files, and the recorded
// migrations.
func schemaContents(t *testing.T, conn *pgx.Conn, schema string) string {
	t.Helper()
	ctx := context.Background()
	var out string
	if err := conn.QueryRow(ctx, `SELECT concat((SELECT count(*) FROM pg_namespace WHERE nspname = $1), ' ',
		(SELECT string_agg(c.relname || ':' || c.relfilenode || ':' || c.xmin, ' ' ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1))`,
		schema).Scan(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, " schema_migrations:") {
		var rows string
		if err := conn.QueryRow(ctx, `SELECT COALESCE(string_agg(version || name || applied_at, ' ' ORDER BY version), '') FROM schema_migrations`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		out += " " + rows
	}
	return out
}

// statusOf reads the status of schema against ms and fails if that changed
// anything.
func statusOf(t *testing.T, conn *pgx.Conn, dsn, schema string, ms []migration) *SchemaStatus {
	t.Helper()
	before := schemaContents(t, conn, schema)
	st, err := readSchemaStatus(context.Background(), dsn, config.PostgresMetadata{Schema: schema}, ms)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if after := schemaContents(t, conn, schema); after != before {
		t.Errorf("the status changed the database:\nbefore %s\nafter  %s", before, after)
	}
	return st
}

func problemKinds(st *SchemaStatus) string {
	var kinds []string
	for _, p := range st.Problems {
		kinds = append(kinds, p.Kind)
	}
	return strings.Join(kinds, " ")
}

func pendingNamed(t *testing.T, st *SchemaStatus, name string) PendingMigration {
	t.Helper()
	for _, m := range st.Pending {
		if m.Name == name {
			return m
		}
	}
	t.Fatalf("%s is not pending: %+v", name, st.Pending)
	return PendingMigration{}
}

func TestSchemaStatusOfANeverMigratedDatabase(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	conn := connectSchema(t, dsn, schema)
	ms := embeddedMigrations(t)
	for _, step := range []string{"no schema", "empty schema", "empty schema_migrations"} {
		switch step {
		case "empty schema":
			if _, err := conn.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
				t.Fatal(err)
			}
		case "empty schema_migrations":
			if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
				t.Fatal(err)
			}
		}
		st := statusOf(t, conn, dsn, schema, ms)
		if st.State != SchemaPending || st.DatabaseVersion != 0 || len(st.Applied) != 0 || len(st.Pending) != len(ms) || len(st.Problems) != 0 {
			t.Fatalf("%s: state %s, version %d, %d applied, %d pending, problems %v", step, st.State, st.DatabaseVersion, len(st.Applied), len(st.Pending), st.Problems)
		}
		for _, m := range st.Pending {
			if len(m.Locks) > 0 || len(m.Reads) > 0 || m.BlocksWrites != BlocksWritesNo && m.BlocksWrites != BlocksWritesUnknown {
				t.Errorf("%s: %s blocks %q with locks %+v, on a database without tables", step, m.Name, m.BlocksWrites, m.Locks)
			}
		}
	}
	// A table of someone else's in the way.
	if _, err := conn.Exec(ctx, `CREATE TABLE users (id int)`); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, conn, dsn, schema, ms); st.State != SchemaIncompatible || problemKinds(st) != ProblemWillFail {
		t.Errorf("with a foreign users table: %s %v", st.State, st.Problems)
	}
}

// TestSchemaStatusOfAPartlyMigratedDatabase stops at the v0.9.0 schema, as
// an upgrade finds it, with the migration lock held as a starting replica
// would hold it.
func TestSchemaStatusOfAPartlyMigratedDatabase(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	s := openTestPostgres(t, dsn, schema)
	conn := connectSchema(t, dsn, schema)
	ms := embeddedMigrations(t)
	const applied = 39
	if ms[applied-1].name != lastMigrationV09 {
		t.Fatalf("migration %d is %s", applied, ms[applied-1].name)
	}
	if _, err := conn.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, s.pool.Pool, schema, ms[:applied]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO audit_log (occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip)
		SELECT now(), 'npm', 'serve', 'npm', 'a', '1.0.0', '', '', '', false, '10.0.0.1' FROM generate_series(1, 1000);
		ANALYZE audit_log`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockKey(lockSpaceMigrate, schema, "")); err != nil {
		t.Fatal(err)
	}
	st := statusOf(t, conn, dsn, schema, ms)
	if st.State != SchemaPending || st.DatabaseVersion != applied || st.BuildVersion != len(ms) || len(st.Applied) != applied || len(st.Pending) != len(ms)-applied || len(st.Problems) != 0 {
		t.Fatalf("state %s, version %d of %d, %d applied, %d pending, problems %v", st.State, st.DatabaseVersion, st.BuildVersion, len(st.Applied), len(st.Pending), st.Problems)
	}
	if a := st.Applied[0]; a.Version != 1 || a.Name != ms[0].name || time.Since(a.AppliedAt) > time.Hour {
		t.Errorf("first applied = %+v", a)
	}
	owner := pendingNamed(t, st, "0042_audit_owner.sql")
	if owner.BlocksWrites != BlocksWritesBriefly || owner.LockTimeout != "5s" || len(owner.Locks) != 1 {
		t.Fatalf("0042 = %+v", owner)
	}
	if l := owner.Locks[0]; l.Table != "audit_log" || l.Lock != "ACCESS EXCLUSIVE" || l.Rows == nil || *l.Rows != 1000 || l.Bytes < 8192 {
		t.Errorf("0042 locks %+v (%v rows)", l, l.Rows)
	}
	// 0041 creates users, so nobody writes to it when 0043 locks it.
	for _, l := range pendingNamed(t, st, "0043_role_bindings.sql").Locks {
		if l.Table == "users" {
			t.Errorf("0043 blocks a table that an earlier pending migration creates: %+v", l)
		}
	}

	// Only a table locked exclusively makes the status wait, and not long.
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := readSchemaStatus(ctx, dsn, config.PostgresMetadata{Schema: schema}, ms); err == nil || !strings.Contains(err.Error(), "try again") {
		t.Errorf("status during an exclusive lock: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// The upgrade itself agrees that nothing is left.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock_all()`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, s.pool.Pool, schema, ms); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, conn, dsn, schema, ms); st.State != SchemaUpToDate || len(st.Pending) != 0 || len(st.Applied) != len(ms) {
		t.Errorf("after the upgrade: %s, %d pending", st.State, len(st.Pending))
	}
	b, err := json.Marshal(st.Pending[0])
	if err != nil || !strings.Contains(string(b), `"estimated_rows"`) || strings.Contains(string(b), "null,\"why\"") {
		t.Errorf("json: %s, %v", b, err)
	}
}

// TestSchemaStatusProblems compares each verdict with what the server does
// on the same database.
func TestSchemaStatusProblems(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	s := openTestPostgres(t, dsn, schema)
	conn := connectSchema(t, dsn, schema)
	exec := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	ms := embeddedMigrations(t)
	for _, tt := range []struct{ name, change, undo, want string }{
		{"newer", `INSERT INTO schema_migrations (version, name) VALUES (1000, 'future.sql')`, `DELETE FROM schema_migrations WHERE version = 1000`, ProblemNewerDatabase},
		{"gap", `DELETE FROM schema_migrations WHERE version = 7`, `INSERT INTO schema_migrations (version, name) VALUES (7, '0007_hosted.sql')`, ProblemGap},
		{"other name", `UPDATE schema_migrations SET name = '0007_other.sql' WHERE version = 7`, `UPDATE schema_migrations SET name = '0007_hosted.sql' WHERE version = 7`, ProblemNameMismatch},
		{"version zero", `INSERT INTO schema_migrations (version, name) VALUES (0, 'zero.sql')`, `DELETE FROM schema_migrations WHERE version = 0`, ProblemNameMismatch},
	} {
		exec(tt.change)
		st := statusOf(t, conn, dsn, schema, ms)
		if st.State != SchemaIncompatible || problemKinds(st) != tt.want || len(st.Pending) != 0 {
			t.Errorf("%s: %s, %v, %d pending", tt.name, st.State, st.Problems, len(st.Pending))
		}
		err := migrate(ctx, s.pool.Pool, schema, ms)
		if refused := errors.Is(err, ErrSchemaTooNew); refused != (tt.want == ProblemNewerDatabase) || !refused && err != nil {
			t.Errorf("%s: the server says %v", tt.name, err)
		}
		exec(tt.undo)
	}

	// Migrations of our own, for the cases that depend on what exists.
	exec(`CREATE TABLE things (id int, a int); INSERT INTO things VALUES (1, 1), (2, 1)`)
	next := func(sql string) []migration {
		v := len(ms) + 1
		return append(ms[:len(ms):len(ms)], migration{version: v, name: fmt.Sprintf("%04d_next.sql", v), sql: sql})
	}
	status := func(sql string) (*SchemaStatus, PendingMigration) {
		t.Helper()
		st := statusOf(t, conn, dsn, schema, next(sql))
		if len(st.Pending) != 1 {
			t.Fatalf("%d pending", len(st.Pending))
		}
		return st, st.Pending[0]
	}
	const plain, idempotent = `CREATE INDEX things_a ON things (a)`, `CREATE INDEX IF NOT EXISTS things_a ON things (a)`
	if st, m := status(idempotent); st.State != SchemaPending || m.BlocksWrites != BlocksWritesYes || m.Locks[0].Rows != nil && *m.Locks[0].Rows > 0 {
		t.Errorf("an index to build: %s %+v", st.State, m)
	}
	exec(`CREATE INDEX CONCURRENTLY things_a ON things (a)`)
	if st, m := status(idempotent); st.State != SchemaPending || m.BlocksWrites != BlocksWritesBriefly {
		t.Errorf("an index built beforehand: %s %+v", st.State, m)
	}
	if st, _ := status(plain); problemKinds(st) != ProblemWillFail {
		t.Errorf("an index built beforehand for a plain CREATE INDEX: %v", st.Problems)
	}
	if err := migrate(ctx, s.pool.Pool, schema, next(plain)); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("the server on the same: %v", err)
	}
	if _, m := status(`DROP INDEX things_a`); m.BlocksWrites != BlocksWritesBriefly || m.Locks[0].Table != "things" {
		t.Errorf("drop index: %+v", m)
	}
	exec(`DROP INDEX things_a`)
	if _, err := conn.Exec(ctx, `CREATE UNIQUE INDEX CONCURRENTLY things_a ON things (a)`); err == nil {
		t.Fatal("a unique index over duplicates was built")
	}
	if st, _ := status(idempotent); problemKinds(st) != ProblemInvalidIndex {
		t.Errorf("an invalid index: %v", st.Problems)
	}
	if st, m := status(`CREATE INDEX i ON missing (a)`); st.State != SchemaPending || m.BlocksWrites != BlocksWritesUnknown || len(m.Locks) != 0 {
		t.Errorf("a table that is not there: %+v", m)
	}
	if _, m := status(`REINDEX TABLE things`); m.BlocksWrites != BlocksWritesUnknown || len(m.Unknown) != 1 {
		t.Errorf("an unknown statement: %+v", m)
	}
}
