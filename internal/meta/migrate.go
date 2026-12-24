package meta

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/postgres/*.sql
var postgresMigrationFS embed.FS

// postgresMigrationDir is the directory of postgresMigrationFS holding the
// migrations.
const postgresMigrationDir = "migrations/postgres"

// migration is one forward-only schema step. Version numbers start at 1 and
// are contiguous; schema_migrations holds one row per applied version.
//
// Each migration runs inside a transaction, so it must not contain
// statements Postgres refuses there, such as CREATE INDEX CONCURRENTLY.
type migration struct {
	version int
	name    string
	sql     string
}

// loadMigrations reads the files "<version>_<name>.sql" under dir of fsys,
// ordered by version. It fails unless versions run 1, 2, 3, ... without gaps
// or duplicates, so a misnamed file is caught by every test run rather than
// by a production upgrade.
func loadMigrations(fsys fs.FS, dir string) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("meta: read migrations: %w", err)
	}
	var ms []migration
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		num, _, ok := strings.Cut(strings.TrimSuffix(e.Name(), ".sql"), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil || v < 1 {
			return nil, fmt.Errorf("meta: migration file %q is not named <version>_<name>.sql", e.Name())
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("meta: read migration %s: %w", e.Name(), err)
		}
		ms = append(ms, migration{version: v, name: e.Name(), sql: string(b)})
	}
	slices.SortFunc(ms, func(a, b migration) int { return a.version - b.version })
	for i, m := range ms {
		if m.version != i+1 {
			return nil, fmt.Errorf("meta: migration %s: expected version %d", m.name, i+1)
		}
	}
	return ms, nil
}

// Advisory lock namespaces. Advisory locks are per database, not per schema,
// so every key also hashes the schema: deployments sharing a database in
// different schemas never contend.
const (
	lockSpaceMigrate = "migrate"
	lockSpaceOSV     = "osv"
	lockSpaceOSVVuln = "osv-vulnerabilities"
	lockSpaceExploit = "exploits"
	lockSpaceUser    = "lock"
	lockSpaceAttest  = "attestations"
	lockSpaceSBOM    = "sboms"
	lockSpaceVEX     = "vex"
	lockSpaceGC      = "gc-digest"
	lockSpaceRuns    = "agent-runs"
)

// lockKey derives the 64-bit advisory lock key for name in space and schema.
// The parts are NUL-separated, and none can contain NUL (schema names are
// restricted and names are checked by the callers), so distinct inputs give
// distinct hash inputs; a 64-bit FNV-1a collision between the handful of
// names in use is not a practical concern.
func lockKey(space, schema, name string) int64 {
	h := fnv.New64a()
	for _, p := range []string{"stowhouse", space, schema, name} {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return int64(h.Sum64()) //nolint:gosec // Reinterpreting the bits is intended: Postgres keys are bigint.
}

// unlockTimeout bounds releasing a session advisory lock. When release fails
// the connection is closed instead, which releases the lock server side.
const unlockTimeout = 5 * time.Second

// lockConnIdleTime is how long an idle connection of the lock pool is kept:
// it is used only while a lock is held, so it is not kept ready.
const lockConnIdleTime = time.Minute

// releaseSessionLock releases the session advisory lock key held on conn and
// returns conn to the pool. If the release fails or reports the lock was not
// held, the lock state is unknown, so the connection is closed rather than
// returned: ending the session is the one sure way to release its locks.
func releaseSessionLock(conn *pgxpool.Conn, key int64) {
	ctx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
	defer cancel()
	var released bool
	if err := conn.QueryRow(ctx, `SELECT pg_advisory_unlock($1)`, key).Scan(&released); err != nil || !released {
		_ = conn.Hijack().Close(ctx)
		return
	}
	conn.Release()
}

// migrate creates schema if needed and brings it up to the latest of ms.
//
// Replicas starting together all call migrate, so the whole operation runs
// under a session advisory lock, held on one dedicated connection, keyed by
// the schema: one replica migrates while the others wait, then find nothing
// left to do. Each migration runs in its own transaction together with its
// schema_migrations row, so a failed migration leaves the schema at the
// previous version. A database already newer than ms is refused with
// ErrSchemaTooNew and left untouched.
func migrate(ctx context.Context, pool *pgxpool.Pool, schema string, ms []migration) (err error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("meta: connect: %w", err)
	}
	key := lockKey(lockSpaceMigrate, schema, "")
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		conn.Release()
		return fmt.Errorf("meta: take migration lock: %w", err)
	}
	defer releaseSessionLock(conn, key)

	if err := ensureSchema(ctx, conn.Conn(), schema); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    integer     NOT NULL PRIMARY KEY,
		name       text        NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("meta: create schema_migrations: %w", err)
	}
	for {
		done, err := migrateOne(ctx, conn.Conn(), ms)
		if err != nil || done {
			return err
		}
	}
}

// ensureSchema creates schema unless it exists. Existence is checked first
// because CREATE SCHEMA IF NOT EXISTS still requires the CREATE privilege on
// the database, which a role granted only an existing schema lacks.
func ensureSchema(ctx context.Context, conn *pgx.Conn, schema string) error {
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, schema).Scan(&exists); err != nil {
		return fmt.Errorf("meta: look up schema %s: %w", schema, err)
	}
	if exists {
		return nil
	}
	if _, err := conn.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		return fmt.Errorf("meta: create schema %s: %w", schema, err)
	}
	return nil
}

// migrateOne applies the next pending migration, if any, and reports whether
// the schema was already current.
func migrateOne(ctx context.Context, conn *pgx.Conn, ms []migration) (done bool, err error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("meta: begin migration: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	latest := len(ms)
	var current int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return false, fmt.Errorf("meta: read schema version: %w", err)
	}
	if current > latest {
		return false, fmt.Errorf("%w: database is at version %d, this build knows %d", ErrSchemaTooNew, current, latest)
	}
	if current == latest {
		return true, tx.Commit(ctx)
	}
	m := ms[current]
	// No arguments, so pgx sends the file with the simple protocol, which
	// allows several statements.
	if _, err := tx.Exec(ctx, m.sql); err != nil {
		return false, fmt.Errorf("meta: apply migration %s: %w", m.name, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.version, m.name); err != nil {
		return false, fmt.Errorf("meta: record migration %s: %w", m.name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("meta: commit migration %s: %w", m.name, err)
	}
	return false, nil
}

// rollback rolls tx back on a fresh context, so that a cancelled request
// context does not leave the transaction open on a pooled connection. A
// transaction already closed by Commit is not an error.
func rollback(tx pgx.Tx) error {
	ctx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
	defer cancel()
	if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		return fmt.Errorf("meta: rollback: %w", err)
	}
	return nil
}
