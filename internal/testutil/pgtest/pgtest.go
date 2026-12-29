// Package pgtest gives a Postgres integration test a database of its own
// that is already at the latest schema version: a copy of one database
// migrated once per test binary. Copying costs a fraction of running every
// migration again, and a database, unlike a schema, keeps what is per
// database (advisory locks, the sessions a GC or retention run looks for)
// apart from tests running at the same time.
//
// The package does not import meta, so that meta's own tests can use it:
// the caller says how to migrate.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DSNEnv names the environment variable holding the connection string of
// a Postgres the integration tests may create and drop databases and
// schemas in. CI sets it; tests skip when it is unset.
const DSNEnv = "STOWHOUSE_TEST_POSTGRES_DSN"

// Schema is the schema of the store in the template database, and so in
// every copy of it.
const Schema = "stowhouse_test"

// insufficientPrivilege is the SQLSTATE of a role that may not create
// databases.
const insufficientPrivilege = "42501"

// Template is a database migrated once per test binary, which Database
// copies. A test binary holds one in a package variable and drops it in
// TestMain.
type Template struct {
	// Migrate brings Schema, in the database dsn connects to, to the
	// latest version, as opening a store there does.
	Migrate func(ctx context.Context, dsn string) error

	once sync.Once
	name string // empty when the role may not create databases
	err  error
}

func databaseName(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// WithDatabase returns dsn connecting to database instead. A commit in it
// does not wait for the disk: a test database need not survive a crash.
func WithDatabase(dsn, database string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "dbname=" + database + "&synchronous_commit=off"
	}
	return dsn + " dbname=" + database + " synchronous_commit=off"
}

// Exec runs sql on a connection of its own to dsn.
func Exec(ctx context.Context, dsn, sql string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, sql)
	return err
}

func (t *Template) create(dsn string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	name := databaseName("stowhouse_template_")
	// A collation that sorts "a" before "Z", as an installation's database may
	// have: an ORDER BY that must be by bytes and does not say so fails here,
	// also where the server's own default is C. A server without ICU keeps
	// its default.
	err := Exec(ctx, dsn, `CREATE DATABASE `+name+` TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE 'en-US'`)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code != insufficientPrivilege {
		err = Exec(ctx, dsn, `CREATE DATABASE `+name)
	}
	if err != nil {
		if errors.As(err, &pe) && pe.Code == insufficientPrivilege {
			return "", nil
		}
		return "", err
	}
	return name, t.Migrate(ctx, WithDatabase(dsn, name))
}

// Database returns the connection string of a database of this test's
// own, a copy of the template with the store's tables in Schema, which is
// dropped when the test ends. dsn is the value of DSNEnv. It reports false
// when the role may not create databases: the test then migrates a schema
// of its own in the database dsn names.
func (t *Template) Database(tb testing.TB, dsn string) (string, bool) {
	tb.Helper()
	t.once.Do(func() { t.name, t.err = t.create(dsn) })
	if t.err != nil {
		tb.Fatalf("template database: %v", t.err)
	}
	if t.name == "" {
		return "", false
	}
	name := databaseName("stowhouse_test_")
	// FILE_COPY: the default strategy writes the whole copy to the WAL.
	if err := Exec(context.Background(), dsn, `CREATE DATABASE `+name+` TEMPLATE `+t.name+` STRATEGY FILE_COPY`); err != nil {
		tb.Fatalf("create database %s: %v", name, err)
	}
	tb.Cleanup(func() {
		if err := Exec(context.Background(), dsn, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err != nil {
			tb.Errorf("drop database %s: %v", name, err)
		}
	})
	return WithDatabase(dsn, name), true
}

// Open returns the connection string and the schema of a store of this
// test's own at the latest schema version, both dropped when the test
// ends: a copy of the template database, or, for a role that may not
// create databases, a schema named after prefix that opening a store
// migrates from nothing. It skips the test when DSNEnv is unset.
func (t *Template) Open(tb testing.TB, prefix string) (dsn, schema string) {
	tb.Helper()
	dsn = os.Getenv(DSNEnv)
	if dsn == "" {
		tb.Skip(DSNEnv + " is unset")
	}
	if copied, ok := t.Database(tb, dsn); ok {
		return copied, Schema
	}
	schema = databaseName(prefix + "_")
	tb.Cleanup(func() {
		if err := Exec(context.Background(), dsn, `DROP SCHEMA IF EXISTS `+pgx.Identifier{schema}.Sanitize()+` CASCADE`); err != nil {
			tb.Errorf("drop schema %s: %v", schema, err)
		}
	})
	return dsn, schema
}

// Drop drops the template database, if one was made. TestMain calls it
// after the tests ran.
func (t *Template) Drop() error {
	if t.name == "" {
		return nil
	}
	return Exec(context.Background(), os.Getenv(DSNEnv), `DROP DATABASE IF EXISTS `+t.name+` WITH (FORCE)`)
}
