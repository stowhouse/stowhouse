package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func statusConfig(t *testing.T, schema string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "stowhouse.yaml")
	writeFile(t, path, fmt.Sprintf(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %s}}
  metadata: {type: postgres, postgres: {dsn_env: STATUS_TEST_DSN, schema: %s}}
repositories:
  - {name: npm, format: npm, type: hosted}
`, filepath.Join(dir, "blobs"), schema))
	return path
}

func runMigrate(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"migrate"}, args...), strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestMigrateStatusErrors(t *testing.T) {
	const password = "s3cr3t-never-printed"
	cfg := statusConfig(t, "public")
	for _, tt := range []struct {
		name, dsn string
		args      []string
		code      int
		stderr    string
	}{
		{"no config", "", []string{"status"}, 2, "usage: stowhouse migrate status -config FILE"},
		{"an argument", "", []string{"status", "-config", cfg, "nexus"}, 2, "usage: stowhouse migrate status -config FILE"},
		{"a flag of the other migrate", "", []string{"status", "-config", cfg, "-apply"}, 2, "flag provided but not defined: -apply"},
		{"no such file", "", []string{"status", "-config", cfg + ".missing"}, 1, "no such file"},
		{"no connection string", "", []string{"status", "-config", cfg}, 1, "STATUS_TEST_DSN"},
		{"a malformed connection string", "postgres://u:" + password + "@h:port/db", []string{"status", "-config", cfg}, 1, "invalid Postgres connection string"},
		{"no server", "postgres://u:" + password + "@127.0.0.1:1/db", []string{"status", "-config", cfg}, 1, "connection string from STATUS_TEST_DSN"},
		{"no subcommand", "", nil, 2, "usage: stowhouse migrate nexus|artifactory"},
		{"an unknown subcommand", "", []string{"up"}, 2, `see "stowhouse migrate status -config FILE"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("STATUS_TEST_DSN", tt.dsn)
			code, out, errOut := runMigrate(tt.args...)
			if code != tt.code || out != "" || !strings.Contains(errOut, tt.stderr) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d and %q", code, out, errOut, tt.code, tt.stderr)
			}
			if strings.Contains(errOut, password) {
				t.Errorf("the password is printed: %s", errOut)
			}
		})
	}
}

// TestMigrateStatus follows one database from never migrated to newer than
// this build.
func TestMigrateStatus(t *testing.T) {
	ctx := context.Background()
	base := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if base == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	schema := "stowhouse_test_" + hex.EncodeToString(b[:])
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`); err != nil {
			t.Error(err)
		}
		_ = conn.Close(ctx)
	})
	t.Setenv("STATUS_TEST_DSN", base)
	cfg := statusConfig(t, schema)
	secret := base
	if u, err := url.Parse(base); err == nil {
		if p, ok := u.User.Password(); ok {
			secret = p
		}
	}
	status := func(wantCode int, wantState meta.SchemaState, want ...string) meta.SchemaStatus {
		t.Helper()
		code, out, errOut := runMigrate("status", "-config", cfg)
		if code != wantCode || errOut != "" {
			t.Fatalf("exit %d, want %d: %s", code, wantCode, errOut)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("the report lacks %q:\n%s", w, out)
			}
		}
		code, js, errOut := runMigrate("status", "-config", cfg, "-json")
		var st meta.SchemaStatus
		if err := json.Unmarshal([]byte(js), &st); err != nil || code != wantCode || st.State != wantState {
			t.Fatalf("-json: exit %d, %v, state %q: %s", code, err, st.State, errOut)
		}
		// A password that is also a word of the report proves nothing.
		if secret != "stowhouse" && strings.Contains(out+js, secret) {
			t.Error("the connection string or its password is printed")
		}
		return st
	}

	status(exitPending, meta.SchemaPending, "version 0;", "Applied: 0", "0001_init.sql\n    blocks writes: no", "Unknown, check them: 0012_search.sql")
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, schema).Scan(&exists); err != nil || exists {
		t.Fatalf("the status created the schema (%v, %v)", exists, err)
	}

	s, err := meta.OpenPostgres(ctx, base, config.PostgresMetadata{Schema: schema, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	st := status(0, meta.SchemaUpToDate, "Pending: 0", "0001_init.sql")
	if len(st.Applied) != st.BuildVersion || len(st.Pending) != 0 {
		t.Errorf("%d applied of %d, %d pending", len(st.Applied), st.BuildVersion, len(st.Pending))
	}

	// As if the last build had stopped before 0040, whose index is gone.
	if _, err := conn.Exec(ctx, `SET search_path = `+schema+`; DELETE FROM schema_migrations WHERE version >= 40;
		DROP INDEX repository_changes_seq_idx`); err != nil {
		t.Fatal(err)
	}
	// The table it creates is there already in this made-up database.
	status(1, meta.SchemaIncompatible, "version 39;", "will_fail: 0040_replication_prune_schedule.sql", "blocks writes: YES",
		"repository_changes (rows unknown, never analyzed, ", "SHARE lock, writes wait for a time that grows with the data",
		"builds the index repository_changes_seq_idx", "Block writes: 0040_replication_prune_schedule.sql")

	if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES (1000, 'future.sql')`); err != nil {
		t.Fatal(err)
	}
	status(1, meta.SchemaIncompatible, "newer_database: metadata schema is newer than this build: database is at version 1000", "future.sql")
}
