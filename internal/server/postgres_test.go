package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// postgresDSN returns the test database's DSN, skipping the test when
// STOWHOUSE_TEST_POSTGRES_DSN is unset (CI sets it; see ci.yml).
func postgresDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	return dsn
}

// testSchema returns a fresh schema name and drops the schema when the
// test ends, so tests and packages can share one database in parallel.
func testSchema(t *testing.T, dsn string) string {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "server_" + hex.EncodeToString(b)
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop schema: %v", err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	return schema
}

// TestServePostgres boots the full node on loopback against a real
// Postgres and the fs blob store, with the fake registries and OSV bucket
// as upstreams: the server integration test. It runs the same scenario as
// TestServeWithFakeStore, then checks the audit rows reached Postgres.
func TestServePostgres(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	schema := testSchema(t, dsn)
	w := newWorld(t)
	cfg := w.config(t, schema)

	r := start(t, Options{Config: cfg, Version: "test-build"})
	scenario(t, r)
	if err := r.stop(t); err != nil {
		t.Fatalf("Serve returned %v after cancel", err)
	}

	store, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	events, err := store.ListAudit(t.Context(), meta.AuditFilter{Repo: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Action == meta.ActionDecision && e.Coordinates.Name == "left-pad" && e.Rule == "osv" && e.Principal == "anonymous" {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit row for the left-pad refusal by principal anonymous among %d npm rows", len(events))
	}
	st, err := store.GetFeedState(t.Context(), "npm")
	if err != nil || st.LastSuccess.IsZero() || st.Records == 0 {
		t.Errorf("npm feed state after sync = %+v, %v", st, err)
	}
}

// TestRuntimeRepositoriesPostgres runs two servers on one Postgres schema,
// as two replicas: a repository created through the service layer on one
// is served by the other within the poll interval, and its deletion
// likewise, with the history recorded in the database.
func TestRuntimeRepositoriesPostgres(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	schema := testSchema(t, dsn)
	w := newWorld(t)
	cfg := w.configWith(t, schema, "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	a := start(t, Options{Config: cfg, Version: "test-build"})
	b := start(t, Options{Config: cfg, Version: "test-build"})
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	const path = "/repository/npm2/is-number"
	if code, _ := b.get(t, path); code != 404 {
		t.Fatalf("before create: %d, want 404", code)
	}
	if _, err := a.srv.Admin().Create(ctx, "alice", w.npm2()); err != nil {
		t.Fatal(err)
	}
	if code, _ := a.get(t, path); code != 200 {
		t.Fatalf("writer replica: %d", code)
	}
	if took := b.waitFor(t, path, 200); took > 20*runtimePoll {
		t.Errorf("other replica took %s with a %s poll", took, runtimePoll)
	}
	got, err := b.srv.Admin().Get(ctx, "npm2")
	if err != nil || got.Version != 1 || got.CreatedBy != "alice" || got.Config.Upstream.URL != w.npm.URL {
		t.Fatalf("Get on the other replica = %+v, %v", got, err)
	}

	// Taken offline on one replica, the other stops asking the upstream too
	// (ADR 0076), and still serves what is cached.
	off := got.Config.Clone()
	off.Upstream.Offline = true
	if _, err := a.srv.Admin().Update(ctx, "carol", "npm2", 1, off); err != nil {
		t.Fatal(err)
	}
	// Another name each time: the 404 of one asked for before the switch
	// arrives is cached, and served offline while it is fresh.
	deadline, code := time.Now().Add(20*runtimePoll), 0
	for i := 0; code != 503 && time.Now().Before(deadline); i++ {
		code, _ = b.get(t, fmt.Sprintf("/repository/npm2/never-asked-for-%d", i))
		time.Sleep(runtimePoll / 10)
	}
	if code != 503 {
		t.Fatalf("other replica answers %d for what is not cached, want 503", code)
	}
	if code, _ := b.get(t, path); code != 200 {
		t.Errorf("offline, cached: %d", code)
	}
	if h, err := b.srv.Admin().History(ctx, "npm2", 0); err != nil || len(h) != 2 || h[0].Actor != "carol" || !h[0].Config.Upstream.Offline || h[1].Config.Upstream.Offline {
		t.Fatalf("history of the switch = %+v, %v", h, err)
	}

	if err := b.srv.Admin().Delete(ctx, "bob", "npm2", 2); err != nil {
		t.Fatal(err)
	}
	a.waitFor(t, path, 404)
	history, err := a.srv.Admin().History(ctx, "npm2", 0)
	if err == nil && len(history) == 3 {
		history = append(history[:1:1], history[2]) // the switch is checked above
	}
	if err != nil || len(history) != 2 || history[0].Action != meta.ChangeDelete || history[0].Actor != "bob" ||
		history[1].Action != meta.ChangeCreate || history[1].Config.Upstream.URL != w.npm.URL {
		t.Fatalf("history = %+v, %v", history, err)
	}
}
