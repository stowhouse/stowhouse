package meta

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// withApplicationName returns dsn with application_name set to name, so a
// test can find (and terminate) its own sessions without touching those of
// tests running in parallel on the same database.
func withApplicationName(tb testing.TB, dsn, name string) string {
	tb.Helper()
	if strings.Contains(dsn, "://") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "application_name=" + name
	}
	return dsn + " application_name=" + name
}

// terminateSessions ends every session named app, as a failover or a
// database restart does, and returns how many it ended.
func terminateSessions(tb testing.TB, dsn, app string) int {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		tb.Fatal(err)
	}
	defer conn.Close(ctx)
	var n int
	err = conn.QueryRow(ctx, `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
		WHERE application_name = $1 AND pid <> pg_backend_pid()`, app+sessionTag).Scan(&n)
	if err != nil {
		tb.Fatal(err)
	}
	return n
}

// TestPostgresSurvivesTerminatedSessions checks, on a real server, the two
// failover behaviours of ADR 0028: reads keep answering after every
// session of the pool is terminated, and a lock held through
// TryLockContext is reported lost.
func TestPostgresSurvivesTerminatedSessions(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	var b [6]byte
	_, _ = rand.Read(b[:])
	app := "stowhouse_ha_" + hex.EncodeToString(b[:])
	s := openTestPostgres(t, withApplicationName(t, dsn, app), newTestSchema(t, dsn))
	s.lockCheck = 50 * time.Millisecond

	if _, err := s.RuntimeGeneration(ctx); err != nil {
		t.Fatal(err)
	}
	lockCtx, unlock, ok, err := TryLockContext(ctx, s, LockOSVSync)
	if !ok || err != nil {
		t.Fatalf("TryLockContext = %v, %v", ok, err)
	}
	defer unlock()

	if n := terminateSessions(t, dsn, app); n == 0 {
		t.Fatal("no session terminated")
	}
	if _, err := s.RuntimeGeneration(ctx); err != nil {
		t.Fatalf("read after the sessions were terminated: %v", err)
	}
	if _, err := s.GetHostedDistTags(ctx, "npm", "pkg"); err != nil {
		t.Fatalf("list after the sessions were terminated: %v", err)
	}
	select {
	case <-lockCtx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("lock not reported lost after its session was terminated")
	}
	if !errors.Is(context.Cause(lockCtx), ErrLockLost) {
		t.Errorf("cause = %v", context.Cause(lockCtx))
	}
	// The lock is free again: the dead session released it.
	u, ok, err := s.TryLock(ctx, LockOSVSync)
	if !ok || err != nil {
		t.Fatalf("TryLock after the holder's session died = %v, %v", ok, err)
	}
	u()
}

func TestWithApplicationName(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://h/d":           "postgres://h/d?application_name=x",
		"postgres://h/d?sslmode=a": "postgres://h/d?sslmode=a&application_name=x",
		"host=h dbname=d":          "host=h dbname=d application_name=x",
	} {
		if got := withApplicationName(t, in, "x"); got != want {
			t.Errorf("withApplicationName(%q) = %q, want %q", in, got, want)
		}
	}
}
