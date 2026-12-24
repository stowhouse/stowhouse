package meta

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestFakeInTxRetry checks a writer's transaction that Postgres aborts as
// a deadlock victim or a serialization failure at commit (where the
// replication feed's deferred triggers run) is run again, at most
// txAttempts times, and that other errors are not retried.
func TestFakeInTxRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		code     string
		failures int
		runs     int
		ok       bool
	}{
		{"deadlock once", "40P01", 1, 2, true},
		{"serialization twice", "40001", 2, 3, true},
		{"deadlock always", "40P01", 99, txAttempts, false},
		{"other error", "23505", 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePG(t)
			f.answer = func(q string, n int) (pgReply, bool) {
				switch {
				case q == "SELECT 1":
					return int8Reply("1"), true
				case strings.EqualFold(q, "commit") && n <= tc.failures:
					return pgReply{code: tc.code}, true
				}
				return pgReply{}, false
			}
			s := f.store()
			runs := 0
			err := s.inTxRetry(context.Background(), "test", func(tx pgx.Tx) error {
				runs++
				_, err := tx.Exec(context.Background(), "SELECT 1")
				return err
			})
			if (err == nil) != tc.ok || runs != tc.runs {
				t.Fatalf("err %v after %d runs, want ok %t after %d", err, runs, tc.ok, tc.runs)
			}
		})
	}
}

// TestPostgresRepeatableReadWriterRecorded checks a REPEATABLE READ writer
// whose snapshot predates enabling, committing after the backfill, still
// records its change: it cannot see the flag, so it records regardless.
func TestPostgresRepeatableReadWriterRecorded(t *testing.T) {
	pg := newTestPostgres(t)
	ctx := context.Background()
	tx, err := pg.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT count(*) FROM replication_source`); err != nil {
		t.Fatal(err)
	}
	if ok, err := pg.EnableReplicationSource(ctx); err != nil || !ok {
		t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO hosted_names (repo, name, claimed_at, claimed_by) VALUES ('npm', 'late', now(), 'ci')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if p := readFeed(t, pg, "npm", 0, 10); !sameSet(p.keys(), []string{"hosted_name npm|late"}) {
		t.Fatalf("feed %q", p.keys())
	}
}

// TestPostgresTriggersForeignSearchPath checks the feed's triggers work
// for a session whose search_path does not name the store's schema (an
// admin's psql, a pooler): its schema-qualified writes succeed, before
// and after the installation is a source, and once it is, they are
// recorded.
func TestPostgresTriggersForeignSearchPath(t *testing.T) {
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	pg := openTestPostgres(t, dsn, schema)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `SET search_path = pg_catalog`); err != nil {
		t.Fatal(err)
	}
	table := pgx.Identifier{schema, "hosted_names"}.Sanitize()
	write := func(name string) {
		t.Helper()
		if _, err := conn.Exec(ctx, `INSERT INTO `+table+` (repo, name, claimed_at, claimed_by) VALUES ('npm', $1, now(), 'admin')`, name); err != nil {
			t.Fatalf("insert %s: %v", name, err)
		}
		if _, err := conn.Exec(ctx, `UPDATE `+table+` SET claimed_by = 'admin2' WHERE repo = 'npm' AND name = $1`, name); err != nil {
			t.Fatalf("update %s: %v", name, err)
		}
	}
	write("before")
	if ok, err := pg.EnableReplicationSource(ctx); err != nil || !ok {
		t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
	}
	head := readFeed(t, pg, "npm", 0, 10).head.Head
	write("after")
	if p := readFeed(t, pg, "npm", head, 10); !sameSet(p.keys(), []string{"hosted_name npm|after"}) {
		t.Fatalf("feed after %d: %q", head, p.keys())
	}
}

// TestPostgresFeedLock checks the feed's lock against real sessions: a
// reader that cannot take it within feedLockTimeout (a commit holds it
// shared) gives up with ErrFeedBusy and leaves its session clean; and an
// enable while another runs answers "not yet" without backfilling.
func TestPostgresFeedLock(t *testing.T) {
	pg := newTestPostgres(t)
	ctx := context.Background()
	if ok, err := pg.EnableReplicationSource(ctx); err != nil || !ok {
		t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
	}
	old := feedLockTimeout
	feedLockTimeout = 100 * time.Millisecond
	t.Cleanup(func() { feedLockTimeout = old })
	writer, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(ctx, `SELECT repository_changes_enabled()`); err != nil {
		t.Fatal(err)
	}
	err = pg.ReplicationFeed(ctx, "npm", 0, 10, func(FeedHead, []Change, FeedSnapshot) error { return nil })
	if !errors.Is(err, ErrFeedBusy) {
		t.Fatalf("feed while a commit holds the lock = %v", err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	readFeed(t, pg, "npm", 0, 10)

	fresh := newTestPostgres(t)
	replPublish(t, autoPin(fresh), "npm", "a", "1.0.0", nil)
	conn, err := fresh.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(`+enableLock+`)`); err != nil {
		t.Fatal(err)
	}
	if ok, err := fresh.EnableReplicationSource(ctx); ok || err != nil {
		t.Fatalf("enable while another runs = %t, %v", ok, err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock(`+enableLock+`)`); err != nil {
		t.Fatal(err)
	}
	conn.Release()
	if ok, err := fresh.EnableReplicationSource(ctx); !ok || err != nil {
		t.Fatalf("enable = %t, %v", ok, err)
	}
	if p := readFeed(t, fresh, "npm", 0, 10); len(p.changes) != 2 {
		t.Fatalf("backfill %q", p.keys())
	}
}

// TestFakeFeedBusy checks that a feed read or an enable that cannot take
// the feed's lock within its lock_timeout gives up with ErrFeedBusy, and
// that an export waits its turn instead.
func TestFakeFeedBusy(t *testing.T) {
	f := newFakePG(t)
	busy := true
	f.answer = func(q string, _ int) (pgReply, bool) {
		switch {
		case strings.HasPrefix(q, "SELECT pg_advisory_lock(") && busy:
			return pgReply{code: "55P03"}, true
		case strings.HasPrefix(q, "SELECT enabled, backfilled FROM replication_source"):
			return pgReply{cols: []string{"enabled", "backfilled"}, oids: []uint32{oidBool, oidBool}, rows: [][]string{{"f", "f"}}, tag: "SELECT 1"}, true
		}
		return pgReply{}, false
	}
	s := f.store()
	ctx := context.Background()
	err := s.ReplicationFeed(ctx, "npm", 0, 10, func(FeedHead, []Change, FeedSnapshot) error { return nil })
	if !errors.Is(err, ErrFeedBusy) {
		t.Fatalf("feed = %v", err)
	}
	if ok, err := s.EnableReplicationSource(ctx); ok || !errors.Is(err, ErrFeedBusy) {
		t.Fatalf("enable = %t, %v", ok, err)
	}
	old := feedLockTimeout
	feedLockTimeout = 20 * time.Millisecond
	t.Cleanup(func() { feedLockTimeout = old })
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	err = s.ExportSnapshot(ctx, func(ExportSnapshot) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) || f.count("SELECT pg_advisory_lock(") < 4 {
		t.Fatalf("export = %v after %d attempts", err, f.count("SELECT pg_advisory_lock("))
	}
}

// TestPostgresPruneKeepsNewerChange checks the pruner removes only the
// change it chose: a key whose change is recorded again (a republish
// committing) between the pruner's snapshot and its delete keeps its new
// row, even when the new change is still older than the cutoff (a cutoff
// in the future, or a clock ahead of the database's), and the horizon
// does not move past it.
func TestPostgresPruneKeepsNewerChange(t *testing.T) {
	pg := newTestPostgres(t)
	s := autoPin(pg)
	ctx := context.Background()
	if ok, err := s.EnableReplicationSource(ctx); err != nil || !ok {
		t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
	}
	replPublish(t, s, "npm", "gone", "1.0.0", nil)
	if _, err := s.DeleteHostedVersion(ctx, "npm", "gone", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	key := []string{"npm", "gone", "1.0.0"}
	// The republish's commit, as its trigger records it, held open.
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var newSeq int64
	if err := tx.QueryRow(ctx, `UPDATE repository_changes SET seq = nextval('repository_changes_seq'), changed_at = clock_timestamp()
		WHERE repo = 'npm' AND kind = 'hosted_version' AND key = $1 RETURNING seq`, key).Scan(&newSeq); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := pg.PruneTombstones(ctx, time.Now().Add(time.Hour), 100)
		done <- result{n, err}
	}()
	// The pruner has chosen its rows once its delete waits for ours.
	deadline := time.Now().Add(10 * time.Second)
	for waiting := 0; waiting == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the pruner never waited for the row")
		}
		time.Sleep(10 * time.Millisecond)
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE 'WITH scan%' AND datname = current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil {
		t.Fatalf("PruneTombstones = %d, %v", r.n, r.err)
	}
	var seq, horizon int64
	if err := pg.pool.QueryRow(ctx, `SELECT coalesce((SELECT seq FROM repository_changes WHERE repo = 'npm' AND kind = 'hosted_version' AND key = $1), 0),
		coalesce((SELECT horizon FROM repository_change_horizons WHERE repo = 'npm'), 0)`, key).Scan(&seq, &horizon); err != nil {
		t.Fatal(err)
	}
	if seq != newSeq || horizon >= newSeq {
		t.Fatalf("the newer change: seq %d (want %d), horizon %d", seq, newSeq, horizon)
	}
}

// TestPostgresRefusalsLeftWhenUnchanged checks a puller's progress write
// with the refusals it already stored moves the cursor and rewrites no
// refusal row (issue 146): the rows keep their versions (xmin), and a
// changed list replaces them.
func TestPostgresRefusalsLeftWhenUnchanged(t *testing.T) {
	testDSN(t)
	pg := newTestPostgres(t)
	ctx := context.Background()
	st := ReplicationState{Repo: "mirror", SourceURL: "https://src.example", SourceRepo: "npm", SourceInstallID: "inst",
		Cursor: 1, UpdatedAt: t0}
	refusal := func(name, reason string) ReplicationRefusal {
		return ReplicationRefusal{Kind: "hosted_version", Key: []string{"mirror", name, "1.0.0"}, Seq: 1,
			Line: []byte(`{"kind":"hosted_version"}`), Reason: reason, FirstRefusedAt: t0.Add(123 * time.Nanosecond),
			ParkedAt: t0, ParkedUntil: t0.Add(time.Minute)}
	}
	list := []ReplicationRefusal{refusal("a", "min-age"), refusal("b", "min-age")}
	versions := func() string {
		t.Helper()
		var v string
		if err := pg.pool.QueryRow(ctx, `SELECT string_agg(xmin::text || '/' || ctid::text, ',' ORDER BY ord)
			FROM replication_refusals WHERE repo = 'mirror'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := pg.PutReplicationProgress(ctx, st, list); err != nil {
		t.Fatal(err)
	}
	first := versions()
	st.Cursor = 2
	if err := pg.PutReplicationProgress(ctx, st, list); err != nil {
		t.Fatal(err)
	}
	if got, err := pg.GetReplicationState(ctx, "mirror"); err != nil || got.Cursor != 2 {
		t.Fatalf("state = %+v, %v", got, err)
	}
	if got := versions(); got != first {
		t.Errorf("an unchanged list was rewritten: rows %s, then %s", first, got)
	}
	list[1].Reason = "quota"
	if err := pg.PutReplicationProgress(ctx, st, list); err != nil {
		t.Fatal(err)
	}
	if got := versions(); got == first {
		t.Error("a changed list was not written")
	}
	if got, err := pg.GetReplicationRefusals(ctx, "mirror"); err != nil || len(got) != 2 || got[1].Reason != "quota" {
		t.Errorf("refusals = %+v, %v", got, err)
	}
}
