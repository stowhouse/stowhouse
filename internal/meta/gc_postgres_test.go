package meta

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// The Postgres-only GC tests: the suite on a real database, the
// enforcement trigger, the schema's indexes, and interleavings with real
// concurrent transactions. They skip unless STOWHOUSE_TEST_POSTGRES_DSN is
// set (CI sets it).

// TestPostgresGC runs the GC conformance suite on Postgres.
func TestPostgresGC(t *testing.T) {
	testDSN(t)
	for name, fn := range GCConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func wantSG001(t *testing.T, what string, err error) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "SG001" {
		t.Errorf("%s: err = %v, want SQLSTATE SG001", what, err)
	}
}

// TestGuardTriggerRejectsUnguardedWrite checks E-1: with enforce on, a
// write of a registered column that skips the guard fails with SG001;
// the guarded write path still works, and a write leaving the digest
// unchanged needs no guard.
func TestGuardTriggerRejectsUnguardedWrite(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	d := gcDigest(t, "d")
	p, _ := gcPin(t, s, d, time.Hour)
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGCEnforce(ctx, true); err != nil {
		t.Fatal(err)
	}
	e := gcDigest(t, "e")
	_, err := s.pool.Exec(ctx, `INSERT INTO artifacts (repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at)
		VALUES ('pypi', 'pypi', 'raw', '1', 'raw.whl', $1, 1, 'https://example.org/raw.whl', now())`, e[:])
	wantSG001(t, "unguarded insert", err)
	_, err = s.pool.Exec(ctx, `UPDATE artifacts SET digest = $1 WHERE filename = 'a.whl'`, e[:])
	wantSG001(t, "unguarded update", err)
	_, err = s.pool.Exec(ctx, `INSERT INTO oci_uploads (id, repo, name, size, chunks, created_by, created_at, expires_at)
		VALUES ('raw', 'oci', 'app', 0, ARRAY[$1::bytea], 'ci', now(), now() + interval '1 hour')`, e[:])
	wantSG001(t, "unguarded array insert", err)
	// The setting is per digest: guarding d does not cover e.
	_, err = s.pool.Exec(ctx, `BEGIN; SELECT set_config('stowhouse.gc_guard', '`+d.Hex()+`', true);
		UPDATE artifacts SET digest = '\x`+e.Hex()+`' WHERE filename = 'a.whl'; COMMIT`)
	wantSG001(t, "update to an unguarded digest", err)
	// Unchanged digests pass.
	if _, err := s.pool.Exec(ctx, `UPDATE artifacts SET size = 4 WHERE filename = 'a.whl'`); err != nil {
		t.Errorf("an update not touching the digest: %v", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE artifacts SET digest = digest WHERE filename = 'a.whl'`); err != nil {
		t.Errorf("an update keeping the digest: %v", err)
	}
	// Guarded writes still work, for every registered column.
	for col, write := range blobRefWriters(t) {
		x := gcDigest(t, "guarded "+col)
		px, _ := gcPin(t, s, x, time.Hour)
		if err := write(s, x, px); err != nil {
			t.Errorf("guarded write of %s with enforce on: %v", col, err)
		}
	}
}

// TestGuardTriggerOffUntilEnforced checks E-1's switch: until enforce is
// set, the trigger lets a write without the guard through (a replica of
// the previous release), and after reset-enforce again.
func TestGuardTriggerOffUntilEnforced(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	insert := func(file string) error {
		d := gcDigest(t, file)
		_, err := s.pool.Exec(ctx, `INSERT INTO artifacts (repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at)
			VALUES ('pypi', 'pypi', 'raw', '1', $2, $1, 1, 'https://example.org/raw.whl', now())`, d[:], file)
		return err
	}
	if err := insert("before.whl"); err != nil {
		t.Fatalf("unguarded insert before enforce: %v", err)
	}
	if err := s.SetGCEnforce(ctx, true); err != nil {
		t.Fatal(err)
	}
	wantSG001(t, "unguarded insert with enforce", insert("during.whl"))
	if err := s.SetGCEnforce(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := insert("after.whl"); err != nil {
		t.Fatalf("unguarded insert after reset: %v", err)
	}
}

// TestBlobRefColumnsHaveGuardTrigger checks E-1's coverage in the live
// schema: each registered column, and nothing else, has a gc_guard_check
// trigger firing on insert and on update of that column.
func TestBlobRefColumnsHaveGuardTrigger(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	rows, err := s.pool.Query(ctx, `SELECT c.relname, a.attname, tg.tgnargs, encode(tg.tgargs, 'escape')
		FROM pg_trigger tg
		JOIN pg_class c ON c.oid = tg.tgrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
		JOIN pg_proc p ON p.oid = tg.tgfoid AND p.proname = 'gc_guard_check'
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY (tg.tgattr::int2[])
		WHERE NOT tg.tgisinternal AND (tg.tgtype & 4) <> 0 AND (tg.tgtype & 16) <> 0 AND (tg.tgtype & 2) <> 0
		ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	// args are the trigger's TG_ARGV: the column, and its kind, which
	// decides whether gc_guard_check reads it as one digest or an array.
	type tc struct{ table, column, args string }
	got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (tc, error) {
		var x tc
		var n int16
		var raw string
		if err := r.Scan(&x.table, &x.column, &n, &raw); err != nil {
			return x, err
		}
		// tgargs is each argument followed by a NUL, which escape
		// encoding shows as \000.
		parts := strings.Split(strings.TrimSuffix(raw, `\000`), `\000`)
		if len(parts) != int(n) {
			return x, fmt.Errorf("%s.%s: %d arguments in %q", x.table, x.column, n, raw)
		}
		x.args = strings.Join(parts, ",")
		return x, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var want []tc
	for _, c := range BlobRefColumns {
		kind := "scalar"
		if c.Array {
			kind = "array"
		}
		want = append(want, tc{c.Table, c.Column, c.Column + "," + kind})
	}
	slices.SortFunc(want, func(a, b tc) int {
		if a.table != b.table {
			return compareStrings(a.table, b.table)
		}
		return compareStrings(a.column, b.column)
	})
	if !slices.Equal(got, want) {
		t.Errorf("guard triggers on %v, want %v", got, want)
	}
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// TestBlobRefColumnsIndexed checks REG-2 in the live schema: an index
// leads with each registered column, so the reference checks of M, A and
// the guard are index lookups.
func TestBlobRefColumnsIndexed(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	for _, c := range BlobRefColumns {
		var ok bool
		err := s.pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_index i
			JOIN pg_class t ON t.oid = i.indrelid AND t.relname = $1
			JOIN pg_namespace n ON n.oid = t.relnamespace AND n.nspname = current_schema()
			JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = i.indkey[0] AND a.attname = $2)`,
			c.Table, c.Column).Scan(&ok)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("no index leads with %s.%s", c.Table, c.Column)
		}
	}
}

// TestDeleteRefusedWithUntaggedSession checks P-9's store half: a session
// of a stowhouse binary without the guard tag is reported, a tagged one
// and the store's own are not.
func TestDeleteRefusedWithUntaggedSession(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := openTestPostgres(t, dsn, newTestSchema(t, dsn))
	var b [4]byte
	_, _ = rand.Read(b[:])
	old := "stowhouse/old-" + hex.EncodeToString(b[:])
	tagged := "stowhouse/new-" + hex.EncodeToString(b[:]) + gcGuardTag
	for _, app := range []string{old, tagged} {
		conn, err := pgx.Connect(ctx, withApplicationName(t, dsn, app))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
	}
	names, err := s.UntaggedSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, old) {
		t.Errorf("untagged sessions %q lack %q", names, old)
	}
	if slices.Contains(names, tagged) {
		t.Errorf("a tagged session is reported: %q", names)
	}
	for _, n := range names {
		if len(n) >= len(gcGuardTag) && n[len(n)-len(gcGuardTag):] == gcGuardTag {
			t.Errorf("a tagged session is reported: %q", n)
		}
	}
}

// TestDeleteRefusedOnSchemaMismatch checks E-2's store half: the schema
// version GC compares is the database's, against this binary's latest.
func TestDeleteRefusedOnSchemaMismatch(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	cur, latest, err := s.GCSchemaVersion(ctx)
	if err != nil || cur != latest {
		t.Fatalf("fresh schema = %d, %d, %v", cur, latest, err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES (1000, 'future.sql')`); err != nil {
		t.Fatal(err)
	}
	if cur, latest, err := s.GCSchemaVersion(ctx); err != nil || cur != 1000 || latest == 1000 {
		t.Errorf("after a newer migration = %d, %d, %v", cur, latest, err)
	}
}

// TestPGInterleave runs interleavings with real concurrent transactions:
// a transaction holding a digest's lock across the other side's whole
// transaction, which the conformance suite (one call per transaction)
// cannot.
func TestPGInterleave(t *testing.T) {
	testDSN(t)
	ctx := context.Background()

	// A guard's shared lock, held to its commit, makes A skip the digest
	// as busy without touching it; after the writer is gone, A proceeds.
	t.Run("GuardVsDecide", func(t *testing.T) {
		s := newTestPostgres(t)
		d := gcDigest(t, "d")
		c := gcMark(t, s, d, 1)
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, s.gcDigestKey(d)); err != nil {
			t.Fatal(err)
		}
		run := gcRun(t, s)
		if dec := gcDecide(t, s, *c, run, time.Hour); dec.Proceed || dec.Reason != GCSkipBusy {
			t.Errorf("A during a guard = %+v", dec)
		}
		if got := gcCandidate(t, s, d); got == nil || got.State != GCMarked {
			t.Errorf("a busy A touched the candidate: %+v", got)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if dec := gcDecide(t, s, *c, run, time.Hour); !dec.Proceed {
			t.Errorf("A after the writer = %+v", dec)
		}
	})

	// M skips a digest whose lock a writer holds, and marks it once the
	// writer is gone.
	t.Run("GuardVsMark", func(t *testing.T) {
		s := newTestPostgres(t)
		d := gcDigest(t, "d")
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, s.gcDigestKey(d)); err != nil {
			t.Fatal(err)
		}
		gcMark(t, s, d, 0)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		gcMark(t, s, d, 1)
	})

	// TP waits while a sweeper holds the digest's lock exclusively (A in
	// progress), and proceeds when it commits.
	t.Run("DecideVsPin", func(t *testing.T) {
		s := newTestPostgres(t)
		d := gcDigest(t, "d")
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, s.gcDigestKey(d)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := s.PinBlob(ctx, d, time.Hour)
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("TP did not wait for the lock: %v", err)
		case <-time.After(150 * time.Millisecond):
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	// TP and the guard read a digest's state only once they have its lock:
	// one that waited out A sees the deletion A committed, although its
	// statements were all sent before it.
	t.Run("ReadAfterLock", func(t *testing.T) {
		s := newTestPostgres(t)
		// holding takes d's lock as A does, starts fn, which must wait for
		// it, and commits with a row that says d is being deleted.
		holding := func(d blob.Digest, deadline time.Duration, fn func()) {
			t.Helper()
			tx, err := s.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, s.gcDigestKey(d)); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); fn() }()
			for waiting := false; !waiting; {
				if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
					AND (classid::bigint << 32) | objid::bigint = $1)`, s.gcDigestKey(d)).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				select {
				case <-done:
					t.Fatal("it did not wait for the lock")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO gc_candidates (digest, size, mtime, marked_at, state, run_id, deadline)
				VALUES ($1, 1, now(), now(), 'deleting', $2, clock_timestamp() + $3 * interval '1 microsecond')`,
				d[:], gcRun(t, s), deadline.Microseconds()); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			<-done
		}

		d := gcDigest(t, "guarded")
		p, _ := gcPin(t, s, d, time.Hour)
		holding(d, time.Hour, func() {
			if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); !errors.Is(err, ErrBlobUnpinned) || !strings.Contains(err.Error(), "being deleted") {
				t.Errorf("a write that waited out A = %v", err)
			}
		})
		if _, err := s.GetArtifact(ctx, gcArtifact(t, d, "a.whl", p).ArtifactKey); !errors.Is(err, ErrNotFound) {
			t.Errorf("the refused write = %v", err)
		}

		d, other := gcDigest(t, "pinned"), gcDigest(t, "other")
		gcMark(t, s, other, 1)
		holding(d, -time.Hour, func() {
			pins, force, err := s.PinBlobs(ctx, []blob.Digest{d, other}, time.Hour)
			if err != nil || len(pins) != 2 || pins[0] == pins[1] || !slices.Equal(force, []bool{true, false}) {
				t.Errorf("a pin that waited out A = %v, %v, %v", pins, force, err)
			}
		})
		if c := gcCandidate(t, s, other); c != nil {
			t.Errorf("the pinned digest is still marked: %+v", c)
		}
		if ex, err := s.ExplainBlob(ctx, d); err != nil || ex.Takeovers != 1 || ex.LivePins != 1 || ex.Candidate != nil {
			t.Errorf("after the takeover: %+v, %v", ex, err)
		}
	})

	// A token's transaction: the guard's setting is transaction-local, so
	// the trigger refuses the same write in the next transaction.
	t.Run("SettingIsTransactionLocal", func(t *testing.T) {
		s := newTestPostgres(t)
		if err := s.SetGCEnforce(ctx, true); err != nil {
			t.Fatal(err)
		}
		d := gcDigest(t, "d")
		p, _ := gcPin(t, s, d, time.Hour)
		raw, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx := blobguard.Track(raw)
		tok, err := s.guard(ctx, tx, BlobRef{Digest: d, Pin: p})
		if err != nil {
			t.Fatal(err)
		}
		if err := upsertArtifact(ctx, tx, tok, gcArtifact(t, d, "a.whl", p)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := tok.Check(tx, d); !errors.Is(err, blobguard.ErrToken) {
			t.Errorf("token after commit: %v", err)
		}
		e := gcDigest(t, "e")
		_, err = s.pool.Exec(ctx, `UPDATE artifacts SET digest = $1 WHERE filename = 'a.whl'`, e[:])
		wantSG001(t, "write in a later transaction", err)
	})

	// Pins and marks racing: once every pin committed, no candidate is
	// left (each pin drops a mark made before it; marks after it see it).
	t.Run("PinVsMarkConcurrent", func(t *testing.T) {
		s := newTestPostgres(t)
		var ds []blob.Digest
		for i := range 8 {
			ds = append(ds, gcDigest(t, string(rune('a'+i))))
		}
		var wg sync.WaitGroup
		for _, d := range ds {
			wg.Go(func() {
				if _, _, err := s.PinBlob(ctx, d, time.Hour); err != nil {
					t.Error(err)
				}
			})
			wg.Go(func() {
				if _, err := s.MarkBlobs(ctx, []GCMark{{Digest: d, Size: 1, MTime: t0}}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		for _, d := range ds {
			if c := gcCandidate(t, s, d); c != nil {
				t.Errorf("P-5: %s is marked though pinned: %+v", d, c)
			}
		}
	})
}
