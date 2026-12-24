package meta

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stowhouse/stowhouse/internal/config"
)

// openTwoConnPostgres opens a store whose pool is the smallest allowed, in
// schema; MaxConns 2 is what a distinct lock per job exhausts when locks
// take their connections from the query pool.
func openTwoConnPostgres(tb testing.TB, dsn, schema string) *Postgres {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: schema, MaxConns: 2})
	if err != nil {
		tb.Fatalf("OpenPostgres: %v", err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	return s
}

// TestPostgresLocksKeepQueryCapacity runs blob GC's and the pin purge's
// store calls, and a foreground read, at max_conns=2. The jobs meet at a
// barrier once both hold their lock, the interleaving in which each lock
// pinned one of the two pool connections and every query waited for a
// connection that was never returned. Every call must finish well inside
// the deadline.
func TestPostgresLocksKeepQueryCapacity(t *testing.T) {
	dsn := testDSN(t)
	s := openTwoConnPostgres(t, dsn, newTestSchema(t, dsn))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var locked sync.WaitGroup
	locked.Add(2)
	both := make(chan struct{})
	go func() { locked.Wait(); close(both) }()
	errs := make(chan error, 2)
	job := func(name string, work func(context.Context) error) {
		lockCtx, unlock, ok, err := TryLockContext(ctx, s, name)
		locked.Done()
		if err != nil || !ok {
			errs <- errors.New(name + ": not locked")
			return
		}
		defer unlock()
		<-both
		errs <- work(lockCtx)
	}
	go job(LockBlobGC, func(ctx context.Context) error {
		_, err := s.StartGCRun(ctx, GCRun{Mode: GCModeDryRun, Trigger: "test", Principal: "t"})
		return err
	})
	go job(LockBlobPinGC, func(ctx context.Context) error {
		if _, err := s.PurgeExpiredPins(ctx); err != nil {
			return err
		}
		_, err := s.LivePinCount(ctx)
		return err
	})
	<-both
	if _, err := s.GetDocument(ctx, "npm", "/absent"); !errors.Is(err, ErrNotFound) {
		t.Errorf("foreground read with both locks held = %v, want ErrNotFound", err)
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("job: %v", err)
		}
	}
}

// TestPostgresLockReleasedOnCancel checks that a canceled context never
// leaves a lock held: not when it ends taking the lock, and not when it
// interrupts the work done under one. Another store on the same schema
// takes each lock afterwards, so the release is the database's, and no
// connection stays out of either pool.
func TestPostgresLockReleasedOnCancel(t *testing.T) {
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	s := openTwoConnPostgres(t, dsn, schema)
	other := openTwoConnPostgres(t, dsn, schema)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, ok, err := TryLockContext(canceled, s, LockBlobGC); ok || err == nil {
		t.Fatalf("TryLockContext with a canceled context = %v, %v; want an error", ok, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lockCtx, unlock, ok, err := TryLockContext(ctx, s, LockBlobGC)
	if !ok || err != nil {
		t.Fatalf("TryLockContext = %v, %v", ok, err)
	}
	if _, held, _ := other.TryLock(t.Context(), LockBlobGC); held {
		t.Fatal("the lock is not exclusive")
	}
	work := make(chan error, 1)
	go func() {
		_, err := s.pool.Exec(lockCtx, `SELECT pg_sleep(60)`)
		work <- err
	}()
	cancel()
	select {
	case err := <-work:
		if err == nil {
			t.Fatal("the canceled query finished")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the canceled query kept running")
	}
	unlock()

	u, ok, err := other.TryLock(t.Context(), LockBlobGC)
	if !ok || err != nil {
		t.Fatalf("TryLock after cancel and unlock = %v, %v", ok, err)
	}
	u()
	// A canceled query closes its connection, and the pool gives a closed
	// connection up in a goroutine of its own (pgxpool's Release hands it to
	// puddle's Destroy), still counting it as out until that has run. So the
	// count is given time to reach zero.
	for name, p := range map[string]*pgxpool.Pool{"query": s.pool.Pool, "lock": s.locks} {
		deadline := time.Now().Add(10 * time.Second)
		for p.Stat().AcquiredConns() != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if n := p.Stat().AcquiredConns(); n != 0 {
			t.Errorf("%s pool still has %d connections out 10s after unlock", name, n)
		}
	}
}
