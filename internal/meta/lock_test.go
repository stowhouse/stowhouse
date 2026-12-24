package meta

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// plainLocker is a Locker that is not a LockWatcher.
type plainLocker struct {
	ok       bool
	err      error
	released atomic.Int32
}

func (l *plainLocker) TryLock(context.Context, string) (func(), bool, error) {
	if !l.ok {
		return nil, false, l.err
	}
	return func() { l.released.Add(1) }, true, nil
}

// watchedLocker is a LockWatcher whose lock the test loses on cue.
type watchedLocker struct {
	plainLocker
	lost chan struct{}
}

func (l *watchedLocker) TryLockWatched(ctx context.Context, name string) (<-chan struct{}, func(), bool, error) {
	unlock, ok, err := l.TryLock(ctx, name)
	if !ok {
		return nil, nil, false, err
	}
	return l.lost, unlock, true, nil
}

func TestTryLockContextPlain(t *testing.T) {
	ctx := context.Background()
	l := &plainLocker{ok: true}
	lockCtx, unlock, ok, err := TryLockContext(ctx, l, "job")
	if !ok || err != nil {
		t.Fatalf("TryLockContext = %v, %v", ok, err)
	}
	if lockCtx.Err() != nil {
		t.Fatal("context ended while the lock is held")
	}
	unlock()
	unlock()
	if lockCtx.Err() == nil || l.released.Load() != 1 {
		t.Fatalf("after unlock: ctx err %v, released %d times", lockCtx.Err(), l.released.Load())
	}

	boom := errors.New("boom")
	for _, l := range []*plainLocker{{}, {err: boom}} {
		lockCtx, unlock, ok, err := TryLockContext(ctx, l, "job")
		if ok || lockCtx != nil || unlock != nil || !errors.Is(err, l.err) {
			t.Errorf("not granted: %v %v %v %v", lockCtx, unlock != nil, ok, err)
		}
	}
}

func TestTryLockContextWatched(t *testing.T) {
	ctx := context.Background()

	// Lost while held: the context ends with ErrLockLost.
	l := &watchedLocker{plainLocker: plainLocker{ok: true}, lost: make(chan struct{})}
	lockCtx, unlock, ok, err := TryLockContext(ctx, l, "job")
	if !ok || err != nil {
		t.Fatalf("TryLockContext = %v, %v", ok, err)
	}
	if lockCtx.Err() != nil {
		t.Fatal("context ended before the lock was lost")
	}
	close(l.lost)
	select {
	case <-lockCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("context not canceled after the lock was lost")
	}
	if !errors.Is(context.Cause(lockCtx), ErrLockLost) {
		t.Errorf("cause = %v, want ErrLockLost", context.Cause(lockCtx))
	}
	unlock()
	unlock()
	if l.released.Load() != 1 {
		t.Errorf("released %d times, want 1", l.released.Load())
	}

	// Already lost when taken: canceled before TryLockContext returns.
	lost := make(chan struct{})
	close(lost)
	l = &watchedLocker{plainLocker: plainLocker{ok: true}, lost: lost}
	lockCtx, unlock, _, _ = TryLockContext(ctx, l, "job")
	if !errors.Is(context.Cause(lockCtx), ErrLockLost) {
		t.Errorf("already lost: cause = %v", context.Cause(lockCtx))
	}
	unlock()

	// Released normally: canceled without ErrLockLost.
	l = &watchedLocker{plainLocker: plainLocker{ok: true}, lost: make(chan struct{})}
	lockCtx, unlock, _, _ = TryLockContext(ctx, l, "job")
	unlock()
	if lockCtx.Err() == nil || errors.Is(context.Cause(lockCtx), ErrLockLost) {
		t.Errorf("after unlock: err %v, cause %v", lockCtx.Err(), context.Cause(lockCtx))
	}

	// Not granted.
	boom := errors.New("boom")
	l = &watchedLocker{plainLocker: plainLocker{err: boom}}
	if lockCtx, unlock, ok, err := TryLockContext(ctx, l, "job"); ok || lockCtx != nil || unlock != nil || !errors.Is(err, boom) {
		t.Errorf("not granted: %v %v %v %v", lockCtx, unlock != nil, ok, err)
	}
}

// TestPostgresLockLostOnSessionDeath checks a lock taken with
// TryLockWatched is reported lost when its session dies, and only then.
func TestPostgresLockLostOnSessionDeath(t *testing.T) {
	f := newFakePG(t)
	s := f.store()
	ctx := context.Background()

	lockCtx, unlock, ok, err := TryLockContext(ctx, s, "job")
	if !ok || err != nil {
		t.Fatalf("TryLockContext = %v, %v", ok, err)
	}
	defer unlock()
	// Let the watch ping a few times while the session is healthy.
	deadline := time.Now().Add(5 * time.Second)
	for f.count("--") < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.count("--") < 3 {
		t.Fatal("the lock watch does not ping")
	}
	if lockCtx.Err() != nil {
		t.Fatalf("lock reported lost on a healthy session: %v", context.Cause(lockCtx))
	}

	f.cut()
	select {
	case <-lockCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("lock not reported lost after its session died")
	}
	if !errors.Is(context.Cause(lockCtx), ErrLockLost) {
		t.Errorf("cause = %v", context.Cause(lockCtx))
	}
}

// TestPostgresLockWatchedUnlock checks unlock stops the watch and
// releases the lock on its session, and a refused or failed lock returns
// nothing to release.
func TestPostgresLockWatchedUnlock(t *testing.T) {
	f := newFakePG(t)
	s := f.store()
	ctx := context.Background()

	lost, unlock, ok, err := s.TryLockWatched(ctx, "job")
	if !ok || err != nil {
		t.Fatalf("TryLockWatched = %v, %v", ok, err)
	}
	unlock()
	unlock()
	if got := f.count("SELECT pg_advisory_unlock("); got != 1 {
		t.Errorf("unlock sent %d times, want 1", got)
	}
	select {
	case <-lost:
		t.Error("lost closed by a normal unlock")
	default:
	}

	if _, _, _, err := s.TryLockWatched(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty name: %v", err)
	}

	f.answer = func(q string, _ int) (pgReply, bool) {
		if strings.HasPrefix(q, "SELECT pg_try_advisory_lock(") {
			return pgReply{cols: []string{"pg_try_advisory_lock"}, oids: []uint32{oidBool}, rows: [][]string{{"f"}}, tag: "SELECT 1"}, true
		}
		return pgReply{}, false
	}
	if lost, unlock, ok, err := s.TryLockWatched(ctx, "job"); ok || lost != nil || unlock != nil || err != nil {
		t.Errorf("held elsewhere: %v %v %v %v", lost, unlock != nil, ok, err)
	}
	if unlock, ok, err := s.TryLock(ctx, "job"); ok || unlock != nil || err != nil {
		t.Errorf("TryLock held elsewhere: %v %v %v", unlock != nil, ok, err)
	}

	f.answer = func(q string, _ int) (pgReply, bool) {
		if strings.HasPrefix(q, "SELECT pg_try_advisory_lock(") {
			return pgReply{drop: true}, true
		}
		return pgReply{}, false
	}
	if _, _, ok, err := s.TryLockWatched(ctx, "job"); ok || err == nil {
		t.Errorf("dropped connection: ok %v, err %v", ok, err)
	}
}
