package meta

import (
	"context"
	"errors"
	"sync"
)

// ErrLockLost is the cause of the context TryLockContext returns when the
// lock's database session died while the work was running: another
// replica may already hold the lock and be doing the same work.
var ErrLockLost = errors.New("meta: lock lost: its database session ended")

// LockWatcher is implemented by a Locker whose locks can be lost while
// held, as Postgres's are when the session holding one ends (a failover,
// a restart, a dropped connection). Use it through TryLockContext.
type LockWatcher interface {
	// TryLockWatched is TryLock, plus a channel that is closed if the lock
	// is lost before unlock is called. When ok is false, lost and unlock
	// are nil.
	TryLockWatched(ctx context.Context, name string) (lost <-chan struct{}, unlock func(), ok bool, err error)
}

// TryLockContext takes the named lock from l like Locker.TryLock and, when
// ok is true, returns a context for the work done under it: derived from
// ctx and canceled, with cause ErrLockLost, as soon as l reports the lock
// lost (only a LockWatcher can). Work that stops when that context ends
// stops soon after another replica may have taken over, rather than
// running to the end in parallel with it (ADR 0028). unlock releases the
// lock and cancels the context; it is safe to call more than once.
//
// When ok is false, lockCtx and unlock are nil.
func TryLockContext(ctx context.Context, l Locker, name string) (lockCtx context.Context, unlock func(), ok bool, err error) {
	w, watched := l.(LockWatcher)
	if !watched {
		release, ok, err := l.TryLock(ctx, name)
		if !ok {
			return nil, nil, false, err
		}
		lockCtx, cancel := context.WithCancel(ctx)
		var once sync.Once
		return lockCtx, func() { once.Do(func() { cancel(); release() }) }, true, nil
	}
	lost, release, ok, err := w.TryLockWatched(ctx, name)
	if !ok {
		return nil, nil, false, err
	}
	lockCtx, cancel := context.WithCancelCause(ctx)
	select {
	case <-lost:
		// Already lost: cancel before the work starts, not some time
		// after.
		cancel(ErrLockLost)
	default:
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-lost:
			cancel(ErrLockLost)
		case <-stop:
		}
	}()
	var once sync.Once
	return lockCtx, func() {
		once.Do(func() {
			close(stop)
			<-done
			cancel(nil)
			release()
		})
	}, true, nil
}
