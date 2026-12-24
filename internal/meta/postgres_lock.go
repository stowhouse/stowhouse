package meta

import (
	"context"
	"sync"
	"time"
)

const (
	// lockCheckInterval is how often a lock taken with TryLockWatched
	// pings its session. A lost lock is reported within about this long
	// plus lockCheckTimeout.
	lockCheckInterval = 5 * time.Second
	// lockCheckTimeout bounds one ping: a session that cannot answer
	// within it is treated as gone.
	lockCheckTimeout = 5 * time.Second
)

var _ LockWatcher = (*Postgres)(nil)

// TryLockWatched implements LockWatcher. It takes the lock as TryLock does
// and then pings the connection holding it every s.lockCheck. A session
// advisory lock is held exactly as long as its session, so a failed ping
// means the lock may already be another replica's: lost is closed and
// the watch stops. unlock stops the watch before releasing the lock (or
// closing a connection that failed), so the watch and the release never
// share the connection.
func (s *Postgres) TryLockWatched(ctx context.Context, name string) (lost <-chan struct{}, unlock func(), ok bool, err error) {
	conn, key, ok, err := s.tryLock(ctx, name)
	if !ok {
		return nil, nil, false, err
	}
	lostc := make(chan struct{})
	stop := make(chan struct{})
	done := make(chan struct{})
	interval := s.lockCheck
	if interval <= 0 {
		interval = lockCheckInterval
	}
	go func() { //nolint:gosec // The watch outlives ctx, which bounds only taking the lock.
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			pctx, cancel := context.WithTimeout(context.Background(), lockCheckTimeout)
			err := conn.Ping(pctx)
			cancel()
			if err != nil {
				close(lostc)
				return
			}
		}
	}()
	var once sync.Once
	return lostc, func() {
		once.Do(func() {
			close(stop)
			<-done
			releaseSessionLock(conn, key)
		})
	}, true, nil
}
