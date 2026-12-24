package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// GCStore is the part of the metadata store session garbage collection
// uses. meta.Store satisfies it.
type GCStore interface {
	meta.Sessions
	meta.Locker
}

// GCOptions configure a GC.
type GCOptions struct {
	// Store holds the sessions and provides the lock. Required.
	Store GCStore
	// Interval is the time between collections, normally
	// policy.gc_interval like the other collectors. Required, positive.
	Interval time.Duration
	// IdleTimeout is ui.session_idle_timeout: a session last seen longer
	// ago is collected. Required, positive.
	IdleTimeout time.Duration
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives one line per collection that removed something or
	// failed. Nil discards.
	Logger *slog.Logger
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// GC deletes expired and idle sessions and expired sign-ins in progress.
// Expired rows are never honoured (the Manager checks expiry on every
// read), so collection only reclaims space and removes stored CSRF tokens
// and PKCE verifiers that are no longer needed. Every replica runs one; each
// collection takes the cluster-wide meta.LockSessionGC lock, and a replica
// that finds it held skips that tick.
type GC struct {
	store          GCStore
	interval, idle time.Duration
	now            func() time.Time
	log            *slog.Logger
	jobs           *jobs.Recorder
}

// NewGC checks o and returns a GC.
func NewGC(o GCOptions) (*GC, error) {
	switch {
	case o.Store == nil:
		return nil, errors.New("session: GCOptions.Store is required")
	case o.Interval <= 0 || o.IdleTimeout <= 0:
		return nil, errors.New("session: GCOptions.Interval and IdleTimeout must be positive")
	}
	g := &GC{store: o.Store, interval: o.Interval, idle: o.IdleTimeout, now: o.Now, log: o.Logger, jobs: o.Jobs}
	if g.now == nil {
		g.now = time.Now
	}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	return g, nil
}

// CollectOnce deletes what has expired if no other replica is doing so.
// ran reports whether this replica held the lock and collected.
func (g *GC) CollectOnce(ctx context.Context) (removed int64, ran bool, err error) {
	unlock, ok, err := g.store.TryLock(ctx, meta.LockSessionGC)
	if err != nil {
		return 0, false, fmt.Errorf("session: GC lock: %w", err)
	}
	if !ok {
		return 0, false, nil
	}
	defer unlock()
	now := g.now()
	start := time.Now()
	removed, err = g.store.DeleteExpiredSessions(ctx, now, now.Add(-g.idle))
	g.jobs.Done(ctx, jobs.SessionGC, start, err)
	if err != nil {
		return 0, true, fmt.Errorf("session: GC: %w", err)
	}
	return removed, true, nil
}

// Run collects every Interval until ctx is done. Failures are logged and
// retried on the next tick.
func (g *GC) Run(ctx context.Context) {
	t := time.NewTicker(g.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		removed, _, err := g.CollectOnce(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			g.log.LogAttrs(ctx, slog.LevelWarn, "session GC failed", slog.String("error", err.Error()))
		case removed > 0:
			g.log.LogAttrs(ctx, slog.LevelInfo, "session GC", slog.Int64("removed", removed))
		}
	}
}
