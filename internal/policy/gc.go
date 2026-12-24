package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DefaultGCInterval is the time between decision-cache garbage collections
// when GCOptions.Interval is zero. Expired decisions are never returned, so
// collection only reclaims space and its timing is not critical.
const DefaultGCInterval = 15 * time.Minute

// GCStore is the part of the metadata store decision-cache garbage
// collection uses. meta.Store satisfies it.
type GCStore interface {
	meta.Decisions
	meta.Locker
}

// GCOptions configure a GC.
type GCOptions struct {
	// Store holds the decision cache and provides the lock. Required.
	Store GCStore
	// Interval is the time between collections, normally
	// config.Policy.GCInterval. Zero means DefaultGCInterval.
	Interval time.Duration
	// Now is the clock deciding what has expired. Nil means time.Now.
	Now func() time.Time
	// Logger receives one line per collection that removed something or
	// failed. Nil discards.
	Logger *slog.Logger
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// GC deletes expired policy decisions from the shared decision cache. Every
// replica runs one; each collection takes the cluster-wide
// meta.LockDecisionGC lock, and a replica that finds it held skips that
// tick.
type GC struct {
	store    GCStore
	interval time.Duration
	now      func() time.Time
	log      *slog.Logger
	jobs     *jobs.Recorder
}

// NewGC checks o and returns a GC.
func NewGC(o GCOptions) (*GC, error) {
	if o.Store == nil {
		return nil, errors.New("policy: GCOptions.Store is required")
	}
	g := &GC{store: o.Store, interval: o.Interval, now: o.Now, log: o.Logger, jobs: o.Jobs}
	if g.interval <= 0 {
		g.interval = DefaultGCInterval
	}
	if g.now == nil {
		g.now = time.Now
	}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	return g, nil
}

// CollectOnce deletes expired decisions if no other replica is doing so.
// ran reports whether this replica held the lock and collected.
func (g *GC) CollectOnce(ctx context.Context) (removed int64, ran bool, err error) {
	unlock, ok, err := g.store.TryLock(ctx, meta.LockDecisionGC)
	if err != nil {
		return 0, false, fmt.Errorf("policy: decision GC lock: %w", err)
	}
	if !ok {
		return 0, false, nil
	}
	defer unlock()
	start := time.Now()
	removed, err = g.store.DeleteExpiredDecisions(ctx, g.now())
	g.jobs.Done(ctx, jobs.DecisionGC, start, err)
	if err != nil {
		return 0, true, fmt.Errorf("policy: decision GC: %w", err)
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
			g.log.LogAttrs(ctx, slog.LevelWarn, "decision cache GC failed", slog.String("error", err.Error()))
		case removed > 0:
			g.log.LogAttrs(ctx, slog.LevelInfo, "decision cache GC", slog.Int64("removed", removed))
		}
	}
}
