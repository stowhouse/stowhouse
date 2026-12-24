package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DefaultNegativeGCInterval is the time between negative-cache collections
// when NegativeGCOptions.Interval is zero.
const DefaultNegativeGCInterval = 15 * time.Minute

// NegativeGCStore is the part of the metadata store negative-cache garbage
// collection uses. meta.Store satisfies it.
type NegativeGCStore interface {
	meta.Documents
	meta.Locker
}

// NegativeGCOptions configure a NegativeGC.
type NegativeGCOptions struct {
	// Store holds the document cache and provides the lock. Required.
	Store NegativeGCStore
	// Interval is the time between collections; server wiring passes
	// config policy.gc_interval, the one GC interval setting. Zero means
	// DefaultNegativeGCInterval.
	Interval time.Duration
	// MaxAge is how long a negative entry stays useful: the largest
	// upstream.negative_ttl of any repository. Entries fetched longer ago
	// than that are past every repository's TTL and are deleted. Must not
	// be negative.
	MaxAge time.Duration
	// CurrentMaxAge, when set, replaces MaxAge and is asked before every
	// collection, for a repository set that changes at runtime (ADR 0014):
	// a runtime repository with a longer negative_ttl must not have its
	// entries collected early. A negative result is treated as zero.
	CurrentMaxAge func() time.Duration
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives one line per collection that removed something or
	// failed. Nil discards.
	Logger *slog.Logger
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// NegativeGC deletes expired negative-cache entries (cached upstream 404s)
// from the shared document cache. An expired entry is never used (the next
// lookup asks upstream again), but without collection every name anyone
// ever asked for that does not exist would stay in the table for good.
// Every replica runs one; each collection takes the cluster-wide
// meta.LockDocumentGC lock, and a replica that finds it held skips that
// tick.
type NegativeGC struct {
	store    NegativeGCStore
	interval time.Duration
	maxAge   func() time.Duration
	now      func() time.Time
	log      *slog.Logger
	jobs     *jobs.Recorder
}

// NewNegativeGC checks o and returns a NegativeGC.
func NewNegativeGC(o NegativeGCOptions) (*NegativeGC, error) {
	if o.Store == nil {
		return nil, errors.New("upstream: NegativeGCOptions.Store is required")
	}
	if o.MaxAge < 0 {
		return nil, errors.New("upstream: NegativeGCOptions.MaxAge must not be negative")
	}
	maxAge := o.CurrentMaxAge
	if maxAge == nil {
		maxAge = func() time.Duration { return o.MaxAge }
	}
	g := &NegativeGC{store: o.Store, interval: o.Interval, maxAge: maxAge, now: o.Now, log: o.Logger, jobs: o.Jobs}
	if g.interval <= 0 {
		g.interval = DefaultNegativeGCInterval
	}
	if g.now == nil {
		g.now = time.Now
	}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	return g, nil
}

// CollectOnce deletes expired negative entries if no other replica is doing
// so. ran reports whether this replica held the lock and collected.
func (g *NegativeGC) CollectOnce(ctx context.Context) (removed int64, ran bool, err error) {
	unlock, ok, err := g.store.TryLock(ctx, meta.LockDocumentGC)
	if err != nil {
		return 0, false, fmt.Errorf("upstream: negative cache GC lock: %w", err)
	}
	if !ok {
		return 0, false, nil
	}
	defer unlock()
	start := time.Now()
	removed, err = g.store.DeleteExpiredNegatives(ctx, g.now().Add(-max(0, g.maxAge())))
	g.jobs.Done(ctx, jobs.NegativeGC, start, err)
	if err != nil {
		return 0, true, fmt.Errorf("upstream: negative cache GC: %w", err)
	}
	return removed, true, nil
}

// Run collects every Interval until ctx is done. Failures are logged and
// retried on the next tick.
func (g *NegativeGC) Run(ctx context.Context) {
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
			g.log.LogAttrs(ctx, slog.LevelWarn, "negative cache GC failed", slog.String("error", err.Error()))
		case removed > 0:
			g.log.LogAttrs(ctx, slog.LevelInfo, "negative cache GC", slog.Int64("removed", removed))
		}
	}
}
