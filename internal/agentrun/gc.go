package agentrun

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// KeepEnded is how long a run stays listed after its expiry. The audit events
// keep its labels as long as they are kept themselves.
const KeepEnded = 30 * 24 * time.Hour

// GCStore is the part of the metadata store GC uses.
type GCStore interface {
	meta.AgentRuns
	meta.Locker
}

// GCOptions configure a GC.
type GCOptions struct {
	Store GCStore
	// Interval is the time between collections, policy.gc_interval.
	Interval time.Duration
	Now      func() time.Time
	Logger   *slog.Logger
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// GC deletes the runs that expired KeepEnded ago. No token depends on it: an
// expired one is refused whether or not its row is there. Every replica runs
// one, and each collection takes the cluster-wide meta.LockAgentRunGC.
type GC struct{ o GCOptions }

// NewGC checks o and returns a GC.
func NewGC(o GCOptions) (*GC, error) {
	if o.Store == nil || o.Interval <= 0 {
		return nil, errors.New("agentrun: GCOptions.Store and a positive Interval are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &GC{o: o}, nil
}

// CollectOnce deletes what ended long ago unless another replica is doing so;
// ran reports whether this one did.
func (g *GC) CollectOnce(ctx context.Context) (removed int64, ran bool, err error) {
	unlock, ok, err := g.o.Store.TryLock(ctx, meta.LockAgentRunGC)
	if err != nil {
		return 0, false, fmt.Errorf("agentrun: GC lock: %w", err)
	}
	if !ok {
		return 0, false, nil
	}
	defer unlock()
	start := time.Now()
	removed, err = g.o.Store.DeleteAgentRuns(ctx, g.o.Now().Add(-KeepEnded))
	g.o.Jobs.Done(ctx, jobs.AgentRunGC, start, err)
	if err != nil {
		return 0, true, fmt.Errorf("agentrun: GC: %w", err)
	}
	return removed, true, nil
}

// Run collects every Interval until ctx is done. Failures are logged and
// retried on the next tick.
func (g *GC) Run(ctx context.Context) {
	t := time.NewTicker(g.o.Interval)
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
			g.o.Logger.LogAttrs(ctx, slog.LevelWarn, "agent run GC failed", slog.String("error", err.Error()))
		case removed > 0:
			g.o.Logger.LogAttrs(ctx, slog.LevelInfo, "agent run GC", slog.Int64("removed", removed))
		}
	}
}
