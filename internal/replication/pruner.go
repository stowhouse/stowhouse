package replication

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Defaults of the tombstone pruner.
const (
	// DefaultPruneInterval is how often a source prunes its tombstones.
	DefaultPruneInterval = time.Hour
	// pruneBatch is how many tombstones one transaction removes.
	pruneBatch = 1000
	// maxPruneBatches bounds the batches of one run. A batch examines
	// at most meta.TombstoneScanWindow changes and removes at most
	// pruneBatch tombstones; the run carries on from where the last one
	// stopped, so a backlog, as on the first run after the retention
	// period is set, is worked off over several runs instead of in
	// hundreds of batches back to back, and no change is read twice. A
	// tombstone kept a few runs longer harms nothing: the retention
	// period is a minimum.
	maxPruneBatches = 20
	// pruneSpacing divides the interval into the wait after a run that
	// left work behind: the next run may start half an interval after it
	// began. Every replica runs the pruner on its own ticker, so the
	// replicas together work a backlog off faster than one would.
	pruneSpacing = 2
	// scheduleSlack divides the interval into the margin the wait after a
	// finished run is shortened by: the next run may start nine tenths of
	// an interval after it began. A replica's own next tick comes an
	// interval after its last run began, a little before it ended; without
	// the margin that tick would find the shared time not yet reached and
	// the run would wait for the tick after.
	scheduleSlack = 10
)

// PrunerStore is what the pruner needs of the metadata store.
type PrunerStore interface {
	meta.Locker
	// GCClock is the database clock, the one the feed's changes are
	// timed by.
	GCClock(ctx context.Context) (time.Time, error)
	// PruneSchedule and SetPruneSchedule are the next-run time and the
	// position the replicas share.
	PruneSchedule(ctx context.Context) (meta.PruneSchedule, error)
	SetPruneSchedule(ctx context.Context, s meta.PruneSchedule) error
	// PreHorizonSessions names the connected sessions of releases that
	// serve the feed without the horizon check.
	PreHorizonSessions(ctx context.Context) ([]string, error)
	PruneTombstonesAfter(ctx context.Context, before time.Time, after int64, limit int) (meta.TombstonePrune, error)
}

// ErrOldReplicas is wrapped by the error of a pruner run that removed
// nothing because a database session of a release that serves the feed
// without the re-seed horizon check is connected (ADR 0045 section 4,
// rolling upgrades): pruning then would let a stale target reach that
// replica, move past a pruned delete and keep the content.
var ErrOldReplicas = errors.New("replication: a stowhouse release that does not check the re-seed horizon is connected to the database")

// Pruner removes a source's old tombstones from its change feed (ADR
// 0045 section 4): the changes of deleted keys last changed more than
// Retention ago by the database clock, which timed them: a host whose
// clock runs ahead must not prune early. Each repository it prunes gets a re-seed horizon, below
// which the feed refuses a cursor with CodeReseedRequired. It runs on
// every replica, one at a time under meta.LockReplicationPrune.
type Pruner struct {
	Store PrunerStore
	// Retention is how long a tombstone is kept: longer than any target
	// is expected to stay offline. Must be positive.
	Retention time.Duration
	// Interval is how often a run starts; default DefaultPruneInterval.
	Interval time.Duration
	Logger   *slog.Logger
	Metrics  *SourceMetrics
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// interval is Interval or its default.
func (p *Pruner) interval() time.Duration {
	if p.Interval > 0 {
		return p.Interval
	}
	return DefaultPruneInterval
}

// Run prunes every Interval until ctx ends.
func (p *Pruner) Run(ctx context.Context) {
	t := time.NewTicker(p.interval())
	defer t.Stop()
	for {
		if _, err := p.Once(ctx); err != nil && ctx.Err() == nil {
			p.logger().WarnContext(ctx, "replication: pruning tombstones", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *Pruner) logger() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.Default()
}

// Once takes the pruning lock and, when it gets it, removes the
// tombstones older than Retention from the part of the feed it has not
// examined yet, a batch per transaction and at most maxPruneBatches of
// them: the next run carries on from the position stored with the
// schedule. The schedule is one row for all replicas: a run does nothing
// before its next-run time, and every run that gets past the gate (one
// that removes nothing too) moves it, so the replicas together make one
// run an Interval, however many they are and whether or not there is
// anything to remove. It returns how many it removed; 0 and no error when
// another replica holds the lock or the next run is not due.
func (p *Pruner) Once(ctx context.Context) (int, error) { return p.once(ctx, false) }

// Now is Once without waiting for the next-run time; the time after it is
// moved as by any run.
func (p *Pruner) Now(ctx context.Context) (int, error) { return p.once(ctx, true) }

func (p *Pruner) once(ctx context.Context, force bool) (total int, err error) {
	if p.Retention <= 0 {
		return 0, errors.New("replication: the tombstone retention period must be positive")
	}
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, p.Store, meta.LockReplicationPrune)
	if err != nil || !ok {
		return 0, err
	}
	defer unlock()
	now, err := p.Store.GCClock(lockCtx)
	if err != nil {
		return 0, fmt.Errorf("replication: reading the database clock: %w", err)
	}
	sched, err := p.Store.PruneSchedule(lockCtx)
	if err != nil {
		return 0, err
	}
	if !force && now.Before(sched.NextRun) {
		return 0, nil
	}
	start := time.Now()
	defer func() { p.Jobs.Done(ctx, jobs.TombstonePrune, start, err) }()
	// The gate of a rolling upgrade: checked on every run, under the
	// lock, before anything is removed. A replica of an older release
	// serves any cursor, so nothing is pruned while one is connected.
	old, err := p.Store.PreHorizonSessions(lockCtx)
	if err != nil {
		return 0, err
	}
	p.Metrics.pruneBlocked(len(old) > 0)
	if len(old) > 0 {
		return 0, fmt.Errorf("%w: %s; no tombstone is pruned until every replica and command runs this release", ErrOldReplicas, strings.Join(old, ", "))
	}
	before := now.Add(-p.Retention)
	pos, more := sched.Scanned, false
	for batch := 1; batch <= maxPruneBatches; batch++ {
		step, err := p.Store.PruneTombstonesAfter(lockCtx, before, pos, pruneBatch)
		if err != nil {
			return total, err
		}
		total += step.Pruned
		pos = step.Next
		p.Metrics.tombstonesPruned(step.Pruned)
		if step.Done {
			break
		}
		more = batch == maxPruneBatches
	}
	wait := p.interval() - p.interval()/scheduleSlack
	if more {
		wait = p.interval() / pruneSpacing
	}
	if err := p.Store.SetPruneSchedule(lockCtx, meta.PruneSchedule{NextRun: now.Add(wait), Scanned: pos}); err != nil {
		return total, err
	}
	if total > 0 {
		p.logger().InfoContext(ctx, "replication: pruned tombstones; targets with a cursor below a repository's horizon must re-seed",
			"pruned", total, "before", before, "more_next_run", more)
	}
	return total, nil
}
