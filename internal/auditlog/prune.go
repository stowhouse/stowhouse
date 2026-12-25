// Package auditlog looks after the rows of the audit log once package audit
// has written them (ADR 0077): the Pruner deletes those past the retention,
// and the Forwarder sends them to other systems.
package auditlog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// PruneInterval is the time between runs on one replica.
const PruneInterval = 6 * time.Hour

const (
	// pruneBatch is how many rows one statement looks at, and deletes at
	// most: a fraction of a second's work, so that writers, vacuum and
	// replicas of the database keep up.
	pruneBatch = 1000
	// prunePause is the wait after a batch that deleted something.
	prunePause = 50 * time.Millisecond
	// maxPruneMemory bounds the packages whose kept rows a run remembers.
	maxPruneMemory = 50000
	// pruneFlush bounds the wait for the run's first event to reach the
	// store.
	pruneFlush = 10 * time.Second
)

// PrunerOptions configure a Pruner.
type PrunerOptions struct {
	// Store and Audit are required.
	Store meta.AuditMaintenance
	// Chain is the store again when audit.chain is on, and nil otherwise.
	Chain meta.AuditChain
	Audit *audit.Recorder
	// Keep is how long rows are kept (config.Audit.Retention). Required.
	Keep time.Duration
	// Sinks are the names of the configured sinks, to count what they lose.
	Sinks   []string
	Metrics *Metrics
	Logger  *slog.Logger
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder

	// Batch replaces pruneBatch in tests.
	Batch int
}

// Pruner deletes the audit log's rows that are older than its retention
// (ADR 0077). Two kinds of rows stay, because pages read them as the state
// of a version and not as history: a package's newest decision in a
// repository, and a version's latest decision while it is a refusal. Who
// asked and from where is taken out of them.
type Pruner struct{ o PrunerOptions }

// PruneResult is what a run did.
type PruneResult struct {
	// Cutoff is the time rows older than which were deleted.
	Cutoff time.Time
	// Deleted and Kept count rows past the retention: those deleted, and
	// those that stay as a version's state.
	Deleted, Kept int64
}

// NewPruner returns a Pruner.
func NewPruner(o PrunerOptions) (*Pruner, error) {
	if o.Store == nil || o.Audit == nil || o.Keep <= 0 {
		return nil, errors.New("auditlog: PrunerOptions need Store, Audit and Keep")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Batch <= 0 {
		o.Batch = pruneBatch
	}
	return &Pruner{o}, nil
}

// Run prunes now and every PruneInterval until ctx ends.
func (p *Pruner) Run(ctx context.Context) {
	t := time.NewTicker(PruneInterval)
	defer t.Stop()
	for ctx.Err() == nil {
		if _, _, err := p.PruneOnce(ctx); err != nil && ctx.Err() == nil {
			p.o.Logger.Warn("audit retention failed; it runs again later", "err", err)
		}
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// PruneOnce deletes what is past the retention, unless another replica is
// doing so (ran is then false). What a run that fails has deleted stays
// deleted, and is audited.
func (p *Pruner) PruneOnce(ctx context.Context) (res PruneResult, ran bool, err error) {
	runCtx := ctx
	ctx, unlock, ok, err := meta.TryLockContext(ctx, p.o.Store, meta.LockAuditRetention)
	if err != nil {
		return res, false, fmt.Errorf("auditlog: retention lock: %w", err)
	}
	if !ok {
		return res, false, nil
	}
	defer unlock()
	start, started := time.Now(), false
	err = p.prune(ctx, &res, &started)
	p.o.Metrics.pruneRun(err, time.Now())
	if started {
		what := "finished"
		if err != nil {
			what = "stopped early"
		}
		// Recorded also while stopping: the rows are gone.
		aerr := p.record(context.WithoutCancel(ctx), fmt.Sprintf("%s: deleted %d events from before %s; kept %d older ones, which are the latest decision on a version, without who asked",
			what, res.Deleted, res.Cutoff.Format(time.RFC3339), res.Kept))
		err = errors.Join(err, aerr)
		p.o.Logger.Info("audit retention", "deleted", res.Deleted, "kept", res.Kept, "before", res.Cutoff, "complete", err == nil)
	}
	p.o.Jobs.Done(runCtx, jobs.AuditRetention, start, err)
	return res, true, err
}

func (p *Pruner) record(ctx context.Context, reason string) error {
	return p.o.Audit.Activity(ctx, audit.Request{Principal: meta.AuditPrincipalSystem}, audit.Activity{Action: meta.ActionAuditPrune,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemAudit, Name: "retention"}, Reason: reason})
}

type pkg struct{ repo, name string }

// prune walks the log from its oldest row. It goes in ID order so that a
// refusal is judged while the later decisions that replaced it are still
// there: were they deleted first, the refusal would look like the latest.
func (p *Pruner) prune(ctx context.Context, res *PruneResult, started *bool) error {
	cutoff, last, err := p.o.Store.AuditExpired(ctx, p.o.Keep)
	if err != nil {
		return err
	}
	res.Cutoff = cutoff
	if p.o.Chain != nil {
		// While the log is chained, only rows before a checkpoint that is
		// itself older than the cutoff go: the chain is then verified from
		// that checkpoint on (ADR 0146).
		if _, err := p.o.Chain.AdvanceAuditAnchor(ctx, cutoff); err != nil {
			return err
		}
	}
	// What a package keeps is read once per run. A decision made meanwhile
	// only makes a kept row superfluous, and the next run deletes that.
	kept := map[pkg]map[int64]bool{}
	for after := int64(0); after < last; {
		rows, err := p.o.Store.AuditPruneRows(ctx, res.Cutoff, after, p.o.Batch)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		var remove, strip []int64
		for _, r := range rows {
			after = r.ID
			if !r.Expired {
				continue
			}
			if r.Decision {
				k := pkg{r.Repo, r.Name}
				if _, ok := kept[k]; !ok {
					if len(kept) >= maxPruneMemory {
						clear(kept)
					}
					if kept[k], err = p.state(ctx, k); err != nil {
						return err
					}
				}
				if kept[k][r.ID] {
					res.Kept++
					if r.Personal {
						strip = append(strip, r.ID)
					}
					continue
				}
			}
			remove = append(remove, r.ID)
		}
		if len(remove) > 0 || len(strip) > 0 {
			if err := p.apply(ctx, res, started, remove, strip); err != nil {
				return err
			}
		}
		if len(remove) > 0 {
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-time.After(prunePause):
			}
		}
	}
	return nil
}

func (p *Pruner) apply(ctx context.Context, res *PruneResult, started *bool, remove, strip []int64) error {
	if !*started {
		// No deletion without a record of it: a run that dies has said what
		// it was about to do.
		if err := p.record(ctx, fmt.Sprintf("started: deleting events from before %s (audit.retention %s)", res.Cutoff.Format(time.RFC3339), p.o.Keep)); err != nil {
			return err
		}
		*started = true
		fctx, cancel := context.WithTimeout(ctx, pruneFlush)
		err := p.o.Audit.Flush(fctx)
		cancel()
		if err != nil {
			return err
		}
	}
	var sinks map[string]meta.AuditSinkState
	if len(p.o.Sinks) > 0 {
		var err error
		if sinks, err = p.o.Store.AuditSinks(ctx, p.o.Sinks); err != nil {
			return err
		}
	}
	n, err := p.o.Store.PruneAudit(ctx, res.Cutoff, remove, strip)
	if err != nil {
		return err
	}
	res.Deleted += n
	p.o.Metrics.prune(n)
	for name, st := range sinks {
		lost := 0
		for _, id := range remove {
			if id > st.LastID {
				lost++
			}
		}
		if lost > 0 {
			p.o.Metrics.lose(name, lostPruned, lost)
			p.o.Logger.Error("audit retention deleted events a sink had not got yet", "sink", name, "events", lost)
		}
	}
	return nil
}

// state returns the IDs of the package's rows that tell what a version's
// latest decision is, among the decisions the versions view, the search and
// the gate status of findings read (meta.RecentDecisions).
func (p *Pruner) state(ctx context.Context, k pkg) (map[int64]bool, error) {
	events, err := p.o.Store.ListAudit(ctx, meta.AuditFilter{Repo: k.repo, Name: k.name, Action: meta.ActionDecision, Newest: true, Limit: meta.RecentDecisions})
	if err != nil {
		return nil, err
	}
	keep := map[int64]bool{}
	seen := map[coord.Coordinates]bool{}
	for i, e := range events {
		refusal := e.Decision == string(policy.Deny) || e.Decision == string(policy.Hold)
		if i == 0 || (refusal && !seen[e.Coordinates]) {
			keep[e.ID] = true
		}
		seen[e.Coordinates] = true
	}
	return keep, nil
}
