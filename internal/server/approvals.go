package server

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// maxApprovalPollInterval caps the interval at which a replica looks for
// approvals written through another one, whatever
// runtime_repositories.poll_interval is: an approval, its change and its
// revocation apply on every replica within a minute (ADR 0052, as
// amended), with half of it to spare for a slow query.
const maxApprovalPollInterval = 30 * time.Second

// approvalSweepTimeout bounds one expiry sweep.
const approvalSweepTimeout = 5 * time.Second

// staticApprovals are the approvals of the YAML configuration (ADR 0052).
func staticApprovals(cfg *config.Config) []policy.Approval {
	return policy.ConfiguredApprovals(cfg.Policy.Approvals)
}

// approvals is this replica's copy of the policy approvals (ADR 0052
// decision 6), the policy.ApprovalSource of every engine: the approvals of
// the YAML configuration, which never change, then those of the runtime
// store.
//
// As heldNames: every poll interval it reads the store's approval
// generation, one single-row query; only when that changed does it read
// the live approvals and swap in a new set, so an approval added, changed
// or revoked through any replica applies here within one interval, and
// through this replica at once (ApplyApproval). Evaluation never queries
// the store. An expiry needs no load: the engine compares each approval's
// expiry with the clock.
//
// It also records expiries (sweep): the store hands each expired approval
// to one replica, which audits it.
type approvals struct {
	store    meta.PolicyApprovals
	static   []policy.Approval
	interval time.Duration
	log      *slog.Logger
	now      func() time.Time
	// expired audits one expiry; nil audits nothing.
	expired func(ctx context.Context, a meta.PolicyApproval)

	set atomic.Pointer[approvalSet]

	// mu serialises loads, applies and sweeps; lastErr, swept and sweep
	// belong to it.
	mu      sync.Mutex
	lastErr string
	// swept is the time of the last successful sweep, sweepDue that the
	// set changed since.
	swept    time.Time
	sweepDue bool
}

// approvalSet is an immutable set of approvals as of a generation (-1
// before the first load): runtime in ID order, and all, the static ones
// followed by runtime.
type approvalSet struct {
	gen     int64
	runtime []policy.Approval
	all     []policy.Approval
}

var _ policy.ApprovalSource = (*approvals)(nil)

func newApprovals(store meta.PolicyApprovals, static []policy.Approval, interval time.Duration, log *slog.Logger) *approvals {
	if interval <= 0 {
		interval = auth.DefaultRobotPollInterval
	}
	a := &approvals{store: store, static: static, interval: min(interval, maxApprovalPollInterval), log: log, now: time.Now, sweepDue: true}
	a.set.Store(a.newSet(-1, nil))
	return a
}

func (a *approvals) newSet(gen int64, runtime []policy.Approval) *approvalSet {
	return &approvalSet{gen: gen, runtime: runtime, all: slices.Concat(a.static, runtime)}
}

// Approvals implements policy.ApprovalSource. The slice is shared and
// must not be changed.
func (a *approvals) Approvals() []policy.Approval { return a.set.Load().all }

// run polls the store until ctx ends.
func (a *approvals) run(ctx context.Context) {
	a.sweep(ctx)
	t := time.NewTicker(a.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = a.load(ctx)
			a.sweep(ctx)
		}
	}
}

// load installs the store's live approvals if the generation changed
// since the last load. A failure keeps the current set and is logged once
// per distinct error.
func (a *approvals) load(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.loadLocked(ctx)
	if err != nil {
		if msg := err.Error(); msg != a.lastErr && ctx.Err() == nil {
			a.lastErr = msg
			a.log.LogAttrs(ctx, slog.LevelError, "policy approvals: load failed; keeping the previous approvals", slog.String("error", msg))
		}
		return err
	}
	a.lastErr = ""
	return nil
}

func (a *approvals) loadLocked(ctx context.Context) error {
	cur := a.set.Load()
	gen, err := a.store.PolicyApprovalGeneration(ctx)
	if err != nil {
		return err
	}
	if gen == cur.gen {
		return nil
	}
	live, gen, err := a.store.ListLivePolicyApprovals(ctx, a.now())
	if err != nil {
		return err
	}
	runtime := make([]policy.Approval, len(live))
	for i, p := range live {
		runtime[i] = policy.StoredApproval(p)
	}
	a.set.Store(a.newSet(gen, runtime))
	a.sweepDue = true
	return nil
}

// ApplyApproval implements admin.ApprovalAuthority: it installs an add, a
// change or a revocation this replica just stored, without waiting for a
// load. One older than the set (its version at or below the set's
// generation) is already in it, or superseded.
func (a *approvals) ApplyApproval(p meta.PolicyApproval) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.set.Load()
	if p.Version <= cur.gen {
		return
	}
	runtime := slices.DeleteFunc(slices.Clone(cur.runtime), func(r policy.Approval) bool { return r.ID == p.ID })
	if p.RevokedAt.IsZero() {
		runtime = append(runtime, policy.StoredApproval(p))
		slices.SortFunc(runtime, func(x, y policy.Approval) int {
			switch {
			case x.ID < y.ID:
				return -1
			case x.ID > y.ID:
				return 1
			}
			return 0
		})
	}
	// The generation stays: the next poll reloads, which also brings in
	// what other replicas wrote before this.
	a.set.Store(a.newSet(cur.gen, runtime))
	a.sweepDue = true
}

// sweep records the expiries that are due and audits those the store
// handed to this replica. It asks the store only when it may have
// something to record: at start, after the set changed, and when an
// approval of the set passed its expiry since the last sweep. The store
// decides; an approval revoked or extended elsewhere is not returned.
func (a *approvals) sweep(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	due := a.sweepDue
	for _, r := range a.set.Load().runtime {
		due = due || (!r.Expires.After(now) && r.Expires.After(a.swept))
	}
	if !due {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, approvalSweepTimeout)
	defer cancel()
	done, err := a.store.ExpirePolicyApprovals(sctx, now)
	if err != nil {
		if ctx.Err() == nil {
			a.log.LogAttrs(ctx, slog.LevelWarn, "policy approvals: record expiries", slog.String("error", err.Error()))
		}
		return
	}
	a.swept, a.sweepDue = now, false
	for _, p := range done {
		if a.expired != nil {
			a.expired(ctx, p)
		}
	}
}

// auditApprovalExpiry audits the expiry of a, which the store handed to
// this replica alone.
func (s *Server) auditApprovalExpiry(ctx context.Context, a meta.PolicyApproval) {
	if s.audit == nil {
		return
	}
	err := s.audit.Activity(ctx, audit.Request{Repo: a.Repo, Principal: meta.AuditPrincipalSystem}, admin.ApprovalExpiryActivity(a))
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "policy approvals: audit expiry", slog.String("id", a.ID), slog.String("error", err.Error()))
	}
}
