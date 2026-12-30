// Package gc runs online blob garbage collection (ADR 0038): it lists the
// blob store, marks blobs no metadata references, and in delete mode
// sweeps the candidates that stayed unreferenced for gc.sweep_delay. The
// metadata store holds the protocol (meta.BlobGC); this package drives
// it, keeps the brake, the ownership marker and the post-delete check,
// and records each run.
package gc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Errors a run, or a preflight check, fails with.
var (
	// ErrBusy: another run (on this or another replica) holds the GC lock.
	ErrBusy = errors.New("gc: another run holds the lock")
	// ErrClockSkew: this process's clock and the database's differ by
	// more than MaxClockSkew.
	ErrClockSkew = errors.New("gc: clock skew with the database")
	// ErrUntagged: a session of a stowhouse binary without the GC guard
	// is connected (P-9).
	ErrUntagged = errors.New("gc: a stowhouse session without the GC guard is connected")
	// ErrSchema: the database schema is not this binary's (E-2).
	ErrSchema = errors.New("gc: schema version is not this binary's")
	// ErrMarker: the ownership marker refuses the run (P-6).
	ErrMarker = errors.New("gc: the ownership marker refuses delete mode")
	// ErrDangling: a dangling reference was found, now or by an earlier
	// run, and blocks delete runs until gc check is clean (B-3).
	ErrDangling = errors.New("gc: dangling blob references")
	// ErrBrake: the run would delete more than the brake allows (B-1).
	ErrBrake = errors.New("gc: the safety brake refuses the run")
	// ErrForce: --force named another count than the eligible one.
	ErrForce = errors.New("gc: --force does not equal the eligible count")
	// ErrUnsupported: the blob store cannot list or hold the marker.
	ErrUnsupported = errors.New("gc: the blob store does not support garbage collection")
	// ErrIdentity: the database role cannot read the cluster's system
	// identifier, without which the ownership marker cannot tell a
	// restored copy of the database from the original (P-6).
	ErrIdentity = errors.New("gc: the database's system identifier is unreadable")
	// ErrEnforceDrain: transactions that began before enforcement was
	// switched on were still open after gc.enforce_drain_timeout; this run
	// deletes nothing, and the next one proceeds.
	ErrEnforceDrain = errors.New("gc: transactions older than reference enforcement are still open")
)

// enforceDrainPoll is how often the first delete run checks for
// transactions older than enforcement; a variable for tests.
var enforceDrainPoll = 250 * time.Millisecond

// MaxClockSkew is the largest difference between this process's clock and
// the database's that a run accepts (ADR 0038, assumption 4).
const MaxClockSkew = time.Minute

// Run triggers, as gc_runs records them.
const (
	TriggerSchedule = "schedule"
	TriggerCLI      = "cli"
	TriggerAPI      = "api"
)

// Skip reasons this package adds to the store's (meta.GCSkip*).
const (
	SkipRoot    = "root"
	SkipMissing = "missing"
	SkipFailed  = "failed"
)

// listPage is the page size of the blob store listing and of the
// reference scan.
const listPage = blob.MaxListLimit

// Store is the metadata store GC needs.
type Store interface {
	meta.BlobGC
	meta.BlobScrub
	meta.Locker
}

// Blobs is the blob store GC needs: one that lists and holds the marker.
type Blobs interface {
	blob.Store
	blob.Lister
	blob.MarkerStore
}

// Options configure a GC.
type Options struct {
	// Config is the gc block. Required (validated).
	Config config.GC
	// Store is the metadata store. Required.
	Store Store
	// Blobs is the blob store. Required; runs need one that implements
	// Blobs.
	Blobs blob.Store
	// Roots are digests never collected: the readiness probe blob.
	Roots []blob.Digest
	// Audit records one event per run. Optional.
	Audit *audit.Recorder
	// Metrics receives the run's metrics. Optional.
	Metrics *Metrics
	// Logger receives progress and failures; nil discards.
	Logger *slog.Logger
	// Now is this process's clock; nil is time.Now.
	Now func() time.Time
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// GC runs garbage collection. It is safe for concurrent use: runs are
// serialised by the GC lock.
type GC struct {
	cfg     config.GC
	store   Store
	blobs   Blobs
	roots   map[blob.Digest]bool
	audit   *audit.Recorder
	metrics *Metrics
	log     *slog.Logger
	now     func() time.Time
	jobs    *jobs.Recorder

	// wg tracks runs started in the background; bg is their context.
	wg   sync.WaitGroup
	bgMu sync.Mutex
	bg   context.Context
}

// New returns a GC. A blob store that does not implement Blobs gets a GC
// that only purges pins.
func New(o Options) (*GC, error) {
	if o.Store == nil || o.Blobs == nil {
		return nil, errors.New("gc: Options.Store and Options.Blobs are required")
	}
	// A store that cannot list or hold the marker still gets the pin
	// purge; runs, checks and the marker refuse with ErrUnsupported.
	bs, _ := o.Blobs.(Blobs)
	g := &GC{cfg: o.Config, store: o.Store, blobs: bs, roots: map[blob.Digest]bool{},
		audit: o.Audit, metrics: o.Metrics, log: o.Logger, now: o.Now, jobs: o.Jobs}
	for _, d := range o.Roots {
		g.roots[d] = true
	}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	if g.now == nil {
		g.now = time.Now
	}
	return g, nil
}

// Request asks for one run.
type Request struct {
	// Mode is meta.GCModeDryRun (the default when empty) or
	// meta.GCModeDelete.
	Mode string
	// Force, when not zero, overrides the brake: it must equal the
	// eligible count the run finds (the count a dry run just reported).
	Force int64
	// Trigger and Principal are recorded with the run; Principal
	// defaults to "system".
	Trigger   string
	Principal string
	// OwnerUserID is the user who owns the token Principal names (ADR
	// 0062); 0 for none. The run's audit events carry it.
	OwnerUserID int64
	// Report, when set, receives one JSON line per digest the run deleted
	// or (dry run) would delete.
	Report io.Writer
}

// Run is a run that holds the GC lock and has been recorded.
type Run struct {
	g      *GC
	ctx    context.Context
	unlock func()
	req    Request
	rep    meta.GCRun
	done   chan struct{}
	err    error
	// asOf is the database clock when the run started: the time its
	// sweep's eligibility and every min_age comparison are taken against.
	asOf time.Time
}

// ID is the run's gc_runs id.
func (r *Run) ID() int64 { return r.rep.ID }

// Start takes the GC lock and records a run, without running it: call
// Wait (or Background) next. It fails with ErrBusy when another run holds
// the lock.
func (g *GC) Start(ctx context.Context, req Request) (*Run, error) {
	if req.Mode == "" {
		req.Mode = meta.GCModeDryRun
	}
	if req.Mode != meta.GCModeDryRun && req.Mode != meta.GCModeDelete {
		return nil, fmt.Errorf("gc: mode %q is not %s or %s: %w", req.Mode, meta.GCModeDryRun, meta.GCModeDelete, meta.ErrInvalid)
	}
	if req.Force < 0 {
		return nil, fmt.Errorf("gc: force %d is negative: %w", req.Force, meta.ErrInvalid)
	}
	if req.Force != 0 && req.Mode != meta.GCModeDelete {
		return nil, fmt.Errorf("gc: force needs delete mode: %w", meta.ErrInvalid)
	}
	if req.Principal == "" {
		req.Principal = "system"
	}
	if g.blobs == nil {
		return nil, ErrUnsupported
	}
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, g.store, meta.LockBlobGC)
	if err != nil {
		return nil, fmt.Errorf("gc: taking the lock: %w", err)
	}
	if !ok {
		return nil, ErrBusy
	}
	rep := meta.GCRun{Mode: req.Mode, Trigger: req.Trigger, Principal: req.Principal, Skipped: map[string]int64{}}
	if rep.ID, err = g.store.StartGCRun(lockCtx, rep); err != nil {
		unlock()
		return nil, fmt.Errorf("gc: recording the run: %w", err)
	}
	return &Run{g: g, ctx: lockCtx, unlock: unlock, req: req, rep: rep, done: make(chan struct{})}, nil
}

// Wait runs r to completion and returns its report.
func (r *Run) Wait() (meta.GCRun, error) {
	defer close(r.done)
	r.run()
	return r.rep, r.err
}

// Background runs r in a goroutine, detached from the caller's
// cancellation; Shutdown waits for it.
func (r *Run) Background() {
	r.g.wg.Add(1)
	go func() {
		defer r.g.wg.Done()
		_, _ = r.Wait()
	}()
}

// Bind sets the context background runs start under (the server's
// background context, cancelled at shutdown); without it they start
// under context.Background.
func (g *GC) Bind(ctx context.Context) {
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	g.bg = ctx
}

// StartBackground starts a run under the bound context and returns its
// id at once; the run goes on after the caller returns. It fails as Start
// does.
func (g *GC) StartBackground(req Request) (int64, error) {
	g.bgMu.Lock()
	ctx := g.bg
	g.bgMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = audit.WithOwner(ctx, req.Principal, req.OwnerUserID)
	r, err := g.Start(ctx, req)
	if err != nil {
		return 0, err
	}
	r.Background()
	return r.ID(), nil
}

// Shutdown waits for background runs.
func (g *GC) Shutdown() { g.wg.Wait() }

// Do starts and waits for one run.
func (g *GC) Do(ctx context.Context, req Request) (meta.GCRun, error) {
	r, err := g.Start(ctx, req)
	if err != nil {
		return meta.GCRun{}, err
	}
	return r.Wait()
}

// run does the run's steps in the ADR's order and records the outcome.
func (r *Run) run() {
	g := r.g
	start := g.now()
	defer r.unlock()
	r.err = r.steps()
	if r.err != nil {
		r.rep.Error = r.err.Error()
		g.log.LogAttrs(r.ctx, slog.LevelError, "gc: run failed", slog.Int64("run", r.rep.ID),
			slog.String("mode", r.rep.Mode), slog.String("error", r.rep.Error))
	}
	// The run's lock context may be gone (the lock was lost); the record
	// is still written.
	ctx := context.WithoutCancel(r.ctx)
	// Unlock before recording: a client that sees the run finished may start
	// the next one at once, which must not find the lock still held.
	r.unlock()
	if err := g.store.FinishGCRun(ctx, r.rep); err != nil {
		g.log.LogAttrs(ctx, slog.LevelError, "gc: recording the run's outcome", slog.Int64("run", r.rep.ID), slog.String("error", err.Error()))
		if r.err == nil {
			r.err = err
		}
	}
	g.metrics.run(r.rep, r.err == nil, g.now().Sub(start), g.now())
	g.auditRun(ctx, r.rep)
	g.log.LogAttrs(ctx, slog.LevelInfo, "gc: run finished", slog.Int64("run", r.rep.ID), slog.String("mode", r.rep.Mode),
		slog.Int64("listed", r.rep.Listed), slog.Int64("eligible", r.rep.Eligible), slog.Int64("marked", r.rep.Marked),
		slog.Int64("deleted", r.rep.Deleted), slog.Int64("deleted_bytes", r.rep.DeletedBytes), slog.Bool("forced", r.rep.Forced))
}

func (r *Run) deleting() bool { return r.rep.Mode == meta.GCModeDelete }

func (r *Run) steps() error {
	g, ctx := r.g, r.ctx
	if err := r.preflight(); err != nil {
		return err
	}
	err := r.sweepAndMark()
	// The post-delete check runs after every delete run that got past
	// preflight, also one a later step failed after it had deleted: with
	// a context that outlives the run's, as the run's record does (B-3).
	if r.deleting() {
		if cerr := r.postDeleteCheck(context.WithoutCancel(ctx)); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}
	if err != nil {
		return err
	}
	now, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	if err := g.store.PurgeGCHistory(ctx, now.Add(-g.cfg.History.Std())); err != nil {
		return fmt.Errorf("gc: purging history: %w", err)
	}
	return nil
}

// sweepAndMark sweeps, purges expired pins and marks.
func (r *Run) sweepAndMark() error {
	g, ctx := r.g, r.ctx
	if err := r.sweep(); err != nil {
		return err
	}
	if n, err := g.store.PurgeExpiredPins(ctx); err != nil {
		return fmt.Errorf("gc: purging expired pins: %w", err)
	} else if n > 0 {
		g.log.LogAttrs(ctx, slog.LevelDebug, "gc: purged expired pins", slog.Int64("pins", n))
	}
	return r.mark()
}

// preflight runs the checks before anything is swept: the clock always;
// for delete mode also the sessions (P-9), the schema (E-2), an earlier
// dangling reference (B-3) and the marker (P-6), then switches on the
// reference trigger (E-1).
func (r *Run) preflight() error {
	g, ctx := r.g, r.ctx
	db, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	if skew := g.now().Sub(db); skew > MaxClockSkew || skew < -MaxClockSkew {
		return fmt.Errorf("%w: %v (at most %v)", ErrClockSkew, skew.Round(time.Millisecond), MaxClockSkew)
	}
	r.asOf = db
	if !r.deleting() {
		return nil
	}
	if err := g.deleteChecks(ctx); err != nil {
		return err
	}
	st, err := g.store.GCState(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the GC state: %w", err)
	}
	if st.Dangling != "" {
		return fmt.Errorf("%w: %s; run stowhouse gc check, restore the blobs, and check again", ErrDangling, st.Dangling)
	}
	if st.SystemIdentifier == "" {
		return fmt.Errorf("%w: grant the role EXECUTE on pg_control_system() (GRANT EXECUTE ON FUNCTION pg_control_system() TO <role>); see docs/operations.md",
			ErrIdentity)
	}
	if err := g.claimMarker(ctx, st); err != nil {
		return err
	}
	if !st.Enforce {
		return g.enforce(ctx)
	}
	return nil
}

// enforce restarts sweep_delay for every mark (marks taken while writers
// without the guard may have run prove nothing), switches on the reference
// trigger (E-1), and waits for the transactions that began before the
// switch to end, at most gc.enforce_drain_timeout. The marks go first: a
// run that fails between the two leaves the switch off, so the next one
// does both again, and only a run writes marks, which the GC lock keeps
// out meanwhile. A timeout fails the run before it deletes anything;
// enforcement stays on, so the next run does not wait again.
func (g *GC) enforce(ctx context.Context) error {
	n, err := g.store.ClearMarkedCandidates(ctx)
	if err != nil {
		return fmt.Errorf("gc: restarting the marks: %w", err)
	}
	if n > 0 {
		g.log.LogAttrs(ctx, slog.LevelInfo, "gc: marks taken before enforcement restart sweep_delay", slog.Int64("marks", n))
	}
	if err := g.store.SetGCEnforce(ctx, true); err != nil {
		return fmt.Errorf("gc: switching on reference enforcement: %w", err)
	}
	g.log.LogAttrs(ctx, slog.LevelWarn, "gc: blob reference enforcement is on: roll back to an older release only after stowhouse gc reset-enforce")
	// Read after the switch committed, so every transaction that began
	// before it began before this.
	since, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	deadline := time.NewTimer(g.cfg.EnforceDrainTimeout.Std())
	defer deadline.Stop()
	for {
		older, err := g.store.OlderTransactions(ctx, since)
		if err != nil {
			return fmt.Errorf("gc: listing transactions older than enforcement: %w", err)
		}
		if older == 0 {
			return nil
		}
		poll := time.NewTimer(enforceDrainPoll)
		select {
		case <-ctx.Done():
			poll.Stop()
			return context.Cause(ctx)
		case <-deadline.C:
			poll.Stop()
			return fmt.Errorf("%w: %d after %v; the next run proceeds", ErrEnforceDrain, older, g.cfg.EnforceDrainTimeout.Std())
		case <-poll.C:
		}
	}
}

// deleteChecks are the checks delete mode repeats before each batch: no
// untagged session (P-9) and the binary's own schema (E-2).
func (g *GC) deleteChecks(ctx context.Context) error {
	names, err := g.store.UntaggedSessions(ctx)
	if err != nil {
		return fmt.Errorf("gc: listing database sessions: %w", err)
	}
	if len(names) > 0 {
		return fmt.Errorf("%w: %q (finish the rollout first)", ErrUntagged, names)
	}
	cur, latest, err := g.store.GCSchemaVersion(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the schema version: %w", err)
	}
	if cur != latest {
		return fmt.Errorf("%w: database at %d, this binary's latest migration %d", ErrSchema, cur, latest)
	}
	return nil
}

// marker is the ownership marker's content.
type marker struct {
	InstallID        string `json:"install_id"`
	Epoch            int64  `json:"epoch"`
	SystemIdentifier string `json:"system_identifier"`
	DatabaseOID      string `json:"database_oid"`
	Schema           string `json:"schema"`
}

func identity(st meta.GCState, epoch int64) marker {
	return marker{InstallID: st.InstallID, Epoch: epoch, SystemIdentifier: st.SystemIdentifier, DatabaseOID: st.DatabaseOID, Schema: st.Schema}
}

func (m marker) sameOwner(o marker) bool {
	return m.InstallID == o.InstallID && m.SystemIdentifier == o.SystemIdentifier && m.DatabaseOID == o.DatabaseOID && m.Schema == o.Schema
}

// claimMarker checks the ownership marker of each store against st, bumps
// the epoch and writes the marker anew (P-6).
func (g *GC) claimMarker(ctx context.Context, st meta.GCState) error {
	found := false
	for _, s := range g.markerStores() {
		has, err := checkMarker(ctx, s, st)
		if err != nil {
			return err
		}
		found = found || has
	}
	if !found && st.MarkerWritten {
		return fmt.Errorf("%w: the marker vanished from the blob store (another store, or it was deleted); see stowhouse gc reset-marker", ErrMarker)
	}
	epoch, err := g.store.BumpGCEpoch(ctx)
	if err != nil {
		return fmt.Errorf("gc: bumping the epoch: %w", err)
	}
	return g.writeMarker(ctx, identity(st, epoch))
}

// markerStores returns the stores a run deletes from: both of a move (ADR
// 0121), each of which must be this installation's. The new one may have no
// marker yet.
func (g *GC) markerStores() []blob.MarkerStore {
	if d, ok := g.blobs.(*blob.Dual); ok {
		return []blob.MarkerStore{d.First(), d.Second()}
	}
	return []blob.MarkerStore{g.blobs}
}

// checkMarker checks the ownership marker of s against st, if it has one.
func checkMarker(ctx context.Context, s blob.MarkerStore, st meta.GCState) (found bool, err error) {
	b, err := s.ReadMarker(ctx)
	switch {
	case errors.Is(err, blob.ErrNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("gc: reading the ownership marker: %w", err)
	default:
		var m marker
		if err := json.Unmarshal(b, &m); err != nil {
			return true, fmt.Errorf("%w: unreadable: %w", ErrMarker, err)
		}
		if !m.sameOwner(identity(st, 0)) {
			return true, fmt.Errorf("%w: the blob store belongs to install %s (database %s/%s, schema %q), not this one; see stowhouse gc reset-marker",
				ErrMarker, m.InstallID, m.SystemIdentifier, m.DatabaseOID, m.Schema)
		}
		if m.Epoch > st.Epoch {
			return true, fmt.Errorf("%w: marker epoch %d is ahead of the database's %d (a clone or a restore); run stowhouse gc check, then reset-marker",
				ErrMarker, m.Epoch, st.Epoch)
		}
		return true, nil
	}
}

// writeMarker writes m, reads it back and records that a marker exists.
// It never writes a marker without the system identifier: such a marker
// would match a restored copy of the database.
func (g *GC) writeMarker(ctx context.Context, m marker) error {
	if m.SystemIdentifier == "" {
		return fmt.Errorf("%w: refusing to write an ownership marker without it", ErrIdentity)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := g.blobs.WriteMarker(ctx, b); err != nil {
		return fmt.Errorf("gc: writing the ownership marker: %w", err)
	}
	if err := g.store.SetGCMarkerWritten(ctx, true); err != nil {
		return fmt.Errorf("gc: recording the ownership marker: %w", err)
	}
	for _, s := range g.markerStores() {
		back, err := s.ReadMarker(ctx)
		if err != nil {
			return fmt.Errorf("gc: reading the ownership marker back: %w", err)
		}
		if string(back) != string(b) {
			return fmt.Errorf("%w: the marker read back differs from the one written (another writer?)", ErrMarker)
		}
	}
	return nil
}

// sweep counts the eligible candidates, applies the brake and, in delete
// mode, runs A, the delete and B over them. A dry run reports them.
func (r *Run) sweep() error {
	g, ctx := r.g, r.ctx
	sweepDelay := g.cfg.SweepDelay.Std()
	// Counted and listed as of the run's start, so the sweep deletes
	// exactly what the brake and --force judged.
	n, bytes, err := g.store.CountEligibleBlobCandidates(ctx, r.asOf, sweepDelay)
	if err != nil {
		return fmt.Errorf("gc: counting candidates: %w", err)
	}
	r.rep.Eligible, r.rep.EligibleBytes = n, bytes
	g.metrics.candidates(n)
	if !r.deleting() {
		return r.reportEligible()
	}
	if err := r.brake(n, bytes); err != nil {
		return err
	}
	var after blob.Digest
	for {
		if err := g.deleteChecks(ctx); err != nil {
			return err
		}
		cs, err := g.store.EligibleBlobCandidates(ctx, r.asOf, sweepDelay, after, g.cfg.Batch)
		if err != nil {
			return fmt.Errorf("gc: listing candidates: %w", err)
		}
		if len(cs) == 0 {
			return nil
		}
		for _, c := range cs {
			if err := r.sweepOne(c); err != nil {
				return err
			}
		}
		after = cs[len(cs)-1].Digest
	}
}

// reportEligible writes the dry run's candidates to the report.
func (r *Run) reportEligible() error {
	if r.req.Report == nil {
		return nil
	}
	var after blob.Digest
	for {
		cs, err := r.g.store.EligibleBlobCandidates(r.ctx, r.asOf, r.g.cfg.SweepDelay.Std(), after, r.g.cfg.Batch)
		if err != nil {
			return fmt.Errorf("gc: listing candidates: %w", err)
		}
		if len(cs) == 0 {
			return nil
		}
		for _, c := range cs {
			if !r.g.roots[c.Digest] {
				if err := r.writeReport(c.Digest, c.Size, "would-delete"); err != nil {
					return err
				}
			}
		}
		after = cs[len(cs)-1].Digest
	}
}

func (r *Run) writeReport(d blob.Digest, size int64, action string) error {
	b, err := json.Marshal(struct {
		Digest blob.Digest `json:"digest"`
		Size   int64       `json:"size"`
		Action string      `json:"action"`
	}{d, size, action})
	if err != nil {
		return err
	}
	if _, err := r.req.Report.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("gc: writing the report: %w", err)
	}
	return nil
}

// brake refuses a run that would delete more than the per-run or window
// fraction of the blobs the last completed listing saw, or more bytes
// than max_delete_bytes, unless Force equals n (B-1).
func (r *Run) brake(n, bytes int64) error {
	g, ctx := r.g, r.ctx
	if r.req.Force != 0 && r.req.Force != n {
		return fmt.Errorf("%w: --force=%d, but %d candidates are eligible now; run a dry run and use its count", ErrForce, r.req.Force, n)
	}
	if n == 0 {
		return nil
	}
	listed, err := g.lastListed(ctx)
	if err != nil {
		return err
	}
	now, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	window, _, err := g.store.GCDeletedSince(ctx, now.Add(-g.cfg.BrakeWindow.Std()))
	if err != nil {
		return fmt.Errorf("gc: counting recent deletes: %w", err)
	}
	var why []string
	if float64(n) > g.cfg.MaxDeleteFraction*float64(listed) {
		why = append(why, fmt.Sprintf("%d of %d listed blobs exceeds max_delete_fraction %g", n, listed, g.cfg.MaxDeleteFraction))
	}
	if g.cfg.MaxDeleteBytes > 0 && bytes > g.cfg.MaxDeleteBytes {
		why = append(why, fmt.Sprintf("%d bytes exceeds max_delete_bytes %d", bytes, g.cfg.MaxDeleteBytes))
	}
	if float64(window+n) > g.cfg.MaxWindowFraction*float64(listed) {
		why = append(why, fmt.Sprintf("%d deleted within brake_window plus %d now exceeds max_window_fraction %g of %d listed blobs",
			window, n, g.cfg.MaxWindowFraction, listed))
	}
	if len(why) == 0 {
		return nil
	}
	if r.req.Force == n {
		r.rep.Forced = true
		g.log.LogAttrs(ctx, slog.LevelWarn, "gc: brake overridden by --force", slog.Int64("eligible", n), slog.Any("brake", why))
		return nil
	}
	g.metrics.braked()
	return fmt.Errorf("%w: %v; check a dry run's report, then rerun with --force=%d", ErrBrake, why, n)
}

// lastListed returns how many blobs the newest completed run listed.
func (g *GC) lastListed(ctx context.Context) (int64, error) {
	runs, err := g.store.ListGCRuns(ctx, 100)
	if err != nil {
		return 0, fmt.Errorf("gc: reading earlier runs: %w", err)
	}
	for _, run := range runs {
		if !run.FinishedAt.IsZero() && run.Error == "" && run.Listed > 0 {
			return run.Listed, nil
		}
	}
	return 0, nil
}

// stat is Stat, but of both stores of a move (ADR 0121): the time of a copy
// must not hide that the other one is new.
func (g *GC) stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	if s, ok := g.blobs.(*blob.Dual); ok {
		return s.StatBoth(ctx, d)
	}
	return g.blobs.Stat(ctx, d)
}

// sweepOne runs one candidate through Stat, A, the delete and B.
func (r *Run) sweepOne(c meta.GCCandidate) error {
	g, ctx := r.g, r.ctx
	if g.roots[c.Digest] {
		r.skip(SkipRoot)
		return nil
	}
	// Stat and the age check come before the lock and before A (P-1).
	info, err := g.stat(ctx, c.Digest)
	switch {
	case errors.Is(err, blob.ErrNotFound):
		if c.State == meta.GCMarked {
			if err := g.store.DropMarkedCandidate(ctx, c); err != nil {
				return fmt.Errorf("gc: dropping the missing candidate %s: %w", c.Digest, err)
			}
			r.skip(SkipMissing)
			return nil
		}
		// An expired deleting row whose delete landed: A, a no-op
		// delete and B clear it.
	case err != nil:
		return fmt.Errorf("gc: stat %s: %w", c.Digest, err)
	case r.young(info.ModTime):
		r.skip(meta.GCSkipNotYet)
		return nil
	}
	t0 := g.now()
	dec, err := g.store.DecideBlobDelete(ctx, c, r.rep.ID, g.cfg.SweepDelay.Std(), g.cfg.DeleteFence.Std())
	if err != nil {
		return fmt.Errorf("gc: deciding %s: %w", c.Digest, err)
	}
	if !dec.Proceed {
		r.skip(dec.Reason)
		return nil
	}
	// The delete's deadline counts from t0, taken before A's BEGIN, so it
	// falls at least fence_margin before the database's deadline.
	dctx, cancel := context.WithDeadline(ctx, t0.Add(g.cfg.DeleteFence.Std()-g.cfg.FenceMargin.Std()))
	err = g.blobs.Delete(dctx, c.Digest)
	cancel()
	if err != nil {
		reason := SkipFailed
		if errors.Is(err, blob.ErrDeleteDeadline) {
			reason = meta.GCSkipDeadline
		}
		r.skip(reason)
		g.log.LogAttrs(ctx, slog.LevelWarn, "gc: delete failed; the candidate stays deleting until its deadline",
			slog.String("digest", c.Digest.String()), slog.String("error", err.Error()))
		return nil
	}
	if err := g.store.FinishBlobDelete(ctx, r.rep.ID, c.Digest, dec.Deadline); err != nil {
		return fmt.Errorf("gc: recording the delete of %s: %w", c.Digest, err)
	}
	r.rep.Deleted++
	r.rep.DeletedBytes += c.Size
	g.metrics.deleted(c.Size)
	g.log.LogAttrs(ctx, slog.LevelInfo, "gc: deleted blob", slog.Int64("run", r.rep.ID),
		slog.String("digest", c.Digest.String()), slog.Int64("size", c.Size))
	if r.req.Report != nil {
		return r.writeReport(c.Digest, c.Size, "deleted")
	}
	return nil
}

// young reports whether a blob with store mtime m is younger than min_age
// at the run's start on the database clock. A blob whose store reported no
// mtime counts as young: its age is unknown.
func (r *Run) young(m time.Time) bool {
	return m.IsZero() || m.After(r.asOf.Add(-r.g.cfg.MinAge.Std()))
}

func (r *Run) skip(reason string) {
	r.rep.Skipped[reason]++
	r.g.metrics.skipped(reason)
}

// mark lists the blob store and offers every blob older than min_age that
// is not a root to M.
func (r *Run) mark() error {
	g, ctx := r.g, r.ctx
	var after blob.Digest
	for {
		page, err := g.blobs.List(ctx, after, listPage)
		if err != nil {
			return fmt.Errorf("gc: listing the blob store: %w", err)
		}
		if len(page) == 0 {
			break
		}
		marks := make([]meta.GCMark, 0, len(page))
		for _, info := range page {
			r.rep.Listed++
			r.rep.ListedBytes += info.Size
			switch {
			case g.roots[info.Digest]:
				r.skip(SkipRoot)
			case r.young(info.ModTime):
				r.skip(meta.GCSkipNotYet)
			default:
				marks = append(marks, meta.GCMark{Digest: info.Digest, Size: info.Size, MTime: info.ModTime})
			}
		}
		if len(marks) > 0 {
			n, err := g.store.MarkBlobs(ctx, marks)
			if err != nil {
				return fmt.Errorf("gc: marking: %w", err)
			}
			r.rep.Marked += int64(n)
		}
		after = page[len(page)-1].Digest
	}
	g.metrics.listed(r.rep.Listed, r.rep.ListedBytes)
	return nil
}

// postDeleteCheck Stats every digest deleted, attempted or taken over
// within history that a registered column now references (B-3).
func (r *Run) postDeleteCheck(ctx context.Context) error {
	g := r.g
	now, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	ds, err := g.store.GCRecheckDigests(ctx, now.Add(-g.cfg.History.Std()))
	if err != nil {
		return fmt.Errorf("gc: listing digests to recheck: %w", err)
	}
	missing, err := g.missing(ctx, ds)
	if err != nil {
		return err
	}
	return g.recordDangling(ctx, missing, "post-delete check")
}

// missing returns the digests of ds the blob store does not hold.
func (g *GC) missing(ctx context.Context, ds []blob.Digest) ([]blob.Digest, error) {
	var out []blob.Digest
	have := blob.Lookup(len(ds), func(i int) (bool, error) { return g.blobs.Exists(ctx, ds[i]) })
	for i, d := range ds {
		if err := have[i].Err; err != nil {
			return nil, fmt.Errorf("gc: checking %s: %w", d, err)
		}
		if !have[i].Val {
			out = append(out, d)
		}
	}
	return out, nil
}

// recordDangling blocks delete runs, alerts and audits when missing is
// not empty.
func (g *GC) recordDangling(ctx context.Context, missing []blob.Digest, by string) error {
	g.metrics.dangling(len(missing))
	if len(missing) == 0 {
		return nil
	}
	reason := fmt.Sprintf("%s: %d referenced blobs missing, first %s", by, len(missing), missing[0])
	for _, d := range missing {
		g.log.LogAttrs(ctx, slog.LevelError, "gc: dangling blob reference", slog.String("digest", d.String()), slog.String("found_by", by))
	}
	if err := g.store.SetGCDangling(ctx, reason); err != nil {
		return fmt.Errorf("gc: recording dangling references: %w", err)
	}
	g.auditEvent(ctx, "system", "dangling", reason)
	return fmt.Errorf("%w: %s", ErrDangling, reason)
}

// Check is the full scan for dangling references: it Stats every digest a
// registered column references. A clean scan clears the dangling block
// that was there when it began; a dirty one sets it. It returns the
// missing digests.
func (g *GC) Check(ctx context.Context) ([]blob.Digest, error) {
	if g.blobs == nil {
		return nil, ErrUnsupported
	}
	seq, err := g.danglingSeq(ctx)
	if err != nil {
		return nil, err
	}
	var missing []blob.Digest
	err = g.eachReferenced(ctx, blob.Digest{}, listPage, func(ds []blob.Digest) error {
		m, err := g.missing(ctx, ds)
		missing = append(missing, m...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return missing, g.settleDangling(ctx, missing, seq)
}

// danglingSeq reads which dangling block a full scan may clear. It is read
// before the scan lists anything.
func (g *GC) danglingSeq(ctx context.Context) (int64, error) {
	st, err := g.store.GCState(ctx)
	if err != nil {
		return 0, fmt.Errorf("gc: reading the GC state: %w", err)
	}
	return st.DanglingSeq, nil
}

// eachReferenced calls f with every digest a registered column references
// after after, in ascending order, at most page at a time.
func (g *GC) eachReferenced(ctx context.Context, after blob.Digest, page int, f func([]blob.Digest) error) error {
	for {
		ds, err := g.store.ListReferencedDigests(ctx, after, page)
		if err != nil {
			return fmt.Errorf("gc: listing referenced digests: %w", err)
		}
		if len(ds) == 0 {
			return nil
		}
		if err := f(ds); err != nil {
			return err
		}
		after = ds[len(ds)-1]
	}
}

// settleDangling sets the dangling block after a full scan that found
// missing. After one that found nothing it clears the block that was there
// when the scan began, which seq names (danglingSeq). A block set since is
// another scan's or a delete run's finding, which this scan may have
// passed too early to see: it stays, and the scan fails with ErrDangling.
func (g *GC) settleDangling(ctx context.Context, missing []blob.Digest, seq int64) error {
	if len(missing) > 0 {
		err := g.recordDangling(ctx, missing, "gc check")
		if errors.Is(err, ErrDangling) {
			err = nil
		}
		return err
	}
	cleared, err := g.store.ClearGCDangling(ctx, seq)
	if err != nil {
		return fmt.Errorf("gc: clearing the dangling block: %w", err)
	}
	if cleared {
		g.metrics.dangling(0)
		g.auditEvent(ctx, "system", "dangling-cleared", "gc check found no dangling reference")
		return nil
	}
	st, err := g.store.GCState(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the GC state: %w", err)
	}
	if st.Dangling != "" {
		return fmt.Errorf("%w: %s; this scan found nothing missing, but that was recorded while it ran: check again", ErrDangling, st.Dangling)
	}
	g.metrics.dangling(0)
	return nil
}

// Explanation is what holds or concerns one digest.
type Explanation struct {
	meta.GCExplanation
	// Root reports a static root.
	Root bool `json:"root"`
	// Stored reports whether the blob store holds it, with its size and
	// mtime.
	Stored  bool      `json:"stored"`
	Size    int64     `json:"size,omitempty"`
	ModTime time.Time `json:"mod_time,omitzero"`
}

// Explain reports every reference, pin, root and candidate state of d.
func (g *GC) Explain(ctx context.Context, d blob.Digest) (Explanation, error) {
	if g.blobs == nil {
		return Explanation{}, ErrUnsupported
	}
	e, err := g.store.ExplainBlob(ctx, d)
	if err != nil {
		return Explanation{}, err
	}
	out := Explanation{GCExplanation: e, Root: g.roots[d]}
	info, err := g.stat(ctx, d)
	switch {
	case errors.Is(err, blob.ErrNotFound):
	case err != nil:
		return Explanation{}, fmt.Errorf("gc: stat %s: %w", d, err)
	default:
		out.Stored, out.Size, out.ModTime = true, info.Size, info.ModTime
	}
	return out, nil
}

// ResetMarker rewrites the ownership marker for this database, at its
// current epoch: after an operator has checked a refusal (a restore, a
// moved store). It takes the GC lock.
func (g *GC) ResetMarker(ctx context.Context, principal string) error {
	return g.locked(ctx, func(ctx context.Context) error {
		st, err := g.store.GCState(ctx)
		if err != nil {
			return fmt.Errorf("gc: reading the GC state: %w", err)
		}
		if err := g.writeMarker(ctx, identity(st, st.Epoch)); err != nil {
			return err
		}
		g.auditEvent(ctx, principal, "reset-marker", fmt.Sprintf("marker rewritten at epoch %d", st.Epoch))
		return nil
	})
}

// ResetEnforce switches off the reference trigger (E-1), for a rollback to
// a release without the guard. It takes the GC lock, so it refuses while
// a run holds it.
func (g *GC) ResetEnforce(ctx context.Context, principal string) error {
	return g.locked(ctx, func(ctx context.Context) error {
		if err := g.store.SetGCEnforce(ctx, false); err != nil {
			return fmt.Errorf("gc: switching off reference enforcement: %w", err)
		}
		g.auditEvent(ctx, principal, "reset-enforce", "blob reference enforcement switched off")
		return nil
	})
}

func (g *GC) locked(ctx context.Context, f func(context.Context) error) error {
	if g.blobs == nil {
		return ErrUnsupported
	}
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, g.store, meta.LockBlobGC)
	if err != nil {
		return fmt.Errorf("gc: taking the lock: %w", err)
	}
	if !ok {
		return ErrBusy
	}
	defer unlock()
	return f(lockCtx)
}

// PurgePins removes expired pins under LockBlobPinGC and updates the pins
// gauge; another replica holding the lock is not an error.
func (g *GC) PurgePins(ctx context.Context) (err error) {
	release, ok, err := g.store.TryLock(ctx, meta.LockBlobPinGC)
	if err != nil {
		return fmt.Errorf("gc: taking the pin purge lock: %w", err)
	}
	if !ok {
		return nil
	}
	defer release()
	start := time.Now()
	defer func() { g.jobs.Done(ctx, jobs.PinPurge, start, err) }()
	if _, err := g.store.PurgeExpiredPins(ctx); err != nil {
		return fmt.Errorf("gc: purging expired pins: %w", err)
	}
	n, err := g.store.LivePinCount(ctx)
	if err != nil {
		return fmt.Errorf("gc: counting pins: %w", err)
	}
	g.metrics.pins(n)
	return nil
}

// ReleasePins releases every pin of owner (meta.BlobGC.ReleasePins) for
// an operator, typically those a stopped replication round, import or
// export left behind, and audits it. It does not need the GC lock.
func (g *GC) ReleasePins(ctx context.Context, owner, principal string) (int64, error) {
	n, err := g.store.ReleasePins(ctx, owner)
	if err != nil {
		return 0, fmt.Errorf("gc: releasing the pins of %q: %w", owner, err)
	}
	g.auditEvent(ctx, principal, "release-pins", fmt.Sprintf("released %d pins of %q", n, owner))
	return n, nil
}

// PinPurgeInterval is how often RunPinPurge purges expired pins; a
// variable for tests.
var PinPurgeInterval = time.Hour

// RunPinPurge purges expired pins every PinPurgeInterval until ctx ends.
// It runs whether or not GC is enabled: pins are always written.
func (g *GC) RunPinPurge(ctx context.Context) {
	g.every(ctx, PinPurgeInterval, func(ctx context.Context) {
		if err := g.PurgePins(ctx); err != nil {
			g.log.LogAttrs(ctx, slog.LevelWarn, "gc: pin purge failed", slog.String("error", err.Error()))
		}
	})
}

// RunScheduled runs GC in the configured mode every gc.interval until ctx
// ends, when gc.enabled is set; a run another replica holds is skipped.
func (g *GC) RunScheduled(ctx context.Context) {
	if !g.cfg.Enabled {
		return
	}
	g.every(ctx, g.cfg.Interval.Std(), func(ctx context.Context) {
		r, err := g.Start(ctx, Request{Mode: g.cfg.Mode, Trigger: TriggerSchedule})
		switch {
		case errors.Is(err, ErrBusy):
			g.log.LogAttrs(ctx, slog.LevelDebug, "gc: another replica is running")
		case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		case err != nil:
			g.log.LogAttrs(ctx, slog.LevelWarn, "gc: scheduled run failed to start", slog.String("error", err.Error()))
		default:
			_, _ = r.Wait()
		}
	})
	g.Shutdown()
}

func (g *GC) every(ctx context.Context, d time.Duration, f func(context.Context)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f(ctx)
		}
	}
}

// ActionBlobGC is the audit action of GC events.
const ActionBlobGC = "blob-gc"

// auditEcosystem is the Coordinates.Ecosystem of GC audit events, which
// concern no package.
const auditEcosystem = "gc"

func (g *GC) auditRun(ctx context.Context, rep meta.GCRun) {
	reason := fmt.Sprintf("run %d mode=%s trigger=%s listed=%d eligible=%d marked=%d deleted=%d deleted_bytes=%d force=%t",
		rep.ID, rep.Mode, rep.Trigger, rep.Listed, rep.Eligible, rep.Marked, rep.Deleted, rep.DeletedBytes, rep.Forced)
	if rep.Error != "" {
		reason += " error=" + rep.Error
	}
	g.auditEvent(ctx, rep.Principal, "run", reason)
}

func (g *GC) auditEvent(ctx context.Context, principal, what, reason string) {
	if g.audit == nil {
		return
	}
	err := g.audit.Activity(ctx, audit.Request{Principal: principal}, audit.Activity{
		Action:      ActionBlobGC,
		Coordinates: coord.Coordinates{Ecosystem: auditEcosystem, Name: what},
		Reason:      reason,
	})
	if err != nil {
		g.log.LogAttrs(ctx, slog.LevelWarn, "gc: audit failed", slog.String("error", err.Error()))
	}
}

// Runs returns the newest runs first, at most limit.
func (g *GC) Runs(ctx context.Context, limit int) ([]meta.GCRun, error) {
	return g.store.ListGCRuns(ctx, limit)
}

// RunByID returns one run, or an error wrapping meta.ErrNotFound.
func (g *GC) RunByID(ctx context.Context, id int64) (meta.GCRun, error) {
	return g.store.GetGCRun(ctx, id)
}
