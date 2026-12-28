// Package retention deletes old content by rule (ADR 0040). Each
// repository opts in with a retention block, and a proxy with a cache
// budget (cache.max_bytes) is evicted down to it (ADR 0044); a run plans
// every unit of every such repository, refuses where the brake or arming
// says so, and applies the rest one unit per transaction through the
// metadata store's conditional deletes, which re-check the plan under the
// unit's lock.
// Retention removes rows only: blob garbage collection (ADR 0038)
// reclaims the bytes no row references any more.
package retention

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/trash"
)

// Errors a run fails with.
var (
	// ErrBusy: another run (on this or another replica) holds the lock.
	ErrBusy = errors.New("retention: another run holds the lock")
	// ErrClockSkew: this process's clock and the database's differ by
	// more than MaxClockSkew.
	ErrClockSkew = errors.New("retention: clock skew with the database")
	// ErrUnknownRepo: a run or explain named a repository without a
	// retention block.
	ErrUnknownRepo = errors.New("retention: no such repository with a retention block")
)

// MaxClockSkew is the largest difference between this process's clock and
// the database's that a run accepts: access touches carry the replicas'
// clocks, cutoffs the database's.
const MaxClockSkew = time.Minute

// Run triggers, as retention_runs records them.
const (
	TriggerSchedule = "schedule"
	TriggerCLI      = "cli"
	TriggerAPI      = "api"
	// TriggerEvict and TriggerFill are eviction runs (ADR 0044, section
	// 4a): a proxy's cache.evict_interval came round, or a cache fill took
	// it over its budget.
	TriggerEvict = "evict"
	TriggerFill  = "fill"
)

// errEvictBusy: an eviction run found another run evicting the proxy.
var errEvictBusy = errors.New("retention: another run is evicting the proxy")

// keptAtTarget is why a unit nominated for eviction was kept: the proxy
// was at its target by the time the unit's turn came.
const keptAtTarget = "cache at its target"

// itemBatch is the number of items written per AddRetentionItems.
const itemBatch = 500

// Store is the metadata store retention needs.
type Store interface {
	meta.Retention
	meta.Hosted
	meta.Search
	meta.Locker
	ListPackages(ctx context.Context, f meta.PackageFilter) ([]string, error)
	GCClock(ctx context.Context) (time.Time, error)
	GetUsage(ctx context.Context, repo string) (meta.RepoUsage, error)
	RecentBuildUnits(ctx context.Context, repo string, last int) ([]meta.BuildUnit, error)
}

// BlobReader opens a stored blob (blob.Store's Get).
type BlobReader interface {
	Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error)
}

// Options configure a Retention.
type Options struct {
	// Config is the retention block (validated).
	Config config.Retention
	// Store is the metadata store. Required.
	Store Store
	// Repositories returns the repositories in effect (the file's and the
	// runtime ones, defaults applied). Required.
	Repositories func() []config.Repository
	// RepositoriesComplete reports whether Repositories returns every
	// repository there is: false while some are yet to load (the runtime
	// repositories, before their first load). Eviction on its own
	// schedule waits for it before it removes the eviction arming of
	// proxies it does not see. Nil means always complete.
	RepositoriesComplete func() bool
	// Latest computes npm's "latest" of versions when a package has no
	// such dist-tag; the version it picks is protected. Nil protects
	// none.
	Latest func(versions []string) string
	// Flush writes this replica's buffered downloads before a run plans,
	// so they count. Optional.
	Flush func(ctx context.Context) error
	// Blobs reads the POMs of the timestamped builds of hosted Maven
	// SNAPSHOT versions (keep_snapshot_builds, ADR 0049): a build counts
	// toward the builds kept only when its POM says it is complete.
	// Without it no build counts and keep_snapshot_builds deletes
	// nothing.
	Blobs BlobReader
	// Trash, when set, keeps what a run deletes from a hosted repository
	// the trash is on for (ADR 0137), restorable until it expires there.
	// Nil: a retention delete is final.
	Trash *trash.Service
	// Audit records deletions and runs. Optional.
	Audit *audit.Recorder
	// Metrics receives the run's metrics. Optional.
	Metrics *Metrics
	// Logger receives progress and failures; nil discards.
	Logger *slog.Logger
	// Now is this process's clock; nil is time.Now.
	Now func() time.Time
}

// Retention runs retention. It is safe for concurrent use: runs are
// serialised by the retention lock.
type Retention struct {
	cfg     config.Retention
	store   Store
	repos   func() []config.Repository
	latest  func([]string) string
	blobs   BlobReader
	flush   func(context.Context) error
	trash   *trash.Service
	audit   *audit.Recorder
	metrics *Metrics
	log     *slog.Logger
	now     func() time.Time

	// beforeApply, when set, is called before each unit is applied: the
	// tests' window between plan and apply.
	beforeApply func(u unit)

	wg   sync.WaitGroup
	bgMu sync.Mutex
	bg   context.Context

	// evictMu guards the state of eviction on its own schedule
	// (evictor.go).
	evictMu sync.Mutex
	// filled are the proxies a cache fill was reported for since the last
	// check.
	filled map[string]bool
	// evictState is, by proxy, when its budget was last checked and what
	// its last eviction run did.
	evictState map[string]evictState
	// evictKnown are the proxies evicted on their own schedule at the
	// last tick; evictPending those seen to leave it whose eviction
	// arming is not yet removed; evictSynced is set once this replica
	// has cleaned up eviction arming.
	evictKnown   map[string]bool
	evictPending map[string]bool
	evictSynced  bool
	// complete is Options.RepositoriesComplete.
	complete func() bool
}

// New returns a Retention.
func New(o Options) (*Retention, error) {
	if o.Store == nil || o.Repositories == nil {
		return nil, errors.New("retention: Options.Store and Options.Repositories are required")
	}
	r := &Retention{cfg: o.Config, store: o.Store, repos: o.Repositories, latest: o.Latest, blobs: o.Blobs, flush: o.Flush,
		trash: o.Trash, audit: o.Audit, metrics: o.Metrics, log: o.Logger, now: o.Now, complete: o.RepositoriesComplete}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r, nil
}

// Request asks for one run.
type Request struct {
	// Mode is meta.RetentionModeDryRun (the default when empty) or
	// meta.RetentionModeDelete.
	Mode string
	// Force overrides the brake and arming.
	Force bool
	// Repo, when set, limits the run to one repository.
	Repo string
	// Evict makes this an eviction run (ADR 0044, section 4a): it holds
	// the eviction lock instead of retention's, works only on the proxies
	// named in Repos that have a cache budget, and applies no retention
	// criteria, only eviction, with the same mode, arming and brake.
	Evict bool
	// Repos are the proxies an eviction run works on.
	Repos []string
	// Trigger and Principal are recorded with the run; Principal
	// defaults to "system".
	Trigger   string
	Principal string
	// OwnerUserID is the user who owns the token Principal names (ADR
	// 0062); 0 for none. The run\'s audit events carry it.
	OwnerUserID int64
	// Report, when set, receives one JSON line per item the run records.
	Report io.Writer
}

// Run is a run that holds the lock and has been recorded.
type Run struct {
	r      *Retention
	ctx    context.Context
	unlock func()
	req    Request
	rep    meta.RetentionRun
	err    error
	// asOf is the database clock when the run started.
	asOf  time.Time
	since time.Time
	// dryRun is set when the run deletes nothing: its mode, or a refusal.
	dryRun bool
}

// ID is the run's retention_runs id.
func (run *Run) ID() int64 { return run.rep.ID }

// Start takes the lock and records a run without running it: call Wait
// (or Background) next. It fails with ErrBusy when another run holds the
// lock.
func (r *Retention) Start(ctx context.Context, req Request) (*Run, error) {
	if req.Mode == "" {
		req.Mode = meta.RetentionModeDryRun
	}
	if req.Mode != meta.RetentionModeDryRun && req.Mode != meta.RetentionModeDelete {
		return nil, fmt.Errorf("retention: mode %q is not %s or %s: %w", req.Mode, meta.RetentionModeDryRun, meta.RetentionModeDelete, meta.ErrInvalid)
	}
	if req.Force && req.Mode != meta.RetentionModeDelete {
		return nil, fmt.Errorf("retention: force needs delete mode: %w", meta.ErrInvalid)
	}
	if req.Evict && req.Repo != "" {
		return nil, fmt.Errorf("retention: an eviction run names its repositories in Repos: %w", meta.ErrInvalid)
	}
	if req.Repo != "" && !slices.ContainsFunc(r.blocks(), func(c config.Repository) bool { return c.Name == req.Repo }) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownRepo, req.Repo)
	}
	if req.Principal == "" {
		req.Principal = "system"
	}
	if req.Trigger == "" {
		req.Trigger = TriggerCLI
	}
	lock := meta.LockRetention
	if req.Evict {
		lock = meta.LockEviction
	}
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, r.store, lock)
	if err != nil {
		return nil, fmt.Errorf("retention: taking the lock: %w", err)
	}
	if !ok {
		return nil, ErrBusy
	}
	rep := meta.RetentionRun{Mode: req.Mode, Trigger: req.Trigger, Principal: req.Principal, State: meta.RetentionRunning, Forced: req.Force}
	if rep.ID, err = r.store.StartRetentionRun(lockCtx, rep); err != nil {
		unlock()
		return nil, fmt.Errorf("retention: recording the run: %w", err)
	}
	return &Run{r: r, ctx: lockCtx, unlock: unlock, req: req, rep: rep, dryRun: req.Mode == meta.RetentionModeDryRun}, nil
}

// Wait runs run to completion and returns its report.
func (run *Run) Wait() (meta.RetentionRun, error) {
	run.run()
	return run.rep, run.err
}

// Background runs run in a goroutine; Shutdown waits for it.
func (run *Run) Background() {
	run.r.wg.Go(func() { _, _ = run.Wait() })
}

// Bind sets the context background runs start under (the server's
// background context, cancelled at shutdown).
func (r *Retention) Bind(ctx context.Context) {
	r.bgMu.Lock()
	defer r.bgMu.Unlock()
	r.bg = ctx
}

// StartBackground starts a run under the bound context and returns its id
// at once. It fails as Start does.
func (r *Retention) StartBackground(req Request) (int64, error) {
	r.bgMu.Lock()
	ctx := r.bg
	r.bgMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = audit.WithOwner(ctx, req.Principal, req.OwnerUserID)
	run, err := r.Start(ctx, req)
	if err != nil {
		return 0, err
	}
	run.Background()
	return run.ID(), nil
}

// Shutdown waits for background runs.
func (r *Retention) Shutdown() { r.wg.Wait() }

// Do starts and waits for one run.
func (r *Retention) Do(ctx context.Context, req Request) (meta.RetentionRun, error) {
	run, err := r.Start(ctx, req)
	if err != nil {
		return meta.RetentionRun{}, err
	}
	return run.Wait()
}

// repository returns the repository name with a retention block.
func (r *Retention) repository(name string) (config.Repository, bool) {
	for _, repo := range r.repos() {
		if repo.Name == name && ((repo.Retention != nil && repo.Type != config.TypeGroup) || evicts(repo)) {
			return repo, true
		}
	}
	return config.Repository{}, false
}

// blocks returns the repositories a run works on, by name: those with a
// retention block, and proxies with a cache budget to evict down to.
func (r *Retention) blocks() []config.Repository {
	var out []config.Repository
	for _, repo := range r.repos() {
		if (repo.Retention != nil && repo.Type != config.TypeGroup) || evicts(repo) {
			out = append(out, repo)
		}
	}
	slices.SortFunc(out, func(a, b config.Repository) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (run *Run) run() {
	r := run.r
	start := r.now()
	defer run.unlock()
	run.err = run.steps()
	run.rep.State = meta.RetentionDone
	if run.err != nil {
		run.rep.State = meta.RetentionFailed
		run.rep.Error = run.err.Error()
		r.log.LogAttrs(run.ctx, slog.LevelError, "retention: run failed", slog.Int64("run", run.rep.ID), slog.String("error", run.rep.Error))
	}
	ctx := context.WithoutCancel(run.ctx)
	// Unlock before recording: a client that sees the run finished may start
	// the next one at once, which must not find the lock still held.
	run.unlock()
	if err := r.store.FinishRetentionRun(ctx, run.rep); err != nil {
		r.log.LogAttrs(ctx, slog.LevelError, "retention: recording the run's outcome", slog.Int64("run", run.rep.ID), slog.String("error", err.Error()))
		if run.err == nil {
			run.err = err
		}
	}
	if run.req.Evict {
		// Not a retention run: it must not look like one to an alert on
		// retention's last success.
		r.metrics.evictionRun(run.rep.Trigger, run.err == nil)
	} else {
		r.metrics.run(run.rep, run.err == nil, r.now().Sub(start), r.now())
	}
	r.auditRun(ctx, run.rep)
	var deleted int64
	for _, s := range run.rep.Summary.Repos {
		deleted += s.Deleted
	}
	r.log.LogAttrs(ctx, slog.LevelInfo, "retention: run finished", slog.Int64("run", run.rep.ID), slog.String("mode", run.rep.Mode),
		slog.Int("repositories", len(run.rep.Summary.Repos)), slog.Int64("deleted", deleted), slog.Bool("forced", run.rep.Forced))
}

func (run *Run) steps() error {
	r, ctx := run.r, run.ctx
	db, err := r.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("retention: reading the database clock: %w", err)
	}
	if skew := r.now().Sub(db); skew > MaxClockSkew || skew < -MaxClockSkew {
		return fmt.Errorf("%w: %v (at most %v)", ErrClockSkew, skew.Round(time.Millisecond), MaxClockSkew)
	}
	run.asOf = db
	if run.since, err = r.store.AccessTrackingSince(ctx); err != nil {
		return fmt.Errorf("retention: reading the access tracking start: %w", err)
	}
	if !run.dryRun {
		// Replicas of an earlier release neither record downloads nor bump
		// oci_tags.updated_at: delete mode waits until they are gone
		// (ADR 0038's P-9 gate, with retention's own tag).
		names, err := r.store.PreRetentionSessions(ctx)
		if err != nil {
			return fmt.Errorf("retention: listing database sessions: %w", err)
		}
		if len(names) > 0 {
			run.rep.Summary.Refused = fmt.Sprintf("sessions of an earlier release are connected (%s); finish the rollout first", strings.Join(names, ", "))
			run.dryRun = true
		}
	}
	if r.flush != nil {
		if err := r.flush(ctx); err != nil {
			r.log.LogAttrs(ctx, slog.LevelWarn, "retention: flushing this replica's downloads", slog.String("error", err.Error()))
		}
	}
	var errs []error
	for _, repo := range r.blocks() {
		if run.req.Repo != "" && repo.Name != run.req.Repo {
			continue
		}
		// The opt-in is read again here, from the configuration in effect
		// now: a proxy whose evict_interval was removed since the check
		// that named it is left alone.
		if run.req.Evict && (repo.CacheEvictInterval() <= 0 || !slices.Contains(run.req.Repos, repo.Name)) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("retention: %w", context.Cause(ctx))
		}
		sum, err := run.repository(repo)
		if errors.Is(err, errEvictBusy) {
			continue
		}
		if err != nil {
			sum.Error = err.Error()
			errs = append(errs, fmt.Errorf("retention: repository %s: %w", repo.Name, err))
		}
		run.rep.Summary.Repos = append(run.rep.Summary.Repos, sum)
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(append(errs, fmt.Errorf("retention: %w", context.Cause(ctx)))...)
	}
	if !run.dryRun && !run.req.Evict {
		// An eviction run leaves the sweeps to retention's own runs.
		if err := run.sweep(); err != nil {
			errs = append(errs, err)
		}
	}
	if run.req.Repo == "" && !run.req.Evict {
		// A repository whose block was removed loses its arming: a block
		// added back must be armed again.
		if err := r.store.PruneRetentionArming(ctx, r.armKeys()); err != nil {
			errs = append(errs, fmt.Errorf("retention: pruning arming: %w", err))
		}
	}
	if err := r.store.PurgeRetentionHistory(ctx, run.asOf.Add(-r.cfg.History.Std())); err != nil {
		errs = append(errs, fmt.Errorf("retention: purging history: %w", err))
	}
	return errors.Join(errs...)
}

// armHash is what arming watches for a repository: its block and
// everything else that changes what the block selects (its type and
// format, retention.min_age, its immutable tag patterns, its cache
// budget). A change to any of them re-arms the block.
func (r *Retention) armHash(repo config.Repository) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00", repo.Type, repo.Format, repo.Retention.Hash(), r.cfg.MinAge.Std())
	if repo.OCI != nil {
		for _, p := range repo.OCI.ImmutableTags {
			fmt.Fprintf(h, "%s\x00", p)
		}
	}
	if c := repo.CacheBytes(); c > 0 && repo.Type == config.TypeProxy {
		// Only when set, so that the hash of every repository without a
		// budget stays what it was before budgets existed.
		fmt.Fprintf(h, "cache.max_bytes\x00%d\x00", c)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// sweepLimit is the number of access rows one sweep statement removes.
const sweepLimit = 1000

// sweep removes the access rows of units deleted some other way, and the
// attestations and SBOMs of coordinates nothing holds any more, whether
// retention, an admin or an unpublish deleted them.
func (run *Run) sweep() error {
	r, ctx := run.r, run.ctx
	before := run.asOf.Add(-r.cfg.MinAge.Std())
	for _, repo := range r.repos() {
		kind := unitKind(repo)
		if kind == "" {
			continue
		}
		for {
			n, err := r.store.SweepOrphanAccess(ctx, repo.Name, kind, before, sweepLimit)
			if err != nil {
				return fmt.Errorf("retention: sweeping access rows of %s: %w", repo.Name, err)
			}
			run.rep.Summary.OrphanAccess += n
			if n < sweepLimit {
				break
			}
		}
	}
	n, err := r.store.SweepOrphanFacts(ctx, run.asOf.Add(-r.cfg.FactsGrace.Std()))
	if err != nil {
		return fmt.Errorf("retention: sweeping facts: %w", err)
	}
	run.rep.Summary.Facts = n
	return nil
}

// unitKind is what a repository's access rows name, "" for a group.
func unitKind(repo config.Repository) string {
	switch {
	case repo.Type == config.TypeProxy:
		return meta.RetentionKindCached
	case repo.Type != config.TypeHosted:
		return ""
	case repo.Format == config.FormatOCI:
		return meta.RetentionKindManifest
	case repo.Format == config.FormatGeneric:
		return meta.RetentionKindFile
	default:
		return meta.RetentionKindVersion
	}
}

func (run *Run) planner(repo config.Repository) *planner {
	r := run.r
	block := repo.Retention
	if block == nil {
		// A proxy with only a cache budget: no criteria, no protections.
		block = &config.RepositoryRetention{}
	}
	return &planner{repo: repo, block: block, store: r.store, blobs: r.blobs, asOf: run.asOf,
		minAgeCut: run.asOf.Add(-r.cfg.MinAge.Std()), since: run.since, latest: r.latest}
}

// Plan returns the units of every package of repo with their decisions.
func (run *Run) plan(p *planner) (units []unit, considered int64, err error) {
	ctx, repo := run.ctx, p.repo
	if err := p.loadBuilds(ctx); err != nil {
		return nil, 0, err
	}
	batch := run.r.cfg.Batch
	add := func(us []unit) {
		for _, u := range us {
			if u.kind != meta.RetentionKindBlobLink {
				considered++
			}
			if u.nominated() || u.protected() {
				units = append(units, u)
			}
		}
	}
	switch unitKind(repo) {
	case meta.RetentionKindVersion:
		after := ""
		for {
			names, err := run.r.store.ListHostedNames(ctx, meta.HostedNameFilter{Repo: repo.Name, After: after, Limit: batch})
			if err != nil {
				return nil, 0, err
			}
			for _, name := range names {
				if !p.inScope(name) {
					continue
				}
				us, err := p.planHostedPackage(ctx, name)
				if err != nil {
					return nil, 0, err
				}
				add(us)
			}
			if len(names) < batch {
				return units, considered, nil
			}
			after = names[len(names)-1]
		}
	case meta.RetentionKindFile:
		var files []meta.RetentionHostedFile
		after := ""
		for {
			page, err := run.r.store.RetentionHostedFiles(ctx, repo.Name, after, batch)
			if err != nil {
				return nil, 0, err
			}
			files = append(files, page...)
			if len(page) < batch {
				break
			}
			after = page[len(page)-1].Path
		}
		add(p.planGeneric(files))
		return units, considered, nil
	case meta.RetentionKindCached:
		after := ""
		for {
			names, err := run.r.store.ListPackages(ctx, meta.PackageFilter{Repo: repo.Name, After: after, Limit: batch})
			if err != nil {
				return nil, 0, err
			}
			for _, name := range names {
				if !p.inScope(name) {
					continue
				}
				us, err := p.planCachedPackage(ctx, name)
				if err != nil {
					return nil, 0, err
				}
				add(us)
			}
			if len(names) < batch {
				return units, considered, nil
			}
			after = names[len(names)-1]
		}
	default:
		after := ""
		for {
			names, err := run.r.store.ListOCINames(ctx, repo.Name, after, batch)
			if err != nil {
				return nil, 0, err
			}
			for _, name := range names {
				if !p.inScope(name) || p.protectedPackage(name) != "" {
					continue
				}
				img, err := run.r.store.RetentionOCIImage(ctx, repo.Name, name)
				if err != nil {
					return nil, 0, err
				}
				considered += int64(len(img.Tags) + len(img.Manifests))
				for _, u := range p.planOCIImage(name, img) {
					if u.nominated() || u.protected() {
						units = append(units, u)
					}
				}
			}
			if len(names) < batch {
				return units, considered, nil
			}
			after = names[len(names)-1]
		}
	}
}

// offlineBrake is why a run deletes nothing from an offline proxy.
const offlineBrake = "the proxy is offline (upstream.offline): what is deleted could not be fetched again"

// repository plans and, unless it only reports, applies repo's block.
func (run *Run) repository(repo config.Repository) (meta.RetentionRepoSummary, error) {
	r, ctx := run.r, run.ctx
	b := repo.Retention
	armKey, armHash := repo.Name, r.armHash(repo)
	if run.req.Evict {
		// An eviction run shows nothing of the block's criteria: it arms
		// eviction only, under a key of its own.
		armKey, armHash = evictArmKey(repo.Name), r.evictArmHash(repo)
	}
	sum := meta.RetentionRepoSummary{Repo: repo.Name, Hash: armHash}
	since, err := r.store.ArmRetention(ctx, armKey, sum.Hash, run.asOf)
	if err != nil {
		return sum, fmt.Errorf("arming: %w", err)
	}
	sum.ArmedSince = since
	sum.Armed = !run.asOf.Before(since.Add(r.cfg.ArmAfter.Std())) || run.req.Force
	p := run.planner(repo)
	var units []unit
	var considered int64
	if b != nil && !run.req.Evict {
		var err error
		if units, considered, err = run.plan(p); err != nil {
			return sum, fmt.Errorf("planning: %w", err)
		}
	}
	evicting := evicts(repo)
	if evicting && !run.dryRun {
		// One run at a time evicts a proxy (evictLockName). When another
		// holds it, that run is doing this work: a retention run goes on
		// with the block's own criteria, an eviction run leaves the
		// proxy out.
		_, unlock, ok, err := meta.TryLockContext(ctx, r.store, evictLockName(repo.Name))
		switch {
		case err != nil:
			return sum, fmt.Errorf("taking the eviction lock: %w", err)
		case ok:
			defer unlock()
		default:
			evicting = false
			r.log.LogAttrs(ctx, slog.LevelInfo, "retention: another run is evicting the proxy; eviction left to it",
				slog.String("repo", repo.Name), slog.Int64("run", run.rep.ID))
			if run.req.Evict {
				return sum, errEvictBusy
			}
		}
	}
	if evicting {
		evict, n, err := run.planEviction(p, units)
		if err != nil {
			return sum, fmt.Errorf("planning eviction: %w", err)
		}
		// A version the block kept and eviction nominates is one unit:
		// drop the block's copy, so the summary counts it once.
		evicted := make(map[string]bool, len(evict))
		for _, u := range evict {
			evicted[unitKey(u)] = true
		}
		units = slices.DeleteFunc(units, func(u unit) bool { return evicted[unitKey(u)] })
		units = append(units, evict...)
		considered = max(considered, n)
	}
	sum.Considered = considered
	var nominated []unit
	for _, u := range units {
		if u.nominated() {
			nominated = append(nominated, u)
			sum.Delete++
			sum.Bytes += u.bytes
		} else {
			sum.Protected++
		}
	}
	sum.DryRun = run.dryRun || (b != nil && b.DryRun)
	if !sum.DryRun && !sum.Armed {
		sum.DryRun = true
		r.metrics.unarmed(repo.Name)
	}
	if brake := run.brake(sum.Delete, considered); brake != "" && !sum.DryRun {
		sum.Brake, sum.DryRun = brake, true
		r.metrics.braked(repo.Name)
		r.log.LogAttrs(ctx, slog.LevelWarn, "retention: the brake refuses to delete", slog.String("repo", repo.Name), slog.String("brake", brake))
	}
	if repo.Upstream.Offline && sum.Delete > 0 && !sum.DryRun {
		// What an offline proxy deletes it cannot fetch again (ADR 0076).
		// It fetches nothing either, so its cache does not grow meanwhile.
		sum.Brake, sum.DryRun = offlineBrake, true
	}
	items := newItemWriter(run, repo.Name)
	for _, u := range units {
		if u.protected() {
			items.add(u, meta.RetentionProtected, u.protectedBy)
		}
	}
	if sum.DryRun {
		for _, u := range nominated {
			items.add(u, meta.RetentionWouldDelete, u.deleteReason)
		}
		return sum, items.flush()
	}
	perPackage := b != nil && b.Audit == config.RetentionAuditPerPackage
	packages := map[string]*packageTally{}
	for _, u := range nominated {
		if r.beforeApply != nil {
			r.beforeApply(u)
		}
		// A lost lock means another replica may be running: stop before
		// the next delete rather than after it.
		if err := ctx.Err(); err != nil {
			return sum, errors.Join(items.flush(), context.Cause(ctx))
		}
		if u.evict {
			// Another run (retention's, or an eviction run after a lost
			// lock) may have deleted from this proxy since the plan read
			// its usage: evict only while it is still over the target.
			use, err := r.store.GetUsage(ctx, repo.Name)
			if err != nil {
				return sum, errors.Join(items.flush(), fmt.Errorf("usage: %w", err))
			}
			if use.Bytes <= evictTarget(repo) {
				sum.KeptOnRecheck++
				r.metrics.kept(repo.Name, keptAtTarget)
				items.add(u, meta.RetentionKeptOnRecheck, keptAtTarget)
				continue
			}
		}
		// What a hosted repository loses goes to its trash when that is
		// on: a retention block is a rule somebody wrote, and a rule can
		// be wrong.
		tctx := r.trash.Context(ctx, repo.Name, meta.AuditPrincipalSystem, meta.TrashCauseRetention)
		err := u.apply(tctx)
		var k *meta.RetentionKeptError
		switch {
		case errors.As(err, &k):
			sum.KeptOnRecheck++
			r.metrics.kept(repo.Name, k.Reason)
			items.add(u, meta.RetentionKeptOnRecheck, k.Reason)
			continue
		case errors.Is(err, meta.ErrNotFound):
			// Deleted by someone else since the plan.
			continue
		case err != nil:
			return sum, errors.Join(items.flush(), fmt.Errorf("deleting %s %s %s: %w", u.kind, u.name, u.version, err))
		}
		sum.Deleted++
		r.metrics.deleted(repo.Name, u.kind, u.bytes)
		items.add(u, meta.RetentionDeleted, u.deleteReason)
		r.trash.MovedFiles(tctx, audit.Request{Repo: repo.Name, Principal: meta.AuditPrincipalSystem},
			coord.Coordinates{Ecosystem: u.eco, Name: u.name, Version: u.version}, len(u.files), u.bytes)
		run.pruneSearch(repo, u)
		if perPackage {
			t := packages[u.eco+"\x00"+u.name]
			if t == nil {
				t = &packageTally{eco: u.eco, name: u.name}
				packages[u.eco+"\x00"+u.name] = t
			}
			t.units++
			t.files += len(u.files)
			t.bytes += u.bytes
			continue
		}
		r.auditUnit(ctx, run, repo.Name, u)
	}
	keys := make([]string, 0, len(packages))
	for k := range packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r.auditPackage(ctx, run, repo.Name, packages[k])
	}
	return sum, items.flush()
}

type packageTally struct {
	eco, name string
	units     int
	files     int
	bytes     int64
}

// brake returns why the brake refuses n deletions of considered units,
// or "" (ADR 0040, section 4).
func (run *Run) brake(n, considered int64) string {
	cfg := run.r.cfg
	switch {
	case run.req.Force || n == 0:
		return ""
	case cfg.MaxDeleteUnits > 0 && n > cfg.MaxDeleteUnits:
		return fmt.Sprintf("would delete %d units, more than max_delete_units %d", n, cfg.MaxDeleteUnits)
	case float64(n) > cfg.MaxDeleteFraction*float64(considered):
		return fmt.Sprintf("would delete %d of %d units, more than max_delete_fraction %v", n, considered, cfg.MaxDeleteFraction)
	}
	return ""
}

// pruneSearch drops the search entry of a hosted package left with
// nothing (ADR 0026); a failure only leaves a stale entry, which is
// logged.
func (run *Run) pruneSearch(repo config.Repository, u unit) {
	if repo.Type != config.TypeHosted || (u.kind != meta.RetentionKindVersion && u.kind != meta.RetentionKindFile) {
		return
	}
	if err := meta.PruneSearchEntry(run.ctx, run.r.store, run.r.store, repo.Name, u.name); err != nil {
		run.r.log.LogAttrs(run.ctx, slog.LevelWarn, "retention: pruning the search entry", slog.String("repo", repo.Name),
			slog.String("name", u.name), slog.String("error", err.Error()))
	}
}

// itemWriter buffers a repository's items and writes them in batches, and
// to the run's report.
type itemWriter struct {
	run       *Run
	repo      string
	items     []meta.RetentionItem
	err       error
	reportErr error
}

func newItemWriter(run *Run, repo string) *itemWriter { return &itemWriter{run: run, repo: repo} }

// reportLine is one line of a run's JSON report.
type reportLine struct {
	Run      int64     `json:"run"`
	Repo     string    `json:"repo"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Version  string    `json:"version,omitempty"`
	Action   string    `json:"action"`
	Reason   string    `json:"reason"`
	Bytes    int64     `json:"bytes"`
	Age      time.Time `json:"age"`
	LastUsed time.Time `json:"last_used"`
}

func (w *itemWriter) add(u unit, action, reason string) {
	it := meta.RetentionItem{RunID: w.run.rep.ID, Repo: w.repo, Ecosystem: u.eco, Kind: u.kind, Name: u.name,
		Version: u.version, Action: action, Reason: reason, Bytes: u.bytes, Age: u.age, LastUsed: u.lastUse}
	if rep := w.run.req.Report; rep != nil && w.reportErr == nil {
		b, err := json.Marshal(reportLine{Run: it.RunID, Repo: it.Repo, Kind: it.Kind, Name: it.Name, Version: it.Version,
			Action: it.Action, Reason: it.Reason, Bytes: it.Bytes, Age: it.Age, LastUsed: it.LastUsed})
		if err != nil {
			w.reportErr = fmt.Errorf("writing the report: %w", err)
		} else if _, err := rep.Write(append(b, '\n')); err != nil {
			w.reportErr = fmt.Errorf("writing the report: %w", err)
		}
	}
	w.items = append(w.items, it)
	if len(w.items) >= itemBatch {
		w.write()
	}
}

func (w *itemWriter) write() {
	if len(w.items) == 0 || w.err != nil {
		w.items = w.items[:0]
		return
	}
	if err := w.run.r.store.AddRetentionItems(context.WithoutCancel(w.run.ctx), w.items); err != nil {
		w.err = fmt.Errorf("recording items: %w", err)
	}
	w.items = w.items[:0]
}

func (w *itemWriter) flush() error {
	w.write()
	return errors.Join(w.err, w.reportErr)
}
