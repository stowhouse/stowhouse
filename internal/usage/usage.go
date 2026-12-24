// Package usage reports repositories' storage usage against their limits
// and reconciles it (ADR 0044). The metadata store keeps each repository's
// usage in the transaction of every write; this package reads it for the
// admin API, the web UI and the metrics, and runs the job that recomputes
// it from the content rows and measures OCI blob links written without a
// size.
package usage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// ErrBusy is the error of a reconcile while another replica runs one.
var ErrBusy = errors.New("usage: another reconcile holds the lock")

// Limit kinds: a hosted repository's hard quota and a proxy's eviction
// budget.
const (
	KindQuota = "quota"
	KindCache = "cache"
)

// measureBatch is the number of unmeasured blob links read per page.
const measureBatch = 500

// RefreshInterval is how often the usage gauges are read from the store.
const RefreshInterval = time.Minute

// Store is the metadata store the package needs.
type Store interface {
	meta.Usage
	meta.Locker
}

// Stater reads a blob's size.
type Stater interface {
	Stat(ctx context.Context, d blob.Digest) (blob.Info, error)
}

// Options configure a Usage.
type Options struct {
	// Store is the metadata store. Required.
	Store Store
	// Blobs measures blob links without a size. Nil leaves them
	// unmeasured.
	Blobs Stater
	// Repositories returns the repositories in effect. Required.
	Repositories func() []config.Repository
	// Interval is the time between scheduled reconciles; zero never runs
	// one on a schedule.
	Interval time.Duration
	// Metrics registers the usage metrics; nil records none.
	Metrics *metrics.Registry
	// Logger receives corrections and failures; nil discards.
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// Usage reads and reconciles storage usage. It is safe for concurrent use.
type Usage struct {
	store    Store
	blobs    Stater
	repos    func() []config.Repository
	interval time.Duration
	log      *slog.Logger
	now      func() time.Time
	m        *usageMetrics
	jobs     *jobs.Recorder

	mu    sync.Mutex
	shown map[string]Entry // the gauges' series, by repository

	// ran is when this process last ran a scheduled reconcile itself
	// (Run's goroutine only).
	ran time.Time
	// measureAfter is when Run next looks for unmeasured blob links: a
	// pass that could measure none of them waits measureBackoff (Run's
	// goroutine only).
	measureAfter time.Time
}

// New returns a Usage.
func New(o Options) (*Usage, error) {
	if o.Store == nil || o.Repositories == nil {
		return nil, errors.New("usage: Options.Store and Options.Repositories are required")
	}
	u := &Usage{store: o.Store, blobs: o.Blobs, repos: o.Repositories, interval: o.Interval, log: o.Logger, now: o.Now, jobs: o.Jobs,
		shown: map[string]Entry{}}
	if u.log == nil {
		u.log = slog.New(slog.DiscardHandler)
	}
	if u.now == nil {
		u.now = time.Now
	}
	if o.Metrics != nil {
		u.m = newMetrics(o.Metrics)
	}
	return u, nil
}

// Entry is one repository's usage with its limit.
type Entry struct {
	Repo  string `json:"repo"`
	Bytes int64  `json:"bytes"`
	Files int64  `json:"files"`
	// LimitBytes is quota.max_bytes (LimitKind KindQuota) or
	// cache.max_bytes (KindCache), or 0 with LimitKind "" for none.
	LimitBytes int64  `json:"limit_bytes"`
	LimitKind  string `json:"limit_kind"`
	// ReconciledAt is when the reconcile job last recomputed it, or
	// nil.
	ReconciledAt *time.Time `json:"reconciled_at"`
	// Namespaces are the repository's namespaces (ADR 0044, amendment
	// "per-namespace quotas"), by name: from List those that have a limit
	// (quota.namespaces), whether or not they hold anything; from Get
	// also every other namespace that holds something. Never nil.
	Namespaces []NamespaceEntry `json:"namespaces"`
}

// NamespaceEntry is one namespace's usage with its limit.
type NamespaceEntry struct {
	Namespace string `json:"namespace"`
	Bytes     int64  `json:"bytes"`
	Files     int64  `json:"files"`
	// LimitBytes is the namespace's limit in quota.namespaces, or 0 for
	// none.
	LimitBytes int64 `json:"limit_bytes"`
}

// namespaceLimits returns the limits per namespace that bind repo: those
// of a hosted repository.
func namespaceLimits(repo config.Repository) map[string]int64 {
	if repo.Type != config.TypeHosted {
		return nil
	}
	return repo.NamespaceQuotas()
}

// limited returns the entries of repo's namespaces that have a limit, by
// name, each read alone: a repository can hold many more namespaces than
// it limits.
func (u *Usage) limited(ctx context.Context, repo config.Repository) ([]NamespaceEntry, error) {
	limits := namespaceLimits(repo)
	out := make([]NamespaceEntry, 0, len(limits))
	for _, ns := range slices.Sorted(maps.Keys(limits)) {
		if ns == "" || limits[ns] <= 0 {
			continue
		}
		row, err := u.store.GetNamespaceUsage(ctx, repo.Name, ns)
		if err != nil {
			return nil, fmt.Errorf("usage: %w", err)
		}
		out = append(out, NamespaceEntry{Namespace: ns, Bytes: row.Bytes, Files: row.Files, LimitBytes: limits[ns]})
	}
	return out, nil
}

// Namespaces returns every namespace of repo that holds something or has
// a limit, by name.
func (u *Usage) Namespaces(ctx context.Context, repo string) ([]NamespaceEntry, error) {
	rows, err := u.store.ListNamespaceUsage(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("usage: %w", err)
	}
	limits := namespaceLimits(u.byName()[repo])
	out := make([]NamespaceEntry, 0, len(rows)+len(limits))
	seen := map[string]bool{}
	for _, row := range rows {
		seen[row.Namespace] = true
		out = append(out, NamespaceEntry{Namespace: row.Namespace, Bytes: row.Bytes, Files: row.Files,
			LimitBytes: max(meta.NamespaceLimit(limits, row.Namespace), 0)})
	}
	for ns, limit := range limits {
		if ns != "" && limit > 0 && !seen[ns] {
			out = append(out, NamespaceEntry{Namespace: ns, LimitBytes: limit})
		}
	}
	slices.SortFunc(out, func(a, b NamespaceEntry) int { return cmp.Compare(a.Namespace, b.Namespace) })
	return out, nil
}

// limitOf returns repo's limit and its kind.
func limitOf(repo config.Repository) (int64, string) {
	if q := repo.QuotaBytes(); q > 0 && repo.Type == config.TypeHosted {
		return q, KindQuota
	}
	if c := repo.CacheBytes(); c > 0 && repo.Type == config.TypeProxy {
		return c, KindCache
	}
	return 0, ""
}

func entry(u meta.RepoUsage, repo config.Repository, configured bool) Entry {
	e := Entry{Repo: u.Repo, Bytes: u.Bytes, Files: u.Files, Namespaces: []NamespaceEntry{}}
	if configured {
		e.LimitBytes, e.LimitKind = limitOf(repo)
	}
	if !u.ReconciledAt.IsZero() {
		t := u.ReconciledAt
		e.ReconciledAt = &t
	}
	return e
}

func (u *Usage) byName() map[string]config.Repository {
	m := map[string]config.Repository{}
	for _, r := range u.repos() {
		m[r.Name] = r
	}
	return m
}

// List returns the usage of every configured repository and of every
// other repository that holds anything, by name. A group, which holds
// nothing, is left out, and so is the empty row of a repository no longer
// configured (the store keeps rows; one that still holds content stays
// listed, since its content still takes storage until it is deleted).
// Each entry carries the namespaces that have a limit.
func (u *Usage) List(ctx context.Context) ([]Entry, error) {
	rows, err := u.store.ListUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("usage: %w", err)
	}
	repos := u.byName()
	seen := map[string]bool{}
	out := make([]Entry, 0, len(rows)+len(repos))
	for _, row := range rows {
		r, ok := repos[row.Repo]
		seen[row.Repo] = true
		if !ok && row.Bytes == 0 && row.Files == 0 {
			continue
		}
		out = append(out, entry(row, r, ok))
	}
	for name, r := range repos {
		if !seen[name] && r.Type != config.TypeGroup {
			out = append(out, entry(meta.RepoUsage{Repo: name}, r, true))
		}
	}
	slices.SortFunc(out, func(a, b Entry) int { return cmp.Compare(a.Repo, b.Repo) })
	for i := range out {
		r, ok := repos[out[i].Repo]
		if !ok || len(namespaceLimits(r)) == 0 {
			continue
		}
		if out[i].Namespaces, err = u.limited(ctx, r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Get returns one repository's usage, with every namespace that holds
// something or has a limit.
func (u *Usage) Get(ctx context.Context, repo string) (Entry, error) {
	row, err := u.store.GetUsage(ctx, repo)
	if err != nil {
		return Entry{}, fmt.Errorf("usage: %w", err)
	}
	r, ok := u.byName()[repo]
	e := entry(row, r, ok)
	if e.Namespaces, err = u.Namespaces(ctx, repo); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Correction is a repository whose stored usage a reconcile corrected.
type Correction struct {
	Repo   string         `json:"repo"`
	Before meta.RepoUsage `json:"-"`
	After  meta.RepoUsage `json:"-"`
	// BytesDrift and FilesDrift are After less Before.
	BytesDrift int64 `json:"bytes_drift"`
	FilesDrift int64 `json:"files_drift"`
}

// Report is what a reconcile did.
type Report struct {
	// Repos is the number of repositories recomputed.
	Repos int `json:"repos"`
	// Measured is the number of blob links it measured, and Unmeasured
	// those whose blob it could not read.
	Measured   int `json:"measured"`
	Unmeasured int `json:"unmeasured"`
	// Corrections are the repositories whose usage had drifted.
	Corrections []Correction `json:"corrections"`
}

// Reconcile takes the cluster lock, measures unmeasured blob links, then
// recomputes the usage of every configured repository and every
// repository with usage, in name order (ADR 0044, section 5). It fails
// with ErrBusy while another replica runs one.
func (u *Usage) Reconcile(ctx context.Context) (rep Report, err error) {
	unlock, ok, err := u.store.TryLock(ctx, meta.LockUsageReconcile)
	if err != nil {
		u.m.ran("error")
		return Report{}, fmt.Errorf("usage: taking the lock: %w", err)
	}
	if !ok {
		return Report{}, ErrBusy
	}
	defer unlock()
	start := time.Now()
	defer func() { u.jobs.Done(ctx, jobs.UsageReconcile, start, err) }()
	rep = Report{Corrections: []Correction{}}
	if err := u.measure(ctx, &rep, slog.LevelWarn); err != nil {
		u.m.ran("error")
		return rep, err
	}
	names := map[string]bool{}
	for _, r := range u.repos() {
		if r.Type != config.TypeGroup {
			names[r.Name] = true
		}
	}
	rows, err := u.store.ListUsage(ctx)
	if err != nil {
		u.m.ran("error")
		return rep, fmt.Errorf("usage: %w", err)
	}
	for _, row := range rows {
		names[row.Repo] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		before, after, err := u.store.ReconcileUsage(ctx, name, u.now())
		if err != nil {
			u.m.ran("error")
			return rep, fmt.Errorf("usage: reconcile %s: %w", name, err)
		}
		rep.Repos++
		if before.Bytes == after.Bytes && before.Files == after.Files {
			continue
		}
		c := Correction{Repo: name, Before: before, After: after, BytesDrift: after.Bytes - before.Bytes, FilesDrift: after.Files - before.Files}
		rep.Corrections = append(rep.Corrections, c)
		u.m.corrected(name)
		u.log.LogAttrs(ctx, slog.LevelWarn, "usage: corrected drifted usage", slog.String("repo", name),
			slog.Int64("bytes_before", before.Bytes), slog.Int64("bytes_after", after.Bytes),
			slog.Int64("files_before", before.Files), slog.Int64("files_after", after.Files))
	}
	u.m.ran("success")
	if err := u.Refresh(ctx); err != nil {
		u.log.LogAttrs(ctx, slog.LevelWarn, "usage: refreshing the gauges", slog.String("error", err.Error()))
	}
	return rep, nil
}

// measureBackoff is how long Run waits after a pass over the unmeasured
// blob links that could measure none of them (their blobs cannot be
// read), so that it does not stat them every minute.
const measureBackoff = 10 * time.Minute

// MeasurePending measures the blob links that have no size, when there
// are any, under the reconcile's cluster lock, without recomputing any
// repository: the usage triggers add each size as it is written. While
// such links exist, writes that add bytes under a limit of their
// repository or namespace are refused (meta.QuotaError.Unmeasured), so
// Run does not leave them to the next reconcile, which may be a day
// away. It reports what it measured; a pass skipped because another
// replica holds the lock reports nothing.
func (u *Usage) MeasurePending(ctx context.Context) (Report, error) {
	var rep Report
	if u.blobs == nil {
		return rep, nil
	}
	links, err := u.store.UnsizedBlobLinks(ctx, meta.UnsizedBlobLink{}, 1)
	if err != nil {
		return rep, fmt.Errorf("usage: %w", err)
	}
	if len(links) == 0 {
		return rep, nil
	}
	unlock, ok, err := u.store.TryLock(ctx, meta.LockUsageReconcile)
	if err != nil {
		return rep, fmt.Errorf("usage: taking the lock: %w", err)
	}
	if !ok {
		return rep, nil
	}
	defer unlock()
	// A link that cannot be measured is warned of by each reconcile, not
	// by each of these passes.
	err = u.measure(ctx, &rep, slog.LevelDebug)
	return rep, err
}

// measurePending is Run's pass over the unmeasured blob links.
func (u *Usage) measurePending(ctx context.Context) {
	now := u.now()
	if now.Before(u.measureAfter) {
		return
	}
	rep, err := u.MeasurePending(ctx)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			u.log.LogAttrs(ctx, slog.LevelWarn, "usage: measuring blob links", slog.String("error", err.Error()))
		}
	case rep.Measured > 0:
		u.log.LogAttrs(ctx, slog.LevelInfo, "usage: measured blob links", slog.Int("measured", rep.Measured), slog.Int("unmeasured", rep.Unmeasured))
	case rep.Unmeasured > 0:
		u.measureAfter = now.Add(measureBackoff)
	}
}

// measure writes the size of every blob link that has none and whose blob
// it can read, logging each it cannot at level.
func (u *Usage) measure(ctx context.Context, rep *Report, level slog.Level) error {
	if u.blobs == nil {
		return nil
	}
	var after meta.UnsizedBlobLink
	for {
		links, err := u.store.UnsizedBlobLinks(ctx, after, measureBatch)
		if err != nil {
			return fmt.Errorf("usage: %w", err)
		}
		for _, l := range links {
			info, err := u.blobs.Stat(ctx, l.Digest)
			if err != nil {
				// A missing blob is GC's to report (ADR 0038); the link
				// stays unmeasured and counts nothing, and growth under
				// a limit of its repository or namespace stays refused.
				rep.Unmeasured++
				u.log.LogAttrs(ctx, level, "usage: cannot measure a blob link", slog.String("repo", l.Repo),
					slog.String("name", l.Name), slog.String("digest", l.Digest.String()), slog.String("error", err.Error()))
				continue
			}
			if err := u.store.SetBlobLinkSize(ctx, l, info.Size); err != nil {
				return fmt.Errorf("usage: %w", err)
			}
			rep.Measured++
		}
		if len(links) < measureBatch {
			return nil
		}
		after = links[len(links)-1]
	}
}

// Refresh sets the usage gauges from the store, and removes the series of
// repositories that have neither usage nor a configuration any more.
func (u *Usage) Refresh(ctx context.Context) error {
	if u.m == nil {
		return nil
	}
	es, err := u.List(ctx)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	now := map[string]Entry{}
	for _, e := range es {
		now[e.Repo] = e
		u.m.show(e, u.shown[e.Repo])
	}
	for repo, old := range u.shown {
		if _, ok := now[repo]; !ok {
			u.m.hide(old)
		}
	}
	u.shown = now
	return nil
}

// firstCheckJitter bounds the random delay before Run first checks whether
// a reconcile is due.
var firstCheckJitter = 30 * time.Second

// Run refreshes the gauges and measures blob links without a size
// (MeasurePending) every RefreshInterval and, when Interval is
// positive, runs a reconcile whenever one is due (see due) until ctx
// ends. The schedule is the stored reconciled_at, not a timer of this
// process: replicas that restart more often than Interval still reconcile.
// The first check comes after a random delay, so replicas started
// together do not all try at once; a reconcile another replica holds is
// skipped.
func (u *Usage) Run(ctx context.Context) {
	refresh := time.NewTicker(RefreshInterval)
	defer refresh.Stop()
	u.tick(ctx, false)
	u.measurePending(ctx)
	var check <-chan time.Time
	period := min(RefreshInterval, u.interval)
	var timer *time.Timer
	if u.interval > 0 {
		timer = time.NewTimer(rand.N(min(period, firstCheckJitter)) + 1) //nolint:gosec // Jitter, not security.
		defer timer.Stop()
		check = timer.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh.C:
			u.tick(ctx, false)
			u.measurePending(ctx)
		case <-check:
			u.scheduled(ctx)
			timer.Reset(period)
		}
	}
}

// scheduled runs a reconcile if one is due.
func (u *Usage) scheduled(ctx context.Context) {
	due, err := u.due(ctx)
	if err != nil {
		if ctx.Err() == nil {
			u.log.LogAttrs(ctx, slog.LevelWarn, "usage: reading the last reconcile", slog.String("error", err.Error()))
		}
		return
	}
	if !due {
		return
	}
	_, err = u.Reconcile(ctx)
	if !errors.Is(err, ErrBusy) {
		u.ran = u.now()
	}
	u.logReconcile(ctx, err)
}

// due reports whether a scheduled reconcile is due: none ran (on any
// replica) within Interval by the stored reconciled_at, and this process
// has not run one itself within Interval (which covers an install with
// nothing to reconcile, where nothing is stored).
func (u *Usage) due(ctx context.Context) (bool, error) {
	now := u.now()
	if !u.ran.IsZero() && now.Sub(u.ran) < u.interval {
		return false, nil
	}
	rows, err := u.store.ListUsage(ctx)
	if err != nil {
		return false, fmt.Errorf("usage: %w", err)
	}
	var last time.Time
	for _, r := range rows {
		if r.ReconciledAt.After(last) {
			last = r.ReconciledAt
		}
	}
	return last.IsZero() || now.Sub(last) >= u.interval, nil
}

// tick refreshes the gauges, or reconciles (which refreshes them).
func (u *Usage) tick(ctx context.Context, reconcile bool) {
	if !reconcile {
		if err := u.Refresh(ctx); err != nil && ctx.Err() == nil {
			u.log.LogAttrs(ctx, slog.LevelWarn, "usage: refreshing the gauges", slog.String("error", err.Error()))
		}
		return
	}
	_, err := u.Reconcile(ctx)
	u.logReconcile(ctx, err)
}

// logReconcile logs the outcome of a reconcile Run started.
func (u *Usage) logReconcile(ctx context.Context, err error) {
	switch {
	case errors.Is(err, ErrBusy):
		u.log.LogAttrs(ctx, slog.LevelDebug, "usage: another replica is reconciling")
	case err != nil && ctx.Err() == nil:
		u.log.LogAttrs(ctx, slog.LevelError, "usage: reconcile failed", slog.String("error", err.Error()))
	}
}
