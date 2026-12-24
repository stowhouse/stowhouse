package retention

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Eviction on its own schedule (ADR 0044, section 4a). A proxy that sets
// cache.evict_interval is checked against its budget every interval, and
// soon after a cache fill, by every replica; a proxy found over its budget
// is evicted by an eviction run: a delete-mode run under its own lock
// (meta.LockEviction) that plans eviction only, with retention's arming,
// brake, min_age, protections and conditional deletes. It does not need
// retention.enabled and does not follow retention.mode.

const (
	// evictTick is how often a replica looks for proxies that are due or
	// were filled: the delay between a fill that crosses the budget and
	// its eviction run.
	evictTick = 10 * time.Second
	// evictIdleBackoff is how long a proxy is left alone after an eviction
	// run that deleted nothing there (unarmed, braked, dry_run, or nothing
	// old enough to evict), unless its arming changes: without it every
	// check of such a proxy would record one more report.
	evictIdleBackoff = time.Hour
	// evictRunGap is the least time between two eviction runs of one
	// proxy on a replica: a busy proxy that fills past its budget again
	// at once, or a run that fails, does not get a run (a scan of the
	// cache and a report) every tick.
	evictRunGap = time.Minute
)

// evictState is what a replica remembers of a proxy between checks.
type evictState struct {
	// checked is when the proxy's budget was last checked on schedule.
	checked time.Time
	// ranAt is when an eviction run last ran for the proxy, whatever it
	// did.
	ranAt time.Time
	// idleAt is when an eviction run last deleted nothing there, with the
	// arm hash and arming it ran under; zero when the last run deleted.
	idleAt    time.Time
	idleHash  string
	idleArmed bool
}

// Filled reports a cache fill of proxy repo: the proxy is checked against
// its budget at the next tick when it has a cache.evict_interval. It never
// blocks and is safe on a nil Retention.
func (r *Retention) Filled(repo string) {
	if r == nil {
		return
	}
	r.evictMu.Lock()
	defer r.evictMu.Unlock()
	if r.filled == nil {
		r.filled = map[string]bool{}
	}
	r.filled[repo] = true
}

// RunEviction checks the proxies with a cache.evict_interval until ctx
// ends: each one every interval, and one a fill was reported for at the
// next tick. A run another replica holds is skipped.
func (r *Retention) RunEviction(ctx context.Context) {
	t := time.NewTicker(evictTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.evictTick(ctx)
		}
	}
}

// evictTick runs one check: of the proxies whose interval came round, and
// of those a fill was reported for. It works from one snapshot of the
// repositories throughout, so that what it cleans up and what it checks
// agree.
func (r *Retention) evictTick(ctx context.Context) {
	now := r.now()
	repos := slices.Clone(r.repos())
	slices.SortFunc(repos, func(a, b config.Repository) int { return cmp.Compare(a.Name, b.Name) })
	scheduled := map[string]bool{}
	for _, repo := range repos {
		if repo.CacheEvictInterval() > 0 {
			scheduled[repo.Name] = true
		}
	}
	ready := r.syncEvictArming(ctx, scheduled)

	r.evictMu.Lock()
	filled := r.filled
	r.filled = nil
	var due, fills []config.Repository
	for _, repo := range repos {
		every := repo.CacheEvictInterval()
		if every <= 0 {
			continue
		}
		if !ready(repo.Name) {
			// Its arming may be stale: it is not checked, and so not
			// armed or evicted, until the cleanup has succeeded. It stays
			// due, and a reported fill is kept.
			if filled[repo.Name] {
				if r.filled == nil {
					r.filled = map[string]bool{}
				}
				r.filled[repo.Name] = true
			}
			continue
		}
		switch st := r.evictState[repo.Name]; {
		case st.checked.IsZero() || now.Sub(st.checked) >= every:
			if r.evictState == nil {
				r.evictState = map[string]evictState{}
			}
			st.checked = now
			r.evictState[repo.Name] = st
			due = append(due, repo)
		case filled[repo.Name]:
			fills = append(fills, repo)
		}
	}
	r.evictMu.Unlock()
	for _, c := range []struct {
		trigger string
		repos   []config.Repository
	}{{TriggerEvict, due}, {TriggerFill, fills}} {
		if len(c.repos) == 0 {
			continue
		}
		if _, err := r.evict(ctx, c.trigger, c.repos); err != nil && ctx.Err() == nil {
			r.log.LogAttrs(ctx, slog.LevelWarn, "retention: eviction", slog.String("trigger", c.trigger), slog.String("error", err.Error()))
		}
	}
}

// syncEvictArming removes the eviction arming of proxies that are not
// evicted on their own schedule any more (scheduled are those that are),
// so that an interval removed and put back waits arm_after again; with
// retention off no full run would do it. It touches eviction keys only,
// never the arming of a retention block. It returns whether a proxy may
// be checked this tick.
//
// A proxy seen to leave the schedule stays pending until a cleanup has
// succeeded, also when it is back by then: its key is not kept, and it
// is not checked before. Until this replica's first cleanup nothing is
// checked, since it cannot know what left the schedule while it was
// down. A cleanup waits for a complete snapshot of the repositories: one
// taken before the runtime repositories loaded would name theirs
// removed.
func (r *Retention) syncEvictArming(ctx context.Context, scheduled map[string]bool) (ready func(repo string) bool) {
	r.evictMu.Lock()
	for name := range r.evictKnown {
		if !scheduled[name] {
			if r.evictPending == nil {
				r.evictPending = map[string]bool{}
			}
			r.evictPending[name] = true
		}
	}
	r.evictKnown = scheduled
	synced, pending := r.evictSynced, maps.Clone(r.evictPending)
	r.evictMu.Unlock()
	if synced && len(pending) == 0 {
		return func(string) bool { return true }
	}
	blocked := func(repo string) bool { return !synced || pending[repo] }
	if r.complete != nil && !r.complete() {
		r.log.LogAttrs(ctx, slog.LevelDebug, "retention: eviction arming cleanup waits for the repositories to load")
		return func(repo string) bool { return !blocked(repo) }
	}
	var keep []string
	for name := range scheduled {
		if !pending[name] {
			keep = append(keep, evictArmKey(name))
		}
	}
	slices.Sort(keep)
	if err := r.store.PruneRetentionArmingSuffix(ctx, evictArmSuffix, keep); err != nil {
		r.log.LogAttrs(ctx, slog.LevelWarn, "retention: cleaning up eviction arming", slog.String("error", err.Error()))
		return func(repo string) bool { return !blocked(repo) }
	}
	r.evictMu.Lock()
	r.evictSynced = true
	for name := range pending {
		delete(r.evictPending, name)
	}
	r.evictMu.Unlock()
	return func(string) bool { return true }
}

// requeue has the next tick check repos again: their check did not
// complete (a failed read, a busy lock, a run too soon after the last).
// A check is a few small reads, so retrying each tick is cheap; what is
// rate-limited is the run (evictRunGap, evictIdleBackoff).
func (r *Retention) requeue(repos ...string) {
	for _, repo := range repos {
		r.Filled(repo)
	}
}

// evict checks repos (proxies with a cache budget) against their budgets
// and starts one eviction run for those over it. Every checked proxy is
// armed for eviction (under evictArmKey, not the key of the repository's
// retention block), so that a budget is armed from its first check, not
// from the day the cache first outgrows it. It reports
// whether a run ran; none does when no proxy is over its budget or
// another replica holds the eviction lock.
func (r *Retention) evict(ctx context.Context, trigger string, repos []config.Repository) (bool, error) {
	db, err := r.store.GCClock(ctx)
	if err != nil {
		for _, repo := range repos {
			r.requeue(repo.Name)
		}
		return false, fmt.Errorf("reading the database clock: %w", err)
	}
	now := r.now()
	var over []string
	var errs []error
	for _, repo := range repos {
		if !evicts(repo) {
			continue
		}
		hash := r.evictArmHash(repo)
		since, err := r.store.ArmRetention(ctx, evictArmKey(repo.Name), hash, db)
		if err != nil {
			r.requeue(repo.Name)
			errs = append(errs, fmt.Errorf("arming %s: %w", repo.Name, err))
			continue
		}
		use, err := r.store.GetUsage(ctx, repo.Name)
		if err != nil {
			r.requeue(repo.Name)
			errs = append(errs, fmt.Errorf("usage of %s: %w", repo.Name, err))
			continue
		}
		if use.Bytes <= repo.CacheBytes() {
			continue
		}
		armed := !db.Before(since.Add(r.cfg.ArmAfter.Std()))
		r.evictMu.Lock()
		st := r.evictState[repo.Name]
		r.evictMu.Unlock()
		if !st.idleAt.IsZero() && st.idleHash == hash && st.idleArmed == armed && now.Sub(st.idleAt) < evictIdleBackoff {
			continue
		}
		if !st.ranAt.IsZero() && now.Sub(st.ranAt) < evictRunGap {
			r.requeue(repo.Name)
			continue
		}
		over = append(over, repo.Name)
	}
	if len(over) == 0 {
		return false, errors.Join(errs...)
	}
	rep, err := r.Do(ctx, Request{Mode: meta.RetentionModeDelete, Evict: true, Repos: over, Trigger: trigger})
	if errors.Is(err, ErrBusy) {
		r.log.LogAttrs(ctx, slog.LevelDebug, "retention: another replica is evicting")
		r.requeue(over...)
		return false, errors.Join(errs...)
	}
	r.evictMu.Lock()
	if r.evictState == nil {
		r.evictState = map[string]evictState{}
	}
	for _, name := range over {
		// Whatever the run did, and also when it failed before it
		// reported on the proxy.
		st := r.evictState[name]
		st.ranAt = now
		r.evictState[name] = st
	}
	reported := map[string]bool{}
	for _, sum := range rep.Summary.Repos {
		reported[sum.Repo] = true
	}
	for _, sum := range rep.Summary.Repos {
		st := r.evictState[sum.Repo]
		st.idleAt, st.idleHash, st.idleArmed = time.Time{}, "", false
		if sum.Deleted == 0 && sum.Error == "" {
			st.idleAt, st.idleHash, st.idleArmed = now, sum.Hash, sum.Armed
		}
		r.evictState[sum.Repo] = st
	}
	r.evictMu.Unlock()
	for _, name := range over {
		if !reported[name] {
			// The run left it out: a retention run was evicting it (its
			// proxy lock), or the run failed first. It is checked again
			// once evictRunGap has passed.
			r.requeue(name)
		}
	}
	return true, errors.Join(append(errs, err)...)
}
