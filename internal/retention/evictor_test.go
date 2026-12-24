package retention

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// scheduledProxy is budgetProxy with a budget of 30 bytes and a
// cache.evict_interval of 5m.
func scheduledProxy(b *config.RepositoryRetention) config.Repository {
	r := budgetProxy(30, b)
	r.Cache.EvictInterval = config.Duration(5 * time.Minute)
	return r
}

func (e *env) runs() []meta.RetentionRun {
	e.t.Helper()
	runs, err := e.store.ListRetentionRuns(e.t.Context(), 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return runs
}

// armEviction makes the first check, which arms the budget, and passes
// arm_after.
func (e *env) armEviction() {
	e.t.Helper()
	e.r.evictTick(e.t.Context())
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
}

func TestEvictionOnItsOwnSchedule(t *testing.T) {
	// Retention is off (the default) and its lock is held by someone
	// else: a proxy over its budget still shrinks to its target once its
	// interval comes round.
	e := newEnv(t, scheduledProxy(nil))
	if e.cfg.Enabled {
		t.Fatal("retention is on by default")
	}
	e.armEviction()
	if n := len(e.runs()); n != 0 {
		t.Fatalf("a proxy under its budget recorded %d runs", n)
	}
	e.cacheVersions(6)
	unlock, ok, err := e.x.TryLock(t.Context(), meta.LockRetention)
	if err != nil || !ok {
		t.Fatalf("retention lock: %v %v", ok, err)
	}
	defer unlock()
	e.r.evictTick(t.Context())
	runs := e.runs()
	if len(runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(runs))
	}
	if runs[0].Trigger != TriggerEvict || runs[0].Mode != meta.RetentionModeDelete || runs[0].Principal != "system" || runs[0].Forced {
		t.Errorf("run = %+v", runs[0])
	}
	sum := summary(t, runs[0], "npmjs")
	if !sum.Armed || sum.DryRun || sum.Deleted != 3 {
		t.Errorf("summary = %+v", sum)
	}
	if got := e.cached("lib"); len(got) != 3 || got[0] != "1.0.0" || got[2] != "1.2.0" {
		t.Errorf("left = %v, want the three most recently used", got)
	}
	if use, _ := e.store.GetUsage(t.Context(), "npmjs"); use.Bytes > 27 {
		t.Errorf("usage = %d, want at most the target 27", use.Bytes)
	}
	// At its target, the next interval records nothing.
	e.clk.Advance(5 * time.Minute)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 1 {
		t.Errorf("runs = %d after a check under the budget", n)
	}
}

func TestEvictionNeedsAnInterval(t *testing.T) {
	// Without cache.evict_interval only retention runs evict.
	e := newEnv(t, budgetProxy(30, nil))
	e.cacheVersions(6)
	e.r.Filled("npmjs")
	e.armEviction()
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 0 {
		t.Fatalf("runs = %d", n)
	}
	if got := e.cached("lib"); len(got) != 6 {
		t.Errorf("left = %v", got)
	}
}

func TestEvictionArmingAndIdleBackoff(t *testing.T) {
	// A budget seen for the first time is not armed: the run reports
	// what it would evict and deletes nothing, once, however many
	// intervals pass before arm_after.
	e := newEnv(t, scheduledProxy(nil))
	e.cacheVersions(6)
	for range 3 {
		e.r.evictTick(t.Context())
		e.clk.Advance(5 * time.Minute)
	}
	runs := e.runs()
	if len(runs) != 1 {
		t.Fatalf("runs = %d, want one report while unarmed", len(runs))
	}
	if sum := summary(t, runs[0], "npmjs"); sum.Armed || !sum.DryRun || sum.Delete != 3 || sum.Deleted != 0 {
		t.Errorf("summary = %+v", sum)
	}
	if got := len(e.items(runs[0].ID, meta.RetentionWouldDelete)); got != 3 {
		t.Errorf("would_delete items = %d", got)
	}
	// Armed, the backoff no longer holds it.
	e.clk.Advance(e.cfg.ArmAfter.Std())
	e.r.evictTick(t.Context())
	if got := e.cached("lib"); len(got) != 3 {
		t.Errorf("left = %v after arming", got)
	}
	// A changed budget arms again.
	e.repos[0].Cache.MaxBytes = 10
	e.clk.Advance(5 * time.Minute)
	e.r.evictTick(t.Context())
	if sum := summary(t, e.runs()[0], "npmjs"); sum.Armed || sum.Deleted != 0 {
		t.Errorf("a changed budget evicted unarmed: %+v", sum)
	}
}

func TestEvictionBrake(t *testing.T) {
	e := newEnv(t, scheduledProxy(nil))
	e.cfg.MaxDeleteUnits = 2
	e.build()
	e.armEviction()
	e.cacheVersions(6)
	e.r.evictTick(t.Context())
	sum := summary(t, e.runs()[0], "npmjs")
	if sum.Brake == "" || sum.Deleted != 0 {
		t.Errorf("summary = %+v, want the brake", sum)
	}
	// The braked proxy is left alone for the backoff, then reported again.
	e.clk.Advance(5 * time.Minute)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 1 {
		t.Errorf("runs = %d within the backoff", n)
	}
	e.clk.Advance(evictIdleBackoff)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 2 {
		t.Errorf("runs = %d after the backoff", n)
	}
	if got := e.cached("lib"); len(got) != 6 {
		t.Errorf("left = %v", got)
	}
}

// TestOfflineProxyKeepsItsCache: while a proxy is offline, eviction and its
// retention block report and delete nothing; online again, they do.
func TestOfflineProxyKeepsItsCache(t *testing.T) {
	repo := budgetProxy(30, &config.RepositoryRetention{UnusedFor: days(4)})
	repo.Upstream.Offline = true
	e := newEnv(t, repo)
	e.cacheVersions(6)
	e.mustRun(meta.RetentionModeDryRun, false)
	e.clk.Advance(e.cfg.ArmAfter.Std())
	sum := summary(t, e.mustRun(meta.RetentionModeDelete, false), "npmjs")
	if sum.Brake != offlineBrake || !sum.DryRun || sum.Delete == 0 || sum.Deleted != 0 || len(e.cached("lib")) != 6 {
		t.Errorf("offline: summary = %+v, left %v", sum, e.cached("lib"))
	}
	if sum = summary(t, e.mustRun(meta.RetentionModeDelete, true), "npmjs"); sum.Brake != offlineBrake || sum.Deleted != 0 {
		t.Errorf("offline, forced: summary = %+v", sum)
	}
	e.repos[0].Upstream.Offline = false
	sum = summary(t, e.mustRun(meta.RetentionModeDelete, false), "npmjs")
	if sum.Brake != "" || !sum.Armed || sum.Deleted == 0 {
		t.Errorf("online: summary = %+v", sum)
	}
}

func TestEvictionOnFill(t *testing.T) {
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.r.evictTick(t.Context()) // checked: not due for 5m
	e.cacheVersions(6)
	e.clk.Advance(10 * time.Second)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 0 {
		t.Fatalf("runs = %d without a fill or a due interval", n)
	}
	e.r.Filled("npmjs")
	e.r.Filled("unknown")
	e.r.evictTick(t.Context())
	runs := e.runs()
	if len(runs) != 1 || runs[0].Trigger != TriggerFill {
		t.Fatalf("runs = %+v, want one fill run", runs)
	}
	if got := e.cached("lib"); len(got) != 3 {
		t.Errorf("left = %v", got)
	}
	// The report is consumed: the next tick checks nothing.
	e.cacheVersions(6)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 1 {
		t.Errorf("runs = %d after the fill was handled", n)
	}
}

func TestEvictionRunLeavesRetentionCriteria(t *testing.T) {
	// The proxy's block would delete everything unused for two days; an
	// eviction run applies the budget only, and keeps the block's
	// protections.
	b := &config.RepositoryRetention{UnusedFor: config.Duration(2 * day), Protect: config.RetentionProtect{Versions: []string{"1.5.0"}}}
	e := newEnv(t, scheduledProxy(b))
	e.armEviction()
	e.cacheVersions(6)
	e.r.evictTick(t.Context())
	sum := summary(t, e.runs()[0], "npmjs")
	if sum.Deleted != 3 {
		t.Fatalf("summary = %+v", sum)
	}
	got := e.cached("lib")
	if len(got) != 3 || got[2] != "1.5.0" {
		t.Errorf("left = %v, want 1.5.0 protected and two more", got)
	}
}

func TestEvictionLock(t *testing.T) {
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	unlock, ok, err := e.x.TryLock(t.Context(), meta.LockEviction)
	if err != nil || !ok {
		t.Fatalf("eviction lock: %v %v", ok, err)
	}
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 0 {
		t.Fatalf("runs = %d while another replica evicts", n)
	}
	// A retention run does not wait for the eviction lock.
	e.mustRun(meta.RetentionModeDryRun, false)
	unlock()
	e.clk.Advance(5 * time.Minute)
	e.r.evictTick(t.Context())
	if got := e.cached("lib"); len(got) != 3 {
		t.Errorf("left = %v", got)
	}
	if _, err := e.r.Start(t.Context(), Request{Evict: true, Repo: "npmjs"}); err == nil {
		t.Error("an eviction run took Repo")
	}
}

func TestRunEvictionStopsWithContext(t *testing.T) {
	e := newEnv(t, scheduledProxy(nil))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.r.RunEviction(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunEviction did not stop")
	}
	var r *Retention
	r.Filled("x") // safe on nil
}

func TestEvictionDoesNotArmTheRetentionBlock(t *testing.T) {
	// Eviction checks and runs show nothing of the block's criteria, so
	// they must not age its arming: with retention off for longer than
	// arm_after, the first delete-mode retention run still only reports.
	b := &config.RepositoryRetention{UnusedFor: config.Duration(2 * day)}
	e := newEnv(t, scheduledProxy(b))
	e.cfg.MaxDeleteFraction = 1
	e.build()
	e.armEviction()
	e.cacheVersions(6)
	e.r.evictTick(t.Context())
	if sum := summary(t, e.runs()[0], "npmjs"); sum.Deleted != 3 || sum.Hash == e.r.armHash(e.repos[0]) {
		t.Fatalf("eviction summary = %+v", sum)
	}
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
	sum := summary(t, e.mustRun(meta.RetentionModeDelete, false), "npmjs")
	if sum.Armed || sum.Deleted != 0 || sum.Delete == 0 {
		t.Fatalf("the block was armed by eviction alone: %+v", sum)
	}
	// And a retention run keeps the eviction arming.
	e.cacheVersions(6)
	e.r.evictTick(t.Context())
	if sum := summary(t, e.runs()[0], "npmjs"); !sum.Armed {
		t.Errorf("a retention run pruned the eviction arming: %+v", sum)
	}
}

func TestEvictionRemovedIntervalRearms(t *testing.T) {
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	// The interval is removed for a tick, then put back unchanged: the
	// budget waits arm_after again, with retention off.
	e.repos[0].Cache.EvictInterval = 0
	e.r.evictTick(t.Context())
	e.repos[0].Cache.EvictInterval = config.Duration(5 * time.Minute)
	e.clk.Advance(5 * time.Minute)
	e.r.evictTick(t.Context())
	runs := e.runs()
	if len(runs) != 1 {
		t.Fatalf("runs = %d", len(runs))
	}
	if sum := summary(t, runs[0], "npmjs"); sum.Armed || sum.Deleted != 0 {
		t.Errorf("a restored interval kept its old arming: %+v", sum)
	}
	if got := e.cached("lib"); len(got) != 6 {
		t.Errorf("left = %v", got)
	}
}

func TestEvictionRunRechecksTheOptIn(t *testing.T) {
	// The interval was removed between the check and the run.
	e := newEnv(t, budgetProxy(30, nil))
	e.cacheVersions(6)
	rep, err := e.r.Do(t.Context(), Request{Mode: meta.RetentionModeDelete, Force: true, Evict: true, Repos: []string{"npmjs"}, Trigger: TriggerEvict})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Summary.Repos) != 0 || len(e.cached("lib")) != 6 {
		t.Errorf("a proxy without evict_interval was evicted: %+v", rep.Summary)
	}
}

func TestEvictionStopsAtTheTargetOnRecheck(t *testing.T) {
	// Between the plan and the deletes another run removes two versions:
	// of the three nominated only the one still needed goes.
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	first := true
	e.r.beforeApply = func(unit) {
		if !first {
			return
		}
		first = false
		for _, v := range []string{"1.0.0", "1.1.0"} {
			if _, err := e.store.DeleteArtifactsIf(t.Context(), meta.CachedCond{Repo: "npmjs", Ecosystem: "npm", Name: "lib", Version: v,
				CreatedBefore: e.clk.Now(), UnusedBefore: e.clk.Now()}); err != nil {
				t.Error(err)
			}
		}
	}
	e.r.evictTick(t.Context())
	sum := summary(t, e.runs()[0], "npmjs")
	if sum.Deleted != 1 || sum.KeptOnRecheck != 2 {
		t.Fatalf("summary = %+v", sum)
	}
	if got := e.cached("lib"); len(got) != 3 || got[0] != "1.2.0" || got[2] != "1.4.0" {
		t.Errorf("left = %v", got)
	}
	if got := e.items(e.runs()[0].ID, meta.RetentionKeptOnRecheck); len(got) != 2 || got[0].Reason != keptAtTarget {
		t.Errorf("kept items = %+v", got)
	}
}

func TestEvictionRequeueAndRunGap(t *testing.T) {
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	// A check that finds the lock busy is tried again at the next tick,
	// not at the next interval.
	unlock, ok, err := e.x.TryLock(t.Context(), meta.LockEviction)
	if err != nil || !ok {
		t.Fatalf("eviction lock: %v %v", ok, err)
	}
	e.r.evictTick(t.Context())
	unlock()
	e.clk.Advance(evictTick)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 1 {
		t.Fatalf("runs = %d after the lock was released", n)
	}
	// So is one whose usage could not be read.
	e.cacheVersions(6)
	e.clk.Advance(5 * time.Minute)
	e.x.setFail("GetUsage", context.DeadlineExceeded)
	e.r.evictTick(t.Context())
	e.x.setFail("GetUsage", nil)
	e.clk.Advance(evictTick)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 2 {
		t.Fatalf("runs = %d after a failed check", n)
	}
	// A proxy over its budget again right after a run waits evictRunGap.
	e.cacheVersions(6)
	e.r.Filled("npmjs")
	e.clk.Advance(evictTick)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 2 {
		t.Fatalf("runs = %d within the run gap", n)
	}
	e.clk.Advance(evictRunGap)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 3 {
		t.Errorf("runs = %d after the run gap", n)
	}
}

func TestEvictionPurgeKeepsARunningRun(t *testing.T) {
	// A retention run that outlives retention.history while an eviction
	// run purges history keeps its report and can still finish.
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	long, err := e.r.Start(t.Context(), Request{Mode: meta.RetentionModeDryRun, Trigger: TriggerCLI})
	if err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(e.cfg.History.Std() + time.Hour)
	e.r.evictTick(t.Context())
	if _, err := e.store.GetRetentionRun(t.Context(), long.ID()); err != nil {
		t.Fatalf("the running run was purged: %v", err)
	}
	if _, err := long.Wait(); err != nil {
		t.Fatalf("the long run: %v", err)
	}
}

func TestLastReportLooksPastEvictionRuns(t *testing.T) {
	// More eviction runs than LastReport's first window follow a hosted
	// repository's report: it is still found.
	proxy := scheduledProxy(nil)
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 5}), proxy)
	want := e.mustRun(meta.RetentionModeDryRun, false)
	for range lastReportRuns + 1 {
		if _, err := e.r.Do(t.Context(), Request{Mode: meta.RetentionModeDelete, Evict: true, Repos: []string{"npmjs"}, Trigger: TriggerEvict}); err != nil {
			t.Fatal(err)
		}
	}
	got, _, found, err := e.r.LastReport(t.Context(), "staging")
	if err != nil || !found || got.ID != want.ID {
		t.Errorf("LastReport = run %d, %v, %v; want run %d", got.ID, found, err, want.ID)
	}
}

// armedSince reads when key was armed with hash, arming it at the clock's
// time if it was not.
func (e *env) armedSince(key, hash string) time.Time {
	e.t.Helper()
	since, err := e.store.ArmRetention(e.t.Context(), key, hash, e.clk.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return since
}

func TestEvictionFailedCleanupKeepsARemovalPending(t *testing.T) {
	// The interval is removed, and the cleanup that should drop its
	// arming fails; it is put back before a cleanup succeeds. The proxy
	// is not evicted on its old arming: it is left alone until a cleanup
	// succeeds, and then waits arm_after again.
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	e.x.setFail("PruneRetentionArmingSuffix", context.DeadlineExceeded)
	e.repos[0].Cache.EvictInterval = 0
	e.r.evictTick(t.Context())
	e.repos[0].Cache.EvictInterval = config.Duration(5 * time.Minute)
	for range 2 {
		e.clk.Advance(5 * time.Minute)
		e.r.evictTick(t.Context())
	}
	if n := len(e.runs()); n != 0 {
		t.Fatalf("runs = %d while the cleanup is pending", n)
	}
	if got := e.cached("lib"); len(got) != 6 {
		t.Fatalf("left = %v: evicted on stale arming", got)
	}
	e.x.setFail("PruneRetentionArmingSuffix", nil)
	e.clk.Advance(5 * time.Minute)
	e.r.evictTick(t.Context())
	runs := e.runs()
	if len(runs) != 1 {
		t.Fatalf("runs = %d after the cleanup", len(runs))
	}
	if sum := summary(t, runs[0], "npmjs"); sum.Armed || sum.Deleted != 0 {
		t.Errorf("a restored interval kept its old arming: %+v", sum)
	}
	if got := e.cached("lib"); len(got) != 6 {
		t.Errorf("left = %v", got)
	}
}

func TestEvictionWaitsForItsFirstCleanup(t *testing.T) {
	// A replica that has not yet cleaned up cannot know what left the
	// schedule while it was down: it checks nothing until it has.
	e := newEnv(t, scheduledProxy(nil))
	stale := e.clk.Now()
	e.armedSince(evictArmKey("npmjs"), e.r.evictArmHash(e.repos[0]))
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
	e.cacheVersions(6)
	e.x.setFail("PruneRetentionArmingSuffix", context.DeadlineExceeded)
	e.r.evictTick(t.Context())
	if n := len(e.runs()); n != 0 {
		t.Fatalf("runs = %d before the first cleanup", n)
	}
	e.x.setFail("PruneRetentionArmingSuffix", nil)
	e.r.evictTick(t.Context())
	// The proxy is scheduled, so its own key is kept and it is armed.
	if since := e.armedSince(evictArmKey("npmjs"), e.r.evictArmHash(e.repos[0])); !since.Equal(stale) {
		t.Errorf("a scheduled proxy lost its arming: %v, want %v", since, stale)
	}
	if got := e.cached("lib"); len(got) != 3 {
		t.Errorf("left = %v", got)
	}
}

func TestEvictionCleanupTouchesEvictionKeysOnly(t *testing.T) {
	// The arming of retention blocks, also of repositories this replica
	// does not see, survives the eviction cleanup; the eviction key of a
	// proxy that is not scheduled does not.
	e := newEnv(t, scheduledProxy(nil), hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 5}))
	t0 := e.clk.Now()
	for _, key := range []string{"staging", "runtime-only", "npmjs", evictArmKey("gone")} {
		e.armedSince(key, "h")
	}
	e.clk.Advance(time.Hour)
	e.r.evictTick(t.Context())
	for _, key := range []string{"staging", "runtime-only", "npmjs"} {
		if since := e.armedSince(key, "h"); !since.Equal(t0) {
			t.Errorf("%s: the eviction cleanup dropped a retention block's arming", key)
		}
	}
	if since := e.armedSince(evictArmKey("gone"), "h"); since.Equal(t0) {
		t.Error("the eviction key of an unscheduled proxy was kept")
	}
}

func TestEvictionCleanupWaitsForACompleteSnapshot(t *testing.T) {
	// Before the runtime repositories have loaded, the snapshot lacks
	// them: nothing is cleaned up, so their eviction arming survives, and
	// nothing is checked.
	e := newEnv(t, scheduledProxy(nil))
	complete := false
	e.r.complete = func() bool { return complete }
	t0 := e.clk.Now()
	e.armedSince(evictArmKey("runtime-proxy"), "h")
	e.cacheVersions(6)
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
	e.r.evictTick(t.Context())
	if e.x.suffixPrunes != 0 || len(e.runs()) != 0 {
		t.Fatalf("cleanups = %d, runs = %d on an incomplete snapshot", e.x.suffixPrunes, len(e.runs()))
	}
	if since := e.armedSince(evictArmKey("runtime-proxy"), "h"); !since.Equal(t0) {
		t.Fatal("a proxy not loaded yet lost its eviction arming")
	}
	complete = true
	e.r.evictTick(t.Context())
	if e.x.suffixPrunes != 1 {
		t.Errorf("cleanups = %d once complete", e.x.suffixPrunes)
	}
}

func TestEvictionTickUsesOneSortedSnapshot(t *testing.T) {
	// The repositories come in a different order at every read (the
	// server ranges over a map): an unchanged schedule is not taken for
	// a changed one, and a tick reads them once.
	a, b := scheduledProxy(nil), scheduledProxy(nil)
	b.Name = "other"
	e := newEnv(t, a, b)
	reads := 0
	e.r.repos = func() []config.Repository {
		reads++
		if reads%2 == 0 {
			return []config.Repository{b, a}
		}
		return []config.Repository{a, b}
	}
	for range 6 {
		e.r.evictTick(t.Context())
		e.clk.Advance(evictTick)
	}
	if e.x.suffixPrunes != 1 {
		t.Errorf("cleanups = %d for an unchanged schedule, want the first only", e.x.suffixPrunes)
	}
	if reads != 6 {
		t.Errorf("repository reads = %d in 6 ticks without a run", reads)
	}
}

func TestEvictionProxyLock(t *testing.T) {
	// One run at a time evicts a proxy. While another holds its lock, a
	// retention run applies the block's criteria and leaves eviction to
	// it, and an eviction run leaves the proxy out and is tried again.
	b := &config.RepositoryRetention{UnusedFor: config.Duration(5 * day)}
	e := newEnv(t, scheduledProxy(b))
	e.cfg.MaxDeleteFraction = 1
	e.build()
	e.armEviction()
	e.cacheVersions(6)
	unlock, ok, err := e.x.TryLock(t.Context(), evictLockName("npmjs"))
	if err != nil || !ok {
		t.Fatalf("proxy lock: %v %v", ok, err)
	}
	// unused_for 5d nominates 1.5.0 only (used 6 days ago); eviction
	// would take two more.
	sum := summary(t, e.apply(), "npmjs")
	if sum.Deleted != 1 || len(e.cached("lib")) != 5 {
		t.Fatalf("retention run under a held proxy lock: %+v, left %v", sum, e.cached("lib"))
	}
	e.r.evictTick(t.Context())
	runs := e.runs()
	if len(runs[0].Summary.Repos) != 0 || !IsEvictionTrigger(runs[0].Trigger) || len(e.cached("lib")) != 5 {
		t.Fatalf("eviction run under a held proxy lock: %+v, left %v", runs[0], e.cached("lib"))
	}
	unlock()
	e.clk.Advance(evictRunGap)
	e.r.evictTick(t.Context())
	if got := e.cached("lib"); len(got) != 3 {
		t.Errorf("left = %v after the proxy lock was released", got)
	}
	// A retention run that evicts holds the proxy lock while it does.
	e.cacheVersions(6)
	held := false
	e.r.beforeApply = func(unit) {
		if u, ok, _ := e.x.TryLock(t.Context(), evictLockName("npmjs")); ok {
			u()
		} else {
			held = true
		}
	}
	e.apply()
	if !held {
		t.Error("a retention run evicted without the proxy lock")
	}
}

func TestEvictionRunMetrics(t *testing.T) {
	// An eviction run is not a retention run to the metrics: it must not
	// refresh retention's last success.
	e := newEnv(t, scheduledProxy(nil))
	e.armEviction()
	e.cacheVersions(6)
	e.r.evictTick(t.Context())
	m := e.metrics()
	if !strings.Contains(m, `stowhouse_cache_eviction_runs_total{trigger="evict",result="success"} 1`) {
		t.Errorf("no eviction run counted:\n%s", m)
	}
	for _, line := range strings.Split(m, "\n") {
		if strings.HasPrefix(line, "stowhouse_retention_last_success_timestamp_seconds{") ||
			strings.HasPrefix(line, "stowhouse_retention_runs_total{") || strings.HasPrefix(line, "stowhouse_retention_run_duration_seconds_count{") {
			t.Errorf("an eviction run counted as a retention run: %s", line)
		}
	}
	if !strings.Contains(m, `stowhouse_retention_deleted_units_total{repo="npmjs",kind="cached"} 3`) {
		t.Errorf("evicted units not counted:\n%s", m)
	}
}

func TestLastReportAndLastEviction(t *testing.T) {
	// The repository page reads the block's arming from retention runs
	// and eviction's from eviction runs: neither stands in for the other.
	e := newEnv(t, scheduledProxy(&config.RepositoryRetention{UnusedFor: config.Duration(300 * day)}))
	e.armEviction()
	e.cacheVersions(6)
	if _, _, found, err := e.r.LastEviction(t.Context(), "npmjs"); err != nil || found {
		t.Fatalf("LastEviction before any = %v, %v", found, err)
	}
	e.r.evictTick(t.Context())
	if _, _, found, err := e.r.LastReport(t.Context(), "npmjs"); err != nil || found {
		t.Fatalf("an eviction run is the block's last report: %v, %v", found, err)
	}
	ret := e.mustRun(meta.RetentionModeDelete, false)
	run, sum, found, err := e.r.LastReport(t.Context(), "npmjs")
	if err != nil || !found || run.ID != ret.ID || sum.Armed {
		t.Errorf("LastReport = run %d %+v %v %v, want the unarmed retention run %d", run.ID, sum, found, err, ret.ID)
	}
	run, sum, found, err = e.r.LastEviction(t.Context(), "npmjs")
	if err != nil || !found || run.Trigger != TriggerEvict || !sum.Armed {
		t.Errorf("LastEviction = %+v %+v %v %v", run, sum, found, err)
	}
}
