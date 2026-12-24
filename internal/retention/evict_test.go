package retention

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func (x *exclusive) GetUsage(ctx context.Context, repo string) (meta.RepoUsage, error) {
	if err := x.failing("GetUsage"); err != nil {
		return meta.RepoUsage{}, err
	}
	return x.Store.GetUsage(ctx, repo)
}

// budgetProxy is an npm proxy with a cache budget and block (nil: none).
func budgetProxy(maxBytes int64, b *config.RepositoryRetention) config.Repository {
	r := proxyRepo("npmjs", config.FormatNPM, b)
	r.Cache = &config.RepositoryCache{MaxBytes: maxBytes}
	return r
}

// cacheVersions caches n versions of lib, 7 bytes each, 100 days ago, and
// records a download of version i i days ago, so 1.0.0 is the most
// recently used.
func (e *env) cacheVersions(n int) {
	e.t.Helper()
	for i := range n {
		v := fmt.Sprintf("1.%d.0", i)
		e.cache("npmjs", "npm", "lib", v, "lib-"+v+".tgz", 100*day)
		e.touch("npmjs", "lib", v, time.Duration(i+1)*day)
	}
}

func (e *env) cached(name string) []string {
	e.t.Helper()
	cs, err := e.store.RetentionCachedVersions(e.t.Context(), "npmjs", name)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, c := range cs {
		out = append(out, c.Version)
	}
	return out
}

func TestEvictLeastRecentlyUsedToTarget(t *testing.T) {
	// 6 versions of 7 bytes is 42, over the budget of 30: eviction goes
	// down to 27 (90%), so three versions go, the least recently used.
	e := newEnv(t, budgetProxy(30, nil))
	e.cacheVersions(6)
	rep := e.apply()
	if got := e.cached("lib"); !slices.Equal(got, []string{"1.0.0", "1.1.0", "1.2.0"}) {
		t.Fatalf("left = %v, want the three most recently used", got)
	}
	if s := summary(t, rep, "npmjs"); s.Deleted != 3 || s.Considered != 6 || s.Bytes != 21 {
		t.Errorf("summary = %+v", s)
	}
	items := e.items(rep.ID, meta.RetentionDeleted)
	if len(items) != 3 || !strings.HasPrefix(items[0].Reason, "cache.max_bytes 30: least recently used, last used ") {
		t.Fatalf("items = %+v", items)
	}
	if u, _ := e.store.GetUsage(t.Context(), "npmjs"); u.Bytes != 21 {
		t.Errorf("usage after eviction = %+v", u)
	}
	if ev := e.auditEvents("retention_delete"); len(ev) != 3 {
		t.Errorf("audit events = %d, want 3", len(ev))
	}
	// A second run finds the proxy under budget and evicts nothing.
	rep = e.apply()
	if s := summary(t, rep, "npmjs"); s.Deleted != 0 || s.Delete != 0 {
		t.Errorf("second run summary = %+v", s)
	}
}

func TestEvictNothingAtOrUnderBudget(t *testing.T) {
	e := newEnv(t, budgetProxy(42, nil))
	e.cacheVersions(6)
	rep := e.apply()
	if got := e.cached("lib"); len(got) != 6 {
		t.Fatalf("left = %v, want all six", got)
	}
	if s := summary(t, rep, "npmjs"); s.Delete != 0 || s.Considered != 6 {
		t.Errorf("summary = %+v", s)
	}
}

func TestEvictSparesYoungAndProtected(t *testing.T) {
	e := newEnv(t, budgetProxy(10, &config.RepositoryRetention{UnusedFor: days(365),
		Protect: config.RetentionProtect{Versions: []string{"1.5.0"}, Packages: []string{"keep-*"}}}))
	e.cacheVersions(6)
	e.cache("npmjs", "npm", "keep-me", "1.0.0", "keep-me-1.0.0.tgz", 100*day)
	e.cache("npmjs", "npm", "young", "1.0.0", "young-1.0.0.tgz", time.Hour)
	e.apply()
	// Everything evictable goes (usage 56, target 9), but the protected
	// version and package and the version younger than min_age stay.
	if got := e.cached("lib"); !slices.Equal(got, []string{"1.5.0"}) {
		t.Errorf("lib left = %v", got)
	}
	if got := e.cached("keep-me"); len(got) != 1 {
		t.Errorf("protected package evicted: %v", got)
	}
	if got := e.cached("young"); len(got) != 1 {
		t.Errorf("young version evicted: %v", got)
	}
}

func TestEvictCountsTheBlockFirst(t *testing.T) {
	// unused_for nominates the two oldest; they bring 42 down to 28, one
	// more brings it under the target of 27.
	e := newEnv(t, budgetProxy(30, &config.RepositoryRetention{UnusedFor: days(4)}))
	e.cacheVersions(6)
	rep := e.apply()
	if got := e.cached("lib"); !slices.Equal(got, []string{"1.0.0", "1.1.0", "1.2.0"}) {
		t.Fatalf("left = %v", got)
	}
	var reasons []string
	for _, it := range e.items(rep.ID, meta.RetentionDeleted) {
		reasons = append(reasons, it.Version+": "+strings.SplitN(it.Reason, ":", 2)[0])
	}
	slices.Sort(reasons)
	want := []string{"1.3.0: cache.max_bytes 30", "1.4.0: older than min_age; unused_for 96h0m0s", "1.5.0: older than min_age; unused_for 96h0m0s"}
	if !slices.Equal(reasons, want) {
		t.Errorf("reasons = %q, want %q", reasons, want)
	}
	// Each version is one unit in the summary, whichever plan nominated it.
	if s := summary(t, rep, "npmjs"); s.Delete != 3 || s.Deleted != 3 || s.Protected != 0 {
		t.Errorf("summary = %+v, want 3 deleted and nothing counted twice", s)
	}
}

func TestEvictRecheckKeepsUsed(t *testing.T) {
	e := newEnv(t, budgetProxy(30, nil))
	e.cacheVersions(6)
	e.r.beforeApply = func(u unit) {
		if u.version == "1.5.0" {
			e.touch("npmjs", "lib", "1.5.0", 0)
		}
	}
	rep := e.apply()
	if !slices.Contains(e.cached("lib"), "1.5.0") {
		t.Fatal("a version downloaded between plan and apply was evicted")
	}
	if s := summary(t, rep, "npmjs"); s.KeptOnRecheck != 1 || s.Deleted != 2 {
		t.Errorf("summary = %+v", s)
	}
}

func TestEvictFollowsModeArmingAndBrake(t *testing.T) {
	e := newEnv(t, budgetProxy(30, nil))
	e.cacheVersions(6)
	// A dry run deletes nothing and reports what would go.
	rep := e.mustRun(meta.RetentionModeDryRun, false)
	if len(e.cached("lib")) != 6 || len(e.items(rep.ID, meta.RetentionWouldDelete)) != 3 {
		t.Fatalf("dry run: left %v, items %+v", e.cached("lib"), e.items(rep.ID, meta.RetentionWouldDelete))
	}
	// A new budget is not armed yet: delete mode only reports.
	rep = e.mustRun(meta.RetentionModeDelete, false)
	if s := summary(t, rep, "npmjs"); !s.DryRun || s.Armed || len(e.cached("lib")) != 6 {
		t.Fatalf("unarmed run summary = %+v, left %v", s, e.cached("lib"))
	}
	// Armed, a budget that evicts more than max_delete_fraction is braked.
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
	e.repos = []config.Repository{budgetProxy(10, nil)}
	e.build()
	e.mustRun(meta.RetentionModeDryRun, false)
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
	rep = e.mustRun(meta.RetentionModeDelete, false)
	if s := summary(t, rep, "npmjs"); s.Brake == "" || len(e.cached("lib")) != 6 {
		t.Fatalf("braked run summary = %+v, left %v", s, e.cached("lib"))
	}
	// A repository's dry_run reports only, whatever the mode.
	e.repos = []config.Repository{budgetProxy(30, &config.RepositoryRetention{UnusedFor: days(365), DryRun: true})}
	e.build()
	rep = e.apply()
	if s := summary(t, rep, "npmjs"); !s.DryRun || len(e.cached("lib")) != 6 {
		t.Fatalf("repository dry_run summary = %+v", s)
	}
}

func TestEvictArmHashOnlyWithABudget(t *testing.T) {
	e := newEnv(t)
	plain := proxyRepo("npmjs", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(30)})
	withBudget := plain
	withBudget.Cache = &config.RepositoryCache{MaxBytes: 10}
	other := withBudget
	other.Cache = &config.RepositoryCache{MaxBytes: 20}
	if e.r.armHash(plain) == e.r.armHash(withBudget) || e.r.armHash(withBudget) == e.r.armHash(other) {
		t.Error("the budget does not change the arm hash")
	}
	// A budget on a hosted repository (refused by validation) is not
	// hashed, so a hosted block's hash is what it was before budgets.
	hosted := hostedRepo("h", config.FormatNPM, &config.RepositoryRetention{KeepLast: 3})
	hb := hosted
	hb.Cache = &config.RepositoryCache{MaxBytes: 10}
	if e.r.armHash(hosted) != e.r.armHash(hb) {
		t.Error("a hosted repository's hash changed with a cache block")
	}
}

func TestEvictOnlyRepositoryRuns(t *testing.T) {
	e := newEnv(t, budgetProxy(30, nil), proxyRepo("plain", config.FormatNPM, nil))
	e.cacheVersions(6)
	// Explain takes a budget-only proxy: no criteria, so every version is
	// kept by them, shown with the last use eviction ranks it by.
	x, err := e.r.Explain(t.Context(), "npmjs", "lib", "")
	if err != nil || len(x) != 6 {
		t.Fatalf("Explain of a budget-only proxy = %+v, %v", x, err)
	}
	for _, u := range x {
		if u.Decision != DecisionKeep || u.Reason != "" || u.LastUse.IsZero() || u.Bytes != 7 {
			t.Errorf("explanation = %+v", u)
		}
	}
	if _, err := e.r.Explain(t.Context(), "plain", "lib", ""); !errors.Is(err, ErrUnknownRepo) {
		t.Fatalf("Explain of a repository with neither block nor budget: %v", err)
	}
	rep, err := e.r.Do(t.Context(), Request{Mode: meta.RetentionModeDelete, Force: true, Repo: "npmjs"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Summary.Repos) != 1 || rep.Summary.Repos[0].Deleted != 3 {
		t.Fatalf("summary = %+v", rep.Summary)
	}
	if _, err := e.r.Do(t.Context(), Request{Repo: "plain"}); !errors.Is(err, ErrUnknownRepo) {
		t.Fatalf("a run of a repository with neither block nor budget: %v", err)
	}
}

func TestEvictPlanningFailures(t *testing.T) {
	boom := errors.New("boom")
	for _, method := range []string{"GetUsage", "ListPackages", "RetentionCachedVersions"} {
		t.Run(method, func(t *testing.T) {
			e := newEnv(t, budgetProxy(30, nil))
			e.cacheVersions(2)
			e.x.setFail(method, boom)
			rep, err := e.run(meta.RetentionModeDelete, true)
			if !errors.Is(err, boom) {
				t.Fatalf("run = %v, want the %s failure", err, method)
			}
			if s := summary(t, rep, "npmjs"); !strings.Contains(s.Error, "planning eviction") {
				t.Errorf("summary error = %q", s.Error)
			}
		})
	}
}

func TestEvictionOrderTies(t *testing.T) {
	// Same last use: by name, then ecosystem, then version.
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := &planner{repo: budgetProxy(10, nil), minAgeCut: at}
	us := []unit{
		{eco: "npm", name: "b", version: "1", bytes: 5, lastUse: at},
		{eco: "npm", name: "a", version: "2", bytes: 5, lastUse: at},
		{eco: "npm", name: "a", version: "1", bytes: 5, lastUse: at},
		{eco: "npm", name: "c", version: "1", bytes: 5, lastUse: at.Add(-time.Hour)},
	}
	got := evictionOrder(p, us, 20, 0, 10)
	var order []string
	for _, u := range got {
		order = append(order, u.name+"@"+u.version)
		if u.apply == nil {
			t.Fatal("a nominated unit has no apply")
		}
	}
	if !slices.Equal(order, []string{"c@1", "a@1", "a@2"}) {
		t.Errorf("order = %v", order)
	}
	if evictionOrder(p, us, 10, 0, 10) != nil {
		t.Error("evicted at the budget")
	}
	// What the block releases counts: over the budget, but the block
	// already brings it to the target.
	if got := evictionOrder(p, us, 20, 11, 10); got != nil {
		t.Errorf("evicted past the target: %+v", got)
	}
}
