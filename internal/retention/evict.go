package retention

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Quota eviction (ADR 0044, section 4): a proxy over its cache budget
// (cache.max_bytes) loses its least recently used cached versions, down to
// config.CacheEvictTarget of the budget. Eviction is planned with the
// retention block's units and applied by the same loop, through the same
// conditional delete, under the same lock, mode, arming and brake: it is
// one more reason for retention to nominate a unit, not a delete path of
// its own. A proxy with cache.evict_interval is also evicted by eviction
// runs (evictor.go): the same plan and apply, under their own lock.

// evicts reports whether repo has a cache budget for runs to enforce.
func evicts(repo config.Repository) bool {
	return repo.Type == config.TypeProxy && repo.CacheBytes() > 0
}

// evictArmKey is the arming key of repo's eviction runs. It is not the
// repository's own key (no repository name has a slash): an eviction run
// reports no retention criteria, so it must not age the arming of the
// repository's retention block (ADR 0040, arming).
func evictArmKey(repo string) string { return repo + evictArmSuffix }

// evictArmSuffix ends every eviction arming key, and no other.
const evictArmSuffix = "/cache-evict"

// evictLockName is the cluster lock a run holds while it plans and
// applies the eviction of proxy repo: a retention run and an eviction
// run never evict one proxy at the same time, so neither plans against
// usage the other is lowering.
func evictLockName(repo string) string { return meta.LockEviction + "/" + repo }

// evictArmHash is what the arming of repo's eviction runs watches:
// everything armHash does, under a name of its own.
func (r *Retention) evictArmHash(repo config.Repository) string {
	h := sha256.Sum256([]byte("cache-evict\x00" + r.armHash(repo)))
	return hex.EncodeToString(h[:])[:16]
}

// armKeys returns every arming key in use: the repositories runs work on,
// and the eviction key of each proxy evicted on its own schedule.
func (r *Retention) armKeys() []string {
	var keys []string
	for _, repo := range r.blocks() {
		keys = append(keys, repo.Name)
		if repo.CacheEvictInterval() > 0 {
			keys = append(keys, evictArmKey(repo.Name))
		}
	}
	return keys
}

// evictTarget is the usage eviction brings repo down to.
func evictTarget(repo config.Repository) int64 {
	return int64(float64(repo.CacheBytes()) * config.CacheEvictTarget)
}

// unitKey identifies a cached version among a repository's units.
func unitKey(u unit) string { return u.eco + "\x00" + u.name + "\x00" + u.version }

// planEviction returns the cached versions of p's proxy to evict, least
// recently used first, and the number of cached versions it considered.
// planned are the units the repository's retention block already
// nominated: they count toward the bytes to release and are not nominated
// twice. Nothing is nominated unless the proxy's usage is over its budget.
func (run *Run) planEviction(p *planner, planned []unit) ([]unit, int64, error) {
	ctx, repo := run.ctx, p.repo
	limit := repo.CacheBytes()
	use, err := run.r.store.GetUsage(ctx, repo.Name)
	if err != nil {
		return nil, 0, fmt.Errorf("usage: %w", err)
	}
	done := map[string]bool{}
	var released int64
	for _, u := range planned {
		if u.nominated() {
			done[unitKey(u)] = true
			released += u.bytes
		}
	}
	// Units without any criterion, keeping the block's protections: each
	// carries its last use, age and bytes, and is kept by the block's
	// rules alone.
	ep := *p
	ep.block = &config.RepositoryRetention{}
	if p.block != nil {
		ep.block.Protect = p.block.Protect
	}
	var candidates []unit
	var considered int64
	after := ""
	for {
		names, err := run.r.store.ListPackages(ctx, meta.PackageFilter{Repo: repo.Name, After: after, Limit: run.r.cfg.Batch})
		if err != nil {
			return nil, 0, err
		}
		for _, name := range names {
			us, err := ep.planCachedPackage(ctx, name)
			if err != nil {
				return nil, 0, err
			}
			for _, u := range us {
				considered++
				if done[unitKey(u)] || u.protectedBy != "" || !u.age.Before(p.minAgeCut) {
					continue
				}
				candidates = append(candidates, u)
			}
		}
		if len(names) < run.r.cfg.Batch {
			break
		}
		after = names[len(names)-1]
	}
	return evictionOrder(p, candidates, use.Bytes, released, limit), considered, nil
}

// evictionOrder nominates candidates, least recently used first (then by
// name, ecosystem and version), until the repository's usage, used, less
// released (what the block already nominates) and what it nominates, is
// at most the target fraction of limit. A repository at or under limit
// evicts nothing.
func evictionOrder(p *planner, candidates []unit, used, released, limit int64) []unit {
	if used <= limit {
		return nil
	}
	used -= released
	target := evictTarget(p.repo)
	slices.SortFunc(candidates, func(a, b unit) int {
		return cmp.Or(a.lastUse.Compare(b.lastUse), cmp.Compare(a.name, b.name), cmp.Compare(a.eco, b.eco), cmp.Compare(a.version, b.version))
	})
	var out []unit
	for _, u := range candidates {
		if used <= target {
			break
		}
		used -= u.bytes
		u.evict = true
		u.deleteReason = fmt.Sprintf("cache.max_bytes %d: least recently used, last used %s", limit, dateOf(u.lastUse))
		// The conditional delete keeps the version if it was used after
		// the plan saw it: its last use must still be the one planned.
		cond := meta.CachedCond{Repo: p.repo.Name, Ecosystem: u.eco, Name: u.name, Version: u.version,
			CreatedBefore: p.minAgeCut, UnusedBefore: u.lastUse.Add(time.Microsecond), NameWide: p.repo.Format == config.FormatOCI}
		store := p.store
		u.apply = func(ctx context.Context) error {
			_, err := store.DeleteArtifactsIf(ctx, cond)
			return err
		}
		out = append(out, u)
	}
	return out
}
