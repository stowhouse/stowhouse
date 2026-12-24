package policy

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// claimCache keeps each ecosystem's claimSet, shared by an engine's
// dependency-confusion rules, so a listing of any size costs at most one
// query per ecosystem:
//
//   - A loaded set is reused for ttl while the source's ClaimGeneration
//     stays where it was when the load started; a claim written or
//     released in this process moves it, and the next evaluation reloads.
//   - Concurrent evaluations of one ecosystem share one load (singleflight
//     by ecosystem); each waits only as long as its own context allows.
//     The load itself runs detached from any one caller's context, bounded
//     by claimLoadTimeout, so a cancelled request does not fail the others.
//   - A failed load is answered from the cache for claimErrorTTL (or until
//     the generation moves), so a sick database is not queried once per
//     evaluation.
type claimCache struct {
	src ClaimSource
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[string]claimEntry
	loads   map[string]*claimLoad
}

type claimEntry struct {
	set *claimSet
	err error
	gen uint64
	at  time.Time
}

// claimLoad is one load in flight, started under generation gen; done is
// closed once entry is set.
type claimLoad struct {
	done  chan struct{}
	gen   uint64
	entry claimEntry
}

func newClaimCache(src ClaimSource, now func() time.Time) *claimCache {
	return &claimCache{src: src, ttl: DefaultClaimSetTTL, now: now, entries: map[string]claimEntry{}, loads: map[string]*claimLoad{}}
}

// usable reports whether e still answers at now under generation gen.
func (c *claimCache) usable(e claimEntry, gen uint64, now time.Time) bool {
	ttl := c.ttl
	if e.err != nil {
		ttl = claimErrorTTL
	}
	return e.gen == gen && !now.Before(e.at) && now.Sub(e.at) < ttl
}

func (c *claimCache) get(ctx context.Context, eco string) (*claimSet, error) {
	gen := c.src.ClaimGeneration()
	now := c.now()
	c.mu.Lock()
	if e, ok := c.entries[eco]; ok && c.usable(e, gen, now) {
		c.mu.Unlock()
		return e.result()
	}
	// Join a load only if it started under the caller's generation: one
	// started before a claim was written may not see it.
	l, ok := c.loads[eco]
	if !ok || l.gen != gen {
		l = &claimLoad{done: make(chan struct{}), gen: gen}
		c.loads[eco] = l
		go c.load(context.WithoutCancel(ctx), eco, l, gen, now)
	}
	c.mu.Unlock()
	select {
	case <-l.done:
		return l.entry.result()
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for hosted claims of %s: %w", eco, ctx.Err())
	}
}

// load runs one query and publishes its outcome to the evaluations waiting
// on l and to the cache. The entry keeps the generation read before the
// query, so a claim written meanwhile makes it stale at once. A load that
// finishes after a newer generation's load does not replace that one's
// entry or forget that one in flight.
func (c *claimCache) load(ctx context.Context, eco string, l *claimLoad, gen uint64, at time.Time) {
	ctx, cancel := context.WithTimeout(ctx, claimLoadTimeout)
	defer cancel()
	e := claimEntry{gen: gen, at: at}
	if claims, err := c.src.HostedClaims(ctx, eco); err != nil {
		e.err = fmt.Errorf("load hosted claims of %s: %w", eco, err)
	} else {
		e.set = newClaimSet(eco, claims)
	}
	c.mu.Lock()
	if old, ok := c.entries[eco]; !ok || old.gen <= gen {
		c.entries[eco] = e
	}
	if c.loads[eco] == l {
		delete(c.loads, eco)
	}
	c.mu.Unlock()
	l.entry = e
	close(l.done)
}

func (e claimEntry) result() (*claimSet, error) { return e.set, e.err }
