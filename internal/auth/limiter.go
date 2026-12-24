package auth

import (
	"net/netip"
	"sync"
	"time"
)

// Defaults for the failed-authentication limiter.
const (
	// DefaultFailureBurst is how many failed attempts a client may make
	// in a row before it is limited.
	DefaultFailureBurst = 20
	// DefaultFailureRefill is how often a limited client regains one
	// attempt: a sustained guessing rate of one every 3 s per client.
	DefaultFailureRefill = 3 * time.Second
	// DefaultMaxClients bounds how many clients the limiter tracks.
	DefaultMaxClients = 65536
)

// tokenBuckets is a token bucket per key K. It is safe for concurrent use.
//
// Memory is bounded: at most max buckets are kept. When the map is full a
// new key first triggers a sweep of buckets that have refilled completely
// (they carry no information), and if that frees nothing, an arbitrary
// bucket is evicted, whose key then starts with a full one.
type tokenBuckets[K comparable] struct {
	burst  float64
	refill time.Duration // for one token
	max    int
	now    func() time.Time

	mu        sync.Mutex
	buckets   map[K]*bucket
	lastSweep time.Time
}

// bucket is one key's remaining tokens at time last.
type bucket struct {
	tokens float64
	last   time.Time
}

func newTokenBuckets[K comparable](burst int, refill time.Duration, maxKeys int, now func() time.Time) *tokenBuckets[K] {
	return &tokenBuckets[K]{burst: float64(burst), refill: refill, max: maxKeys, now: now, buckets: make(map[K]*bucket)}
}

// limiter is a token bucket per client, charged only by failed
// authentications, so that guessing tokens is slow while clients that
// authenticate correctly are never limited. It is safe for concurrent use.
//
// Its memory is bounded as that of tokenBuckets is. An attacker able to spread
// its attempts over more than max addresses can therefore escape the limit;
// IPv6 clients are keyed by their /64, so that one host cannot do so by
// rotating addresses within its own prefix.
type limiter struct{ *tokenBuckets[netip.Prefix] }

func newLimiter(burst int, refill time.Duration, maxClients int, now func() time.Time) *limiter {
	return &limiter{newTokenBuckets[netip.Prefix](burst, refill, maxClients, now)}
}

// clientKey returns the bucket key for a client address: the address itself
// for IPv4, its /64 for IPv6. An address that does not parse is keyed as
// the unspecified address, so such clients share one bucket rather than
// escaping the limit.
func clientKey(ip string) netip.Prefix {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

// level returns b's tokens refilled up to now, capped at burst.
func (l *tokenBuckets[K]) level(b *bucket, now time.Time) float64 {
	return min(l.burst, b.tokens+float64(now.Sub(b.last))/float64(l.refill))
}

// Blocked reports whether ip has no attempts left, and if so how long
// until it has one.
func (l *limiter) Blocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[clientKey(ip)]
	if !ok {
		return false, 0
	}
	lvl := l.level(b, l.now())
	if lvl >= 1 {
		return false, 0
	}
	return true, time.Duration((1 - lvl) * float64(l.refill))
}

// Fail charges ip one attempt and reports whether that used its last one,
// so the caller can log the moment a client becomes limited once.
func (l *limiter) Fail(ip string) (exhausted bool) {
	key := clientKey(ip)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		l.makeRoom(now)
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = max(0, l.level(b, now)-1)
	b.last = now
	return b.tokens < 1
}

// Take charges ip one attempt if it has one left. It reports whether it
// had, and if not, how long until it has; a refused attempt is not
// charged.
func (l *limiter) Take(ip string) (ok bool, wait time.Duration) { return l.take(clientKey(ip)) }

// take spends one of key's tokens if it has one. It reports whether it had,
// and if not, how long until it has; a refused take costs nothing.
func (l *tokenBuckets[K]) take(key K) (ok bool, wait time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, found := l.buckets[key]
	if !found {
		l.makeRoom(now)
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	lvl := l.level(b, now)
	if lvl < 1 {
		return false, time.Duration((1 - lvl) * float64(l.refill))
	}
	b.tokens, b.last = lvl-1, now
	return true, 0
}

// ClientLimiter is the failure limiter's per-client token bucket (same
// keys, memory bound and eviction) for a cost other than a failed
// authentication: each Take spends one attempt whatever its outcome. The
// web UI's sign-in start uses it, because every start writes a login-state
// row to the metadata store before anyone has authenticated. Like the
// failure limiter it is per replica. It is safe for concurrent use.
type ClientLimiter struct{ l *limiter }

// NewClientLimiter returns a ClientLimiter allowing each client burst
// attempts in a row and one more every refill, tracking at most
// maxClients clients. Nil now means time.Now.
func NewClientLimiter(burst int, refill time.Duration, maxClients int, now func() time.Time) *ClientLimiter {
	if now == nil {
		now = time.Now
	}
	return &ClientLimiter{l: newLimiter(burst, refill, maxClients, now)}
}

// Take spends one of ip's attempts (an address as audit.ClientIP returns
// it; IPv6 clients share a bucket per /64). It reports whether one was
// left, and if not, the Retry-After value to answer with.
func (c *ClientLimiter) Take(ip string) (ok bool, retryAfterValue string) {
	ok, wait := c.l.Take(ip)
	if ok {
		return true, ""
	}
	return false, retryAfter(wait)
}

// makeRoom keeps len(buckets) below max before an insert. The full sweep
// runs at most once per refill interval, and once per second, so that a flood
// of new addresses against a full map costs one eviction per insert, not a
// scan. l.mu is held.
func (l *tokenBuckets[K]) makeRoom(now time.Time) {
	if len(l.buckets) < l.max {
		return
	}
	if now.Sub(l.lastSweep) >= max(l.refill, time.Second) {
		l.lastSweep = now
		for k, b := range l.buckets {
			if l.level(b, now) >= l.burst {
				delete(l.buckets, k)
			}
		}
	}
	for k := range l.buckets {
		if len(l.buckets) < l.max {
			return
		}
		delete(l.buckets, k)
	}
}

// size returns the number of tracked keys.
func (l *tokenBuckets[K]) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
