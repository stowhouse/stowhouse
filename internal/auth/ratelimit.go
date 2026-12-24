package auth

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Request limits (server.rate_limits, ADR 0128): opt-in token buckets per
// principal, and per client address for requests served without
// credentials.
//
// Invariants:
//   - A request counts at most once, however often it is authenticated, and
//     only below CountRequests: what stowhouse asks itself (a group its
//     members, a promotion a repository) never counts.
//   - A principal's bucket is charged only by a request that proved to be the
//     principal's; one that is refused for want of good credentials charges
//     none (a wrong credential counts in the failure limiter).
//   - Principals and addresses are counted apart, so that a flood of
//     addresses evicts no principal's bucket.

// Kinds of request limits, the kind argument of Observer.ObserveRateLimited.
const (
	LimitPrincipal = "principal"
	LimitAnonymous = "anonymous"
	LimitAgentRun  = "agent_run"
)

const (
	// maxLimitKeys bounds how many principals each limit, and how many
	// addresses the anonymous one, tracks.
	maxLimitKeys = 65536
	// limitLogInterval is the least time between two log lines about
	// refused requests, however many there are.
	limitLogInterval = time.Minute
)

// RateLimitedError is returned by Identify, Authenticate and CountAnonymous
// for a client that has failed too often or made too many requests; answer
// 429 with RetryAfter and Message.
type RateLimitedError struct {
	Wait time.Duration
	// limit says which request limit was reached; "" for too many failures.
	limit string
}

func (e *RateLimitedError) Error() string {
	return "auth: " + e.Message("too many failed authentication attempts")
}

// Message is what to tell the client: failures when it has failed too often,
// otherwise the request limit it is past.
func (e *RateLimitedError) Message(failures string) string {
	if e.limit == "" {
		return failures
	}
	return "too many requests: " + e.limit + " is reached; retry in " + e.RetryAfter() + " s"
}

// RetryAfter is the Retry-After header value for the error. For a request
// limit it is rounded up: a client that comes back a moment early is refused
// again.
func (e *RateLimitedError) RetryAfter() string {
	if e.limit == "" {
		return retryAfter(e.Wait)
	}
	return strconv.Itoa(max(1, int(math.Ceil(e.Wait.Seconds()))))
}

// limitKey is who a principal's requests count for: the user who owns a
// personal token, so that more tokens are not more requests, or else the
// token or workload by name.
type limitKey struct {
	owner int64
	name  string
}

// principalLimit is the limit of the principals override names, or of all
// when it is nil. No buckets means no limit.
type principalLimit struct {
	override *config.RateLimitOverride
	buckets  *tokenBuckets[limitKey]
}

// requestLimits are the limits of server.rate_limits. Immutable but for the
// buckets and what mu guards.
type requestLimits struct {
	principals []principalLimit // the first that matches applies
	anonymous  *tokenBuckets[netip.Prefix]
	agentRuns  *tokenBuckets[int64] // by the run's ID
	now        func() time.Time
	onLimited  func(r *http.Request, principal string)
	body       func(repo, msg string) (contentType, body string)

	mu      sync.Mutex
	logged  time.Time
	refused int // since logged
}

func limitBuckets[K comparable](rps float64, burst int, now func() time.Time) *tokenBuckets[K] {
	return newTokenBuckets[K](burst, time.Duration(float64(time.Second)/rps), maxLimitKeys, now)
}

// newRequestLimits returns the limits of o.Config, nil when it has none.
func newRequestLimits(o Options, now func() time.Time) *requestLimits {
	c := o.Config.Server.RateLimits
	if c == nil {
		return nil
	}
	l := &requestLimits{now: now, onLimited: o.OnRateLimited, body: o.RateLimitBody}
	for i := range c.Overrides {
		p := principalLimit{override: &c.Overrides[i]}
		if !p.override.Unlimited {
			p.buckets = limitBuckets[limitKey](p.override.RequestsPerSecond, p.override.Burst, now)
		}
		l.principals = append(l.principals, p)
	}
	if p := c.PerPrincipal; p != nil {
		l.principals = append(l.principals, principalLimit{buckets: limitBuckets[limitKey](p.RequestsPerSecond, p.Burst, now)})
	}
	if p := c.Anonymous; p != nil {
		l.anonymous = limitBuckets[netip.Prefix](p.RequestsPerSecond, p.Burst, now)
	}
	if p := c.PerAgentRun; p != nil {
		l.agentRuns = limitBuckets[int64](p.RequestsPerSecond, p.Burst, now)
	}
	return l
}

type countKey struct{}

// count is one client request, and what became of it once it was counted.
type count struct {
	once    sync.Once
	limited *RateLimitedError
}

// CountRequests returns next for requests that come from clients, each of
// which counts against server.rate_limits when it is authenticated, or served
// without credentials. Without rate limits it is next itself.
func (a *Authenticator) CountRequests(next http.Handler) http.Handler { return a.counting(next, true) }

// Uncounted returns next for requests that no request limit applies to,
// inside CountRequests.
func (a *Authenticator) Uncounted(next http.Handler) http.Handler { return a.counting(next, false) }

func (a *Authenticator) counting(next http.Handler, on bool) http.Handler {
	if a.requests == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var c *count
		if on {
			c = &count{}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), countKey{}, c)))
	})
}

// countPrincipal counts r, a request to repo by e, and returns an error when
// that is one too many.
func (a *Authenticator) countPrincipal(r *http.Request, repo string, e *entry) *RateLimitedError {
	if a.requests == nil {
		return nil
	}
	return a.count(r, repo, e.name, func() (string, time.Duration) {
		// A run that is past its own limit takes nothing from its principal's.
		if b := a.requests.agentRuns; b != nil && e.run.ID != 0 {
			if ok, wait := b.take(e.run.ID); !ok {
				return LimitAgentRun, wait
			}
		}
		for _, p := range a.requests.principals {
			if p.override != nil && !p.override.Matches(e.name) {
				continue
			}
			if p.buckets == nil {
				break
			}
			key := limitKey{owner: e.owner}
			if e.owner == 0 {
				key.name = e.name
			}
			if ok, wait := p.buckets.take(key); !ok {
				return LimitPrincipal, wait
			}
			break
		}
		return "", 0
	})
}

// CountAnonymous counts r, a request that is about to be served without
// credentials, against the limit of its client's address, for an endpoint
// other than the repositories. The error is a *RateLimitedError. A request
// that is refused for want of credentials does not count: many clients send
// one first and authenticate when they are asked to.
func (a *Authenticator) CountAnonymous(r *http.Request) error {
	if a == nil {
		return nil
	}
	if err := a.countAnonymous(r, ""); err != nil {
		return err
	}
	return nil
}

func (a *Authenticator) countAnonymous(r *http.Request, repo string) *RateLimitedError {
	if a.requests == nil || a.requests.anonymous == nil {
		return nil
	}
	return a.count(r, repo, Anonymous, func() (string, time.Duration) {
		if ok, wait := a.requests.anonymous.take(clientKey(audit.ClientIP(r, a.trusted))); !ok {
			return LimitAnonymous, wait
		}
		return "", 0
	})
}

// count has take count r unless it was counted before or is not a client's.
// take returns the kind of the limit that r is past, "" for none.
func (a *Authenticator) count(r *http.Request, repo, principal string, take func() (kind string, wait time.Duration)) *RateLimitedError {
	c, _ := r.Context().Value(countKey{}).(*count)
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		kind, wait := take()
		if kind == "" {
			return
		}
		c.limited = &RateLimitedError{Wait: wait, limit: "the limit for requests without credentials from this address"}
		switch kind {
		case LimitPrincipal:
			c.limited.limit = fmt.Sprintf("the limit of %q", principal)
		case LimitAgentRun:
			c.limited.limit = "the limit of this agent run"
		}
		a.obs.ObserveRateLimited(repo, kind)
		if f := a.requests.onLimited; f != nil {
			f(r, principal)
		}
		a.logLimited(r, repo, principal)
	})
	return c.limited
}

// logLimited logs a refused request, and how many there were since the last
// line, at most once per limitLogInterval: each has its line in the access
// log.
func (a *Authenticator) logLimited(r *http.Request, repo, principal string) {
	l, now := a.requests, a.requests.now()
	l.mu.Lock()
	l.refused++
	n := l.refused
	due := l.logged.IsZero() || now.Sub(l.logged) >= limitLogInterval
	if due {
		l.logged, l.refused = now, 0
	}
	l.mu.Unlock()
	if due {
		a.log.LogAttrs(r.Context(), slog.LevelWarn, "auth: requests refused by server.rate_limits; the latest is shown",
			slog.Int("refused_since_last_line", n), slog.String("repo", repo),
			slog.String("principal", principal), slog.String("client_ip", audit.ClientIP(r, a.trusted)))
	}
}

// refuseLimited answers a request to repo that is past a request limit.
func (a *Authenticator) refuseLimited(w http.ResponseWriter, repo string, err *RateLimitedError) {
	msg := err.Message("")
	contentType, body := "", ""
	if a.requests.body != nil {
		contentType, body = a.requests.body(repo, msg)
	}
	if contentType == "" {
		contentType, body = "text/plain; charset=utf-8", msg+"\n"
	}
	h := w.Header()
	h.Set("Retry-After", err.RetryAfter())
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(body))
}

// warnUnknownPrincipals logs the names in server.rate_limits.overrides that
// no token has now. It is no error: a robot token of that name may be created
// later, and the workloads there are cannot be known.
func (a *Authenticator) warnUnknownPrincipals() {
	c := a.cfg.Server.RateLimits
	if c == nil {
		return
	}
	known := map[string]bool{}
	if a.robots != nil {
		for _, e := range a.robots.set.Load().byDigest {
			known[e.name] = true
		}
	}
	var unknown []string
	for i := range c.Overrides {
		for _, p := range c.Overrides[i].Names() {
			if !known[p] && !a.FileTokenNamed(p) && !strings.HasPrefix(p, PrincipalPrefix) {
				unknown = append(unknown, p)
			}
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		a.log.LogAttrs(context.Background(), slog.LevelWarn, "auth: server.rate_limits.overrides names principals that no token has: check the spelling, unless they are still to be created",
			slog.Int("count", len(unknown)), slog.Any("principals", atMost(unknown, maxRefusedLogged)))
	}
}
