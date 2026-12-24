package upstream

import "time"

// Kind says which path an event belongs to.
type Kind string

// Kinds.
const (
	KindMetadata Kind = "metadata"
	KindArtifact Kind = "artifact"
	// KindToken is a request to a bearer token realm (ADR 0022). It is
	// reported to ObserveRequest only: it has no cache result of its own.
	KindToken Kind = "token"
	// KindQuery is a request of Post. It is reported to ObserveRequest
	// only: its answers are never cached.
	KindQuery Kind = "query"
)

// CacheResult says how a successful Document or Artifact call was answered.
type CacheResult string

// Cache results.
const (
	// CacheHit is a fresh cached document or a stored artifact, served
	// without an upstream request.
	CacheHit CacheResult = "hit"
	// CacheNegativeHit is a cached upstream 404, answered with ErrNotFound
	// without an upstream request.
	CacheNegativeHit CacheResult = "negative_hit"
	// CacheMiss is nothing usable cached: the answer came from upstream
	// (including an upstream 404).
	CacheMiss CacheResult = "miss"
	// CacheRevalidated is an expired document upstream confirmed unchanged
	// with 304 Not Modified.
	CacheRevalidated CacheResult = "revalidated"
	// CacheRefreshed is an expired document upstream replaced with a new
	// body.
	CacheRefreshed CacheResult = "refreshed"
	// CacheStale is an expired document served because upstream failed or
	// the breaker was open, within max_stale.
	CacheStale CacheResult = "stale"
	// CacheOffline is an expired document, of any age, served because the
	// repository is offline (upstream.offline). It is not CacheStale, which
	// alerts take for an upstream that is failing.
	CacheOffline CacheResult = "offline"
)

// RequestEvent describes one upstream HTTP request.
type RequestEvent struct {
	// Repo is the repository the request was made for.
	Repo string
	// Kind is the path that made the request.
	Kind Kind
	// Status is the response status code, or 0 if no response arrived.
	Status int
	// Err is the transport error when Status is 0, otherwise nil.
	Err error
	// Duration is the time from sending the request to receiving the
	// response headers (or the transport error); body transfer is not
	// included, so large artifacts do not distort upstream latency.
	Duration time.Duration
}

// Observer receives what a Client does, so that metrics (and anything else)
// can attach without this package depending on them. Methods are called
// synchronously from request paths, concurrently, and must be safe for
// concurrent use and fast; they must not call back into the Client.
type Observer interface {
	// ObserveRequest is called once per upstream HTTP request sent. A
	// request the breaker refused is not sent and not reported here.
	ObserveRequest(e RequestEvent)
	// ObserveCache is called once per Document or Artifact call that
	// produced an answer (including ErrNotFound), with how it was answered.
	// Calls that fail with any other error are not reported here.
	ObserveCache(repo string, kind Kind, result CacheResult)
	// ObserveBreaker is called on every circuit breaker state change.
	ObserveBreaker(repo string, from, to BreakerState)
}

// NopObserver ignores every event. Embed it to implement only some methods.
type NopObserver struct{}

// ObserveRequest implements Observer.
func (NopObserver) ObserveRequest(RequestEvent) {}

// ObserveCache implements Observer.
func (NopObserver) ObserveCache(string, Kind, CacheResult) {}

// ObserveBreaker implements Observer.
func (NopObserver) ObserveBreaker(string, BreakerState, BreakerState) {}

// MultiObserver returns an Observer that passes every event to each of obs
// in order, skipping nil entries.
func MultiObserver(obs ...Observer) Observer {
	var m multiObserver
	for _, o := range obs {
		if o != nil {
			m = append(m, o)
		}
	}
	return m
}

type multiObserver []Observer

func (m multiObserver) ObserveRequest(e RequestEvent) {
	for _, o := range m {
		o.ObserveRequest(e)
	}
}

func (m multiObserver) ObserveCache(repo string, kind Kind, result CacheResult) {
	for _, o := range m {
		o.ObserveCache(repo, kind, result)
	}
}

func (m multiObserver) ObserveBreaker(repo string, from, to BreakerState) {
	for _, o := range m {
		o.ObserveBreaker(repo, from, to)
	}
}
