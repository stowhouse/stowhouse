// Package credcache holds one short-lived credential in memory and
// replaces it before it expires: the cache behind the blob stores'
// temporary credentials (internal/blob) and the registry credentials of
// cloud upstreams (internal/cloudauth).
package credcache

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	// RefreshWindow is how long before it expires a credential is
	// replaced. Until it does expire the old one stays in use, so a
	// refresh that fails inside the window costs nothing.
	RefreshWindow = 5 * time.Minute
	// ExpirySlack is how long before the stated expiry a credential stops
	// being used: a request sent now must still be valid when the service
	// checks it.
	ExpirySlack = 10 * time.Second
	// RetryDelay is the wait after a failed refresh before the source is
	// asked again, so a broken endpoint is not called once per request.
	RetryDelay = 5 * time.Second
	// FetchTimeout bounds one refresh.
	FetchTimeout = 15 * time.Second
	// Recheck is how often a credential that states no expiry is fetched
	// again.
	Recheck = 15 * time.Minute
)

// Options configure a Cache.
type Options[T any] struct {
	// Fetch gets a new credential and its expiry, zero when the source
	// states none. Required. Its errors must hold no credential.
	Fetch func(ctx context.Context) (T, time.Time, error)
	// Wrap turns a failure (of Fetch, or the caller's context ending while
	// it waits) into the error Get returns. Nil leaves it as it is.
	Wrap func(error) error
	// OnError, when set, is told of a failed refresh that was survived on
	// the current credential.
	OnError func(error)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Cache fetches a credential on first use, serves it from memory, and
// fetches again RefreshWindow before its expiry. One caller at a time
// refreshes; while the current credential is still valid the others (and a
// caller whose refresh failed) keep using it, so the source being down
// only matters once it expires. It is safe for concurrent use.
type Cache[T any] struct {
	o Options[T]

	mu         sync.Mutex
	value      T
	have       bool
	fetchedAt  time.Time
	expires    time.Time // Zero means no stated expiry.
	refreshAt  time.Time
	retryAt    time.Time // No fetch before this, after a failure.
	lastErr    error
	refreshing chan struct{} // Non-nil while a fetch runs; closed when it ends.
}

// New returns a Cache for o.
func New[T any](o Options[T]) *Cache[T] {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Wrap == nil {
		o.Wrap = func(err error) error { return err }
	}
	return &Cache[T]{o: o}
}

// usable reports whether the held credential may still be used. The caller
// holds c.mu.
func (c *Cache[T]) usable(now time.Time) bool {
	return c.have && (c.expires.IsZero() || now.Before(c.expires.Add(-ExpirySlack)))
}

// Get returns the current credential, fetching one when there is none.
func (c *Cache[T]) Get(ctx context.Context) (T, error) {
	v, _, err := c.GetWithExpiry(ctx)
	return v, err
}

// GetWithExpiry is Get with the time the credential expires, zero when its
// source stated none: what is signed with it is not valid for longer.
func (c *Cache[T]) GetWithExpiry(ctx context.Context) (T, time.Time, error) {
	var zero T
	for {
		c.mu.Lock()
		now := c.o.Now()
		usable := c.usable(now)
		if usable && (now.Before(c.refreshAt) || now.Before(c.retryAt) || c.refreshing != nil) {
			v, expires := c.value, c.expires
			c.mu.Unlock()
			return v, expires, nil
		}
		if !usable && now.Before(c.retryAt) {
			err := c.lastErr
			c.mu.Unlock()
			return zero, time.Time{}, err
		}
		if ch := c.refreshing; ch != nil {
			c.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return zero, time.Time{}, c.o.Wrap(ctx.Err())
			}
		}
		ch := make(chan struct{})
		c.refreshing = ch
		c.mu.Unlock()
		// The fetch serves every request, not only this one: it runs on
		// its own, not canceled with this request, and this caller waits
		// for it like any other, so it can give up when its own context
		// ends (a readiness check must not hang on a stalled endpoint).
		go c.refresh(context.WithoutCancel(ctx), ch)
		select {
		case <-ch:
		case <-ctx.Done():
			return zero, time.Time{}, c.o.Wrap(ctx.Err())
		}
	}
}

// refresh fetches once and records the outcome, then closes done.
func (c *Cache[T]) refresh(ctx context.Context, done chan struct{}) {
	fctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	v, expires, err := c.o.Fetch(fctx)
	cancel()

	c.mu.Lock()
	now := c.o.Now()
	if err == nil && !expires.IsZero() && !now.Before(expires.Add(-ExpirySlack)) {
		err = fmt.Errorf("the credentials returned expired at %s", expires.UTC().Format(time.RFC3339))
	}
	var survived error
	if err != nil {
		err = c.o.Wrap(err)
		c.lastErr = err
		c.retryAt = now.Add(RetryDelay)
		if c.usable(now) {
			survived = err
		}
	} else {
		c.value, c.have, c.fetchedAt, c.expires, c.lastErr, c.retryAt = v, true, now, expires, nil, time.Time{}
		if expires.IsZero() {
			c.refreshAt = now.Add(Recheck)
		} else {
			// A credential with less than twice the window left (a metadata
			// server answers with the same one until shortly before it
			// expires) is rechecked halfway through what remains.
			c.refreshAt = expires.Add(-min(RefreshWindow, expires.Sub(now)/2))
		}
	}
	c.refreshing = nil
	c.mu.Unlock()
	if survived != nil && c.o.OnError != nil {
		c.o.OnError(survived)
	}
	close(done)
}

// Drop forgets the credential held if refused, told what it is and how
// long ago it was fetched, says it is the one a service has just refused:
// the next Get fetches a new one. A fetch that failed a moment ago is
// still not repeated before RetryDelay.
func (c *Cache[T]) Drop(refused func(held T, age time.Duration) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.have && refused(c.value, c.o.Now().Sub(c.fetchedAt)) {
		c.have = false
	}
}
