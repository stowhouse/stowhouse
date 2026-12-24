package upstream

import (
	"context"
	"fmt"
	"sync"
)

// group coalesces concurrent calls with the same key into one execution, in
// the manner of golang.org/x/sync/singleflight, which is not a dependency
// (ADR 0006).
//
// Unlike singleflight, the shared function runs in its own goroutine with a
// context detached from every caller's cancellation (but keeping its
// values), and each caller waits only as long as its own context allows.
// One caller giving up therefore neither cancels the fetch for the others
// nor loses a download the next request will want; the function bounds
// itself (the upstream timeout).
//
// Invariant: calls holds exactly the keys whose function is running; a key
// is removed before its waiters are released, so a call arriving after the
// result is published starts a new execution rather than reading an old
// result.
type group[T any] struct {
	mu    sync.Mutex
	calls map[string]*call[T]
}

type call[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// do runs fn for key, or joins the execution already running for key, and
// returns its result. started reports whether this caller started the
// execution, so fn ran with this caller's arguments. If ctx ends first, do
// returns ctx.Err() and the execution carries on.
func (g *group[T]) do(ctx context.Context, key string, fn func(context.Context) (T, error)) (val T, started bool, err error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*call[T])
	}
	c, ok := g.calls[key]
	if !ok {
		c = &call[T]{done: make(chan struct{})}
		g.calls[key] = c
		go g.run(context.WithoutCancel(ctx), key, c, fn)
	}
	g.mu.Unlock()

	select {
	case <-c.done:
		return c.val, !ok, c.err
	case <-ctx.Done():
		var zero T
		return zero, false, ctx.Err()
	}
}

func (g *group[T]) run(ctx context.Context, key string, c *call[T], fn func(context.Context) (T, error)) {
	defer func() {
		// A panic here would otherwise take down the whole server: this
		// goroutine is not covered by net/http's handler recovery.
		if r := recover(); r != nil {
			var zero T
			c.val, c.err = zero, fmt.Errorf("upstream: panic during fetch of %q: %v", key, r)
		}
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		close(c.done)
	}()
	c.val, c.err = fn(ctx)
}
