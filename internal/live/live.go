// Package live keeps in memory what a repository serves of an index that is
// too large to read again for every request: the last value made of it, one
// load shared by every request that needs a newer one, and the values of
// the keys asked for last.
package live

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

const (
	// LoadTimeout bounds one load, which outlives the request that began
	// it: every request waiting shares it, and the next one needs it.
	LoadTimeout = 15 * time.Minute
	// MaxBehind is how old the value may be that is returned in place of
	// one that takes long to load.
	MaxBehind = time.Hour
)

// Value keeps the last value of something that is loaded again as it
// changes. Requests that come while it loads share the load.
type Value[T any] struct {
	mu   sync.Mutex
	cur  *T
	at   time.Time // when cur was last found to be current
	load *loading[T]

	inquiring sync.Mutex // held while an inquiry loads
}

type loading[T any] struct {
	done chan struct{}
	v    *T
	err  error
}

// Get calls load with the last value, which it returns when nothing
// changed, and returns what it returned. When that takes longer than
// wait, and usable accepts the last value, it returns that value instead,
// while the load goes on. A nil usable accepts none.
func (l *Value[T]) Get(ctx context.Context, wait time.Duration, usable func(*T) bool, load func(ctx context.Context, last *T) (*T, error)) (*T, error) {
	l.mu.Lock()
	run := l.load
	last, at := l.cur, l.at
	if run == nil {
		run = &loading[T]{done: make(chan struct{})}
		l.load = run
		go l.run(context.WithoutCancel(ctx), run, last, load)
	}
	l.mu.Unlock()
	var late <-chan time.Time
	if last != nil && usable != nil && usable(last) && time.Since(at) < MaxBehind {
		t := time.NewTimer(wait)
		defer t.Stop()
		late = t.C
	}
	select {
	case <-run.done:
		return run.v, run.err
	case <-late:
		return last, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Inquire is Get for an inquiry, which does not share its load. What it
// loads is kept, as it was made of the same document a client's request
// would make it of, but not as found to be current.
func (l *Value[T]) Inquire(ctx context.Context, load func(ctx context.Context, last *T) (*T, error)) (*T, error) {
	l.inquiring.Lock()
	defer l.inquiring.Unlock()
	l.mu.Lock()
	last := l.cur
	l.mu.Unlock()
	v, err := load(ctx, last)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur == last {
		l.cur = v
	}
	return v, nil
}

// Last returns the last value, nil before the first.
func (l *Value[T]) Last() *T {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cur
}

func (l *Value[T]) run(ctx context.Context, run *loading[T], last *T, load func(context.Context, *T) (*T, error)) {
	ctx, cancel := context.WithTimeout(ctx, LoadTimeout)
	defer cancel()
	started := time.Now()
	defer func() {
		if p := recover(); p != nil {
			// The load runs in a goroutine of its own, where a panic
			// would end the process rather than one request.
			run.v, run.err = nil, fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
		l.mu.Lock()
		if run.err == nil {
			l.cur, l.at = run.v, started
		}
		l.load = nil
		l.mu.Unlock()
		close(run.done)
	}()
	run.v, run.err = load(ctx, last)
}

// Recent keeps the values of the last Max keys asked for that proved to
// have one. A key that did not pushes nothing out.
type Recent[T any] struct {
	Max int
	mu  sync.Mutex
	// kept are the keys kept, ordered by last use, the most recent last.
	kept []string
	m    map[string]*T
}

// Get returns the value of key, a new zero one if it has none. The caller
// then calls Keep or Drop.
func (c *Recent[T]) Get(key string) *T {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	if !ok {
		if c.m == nil {
			c.m = map[string]*T{}
		}
		v = new(T)
		c.m[key] = v
	}
	return v
}

// Keep keeps v as the value of key, instead of the one not used for the
// longest time when there are too many.
func (c *Recent[T]) Keep(key string, v *T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i := slices.Index(c.kept, key); i >= 0 {
		c.kept = slices.Delete(c.kept, i, i+1)
	} else if len(c.kept) >= c.Max {
		delete(c.m, c.kept[0])
		c.kept = slices.Delete(c.kept, 0, 1)
	}
	c.kept = append(c.kept, key)
	c.m[key] = v
}

// Drop forgets key unless it is kept.
func (c *Recent[T]) Drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Contains(c.kept, key) {
		delete(c.m, key)
	}
}

// Len returns how many values there are.
func (c *Recent[T]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// UnnamedFile returns a new temporary file that is removed already, so
// that nothing is left of it when the process ends, however it does. what
// says in its name whose it is.
func UnnamedFile(what string) (*os.File, error) {
	f, err := os.CreateTemp("", "stowhouse-"+what+"-*")
	if err != nil {
		return nil, fmt.Errorf("temporary file: %w", err)
	}
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("temporary file: %w", err)
	}
	return f, nil
}
