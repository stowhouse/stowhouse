package policy

import (
	"context"
	"sync"
)

// A promotion judges each file twice, at the promote stage and at the
// publish stage (ADR 0035). A rule that verifies, a provenance or
// signature rule reading and checking sigstore bundles, would do that
// work twice for the same file. A Memo lets the two evaluations share it.

type memoKey struct{}

// memo holds what the evaluations under one WithMemo context computed.
type memo struct {
	mu sync.Mutex
	m  map[any]any
}

// WithMemo returns ctx carrying an empty memo. The evaluations made
// under it share what Memoize computes: the stored facts a rule reads
// (Input.StoredFacts) and whatever a rule memoizes itself (a bundle's
// verification). The scope is the caller's to keep narrow: one artifact
// judged by one repository's engine at several stages in a row, as a
// promotion judges each file. Nothing outlives ctx, and nothing is shared
// with the decision cache.
func WithMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, memoKey{}, &memo{m: map[any]any{}})
}

// Memoizing reports whether ctx carries a memo, for a caller whose key is
// costly to build.
func Memoizing(ctx context.Context) bool {
	_, ok := ctx.Value(memoKey{}).(*memo)
	return ok
}

// Memoize returns compute's value for key under ctx's memo (WithMemo):
// compute runs the first time key is asked for, and its value answers
// every later call with an equal key. Without a memo compute runs every
// time. key must be comparable and should name everything the value
// depends on, the asking rule included. Calls may run concurrently; two
// that race on a new key may both compute, and the first to finish is
// kept.
func Memoize[T any](ctx context.Context, key any, compute func() T) T {
	m, ok := ctx.Value(memoKey{}).(*memo)
	if !ok {
		return compute()
	}
	m.mu.Lock()
	v, hit := m.m[key]
	m.mu.Unlock()
	if hit {
		if t, ok := v.(T); ok {
			return t
		}
		return compute()
	}
	t := compute()
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, hit := m.m[key]; hit {
		if kept, ok := v.(T); ok {
			return kept
		}
	}
	m.m[key] = t
	return t
}

// storedFactsKey keys one Input.StoredFacts read in a memo.
type storedFactsKey struct {
	engine *Engine
	kind   FactKind
	c      string
	digest string
}

// storedFactsValue is what a memo keeps of one read.
type storedFactsValue struct {
	facts []Fact
	err   error
}
