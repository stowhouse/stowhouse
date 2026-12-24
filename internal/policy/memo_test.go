package policy_test

import (
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/policy"
)

// TestMemoize: a value is computed once per key under one memo, again
// under another, and every time without one.
func TestMemoize(t *testing.T) {
	calls := 0
	compute := func() int { calls++; return calls }

	if policy.Memoizing(t.Context()) {
		t.Error("a bare context memoizes")
	}
	if a, b := policy.Memoize(t.Context(), "k", compute), policy.Memoize(t.Context(), "k", compute); a == b || calls != 2 {
		t.Errorf("without a memo: %d, %d, %d calls; want a fresh value each time", a, b, calls)
	}

	calls = 0
	ctx := policy.WithMemo(t.Context())
	if !policy.Memoizing(ctx) {
		t.Fatal("WithMemo's context does not memoize")
	}
	a, b := policy.Memoize(ctx, "k", compute), policy.Memoize(ctx, "k", compute)
	if a != 1 || b != 1 || calls != 1 {
		t.Errorf("one key: %d, %d, %d calls; want 1, 1, 1", a, b, calls)
	}
	if c := policy.Memoize(ctx, "other", compute); c != 2 || calls != 2 {
		t.Errorf("another key: %d, %d calls", c, calls)
	}
	// A key of another value type is a miss, not a panic.
	if s := policy.Memoize(ctx, "k", func() string { return "s" }); s != "s" {
		t.Errorf("a key kept for another type answered %q", s)
	}
	// Another memo shares nothing.
	if d := policy.Memoize(policy.WithMemo(t.Context()), "k", compute); d != 3 {
		t.Errorf("a new memo answered %d, want a fresh computation", d)
	}
}

// TestMemoizeConcurrent: concurrent callers agree on one kept value.
func TestMemoizeConcurrent(t *testing.T) {
	ctx := policy.WithMemo(t.Context())
	var wg sync.WaitGroup
	got := make([]int, 16)
	for i := range got {
		wg.Go(func() { got[i] = policy.Memoize(ctx, "k", func() int { return i + 1 }) })
	}
	wg.Wait()
	kept := policy.Memoize(ctx, "k", func() int { return -1 })
	for i, v := range got {
		if v != kept && v != i+1 {
			t.Errorf("caller %d got %d, kept value is %d", i, v, kept)
		}
	}
	if kept <= 0 {
		t.Errorf("kept = %d", kept)
	}
}
