package ui

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestStatusFallbackCached checks that a Handler with no LastReady does
// not probe for every page: the footer's own check is kept for
// statusFallbackAge.
func TestStatusFallbackCached(t *testing.T) {
	var checks atomic.Int32
	now := time.Unix(1_800_000_000, 0)
	h := &Handler{now: func() time.Time { return now }, ready: func(context.Context) (bool, []string) {
		return checks.Add(1) == 1, nil
	}}
	for range 5 {
		if st := h.status(t.Context()); !st.Known || !st.Ready || !st.CheckedAt.Equal(now) {
			t.Fatalf("status = %+v, want ready, checked at %v", st, now)
		}
	}
	if n := checks.Load(); n != 1 {
		t.Fatalf("5 pages ran %d checks, want 1", n)
	}
	first := now
	now = now.Add(statusFallbackAge - time.Second)
	if st := h.status(t.Context()); !st.Ready || !st.CheckedAt.Equal(first) {
		t.Errorf("status before the result aged = %+v, want the first check's", st)
	}
	now = now.Add(time.Second)
	if st := h.status(t.Context()); st.Ready || !st.CheckedAt.Equal(now) || checks.Load() != 2 {
		t.Errorf("status after the result aged = %+v after %d checks, want a second check, not ready", st, checks.Load())
	}
}

// TestStatusFirstCheckCoalesced checks that pages rendered before the
// node's first readiness check has finished share one check, and that a
// result the node has takes over from the footer's own.
func TestStatusFirstCheckCoalesced(t *testing.T) {
	var checks atomic.Int32
	var nodeAt atomic.Pointer[time.Time]
	started, release := make(chan struct{}, 16), make(chan struct{})
	now := time.Unix(1_800_000_000, 0)
	h := &Handler{now: func() time.Time { return now },
		lastReady: func() (bool, time.Time) {
			if at := nodeAt.Load(); at != nil {
				return false, *at
			}
			return false, time.Time{}
		},
		ready: func(context.Context) (bool, []string) {
			checks.Add(1)
			started <- struct{}{}
			<-release
			return true, nil
		}}
	const pages = 8
	var wg sync.WaitGroup
	for range pages {
		wg.Go(func() {
			if st := h.status(t.Context()); !st.Known || !st.Ready {
				t.Errorf("status = %+v, want ready", st)
			}
		})
	}
	<-started
	close(release)
	wg.Wait()
	if n := checks.Load(); n != 1 {
		t.Errorf("%d concurrent first pages ran %d checks, want 1", pages, n)
	}
	at := now.Add(time.Second)
	nodeAt.Store(&at)
	if st := h.status(t.Context()); st.Ready || !st.CheckedAt.Equal(at) || checks.Load() != 1 {
		t.Errorf("status with a node result = %+v after %d checks, want the node's, not ready", st, checks.Load())
	}
}
