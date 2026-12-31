package blob

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestLookup checks every index is looked up once and its result is at its
// index, several at a time but never more than lookupWorkers.
func TestLookup(t *testing.T) {
	for _, n := range []int{0, 1, 2, lookupWorkers, 10*lookupWorkers + 3} {
		synctest.Test(t, func(t *testing.T) {
			var now, most atomic.Int64
			start := time.Now()
			got := Lookup(n, func(i int) (int, error) {
				if at := now.Add(1); at > most.Load() {
					most.Store(at)
				}
				time.Sleep(time.Second)
				now.Add(-1)
				return i + 1, nil
			})
			if len(got) != n {
				t.Fatalf("%d results for %d lookups", len(got), n)
			}
			for i, r := range got {
				if r.Val != i+1 || r.Err != nil {
					t.Errorf("result %d of %d = %+v", i, n, r)
				}
			}
			if most.Load() > lookupWorkers {
				t.Errorf("%d lookups at once", most.Load())
			}
			if rounds, want := int(time.Since(start)/time.Second), (n+lookupWorkers-1)/lookupWorkers; rounds != want {
				t.Errorf("%d lookups took %d rounds, want %d", n, rounds, want)
			}
		})
	}
}

// TestLookupFirstError checks the results up to the first error are all
// there, whichever lookup fails first in time, and that a failure stops the
// lookups that have not started.
func TestLookupFirstError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		boom := errors.New("boom")
		var calls atomic.Int64
		got := Lookup(1000, func(i int) (bool, error) {
			calls.Add(1)
			// The later failure comes first.
			time.Sleep(time.Duration(20-min(i, 19)) * time.Second)
			if i == 5 || i == 9 {
				return false, boom
			}
			return true, nil
		})
		for i, r := range got {
			if r.Err != nil {
				if i != 5 {
					t.Errorf("the first error is at %d, want 5", i)
				}
				break
			}
			if !r.Val {
				t.Errorf("index %d, before the first error, was not looked up", i)
			}
		}
		if n := calls.Load(); n > 4*lookupWorkers {
			t.Errorf("%d lookups of 1000 made with an early failure", n)
		}
	})
}
