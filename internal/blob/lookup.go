package blob

import (
	"sync"
	"sync/atomic"
)

// lookupWorkers is how many lookups Lookup runs at once.
const lookupWorkers = 16

// Looked is what one lookup returned.
type Looked[T any] struct {
	Val T
	Err error
}

// Lookup calls look for every i below n, up to lookupWorkers at once, and
// returns what each call returned at its index: a remote store answers one
// Stat or Exists in milliseconds, so asking about thousands of blobs one
// after the other takes minutes.
//
// Calls start in the order of i, and none starts after one has failed. A
// caller that goes through the results in order and stops at the first error
// therefore sees what it would have calling look itself: an index that was
// not looked up is always behind one that failed.
func Lookup[T any](n int, look func(i int) (T, error)) []Looked[T] {
	out := make([]Looked[T], n)
	var next atomic.Int64
	var failed atomic.Bool
	work := func() {
		for !failed.Load() {
			i := int(next.Add(1)) - 1
			if i >= n {
				return
			}
			out[i].Val, out[i].Err = look(i)
			if out[i].Err != nil {
				failed.Store(true)
			}
		}
	}
	if n == 1 {
		work()
		return out
	}
	var wg sync.WaitGroup
	for range min(n, lookupWorkers) {
		wg.Go(work)
	}
	wg.Wait()
	return out
}
