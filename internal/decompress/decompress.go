// Package decompress holds the bounded decoders stowhouse uses for the
// compressions the standard library lacks, zstd and xz, on untrusted
// input: upstream apt and rpm metadata and uploaded .debs. Both formats
// let a stream declare the memory its decoder needs (a zstd window, an
// LZMA2 dictionary, up to gigabytes) before any data is decoded. Both
// are therefore capped at MaxWindow here. A decoder whose declared
// window is larger than LargeWindow holds that window out of a
// process-wide memory budget (SetBudget) until it is closed or reads to
// its end. The decompressed size is the caller's to bound.
package decompress

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/semaphore"
)

// MaxWindow is the largest zstd window or LZMA2 dictionary accepted:
// 64 MiB, the dictionary xz -9 uses and more than any zstd level short of
// --ultra or --long writes.
const MaxWindow = 64 << 20

var (
	// ErrMalformed is wrapped by an error about input that is not valid
	// zstd or xz.
	ErrMalformed = errors.New("malformed compressed data")
	// ErrWindow is wrapped by the refusal of a zstd window or LZMA2
	// dictionary larger than MaxWindow.
	ErrWindow = errors.New("compression window too large")
)

// LargeWindow is the largest window a decoder uses without taking a share
// of the memory budget: 8 MiB, the window of zstd -19 and the default LZMA2
// dictionary, which is what almost all apt and rpm metadata declares.
const LargeWindow = 8 << 20

// DefaultBudget is the memory budget until SetBudget changes it: 256 MiB,
// four windows of MaxWindow.
const DefaultBudget = 256 << 20

var budget atomic.Pointer[semaphore.Weighted]

func init() { SetBudget(DefaultBudget) }

// SetBudget sets the bytes of decoder windows larger than LargeWindow that
// may be held at once, at least MaxWindow so the largest accepted window can
// always run. A decoder that holds a share of the previous budget gives it
// back to that one. Call it at startup, before decoding.
func SetBudget(n int64) {
	budget.Store(semaphore.NewWeighted(max(n, MaxWindow)))
}

// slot is a share of the memory budget, given back once.
type slot struct {
	once sync.Once
	sem  *semaphore.Weighted
	n    int64
}

// acquire takes a share of the budget for a window of the given size,
// waiting for other decoders to give theirs back, and returns nil for a
// window that needs none. window must not exceed MaxWindow.
func acquire(window int64) *slot {
	if window <= LargeWindow {
		return nil
	}
	sem := budget.Load()
	// Acquire fails only on a cancelled context, which this is not.
	_ = sem.Acquire(context.Background(), window)
	return &slot{sem: sem, n: window}
}

// release gives the share back; it is safe on a nil slot and to repeat.
func (s *slot) release() {
	if s != nil {
		s.once.Do(func() { s.sem.Release(s.n) })
	}
}
