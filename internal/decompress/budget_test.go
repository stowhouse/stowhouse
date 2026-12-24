package decompress

import (
	"bytes"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// zstd64 is a frame declaring a 64 MiB window.
func zstd64() []byte {
	b := append([]byte(nil), bigWindow...)
	b[5] = 0x80
	return b
}

// TestBudgetBoundsLargeWindows is the exit test: with a budget of n
// windows, n+1 concurrent decodes of a 64 MiB window never hold more than n.
func TestBudgetBoundsLargeWindows(t *testing.T) {
	for name, open := range map[string]func(t *testing.T) (io.ReadCloser, error){
		"zstd": func(*testing.T) (io.ReadCloser, error) {
			return NewZstdReader(bytes.NewReader(zstd64()))
		},
		"xz": func(t *testing.T) (io.ReadCloser, error) {
			// Dictionary code 28: 64 MiB.
			return NewXZReader(bytes.NewReader(xzFile(t, []byte("<metadata/>"), 28)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			const n = 3
			SetBudget(n * MaxWindow)
			t.Cleanup(func() { SetBudget(DefaultBudget) })

			var held, peak atomic.Int32
			release := make(chan struct{})
			var wg sync.WaitGroup
			for range n + 1 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r, err := open(t)
					if err != nil {
						t.Error(err)
						return
					}
					cur := held.Add(1)
					for p := peak.Load(); cur > p; p = peak.Load() {
						if peak.CompareAndSwap(p, cur) {
							break
						}
					}
					<-release
					held.Add(-1)
					_ = r.Close()
				}()
			}
			deadline := time.Now().Add(5 * time.Second)
			for held.Load() < n && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			// The extra decode has had its chance to take a window.
			time.Sleep(50 * time.Millisecond)
			if got := held.Load(); got != n {
				t.Fatalf("%d windows held with a budget of %d", got, n)
			}
			close(release)
			wg.Wait()
			if p := peak.Load(); p != n {
				t.Errorf("peak of %d windows held, want %d", p, n)
			}
		})
	}
}

// TestBudgetReleased checks that every way a decoder ends gives its window
// back: Close, Close again, and a read to the end without Close.
func TestBudgetReleased(t *testing.T) {
	SetBudget(MaxWindow)
	t.Cleanup(func() { SetBudget(DefaultBudget) })
	for name, end := range map[string]func(r io.ReadCloser){
		"closed":       func(r io.ReadCloser) { _ = r.Close() },
		"closed twice": func(r io.ReadCloser) { _ = r.Close(); _ = r.Close() },
		"read to end":  func(r io.ReadCloser) { _, _ = io.Copy(io.Discard, r) },
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range 3 {
					r, err := NewZstdReader(bytes.NewReader(zstd64()))
					if err != nil {
						t.Error(err)
						return
					}
					end(r)
				}
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("a decoder kept its window")
			}
		})
	}
}

func TestSmallWindowTakesNoShare(t *testing.T) {
	SetBudget(MaxWindow)
	t.Cleanup(func() { SetBudget(DefaultBudget) })
	for range 3 {
		r, err := NewZstdReader(bytes.NewReader(zstdFile(t, []byte("a"))))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
	}
}

func TestZstdWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		head []byte
		want int64
	}{
		"descriptor 0x80":           {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x80, 0, 0, 0, 0}, 64 << 20},
		"descriptor with mantissa":  {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01, 0, 0}, 1<<10 + 1<<7},
		"single segment, 1 byte":    {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x05}, 1 << 10},
		"single segment, 4 bytes":   {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0, 0, 0, 0x04}, 64 << 20},
		"single segment, dict ID":   {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0xa1, 7, 0, 0, 0, 0x04}, 64 << 20},
		"skippable frame":           {[]byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}, 0},
		"short":                     {[]byte{0x28, 0xb5}, 0},
		"single segment, truncated": {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0xe0, 1, 2}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			if got := zstdWindow(tc.head); got != tc.want {
				t.Errorf("window %d, want %d", got, tc.want)
			}
		})
	}
}
