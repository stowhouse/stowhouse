package decompress

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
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

// TestZstdBudgetNoBypass verifies that neither a leading skippable frame nor
// a small first frame followed by a 64 MiB frame can bypass the memory budget.
func TestZstdBudgetNoBypass(t *testing.T) {
	// 1. A skippable frame before a 64 MiB frame reserves MaxWindow up front.
	skippable := append([]byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}, zstd64()...)
	SetBudget(MaxWindow)
	t.Cleanup(func() { SetBudget(DefaultBudget) })

	r1, err := NewZstdReader(bytes.NewReader(skippable))
	if err != nil {
		t.Fatal(err)
	}
	// While r1 is open, the entire MaxWindow budget is held, so a second
	// 64 MiB reader must wait until r1 closes.
	acquired := make(chan struct{})
	go func() {
		r2, err := NewZstdReader(bytes.NewReader(zstd64()))
		if err != nil {
			t.Error(err)
			return
		}
		close(acquired)
		_ = r2.Close()
	}()
	select {
	case <-acquired:
		t.Fatal("skippable-frame stream did not reserve MaxWindow from the budget")
	case <-time.After(50 * time.Millisecond):
	}
	if b, err := io.ReadAll(r1); err != nil || string(b) != "a" {
		t.Errorf("skippable + 64 MiB decoded %q, %v", b, err)
	}
	select {
	case <-acquired:
	case <-time.After(5 * time.Second):
		t.Fatal("second reader did not acquire budget after first finished")
	}

	// 2. A small first frame followed by a 64 MiB frame is rejected with ErrWindow
	// because the decoder window is capped at max(LargeWindow, firstWindow).
	smallThenBig := append(zstdFile(t, []byte("small")), zstd64()...)
	r, err := NewZstdReader(bytes.NewReader(smallThenBig))
	if err == nil {
		_, err = io.ReadAll(r)
		_ = r.Close()
	}
	if !errors.Is(err, ErrWindow) {
		t.Errorf("small + 64 MiB frame: err = %v, want ErrWindow", err)
	}

	// 3. A valid multi-frame stream whose frames are <= LargeWindow still decodes.
	twoSmall := append(zstdFile(t, []byte("hello ")), zstdFile(t, []byte("world"))...)
	r, err = NewZstdReader(bytes.NewReader(twoSmall))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if b, err := io.ReadAll(r); err != nil || string(b) != "hello world" {
		t.Errorf("two small frames: %q, %v", b, err)
	}
}

// xzMultiBlock builds a valid 2-block xz file where the second block's
// LZMA2 dictionary property byte is patched to secondDictProp (if non-zero)
// and its block header CRC32 is recomputed so xz.Reader accepts the header.
func xzMultiBlock(t *testing.T, secondDictProp byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.WriterConfig{DictCap: 4 << 10, BlockSize: 4 << 10}.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("block-data-"), 1000)
	if _, err := w.Write(payload); err != nil || w.Close() != nil {
		t.Fatalf("xz multi-block write failed: %v", err)
	}
	out := buf.Bytes()
	if secondDictProp == 0 {
		return out
	}
	// Locate the second block via the index at the end of the stream.
	indexSize := (int(binary.LittleEndian.Uint32(out[len(out)-8:])) + 1) * 4
	index := out[len(out)-12-indexSize : len(out)-12]
	blocks, _, err := xzBlocks(index)
	if err != nil || len(blocks) < 2 {
		t.Fatalf("expected >= 2 blocks, got %d (%v)", len(blocks), err)
	}
	off := blocks[1].offset
	hdrLen := (int(out[off]) + 1) * 4
	hdr := out[off : off+int64(hdrLen)]
	i := bytes.Index(hdr, []byte{0x21, 0x01})
	if i < 0 {
		t.Fatal("second block has no LZMA2 filter flags")
	}
	hdr[i+2] = secondDictProp
	// Recompute the block header's CRC32 so the decoder checks DictCap rather
	// than failing on header CRC.
	binary.LittleEndian.PutUint32(hdr[len(hdr)-4:], crc32.ChecksumIEEE(hdr[:len(hdr)-4]))
	return out
}

// TestXZBudgetNoBypass verifies that a multi-block xz stream with a small
// first block and a 64 MiB second block is rejected with ErrWindow by both
// CheckXZ and NewXZReader, while a multi-block stream with small blocks works.
func TestXZBudgetNoBypass(t *testing.T) {
	good := xzMultiBlock(t, 0)
	if err := CheckXZ(opener(good)); err != nil {
		t.Fatalf("valid multi-block xz: CheckXZ = %v", err)
	}
	r, err := NewXZReader(bytes.NewReader(good))
	if err != nil {
		t.Fatalf("valid multi-block xz: NewXZReader = %v", err)
	}
	if _, err := io.ReadAll(r); err != nil {
		t.Fatalf("valid multi-block xz: ReadAll = %v", err)
	}
	_ = r.Close()

	// Dictionary code 28 = 64 MiB on the second block, while the first is 4 KiB.
	sneaky := xzMultiBlock(t, 28)
	if err := CheckXZ(opener(sneaky)); !errors.Is(err, ErrWindow) {
		t.Errorf("CheckXZ(small + 64 MiB block) = %v, want ErrWindow", err)
	}
	r, err = NewXZReader(bytes.NewReader(sneaky))
	if err == nil {
		_, err = io.ReadAll(r)
		_ = r.Close()
	}
	if !errors.Is(err, ErrWindow) {
		t.Errorf("NewXZReader(small + 64 MiB block) = %v, want ErrWindow", err)
	}
}
