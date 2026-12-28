package decompress

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// NewZstdReader returns a reader of the decompressed content of the zstd
// stream r. The decoder runs in the calling goroutine (concurrency 1) and
// refuses, with ErrWindow, a frame whose window is larger than MaxWindow
// before allocating it. A first frame whose window is larger than
// LargeWindow waits for a share of the memory budget (SetBudget) first, and
// holds it until the reader is closed or Read returns an error, io.EOF
// included. The caller must Close the reader. Errors of r itself are
// returned unchanged; other decoding errors wrap ErrMalformed.
func NewZstdReader(r io.Reader) (io.ReadCloser, error) {
	src := &errReader{r: r}
	br := bufio.NewReader(src)
	head, err := br.Peek(zstdMaxHeader)
	if err != nil && src.err != nil && !errors.Is(src.err, io.EOF) {
		return nil, src.err
	}
	window := zstdWindow(head)
	if window > MaxWindow {
		return nil, fmt.Errorf("%w: a zstd window larger than %d MiB", ErrWindow, MaxWindow>>20)
	}
	// A stream that does not begin with a frame declaring its window (such
	// as a skippable frame) may contain a later frame of up to MaxWindow, so
	// reserve MaxWindow up front. Otherwise cap the decoder's window at
	// max(LargeWindow, window) so a later frame cannot allocate more than
	// was reserved from the budget.
	limit := max(LargeWindow, window)
	if window == 0 {
		window, limit = MaxWindow, MaxWindow
	}
	s := acquire(window)
	d, err := zstd.NewReader(br,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(uint64(limit)),
		zstd.WithDecoderMaxWindow(uint64(limit)))
	if err != nil {
		s.release()
		return nil, zstdErr(src, err, limit)
	}
	return &zstdReader{d: d, src: src, slot: s, limit: limit}, nil
}

// zstdMaxHeader is the most of a frame header zstdWindow reads: the magic,
// the descriptor, an optional window descriptor, a dictionary ID of up to 4
// bytes and a content size of up to 8, so 4 + 1 + 1 + 4 + 8.
const zstdMaxHeader = 18

// zstdWindow returns the window the first frame in head declares, 0 when
// head does not start a frame whose window it states (a skippable frame, a
// short or foreign stream, which the decoder judges). A frame without a
// window descriptor (single segment) has the window of its content size.
func zstdWindow(head []byte) int64 {
	if len(head) < 6 || binary.LittleEndian.Uint32(head) != 0xFD2FB528 {
		return 0
	}
	fhd := head[4]
	fcsBytes := [4]int{0, 2, 4, 8}[fhd>>6]
	dictBytes := [4]int{0, 1, 2, 4}[fhd&3]
	if fhd&0x20 == 0 {
		exp, mant := int64(head[5]>>3), int64(head[5]&7)
		base := int64(1) << (10 + exp)
		return base + base/8*mant
	}
	if fhd>>6 == 0 {
		fcsBytes = 1
	}
	at := 5 + dictBytes
	if len(head) < at+fcsBytes {
		return 0
	}
	var size uint64
	for i := fcsBytes - 1; i >= 0; i-- {
		size = size<<8 | uint64(head[at+i])
	}
	if fcsBytes == 2 {
		size += 256
	}
	if size > 1<<62 {
		return 1 << 62
	}
	return max(int64(size), 1<<10)
}

type zstdReader struct {
	d     *zstd.Decoder
	src   *errReader
	slot  *slot
	limit int64
	once  sync.Once
}

func (z *zstdReader) Read(p []byte) (int, error) {
	n, err := z.d.Read(p)
	if err != nil {
		_ = z.Close()
		if !errors.Is(err, io.EOF) {
			err = zstdErr(z.src, err, z.limit)
		}
	}
	return n, err
}

// Close frees the decoder and gives back its share of the memory budget. It
// is safe to call more than once.
func (z *zstdReader) Close() error {
	z.once.Do(func() {
		z.d.Close()
		z.slot.release()
	})
	return nil
}

// zstdErr classifies a decoder error: src's own error as it is, a window
// over the cap as ErrWindow, anything else as ErrMalformed.
func zstdErr(src *errReader, err error, limit int64) error {
	switch {
	case src.err != nil && !errors.Is(src.err, io.EOF):
		return src.err
	case errors.Is(err, zstd.ErrWindowSizeExceeded), errors.Is(err, zstd.ErrDecoderSizeExceeded):
		return fmt.Errorf("%w: a zstd window larger than %d MiB", ErrWindow, limit>>20)
	}
	return fmt.Errorf("%w: zstd: %w", ErrMalformed, err)
}

// errReader remembers the last error of the reader it wraps.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil {
		e.err = err
	}
	return n, err
}
