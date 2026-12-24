package bundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// blobIndex is import's on-disk index of the blob entries of a verified
// bundle (ADR 0039 section 4): one fixed-width record per blob (its
// digest, the offset of its content in the bundle file and its size),
// sorted by digest, which is the order Verify accepts blob entries in.
// It is read with ReadAt and a binary search, so memory does not grow with
// the blob count.
type blobIndex struct {
	f *os.File
	n int64
	// last is the last digest added, which the next must sort after.
	last blob.Digest
	w    *bufferedWriter
}

// indexRecord is the width of one index record: a 32-byte digest and two
// big-endian 64-bit integers.
const indexRecord = 32 + 8 + 8

// errIndexCorrupt is returned for an index file that is not what this
// process wrote (a short read, an offset or size that cannot be right).
var errIndexCorrupt = errors.New("bundle: blob offset index is corrupt")

// newBlobIndex creates the index in a new temporary file in dir ("" for
// the system's), removed by close.
func newBlobIndex(dir string) (*blobIndex, error) {
	f, err := os.CreateTemp(dir, "stowhouse-import-index-*")
	if err != nil {
		return nil, fmt.Errorf("bundle: blob offset index: %w", err)
	}
	return &blobIndex{f: f, w: &bufferedWriter{w: f}}, nil
}

// add appends a blob; d must sort after every digest added before.
func (x *blobIndex) add(d blob.Digest, offset, size int64) error {
	if x.n > 0 && bytes.Compare(x.last[:], d[:]) >= 0 {
		return fmt.Errorf("bundle: blob offset index: %s added out of order", d)
	}
	if offset < 0 || size < 0 {
		return fmt.Errorf("bundle: blob offset index: %s at a negative offset or size", d)
	}
	var rec [indexRecord]byte
	copy(rec[:32], d[:])
	binary.BigEndian.PutUint64(rec[32:40], uint64(offset))
	binary.BigEndian.PutUint64(rec[40:], uint64(size))
	if err := x.w.write(rec[:]); err != nil {
		return fmt.Errorf("bundle: blob offset index: %w", err)
	}
	x.last = d
	x.n++
	return nil
}

// finish flushes what add buffered; lookups follow it.
func (x *blobIndex) finish() error {
	if err := x.w.flush(); err != nil {
		return fmt.Errorf("bundle: blob offset index: %w", err)
	}
	return nil
}

// lookup returns the offset and size of d's content, found false when
// the index has no record of d.
func (x *blobIndex) lookup(d blob.Digest) (offset, size int64, found bool, err error) {
	return searchIndex(x.f, x.n, d)
}

// searchIndex binary-searches n records of r for d.
func searchIndex(r io.ReaderAt, n int64, d blob.Digest) (offset, size int64, found bool, err error) {
	lo, hi := int64(0), n
	var rec [indexRecord]byte
	for lo < hi {
		mid := lo + (hi-lo)/2
		if _, err := r.ReadAt(rec[:], mid*indexRecord); err != nil {
			return 0, 0, false, fmt.Errorf("%w: record %d: %w", errIndexCorrupt, mid, err)
		}
		switch c := bytes.Compare(rec[:32], d[:]); {
		case c == 0:
			off, sz := binary.BigEndian.Uint64(rec[32:40]), binary.BigEndian.Uint64(rec[40:])
			if off > 1<<62 || sz > 1<<62 {
				return 0, 0, false, fmt.Errorf("%w: record %d", errIndexCorrupt, mid)
			}
			return int64(off), int64(sz), true, nil
		case c < 0:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return 0, 0, false, nil
}

// close removes the index file.
func (x *blobIndex) close() error {
	name := x.f.Name()
	return errors.Join(x.f.Close(), os.Remove(name))
}

// bufferedWriter batches small writes into 64 KiB ones.
type bufferedWriter struct {
	w   io.Writer
	buf []byte
}

func (b *bufferedWriter) write(p []byte) error {
	b.buf = append(b.buf, p...)
	if len(b.buf) >= 64<<10 {
		return b.flush()
	}
	return nil
}

func (b *bufferedWriter) flush() error {
	if len(b.buf) == 0 {
		return nil
	}
	_, err := b.w.Write(b.buf)
	b.buf = b.buf[:0]
	return err
}
