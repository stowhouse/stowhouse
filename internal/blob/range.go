package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ErrInvalidRange is wrapped by errors from GetRange for a range that is
// not inside the blob: a negative offset, a length below one, or a range
// that ends past the blob's last byte.
var ErrInvalidRange = errors.New("invalid blob range")

// RangeGetter is implemented by stores that can read part of a blob without
// reading the rest of it (all of them), for HTTP Range requests (ADR 0021).
type RangeGetter interface {
	// GetRange opens length bytes of the blob starting at offset. The
	// range must lie inside the blob (offset >= 0, length >= 1,
	// offset+length <= size), or the error wraps ErrInvalidRange. A missing
	// blob is ErrNotFound. The returned Info describes the whole blob: its
	// Size is the blob's size, not the range's.
	//
	// Unlike Get, the reader does not verify the content against d: a
	// digest covers the whole blob and cannot be checked from part of it.
	// The reader yields exactly length bytes; a blob that ends before the
	// range does is io.ErrUnexpectedEOF, never a short read reported as
	// complete. The caller must close it.
	GetRange(ctx context.Context, d Digest, offset, length int64) (io.ReadCloser, Info, error)
}

// checkRange returns an ErrInvalidRange error unless length bytes at offset
// are a range a blob can have. size, when non-negative, is the blob's size.
func checkRange(d Digest, offset, length, size int64) error {
	switch {
	case offset < 0 || length < 1 || offset > (1<<63-1)-length:
		return fmt.Errorf("blob: get range of %s: %w: %d bytes at offset %d", d, ErrInvalidRange, length, offset)
	case size >= 0 && offset+length > size:
		return fmt.Errorf("blob: get range of %s: %w: %d bytes at offset %d of a blob of %d", d, ErrInvalidRange, length, offset, size)
	}
	return nil
}

// exactReader passes exactly n bytes of r. An end of r before that is
// io.ErrUnexpectedEOF; bytes of r past n are never read. Close closes c.
type exactReader struct {
	r io.Reader
	c io.Closer
	n int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > e.n {
		p = p[:e.n]
	}
	k, err := e.r.Read(p)
	e.n -= int64(k)
	switch {
	case e.n == 0 && (err == nil || errors.Is(err, io.EOF)):
		// The last byte may arrive with or without the source's EOF.
		return k, nil
	case errors.Is(err, io.EOF):
		err = io.ErrUnexpectedEOF
	}
	return k, err
}

func (e *exactReader) Close() error { return e.c.Close() }

// parseContentRange reads a 206 response's Content-Range header of the form
// "bytes first-last/size", the unit in any case. ok is false for anything else, including an
// unknown size ("*"), which an object store has no reason to send.
func parseContentRange(v string) (first, last, size int64, ok bool) {
	// Range units are case-insensitive (RFC 9110, section 14.1).
	const unit = "bytes "
	if len(v) < len(unit) || !strings.EqualFold(v[:len(unit)], unit) {
		return 0, 0, 0, false
	}
	spec := v[len(unit):]
	rng, total, found := strings.Cut(spec, "/")
	if !found {
		return 0, 0, 0, false
	}
	a, b, found := strings.Cut(rng, "-")
	if !found {
		return 0, 0, 0, false
	}
	var err1, err2, err3 error
	first, err1 = parseDecimal(a)
	last, err2 = parseDecimal(b)
	size, err3 = parseDecimal(total)
	if err1 != nil || err2 != nil || err3 != nil || first > last || last >= size {
		return 0, 0, 0, false
	}
	return first, last, size, true
}

// parseDecimal parses s, one or more ASCII digits, as a non-negative int64.
func parseDecimal(s string) (int64, error) {
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseInt(s, 10, 64)
}
