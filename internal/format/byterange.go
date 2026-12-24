package format

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// ByteRange is one satisfiable range of content of Size bytes: bytes Start
// to End, both included.
type ByteRange struct {
	Start, End, Size int64
	// Checked asks for the range to be served from a read of the whole
	// blob, which checks its digest (WholeRange), where the store's
	// ranged read would check nothing. A caller sets it for a blob whose
	// size was never recorded: nothing else tells a damaged one from a
	// sound one (ADR 0021).
	Checked bool
}

// Len is the number of bytes in the range.
func (r ByteRange) Len() int64 { return r.End - r.Start + 1 }

// Last reports whether the range includes the content's last byte. The
// answer that ends a file is what counts as its download (ADR 0081): of a
// file fetched in parts, or resumed after a break, exactly one.
func (r ByteRange) Last() bool { return r.End == r.Size-1 }

// ContentRange is the range's Content-Range header value.
func (r ByteRange) ContentRange() string {
	return "bytes " + strconv.FormatInt(r.Start, 10) + "-" + strconv.FormatInt(r.End, 10) + "/" + strconv.FormatInt(r.Size, 10)
}

// UnsatisfiedContentRange is the Content-Range header value of a 416
// answer for content of size bytes.
func UnsatisfiedContentRange(size int64) string {
	return "bytes */" + strconv.FormatInt(size, 10)
}

// ParseByteRange reads a Range header for content of size bytes. Only one
// range of the forms "bytes=N-" and "bytes=N-M" is honoured, which is
// what a client resuming a download sends. ok is false for anything else
// (several ranges, a suffix range, another unit, a malformed or invalid
// range with M < N), which RFC 9110 lets a server answer with the whole
// content. With ok, satisfiable is false when N is not inside the content
// (416); otherwise the range ends at M or the content's end, whichever
// comes first.
func ParseByteRange(header string, size int64) (r ByteRange, ok, satisfiable bool) {
	spec, found := strings.CutPrefix(header, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return ByteRange{}, false, false
	}
	first, last, found := strings.Cut(spec, "-")
	start, okStart := rangeDecimal(first)
	if !found || !okStart {
		return ByteRange{}, false, false
	}
	end := size - 1
	if last != "" {
		m, okEnd := rangeDecimal(last)
		if !okEnd || m < start {
			return ByteRange{}, false, false
		}
		end = min(m, size-1)
	}
	if start >= size {
		return ByteRange{}, true, false
	}
	return ByteRange{Start: start, End: end, Size: size}, true, true
}

// rangeDecimal parses s, one or more ASCII digits, as a non-negative
// int64.
func rangeDecimal(s string) (int64, bool) {
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// IfRange reports whether a range request may be honoured under its
// If-Range header (value): when there is none, when it is etag (the
// content's strong ETag, quotes included), or when it is an HTTP date
// equal to lastModified, to the second. A zero lastModified matches no
// date. Anything else asks for the whole content (RFC 9110 section
// 13.1.5: a date matches only exactly, never "not modified since").
func IfRange(value, etag string, lastModified time.Time) bool {
	if value == "" || (etag != "" && value == etag) {
		return true
	}
	if lastModified.IsZero() || strings.HasPrefix(value, `"`) || strings.HasPrefix(value, "W/") {
		return false
	}
	t, err := http.ParseTime(value)
	return err == nil && t.Equal(lastModified.Truncate(time.Second))
}

// IfMatch reports whether a request's If-Match header (value) lets it
// proceed for content whose strong ETag is etag (quotes included): when
// there is none, when it is "*", or when it lists etag. A weak tag never
// matches (RFC 9110 section 13.1.1: the comparison is strong). False is
// answered 412, before any Range is looked at.
func IfMatch(value, etag string) bool {
	if value == "" {
		return true
	}
	for v := range strings.SplitSeq(value, ",") {
		v = strings.TrimSpace(v)
		if v == "*" || (etag != "" && v == etag) {
			return true
		}
	}
	return false
}

// IfUnmodifiedSince reports whether a request's If-Unmodified-Since header
// (value) lets it proceed for content last modified at lastModified: when
// there is none, when it is not an HTTP date (RFC 9110 section 13.1.4: an
// invalid date is ignored), or when the content was not modified after
// it, to the second. A zero lastModified, content whose date is not known,
// passes no date: the server cannot say it is unmodified. False is
// answered 412. A request that also carries If-Match is judged by that
// alone and this must not be asked.
func IfUnmodifiedSince(value string, lastModified time.Time) bool {
	if value == "" {
		return true
	}
	t, err := http.ParseTime(value)
	if err != nil {
		return true
	}
	return !lastModified.IsZero() && !lastModified.Truncate(time.Second).After(t)
}

// ErrBlobSize is wrapped by the errors of StoreRange and WholeRange for a
// blob whose size in the store is not the size its range was computed
// from.
var ErrBlobSize = errors.New("blob size changed")

// StoreRange opens br of the blob of d through the store's ranged read
// (blob.RangeGetter: all of today's stores), so a resumed download
// costs the bytes it sends. Those bytes are not checked against d, which
// covers the whole blob (ADR 0021). It returns nil and no error when the
// store has no ranged read. A blob whose size in the store is not br.Size
// is an error wrapping ErrBlobSize: the response headers already promise
// that size, and a content-addressed blob that changed size is damaged.
// Reads fail with ctx's error once ctx is done.
func StoreRange(ctx context.Context, blobs blob.Store, d blob.Digest, br ByteRange) (io.ReadCloser, error) {
	rg, ok := blobs.(blob.RangeGetter)
	if !ok {
		return nil, nil
	}
	rc, info, err := rg.GetRange(ctx, d, br.Start, br.Len())
	if err != nil {
		return nil, err
	}
	if info.Size != br.Size {
		_ = rc.Close()
		return nil, fmt.Errorf("format: %w: blob %s is %d bytes in the store, expected %d", ErrBlobSize, d, info.Size, br.Size)
	}
	return readCloser{&ctxReader{ctx: ctx, r: rc}, rc}, nil
}

// WholeRange opens br of the blob of d by reading the blob whole
// (RangeReader), which checks its digest. A blob whose size in the store
// is not br.Size is an error wrapping ErrBlobSize, so that none of it is
// sent as a range before the check at its end.
func WholeRange(ctx context.Context, blobs blob.Store, d blob.Digest, br ByteRange) (io.ReadCloser, error) {
	body, info, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, err
	}
	if info.Size != br.Size {
		_ = body.Close()
		return nil, fmt.Errorf("format: %w: blob %s is %d bytes in the store, expected %d", ErrBlobSize, d, info.Size, br.Size)
	}
	return readCloser{NewRangeReader(ctx, body, br), body}, nil
}

// RangeOfOpen opens br of the blob of d, which the caller holds open
// whole as whole (an upstream.Artifact body) and which is closed first,
// so the request holds one store read at a time. A store that reads
// ranges is asked for the range alone (StoreRange); any other is opened
// whole again (WholeRange), as is a range that asks for the digest check
// (br.Checked). Either way a blob that is not br.Size bytes
// is an error, so nothing of it is sent as a range. If the ranged read
// fails otherwise, fallback (when not nil) is told why, the blob is
// opened whole, its size is checked too, and the range comes from that
// checked read.
func RangeOfOpen(ctx context.Context, blobs blob.Store, d blob.Digest, br ByteRange, whole io.Closer, fallback func(error)) (io.ReadCloser, error) {
	_ = whole.Close()
	if br.Checked {
		return WholeRange(ctx, blobs, d, br)
	}
	rc, err := StoreRange(ctx, blobs, d, br)
	switch {
	case rc != nil:
		return rc, nil
	case errors.Is(err, ErrBlobSize), errors.Is(err, blob.ErrInvalidRange):
		return nil, err
	case err != nil && fallback != nil:
		fallback(err)
	}
	return WholeRange(ctx, blobs, d, br)
}

// readCloser reads from one value and closes another.
type readCloser struct {
	io.Reader
	io.Closer
}

// RangeReader passes n bytes of r after skipping its first skip bytes,
// then reads the rest of r and discards it before reporting the end. An
// upstream.Artifact body (and the blob store's reader) checks the
// content's digest when it reaches its end, so reading all of it keeps
// that check for a range: corrupt content fails the read that would end
// the range, and CopyHoldingLast then never sends its last chunk, as for
// the whole content. A range read therefore costs a read of the whole
// content.
//
// Every read of r, those of the skip and of the final drain included,
// first checks the request's context, so the read of a large file stops
// when the client has gone instead of running to the end for nobody.
type RangeReader struct {
	r       io.Reader
	skip, n int64
}

// NewRangeReader returns a RangeReader of br over r, which must be
// positioned at the start of the content. Reads fail with ctx's error
// once ctx is done.
func NewRangeReader(ctx context.Context, r io.Reader, br ByteRange) *RangeReader {
	return &RangeReader{r: &ctxReader{ctx: ctx, r: r}, skip: br.Start, n: br.Len()}
}

// ctxReader fails reads of r once ctx is done.
type ctxReader struct {
	ctx context.Context //nolint:containedctx // The reader lives for one request.
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// Read implements io.Reader.
func (rr *RangeReader) Read(p []byte) (int, error) {
	if rr.skip > 0 {
		_, err := io.CopyN(io.Discard, rr.r, rr.skip)
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		rr.skip = 0
	}
	if rr.n == 0 {
		if _, err := io.Copy(io.Discard, rr.r); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > rr.n {
		p = p[:rr.n]
	}
	k, err := rr.r.Read(p)
	rr.n -= int64(k)
	if errors.Is(err, io.EOF) && rr.n > 0 {
		err = io.ErrUnexpectedEOF
	}
	return k, err
}
