package oci

import (
	"context"
	"io"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
)

// The Range handling of blob downloads is the shared helper of package
// format (format.ParseByteRange, format.StoreRange, format.WholeRange,
// format.RangeReader), whose reads stop when the request's context ends.

// errBlobSize is wrapped by the error for a blob whose size in the store
// is not the size it was indexed with.
var errBlobSize = format.ErrBlobSize

// ifRange reports whether a range request may be honoured under its
// If-Range header (value): when there is none, or it names etag, the
// content's strong ETag. A date or another tag asks for the whole content.
func ifRange(value, etag string) bool {
	return value == "" || value == etag
}

// openBlob opens the blob of d for serving: all of it, verified against d
// as it streams (blob.Store.Get), or with rng only that range of it.
//
// A store that reads ranges (blob.RangeGetter: all of
// today's stores) is asked for the range alone, so a resumed download costs the
// bytes it sends. Those bytes are not checked against d, which covers the
// whole blob (ADR 0021). Any other store, and any range that asks for the
// check (format.ByteRange.Checked), is read whole through
// format.RangeReader, which keeps the check.
func openBlob(ctx context.Context, blobs blob.Store, d blob.Digest, rng *format.ByteRange) (io.ReadCloser, error) {
	if rng == nil {
		body, _, err := blobs.Get(ctx, d)
		return body, err
	}
	if !rng.Checked {
		if rc, err := format.StoreRange(ctx, blobs, d, *rng); rc != nil || err != nil {
			return rc, err
		}
	}
	return format.WholeRange(ctx, blobs, d, *rng)
}

// verifyBlob reads the blob of d whole, which checks its content against
// d (blob.Store.Get), and returns its size. A damaged blob is an error
// wrapping blob.ErrDigestMismatch.
func verifyBlob(ctx context.Context, blobs blob.Store, d blob.Digest) (int64, error) {
	body, _, err := blobs.Get(ctx, d)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(io.Discard, body)
	if cerr := body.Close(); err == nil {
		err = cerr
	}
	return n, err
}
