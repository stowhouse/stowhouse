package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// statFunc is a remote store's Stat.
type statFunc func(ctx context.Context, d Digest) (Info, error)

// wholeOf returns the reader and Info of resp, a 200 answer carrying the
// blob d.
func wholeOf(ctx context.Context, d Digest, resp *http.Response, stat statFunc) (io.ReadCloser, Info, error) {
	size := resp.ContentLength
	if size < 0 {
		// A chunked response carries no length; ask for it, so Info.Size
		// (which handlers send as Content-Length) is always right.
		info, err := stat(ctx, d)
		if err != nil {
			_ = resp.Body.Close()
			return nil, Info{}, fmt.Errorf("blob: get %s: response has no Content-Length: %w", d, err)
		}
		size = info.Size
	}
	return newVerifyingReader(resp.Body, d, size), Info{Digest: d, Size: size}, nil
}

// rangeOf returns the reader and Info of resp, a 206 or 200 answer to a
// request (named what in errors) for length bytes of d at offset. Anything
// but exactly that range is an error.
func rangeOf(ctx context.Context, what string, d Digest, resp *http.Response, offset, length int64, stat statFunc) (io.ReadCloser, Info, error) {
	last := offset + length - 1
	if resp.StatusCode == http.StatusOK {
		// The store ignored Range and is sending the whole object, as RFC
		// 9110 allows: skip to the range rather than fail.
		return rangeOfWhole(ctx, d, resp, offset, length, stat)
	}
	var err error
	first, end, size, ok := parseContentRange(resp.Header.Get("Content-Range"))
	switch {
	case !ok:
		err = fmt.Errorf("blob: get range of %s: %s: unusable Content-Range %q", d, what, resp.Header.Get("Content-Range"))
	case first != offset:
		err = fmt.Errorf("blob: get range of %s: %s: asked for offset %d, response starts at %d", d, what, offset, first)
	case end != last:
		// Object stores cut a range that runs past the object's end short.
		err = checkRange(d, offset, length, size)
		if err == nil {
			err = fmt.Errorf("blob: get range of %s: %s: asked for bytes %d-%d, response ends at %d", d, what, offset, last, end)
		}
	}
	if err != nil {
		_ = resp.Body.Close()
		return nil, Info{}, err
	}
	return &exactReader{r: resp.Body, c: resp.Body, n: length}, Info{Digest: d, Size: size}, nil
}

// rangeOfWhole serves a range from resp, a 200 response carrying the whole
// object, by discarding what precedes the range. Closing the reader drops
// what follows it.
func rangeOfWhole(ctx context.Context, d Digest, resp *http.Response, offset, length int64, stat statFunc) (io.ReadCloser, Info, error) {
	size := resp.ContentLength
	if size < 0 {
		info, err := stat(ctx, d)
		if err != nil {
			_ = resp.Body.Close()
			return nil, Info{}, fmt.Errorf("blob: get range of %s: response has no Content-Length: %w", d, err)
		}
		size = info.Size
	}
	if err := checkRange(d, offset, length, size); err != nil {
		_ = resp.Body.Close()
		return nil, Info{}, err
	}
	if _, err := io.CopyN(io.Discard, ctxReader{ctx: ctx, r: resp.Body}, offset); err != nil {
		_ = resp.Body.Close()
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, Info{}, fmt.Errorf("blob: get range of %s: skip to offset %d: %w", d, offset, err)
	}
	return &exactReader{r: resp.Body, c: resp.Body, n: length}, Info{Digest: d, Size: size}, nil
}

// IsForbidden reports whether a store's service answered 403. S3 and Google
// Cloud Storage do so for a missing object to an identity that may not list
// the bucket.
func IsForbidden(err error) bool {
	return isStatus(err, http.StatusForbidden) || isCloudStatus(err, http.StatusForbidden)
}
