package migrate

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // Compared with what the source states beside a stronger checksum.
	"crypto/sha1" //nolint:gosec // npm and the hosted store keep SHA-1 beside SHA-256.
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// storeError marks a failure of the target's metadata or blob store: the
// run stops at it, where a file the source cannot supply is only reported.
type storeError struct{ err error }

func (e *storeError) Error() string { return e.err.Error() }
func (e *storeError) Unwrap() error { return e.err }

func inStore(what string, err error) error {
	return &storeError{fmt.Errorf("migrate: %s: %w", what, err)}
}

// fatal reports whether a run has to stop at err.
func fatal(err error) bool {
	var se *storeError
	return errors.As(err, &se) || errors.Is(err, ErrSource) || errors.Is(err, ErrRedirect) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// stored is a file in the target's blob store.
type stored struct {
	digest       blob.Digest
	size         int64
	sha1, sha512 []byte
	pin          blob.PinID
	// contentType is what the source served it as; "" when it was not
	// downloaded.
	contentType string
}

// errContent wraps the refusal of content that is not what the source
// states.
var errContent = errors.New("the content is not what the source states")

// checkedReader reads a download and refuses it, before its end reaches the
// blob store, when it is not of the size and checksums the source states:
// such content is never stored.
type checkedReader struct {
	r      io.Reader
	want   Checksums
	size   int64 // stated, or -1
	limit  int64 // for a size not stated
	n      int64
	sha1   hash.Hash
	sha512 hash.Hash
	md5    hash.Hash
	// err is why reading ended early: the source's failure, not the
	// store's.
	err error
}

func newCheckedReader(r io.Reader, want Checksums, size, limit int64) *checkedReader {
	c := &checkedReader{r: r, want: want, size: size, limit: limit, sha1: sha1.New(), sha512: sha512.New()} //nolint:gosec // See the import.
	if want.MD5 != nil {
		c.md5 = md5.New() //nolint:gosec // See the import.
	}
	return c
}

func (c *checkedReader) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.sha1.Write(p[:n])
	c.sha512.Write(p[:n])
	if c.md5 != nil {
		c.md5.Write(p[:n])
	}
	switch {
	case c.size >= 0 && c.n > c.size:
		c.err = fmt.Errorf("%w: it is longer than the %d bytes stated", errContent, c.size)
	case c.size < 0 && c.n > c.limit:
		c.err = fmt.Errorf("%w: its size is not stated and it is longer than %d bytes", errContent, c.limit)
	case errors.Is(err, io.EOF):
		if verr := c.verify(); verr != nil {
			c.err = verr
		}
	case err != nil:
		c.err = err
	}
	if c.err != nil {
		return 0, c.err
	}
	return n, err
}

func (c *checkedReader) verify() error {
	if c.size >= 0 && c.n != c.size {
		return fmt.Errorf("%w: it has %d bytes, not the %d stated", errContent, c.n, c.size)
	}
	for _, s := range []struct {
		name string
		want []byte
		got  hash.Hash
	}{{"SHA-512", c.want.SHA512, c.sha512}, {"SHA-1", c.want.SHA1, c.sha1}, {"MD5", c.want.MD5, c.md5}} {
		if s.want != nil && !bytes.Equal(s.want, s.got.Sum(nil)) {
			return fmt.Errorf("%w: its %s is %x, not the %x stated", errContent, s.name, s.got.Sum(nil), s.want)
		}
	}
	return nil
}

// fetchAttempts is how often a file whose transfer broke off, or that did
// not match, is asked for.
const fetchAttempts = 3

// fetch stores what req answers, checked against sums and size, and returns
// it pinned. A blob the store holds under the stated SHA-256 is read from
// there: a run stopped between the download and the write finds it.
func (r *run) fetch(ctx context.Context, req request, sums Checksums, size, limit int64) (*stored, error) {
	var want blob.Digest
	if sums.SHA256 != nil {
		copy(want[:], sums.SHA256)
		st, err := r.reuse(ctx, want, sums, size)
		if err != nil || st != nil {
			return st, err
		}
	}
	req.header = http.Header{"Accept-Encoding": {"identity"}}
	var last error
	for attempt := range fetchAttempts {
		if attempt > 0 {
			if err := r.client.sleep(ctx, backoff(attempt, nil)); err != nil {
				return nil, err
			}
		}
		resp, err := r.client.open(ctx, req)
		if err != nil {
			return nil, err
		}
		cr := newCheckedReader(resp.Body, sums, size, limit)
		info, err := r.o.Blobs.Put(ctx, cr, want)
		_ = resp.Body.Close()
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err == nil:
			return &stored{digest: info.Digest, size: info.Size, sha1: cr.sha1.Sum(nil), sha512: cr.sha512.Sum(nil), pin: info.Pin,
				contentType: resp.Header.Get("Content-Type")}, nil
		case cr.err != nil:
			last = cr.err
		case errors.Is(err, blob.ErrDigestMismatch):
			last = fmt.Errorf("%w: its SHA-256 is not %s", errContent, want)
		default:
			return nil, inStore("storing "+req.path, err)
		}
	}
	return nil, last
}

// reuse returns the blob d when the store holds it, pinned, or nil.
func (r *run) reuse(ctx context.Context, d blob.Digest, sums Checksums, size int64) (*stored, error) {
	pin, held, err := r.hold(ctx, d)
	if err != nil || !held {
		return nil, err
	}
	rc, _, err := r.o.Blobs.Get(ctx, d)
	if err != nil {
		return nil, inStore("reading blob "+d.String(), err)
	}
	defer rc.Close()
	cr := newCheckedReader(rc, sums, size, size)
	if size < 0 {
		cr.limit = 1<<63 - 1
	}
	n, err := io.Copy(io.Discard, cr)
	switch {
	case errors.Is(err, errContent):
		// The bytes are those of the stated SHA-256, so what else the
		// source states of them is wrong.
		return nil, err
	case err != nil:
		return nil, inStore("reading blob "+d.String(), err)
	}
	return &stored{digest: d, size: n, sha1: cr.sha1.Sum(nil), sha512: cr.sha512.Sum(nil), pin: pin}, nil
}

// hold pins d and reports whether the blob store holds it.
func (r *run) hold(ctx context.Context, d blob.Digest) (blob.PinID, bool, error) {
	pin, force, err := r.o.Store.PinBlob(ctx, d, r.o.PinTTL)
	if err != nil {
		return 0, false, inStore("pinning blob "+d.String(), err)
	}
	if force {
		return pin, false, nil
	}
	ok, err := r.o.Blobs.Exists(ctx, d)
	if err != nil {
		return 0, false, inStore("blob "+d.String(), err)
	}
	return pin, ok, nil
}

// same reports whether the target's file f has every checksum of want that
// the target keeps, and whether there was one to compare.
func same(want Checksums, size int64, f meta.HostedFile) (equal, known bool) {
	equal = size < 0 || size == f.Size
	for _, p := range [][2][]byte{{want.SHA256, f.Digest[:]}, {want.SHA512, f.SHA512}, {want.SHA1, f.SHA1}} {
		if p[0] != nil && p[1] != nil {
			known = true
			equal = equal && bytes.Equal(p[0], p[1])
		}
	}
	return equal, known
}
