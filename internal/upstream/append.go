package upstream

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// A document that only grows (DocumentRequest.Append) is revalidated with
// a request for what follows the cached copy. The upstream says what the
// whole document hashes to, and the copy with the tail behind it is used
// only if it does: an upstream that rewrote what was there before answers a
// range of the new document just the same.

// askTail makes hdr, a revalidation's headers, ask for what follows cached,
// and for its last byte too: a range that starts at the end of a document
// that did not grow is an error (416) and not an empty answer.
func askTail(hdr http.Header, cached meta.Document) {
	hdr.Set("Range", "bytes="+strconv.FormatInt(cached.Size-1, 10)+"-")
	hdr.Set("Accept-Encoding", "identity")
}

// forgetTail undoes askTail and the conditional headers, for a request of
// the whole document.
func forgetTail(hdr http.Header) {
	for _, k := range []string{"Range", "Accept-Encoding", "If-None-Match", "If-Modified-Since"} {
		hdr.Del(k)
	}
}

// storeTail stores cached with the tail in resp, a 206, behind it. ok is
// false when that is not the document the upstream says it is, or it does
// not say: it is then to be fetched whole. An error is the blob store's,
// the size limit's or, wrapping ErrUnavailable, the upstream's.
func (c *Client) storeTail(ctx context.Context, req DocumentRequest, cached meta.Document, resp *http.Response, u string) (info blob.Info, ok bool, err error) {
	want, ok := reprDigest(resp.Header)
	from := cached.Size - 1
	if !ok || !strings.HasPrefix(resp.Header.Get("Content-Range"), "bytes "+strconv.FormatInt(from, 10)+"-") {
		return info, false, nil
	}
	most := limit(c.cfg.MaxMetadataBytes, req.MaxBytes)
	if most > 0 && from >= most {
		return info, false, fmt.Errorf("%w: %s has more than %d bytes", ErrTooLarge, u, most)
	}
	b, err := newBody(resp, max(most-from, 0), u)
	if err != nil {
		return info, false, err
	}
	old, _, err := c.blobs.Get(ctx, cached.Digest)
	if err != nil {
		return info, false, fmt.Errorf("upstream: %s: open cached document %s: %w", c.repo, req.Key, err)
	}
	defer old.Close()
	info, err = c.blobs.Put(ctx, io.MultiReader(io.LimitReader(old, from), b), want)
	switch {
	case err == nil:
		return info, true, nil
	case errors.Is(err, blob.ErrDigestMismatch) && !b.upstreamFailed():
		return info, false, nil
	}
	return info, false, b.wrapReadError(c.repo, "document "+req.Key, err)
}

// reprDigest returns the SHA-256 h gives for the whole of the document it
// is about: in Repr-Digest (RFC 9530), whose value is between colons or, as
// rubygems.org writes it, quotes, or in the older Digest (RFC 3230).
func reprDigest(h http.Header) (blob.Digest, bool) {
	for _, name := range []string{"Repr-Digest", "Digest"} {
		for _, line := range h.Values(name) {
			for part := range strings.SplitSeq(line, ",") {
				alg, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if !ok || !strings.EqualFold(alg, "sha-256") {
					continue
				}
				raw, err := base64.StdEncoding.DecodeString(strings.Trim(v, `:"`))
				if err != nil {
					continue
				}
				if d, err := blob.ParseHex(fmt.Sprintf("%x", raw)); err == nil {
					return d, true
				}
			}
		}
	}
	return blob.Digest{}, false
}
