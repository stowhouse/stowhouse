package upstream

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // To find a file by, not to check it; see Document.
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DocumentRequest asks for one upstream metadata document.
type DocumentRequest struct {
	// Key identifies the document in the cache, within the repository.
	// Required. Different representations of one URL (an npm abbreviated
	// packument selected by Accept, a PyPI PEP 691 JSON page) must use
	// different keys, because the cache stores one body per key.
	Key string
	// URL is the upstream URL, absolute or a path under the upstream base
	// URL; see Client.ResolveURL.
	URL string
	// Header is sent with the upstream request, for example Accept.
	// User-Agent and the conditional headers are set by the Client.
	Header http.Header
	// TTL, when positive, replaces upstream.metadata_ttl for this document:
	// a short one for a document that moves faster than package metadata
	// (a checksum database's latest tree head). The stale window is still
	// max_stale past it.
	TTL time.Duration
	// Immutable marks a document whose content never changes once upstream
	// has served it (a Go module version's .info, a full checksum database
	// tile): a cached copy is always fresh and is never revalidated. A
	// cached 404 still expires after negative_ttl.
	Immutable bool
	// MaxBytes, when positive, bounds the document's size on top of
	// upstream.max_metadata_bytes (the smaller limit applies), for a
	// protocol that caps it.
	MaxBytes int64
	// Scope, when set, is the bearer scope the request will need (an OCI
	// registry's "repository:<name>:pull"). A token that has succeeded for
	// it is sent up front, saving the 401 a first request in a new
	// directory would otherwise meet. It is only a hint: a wrong one costs
	// that 401 and nothing else.
	Scope string
	// DigestHeader, when set, names a response header in which the
	// upstream states the digest of the document it would send (an OCI
	// registry's Docker-Content-Digest). A cached copy is then revalidated
	// with a HEAD first: when the header names the digest of the cached
	// bytes, the copy is confirmed without a GET, which matters where the
	// upstream meters GETs (Docker Hub counts a manifest GET against the
	// pull limit and a HEAD not). Any other outcome of the HEAD that is not
	// an outage is followed by the conditional GET a revalidation is
	// otherwise; the two count as one request with the breaker. The header is only ever compared with the digest of bytes
	// the Client received: it never becomes a document's digest.
	DigestHeader string
	// Append says the document only grows at its end (the compact index of
	// RubyGems): a cached copy is revalidated with a request for what
	// follows it, and fetched whole when the upstream answers with
	// something else or does not say what the whole hashes to. Not with
	// NoStore, File or DigestHeader.
	Append bool
	// NoStore keeps a 200 out of the cache: the body is returned from
	// memory (give MaxBytes) and neither a document row nor a blob is
	// written, by this call or by the fetch it started when the caller
	// has gone. It is for a question whose key a client chooses and that
	// upstream answers 200 whatever the key (an OCI registry's referrers
	// of a subject it does not hold): a found document is kept until its
	// repository goes, so caching the answer would let a reader add rows
	// without bound. A 404 is still remembered for negative_ttl, and
	// swept like any other. A found copy cached under the key before (by
	// a request without NoStore) is not used, and is dropped by the next
	// fetch. Nothing is served stale.
	NoStore bool
	// File, when set, says the document is a file clients download from an
	// upstream that may replace it in place (a generic proxy, ADR 0066): it
	// is cached, revalidated and served stale as any document, but fetched
	// under an artifact's rules (redirects to upstream.artifact_hosts,
	// upstream.max_artifact_bytes, KindArtifact events). Its cached copy
	// is indexed as the artifact File, so it counts towards the
	// repository's usage and is evicted with it (ADR 0044): deleting that
	// artifact deletes the document with File's package name as its Key,
	// which Key must therefore be. File's Repo is ignored. Not with NoStore.
	File *meta.ArtifactKey
	// Expect, when non-zero, is the SHA-256 the content must have. Fetched
	// bytes that differ fail with ErrIntegrity and are not cached; a
	// cached copy that differs is not used, not even stale.
	Expect blob.Digest
}

// kind is the Kind of the request's upstream requests and events.
func (req DocumentRequest) kind() Kind {
	if req.File != nil {
		return KindArtifact
	}
	return KindMetadata
}

// usable reports whether the cached d may answer the request at all:
// a "not found", or content with the digest the request expects.
func (req DocumentRequest) usable(d meta.Document) bool {
	return d.NotFound || req.Expect.IsZero() || d.Digest == req.Expect
}

// Document is a metadata document ready to be read. The caller must close
// Body.
type Document struct {
	// Body streams the document as upstream sent it, from the blob store.
	// It verifies the content against Digest as it streams.
	Body io.ReadCloser
	// ContentType, ETag and LastModified are upstream's headers, verbatim,
	// or "" if upstream sent none.
	ContentType  string
	ETag         string
	LastModified string
	// Digest and Size describe the body. A rewritten response derived only
	// from this body and the policy can use Digest in its own ETag.
	Digest blob.Digest
	Size   int64
	// FetchedAt is when upstream last answered for this document.
	FetchedAt time.Time
	// Stale is true when the document is past its TTL and was served
	// because upstream failed or the breaker was open, or because the
	// repository is offline. UpstreamErr is then that failure, or
	// ErrOffline.
	Stale       bool
	UpstreamErr error
	// Result is how the call was answered.
	Result CacheResult
}

// docResult is what a coalesced document fetch produces.
type docResult struct {
	doc    meta.Document
	result CacheResult
	cause  error // upstream failure behind a stale answer
	// body is the document of a NoStore request, which is in no blob
	// store. It is shared by the coalesced callers and never written to.
	body   []byte
	inline bool
}

// Document returns the document req names, from the cache when it is fresh,
// otherwise from upstream (revalidating a cached copy when there is one),
// falling back to a stale copy within max_stale when upstream is
// unavailable. An offline repository answers from the cache alone, with a
// copy of any age, or fails with ErrOffline.
//
// A document upstream answered 404 or 410 for fails with ErrNotFound and is
// remembered for negative_ttl. Other failures wrap ErrUnavailable,
// ErrTooLarge, ErrIntegrity, ErrURLRefused, *StatusError, or a store error.
func (c *Client) Document(ctx context.Context, req DocumentRequest) (*Document, error) {
	if req.Key == "" {
		return nil, errors.New("upstream: document key is required")
	}
	if f := req.File; f != nil && (f.Coordinates.Validate() != nil || f.Coordinates.Version == "" || f.Filename == "" || f.Coordinates.Name != req.Key || req.NoStore) {
		return nil, fmt.Errorf("upstream: %s: file %s %q needs valid coordinates named as the document key, a version and a filename, and to be stored", c.repo, f.Coordinates, f.Filename)
	}
	kind := req.kind()
	u, err := c.ResolveURL(req.URL)
	if err != nil {
		return nil, err
	}
	if !c.allowed(kind, u) {
		return nil, fmt.Errorf("%w: %s: document URL %s is not on the upstream origin", ErrURLRefused, c.repo, redact(u))
	}

	cached, err := c.meta.GetDocument(ctx, c.repo, req.Key)
	switch {
	case err == nil && req.NoStore && !cached.NotFound:
		// A found copy is not this request's to use; the fetch drops it.
	case err == nil && !req.usable(cached):
		// Not the content asked for; fetch it.
	case err == nil && c.fresh(req, cached, c.now()):
		if cached.NotFound {
			c.observeCache(ctx, kind, CacheNegativeHit)
			return nil, c.notFound(req.Key)
		}
		d, err := c.open(ctx, docResult{doc: cached, result: CacheHit})
		if err == nil {
			c.observeCache(ctx, kind, CacheHit)
			return d, nil
		}
		if !errors.Is(err, blob.ErrNotFound) {
			return nil, err
		}
		// The body has gone from the blob store; fetch it again.
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return nil, fmt.Errorf("upstream: %s: read cached document: %w", c.repo, err)
	}
	if c.cfg.Offline {
		have := err == nil && !cached.NotFound && !req.NoStore && req.usable(cached)
		return c.offlineDocument(ctx, req, cached, have)
	}

	if q := inquiry.From(ctx); q != nil && (!q.Fetch() || q.Allowed(c.repo)) {
		have := err == nil && !cached.NotFound && !req.NoStore && req.usable(cached)
		return c.inquiredDocument(ctx, q, req, cached, have)
	}

	res, _, err := c.docs.do(withScope(ctx, req.Scope), req.Key, func(ctx context.Context) (docResult, error) {
		return c.refreshDocument(ctx, req, u)
	})
	if err != nil {
		return nil, err
	}
	c.observeCache(ctx, kind, res.result)
	if res.doc.NotFound {
		return nil, c.notFound(req.Key)
	}
	return c.open(ctx, res)
}

// offlineDocument answers req in a repository that is offline: with the
// cached copy, when there is one (have), however old it is, since nothing
// newer is to be had. An expired 404 is not an answer any more.
func (c *Client) offlineDocument(ctx context.Context, req DocumentRequest, cached meta.Document, have bool) (*Document, error) {
	if have {
		d, err := c.open(ctx, docResult{doc: cached, result: CacheOffline, cause: ErrOffline})
		if err == nil {
			c.observeCache(ctx, req.kind(), CacheOffline)
			return d, nil
		}
		if !errors.Is(err, blob.ErrNotFound) {
			return nil, err
		}
		// The body has gone from the blob store.
	}
	return nil, c.offline(req.Key)
}

// offline is the error for what, which an offline repository has not cached.
func (c *Client) offline(what string) error {
	return fmt.Errorf("%w: %w: %s: %s is not cached", ErrUnavailable, ErrOffline, c.repo, what)
}

// Forget drops the cached copy of the document key, so the next Document
// for it asks upstream again. A format handler calls it for a document
// whose content it found unusable (a checksum file that does not parse),
// which would otherwise be served from the cache until it expires, or for
// good when it was requested as Immutable. Forgetting a document that is
// not cached is not an error.
func (c *Client) Forget(ctx context.Context, key string) error {
	if inquiry.Active(ctx) {
		return nil
	}
	if err := c.meta.DeleteDocument(ctx, c.repo, key); err != nil {
		return fmt.Errorf("upstream: %s: forget document %s: %w", c.repo, key, err)
	}
	return nil
}

// ForgetCopy drops the cached copy d of the document key, which a Document
// call returned and whose content the caller found unusable, and reports
// whether it did. Unlike Forget it leaves a copy stored since d was read
// (by another request's refresh or repair, or by another replica) where it
// is, to be read again and to be served stale if upstream goes down: the
// caller then calls Document again and judges what it gets.
func (c *Client) ForgetCopy(ctx context.Context, key string, d *Document) (bool, error) {
	if inquiry.Active(ctx) {
		return false, nil
	}
	ok, err := c.meta.DeleteDocumentIf(ctx, meta.Document{
		Repo:         c.repo,
		Key:          key,
		ETag:         d.ETag,
		LastModified: d.LastModified,
		ContentType:  d.ContentType,
		FetchedAt:    d.FetchedAt,
		Digest:       d.Digest,
		Size:         d.Size,
	})
	if err != nil {
		return false, fmt.Errorf("upstream: %s: forget document %s: %w", c.repo, key, err)
	}
	return ok, nil
}

// ReplaceDocument puts d, whose body is body, in the place of the cached copy
// of the document key. It is for a document that the caller fetched under
// another key with NoStore, to judge it while the cached copy stays in use.
func (c *Client) ReplaceDocument(ctx context.Context, key string, d *Document, body []byte) error {
	if inquiry.Active(ctx) {
		return nil
	}
	info, err := c.blobs.Put(ctx, bytes.NewReader(body), d.Digest)
	if err != nil {
		return fmt.Errorf("upstream: %s: store document %s: %w", c.repo, key, err)
	}
	doc := meta.Document{
		Repo:         c.repo,
		Key:          key,
		ETag:         d.ETag,
		LastModified: d.LastModified,
		ContentType:  d.ContentType,
		FetchedAt:    d.FetchedAt,
		Digest:       info.Digest,
		Size:         info.Size,
		Pin:          info.Pin,
	}
	if err := c.meta.PutDocument(ctx, doc); err != nil {
		return fmt.Errorf("upstream: %s: record document: %w", c.repo, err)
	}
	doc.Pin = 0
	if c.onStored != nil {
		c.onStored(ctx, key, doc)
	}
	return nil
}

// Rewriting makes every fetch of the document key store its body with
// blob.WithRewrite until the returned function is called: the fetches this
// Client starts for any caller, and one already running that has not yet
// begun to store its body. A caller that found the stored bytes of the document
// corrupt holds it while it forgets the copy and fetches the document
// again, so that the fetch its Document call joins, started by a request
// that knows nothing of the corruption, writes the bytes over the corrupt
// ones too; a blob store is otherwise free to leave a blob it already
// holds as it is (S3 does).
//
// A fetch that was storing its body before the call is not covered, nor is a
// fetch upstream answers by confirming the copy, nor one by another
// replica: the caller reads what it gets and repeats the repair if that
// is corrupt still.
func (c *Client) Rewriting(key string) (stop func()) {
	c.rewriteMu.Lock()
	if c.rewrites == nil {
		c.rewrites = make(map[string]int)
	}
	c.rewrites[key]++
	c.rewriteMu.Unlock()
	return sync.OnceFunc(func() {
		c.rewriteMu.Lock()
		defer c.rewriteMu.Unlock()
		if c.rewrites[key]--; c.rewrites[key] <= 0 {
			delete(c.rewrites, key)
		}
	})
}

// rewriting reports whether a caller holds Rewriting for key.
func (c *Client) rewriting(key string) bool {
	c.rewriteMu.Lock()
	defer c.rewriteMu.Unlock()
	return c.rewrites[key] > 0
}

func (c *Client) notFound(key string) error {
	return fmt.Errorf("%w: %s: %s", ErrNotFound, c.repo, key)
}

// open builds the Document for r, opening its body.
func (c *Client) open(ctx context.Context, r docResult) (*Document, error) {
	var rc io.ReadCloser
	if r.inline {
		rc = io.NopCloser(bytes.NewReader(r.body))
	} else {
		var err error
		rc, _, err = c.blobs.Get(ctx, r.doc.Digest)
		if err != nil {
			return nil, fmt.Errorf("upstream: %s: open cached document %s: %w", c.repo, r.doc.Key, err)
		}
	}
	return &Document{
		Body:         rc,
		ContentType:  r.doc.ContentType,
		ETag:         r.doc.ETag,
		LastModified: r.doc.LastModified,
		Digest:       r.doc.Digest,
		Size:         r.doc.Size,
		FetchedAt:    r.doc.FetchedAt,
		Stale:        r.result == CacheStale || r.result == CacheOffline,
		UpstreamErr:  r.cause,
		Result:       r.result,
	}, nil
}

// ttl is how long a cached copy of req's document is fresh.
func (c *Client) ttl(req DocumentRequest) time.Duration {
	if req.TTL > 0 {
		return req.TTL
	}
	return c.cfg.MetadataTTL.Std()
}

// fresh reports whether d may be used without asking upstream.
func (c *Client) fresh(req DocumentRequest, d meta.Document, now time.Time) bool {
	age := now.Sub(d.FetchedAt)
	switch {
	case d.NotFound:
		return age < c.cfg.NegativeTTL.Std() && !c.auth.outdated(d.FetchedAt)
	case req.Immutable:
		return true
	}
	return age < c.ttl(req)
}

// staleUsable reports whether d may be served when upstream is unavailable.
func (c *Client) staleUsable(req DocumentRequest, d meta.Document, now time.Time) bool {
	return !d.NotFound && c.cfg.MaxStale > 0 &&
		now.Sub(d.FetchedAt) <= c.ttl(req)+c.cfg.MaxStale.Std()
}

// limit returns the smaller positive one of an operator limit and a
// per-request limit, or 0 when neither is set.
func limit(operator, request int64) int64 {
	switch {
	case request <= 0:
		return operator
	case operator <= 0:
		return request
	}
	return min(operator, request)
}

// refreshDocument is the coalesced part of Document: everything that may
// talk to upstream. It runs detached from the caller and bounds itself with
// the upstream timeout.
func (c *Client) refreshDocument(ctx context.Context, req DocumentRequest, u string) (docResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout.Std())
	defer cancel()

	// Read the cache again: a fetch that finished just before this one
	// started may have refreshed it.
	cached, err := c.meta.GetDocument(ctx, c.repo, req.Key)
	have := err == nil
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return docResult{}, fmt.Errorf("upstream: %s: read cached document: %w", c.repo, err)
	}
	// A found copy under a NoStore key (cached by a request without it)
	// is neither used nor revalidated, whether or not its body is still
	// in the blob store: the row is what must go, and a 200, 404 or 410
	// drops it below.
	drop := req.NoStore && have && !cached.NotFound
	if drop || have && !req.usable(cached) {
		have = false
	}
	if have && !cached.NotFound {
		ok, err := c.blobs.Exists(ctx, cached.Digest)
		if err != nil {
			return docResult{}, fmt.Errorf("upstream: %s: check cached document body: %w", c.repo, err)
		}
		have = ok
	}
	if have && c.fresh(req, cached, c.now()) {
		return docResult{doc: cached, result: CacheHit}, nil
	}
	revalidate := have && !cached.NotFound

	hdr := req.Header.Clone()
	if hdr == nil {
		hdr = make(http.Header)
	}
	if revalidate {
		if cached.ETag != "" {
			hdr.Set("If-None-Match", cached.ETag)
		}
		if cached.LastModified != "" {
			hdr.Set("If-Modified-Since", cached.LastModified)
		}
	}
	tail := revalidate && req.Append && cached.Size > 0 && !c.rewriting(req.Key)
	if tail {
		askTail(hdr, cached)
	}

	same, resp, done, err := c.headThenGet(ctx, revalidate && req.DigestHeader != "", req, u, hdr, cached)
	if err != nil {
		return c.fallback(req, cached, revalidate, err)
	}
	if resp == nil {
		return c.revalidated(ctx, req, cached, same, u)
	}
	if tail && (resp.StatusCode == http.StatusPartialContent || resp.StatusCode == http.StatusRequestedRangeNotSatisfiable) {
		if resp.StatusCode == http.StatusPartialContent {
			info, ok, err := c.storeTail(ctx, req, cached, resp, u)
			if ok || err != nil {
				closeBody(resp)
				done(errors.Is(err, ErrUnavailable))
			}
			if err != nil {
				return c.fallback(req, cached, revalidate, err)
			}
			if ok {
				return c.storedDocument(ctx, req, resp, info, meta.SHA1{}, u, CacheRefreshed)
			}
		}
		closeBody(resp)
		done(false)
		forgetTail(hdr)
		if resp, done, err = c.roundTrip(ctx, req.kind(), u, hdr); err != nil { //nolint:bodyclose // Closed below.
			return c.fallback(req, cached, revalidate, err)
		}
	}
	defer closeBody(resp)

	switch {
	case resp.StatusCode == http.StatusNotModified && revalidate:
		done(false)
		return c.revalidated(ctx, req, cached, resp.Header, u)

	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		done(false)
		neg := meta.Document{Repo: c.repo, Key: req.Key, FetchedAt: c.now(), NotFound: true}
		switch {
		case revalidate && c.staleUsable(req, cached, c.now()):
			// Keep the positive copy as the stale fallback for a later
			// upstream outage (a 404 can be a registry glitch, not only an
			// unpublish). No negative entry is written while it lasts, so
			// each lookup asks upstream again until the copy ages past
			// metadata_ttl + max_stale; the next 404 then caches normally.
		case c.cfg.NegativeTTL > 0:
			err = c.meta.PutDocument(ctx, neg)
		case have || drop:
			err = c.meta.DeleteDocument(ctx, c.repo, req.Key)
		}
		if err != nil {
			return docResult{}, fmt.Errorf("upstream: %s: record not-found: %w", c.repo, err)
		}
		return docResult{doc: neg, result: c.missOr(revalidate, CacheRefreshed)}, nil

	case resp.StatusCode == http.StatusOK:
		most := c.cfg.MaxMetadataBytes
		if req.File != nil {
			most = c.cfg.MaxArtifactBytes
		}
		b, err := newBody(resp, limit(most, req.MaxBytes), u)
		if err != nil {
			done(false)
			return docResult{}, err
		}
		if req.NoStore {
			raw, err := io.ReadAll(b)
			done(b.upstreamFailed())
			if err != nil {
				return docResult{}, b.wrapReadError(c.repo, "document "+req.Key, err)
			}
			// Whatever is cached under the key goes: an expired 404, or a
			// found copy from before the key was NoStore.
			if have || drop {
				if err := c.meta.DeleteDocument(ctx, c.repo, req.Key); err != nil {
					return docResult{}, fmt.Errorf("upstream: %s: drop cached document: %w", c.repo, err)
				}
			}
			doc := meta.Document{
				Repo:         c.repo,
				Key:          req.Key,
				ETag:         resp.Header.Get("ETag"),
				LastModified: resp.Header.Get("Last-Modified"),
				ContentType:  resp.Header.Get("Content-Type"),
				FetchedAt:    c.now(),
				Digest:       blob.Sum(raw),
				Size:         int64(len(raw)),
			}
			return docResult{doc: doc, result: CacheMiss, body: raw, inline: true}, nil
		}
		putCtx := ctx
		if c.rewriting(req.Key) {
			// A caller found the stored bytes corrupt (see Rewriting).
			putCtx = blob.WithRewrite(ctx)
		}
		// A document that is a file of the repository is found by its SHA-1
		// too (see fetchArtifact).
		var body io.Reader = b
		h1 := sha1.New() //nolint:gosec // To find the file by, not to check it.
		if req.File != nil {
			body = io.TeeReader(b, h1)
		}
		info, err := c.blobs.Put(putCtx, body, req.Expect)
		done(b.upstreamFailed())
		if err != nil && errors.Is(err, blob.ErrDigestMismatch) && !b.upstreamFailed() {
			return docResult{}, fmt.Errorf("%w: %s %s from %s: %w", ErrIntegrity, c.repo, req.Key, u, err)
		}
		if err != nil {
			err = b.wrapReadError(c.repo, "document "+req.Key, err)
			if b.upstreamFailed() {
				return c.fallback(req, cached, revalidate, err)
			}
			return docResult{}, err
		}
		return c.storedDocument(ctx, req, resp, info, meta.SHA1(h1.Sum(nil)), u, c.missOr(revalidate, CacheRefreshed))

	default:
		done(false)
		return docResult{}, &StatusError{URL: u, Code: resp.StatusCode}
	}
}

// storedDocument records the document whose bytes were stored as info,
// with the validators of resp, which brought them.
func (c *Client) storedDocument(ctx context.Context, req DocumentRequest, resp *http.Response, info blob.Info, sum meta.SHA1, u string, result CacheResult) (docResult, error) {
	doc := meta.Document{
		Repo:         c.repo,
		Key:          req.Key,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		ContentType:  resp.Header.Get("Content-Type"),
		FetchedAt:    c.now(),
		Digest:       info.Digest,
		Size:         info.Size,
		Pin:          info.Pin,
	}
	// Before the document, so that no cached file is ever uncounted.
	if err := c.indexFile(ctx, req, doc, u, sum); err != nil {
		return docResult{}, err
	}
	if err := c.meta.PutDocument(ctx, doc); err != nil {
		return docResult{}, fmt.Errorf("upstream: %s: record document: %w", c.repo, err)
	}
	doc.Pin = 0
	if c.onStored != nil {
		c.onStored(ctx, req.Key, doc)
	}
	return docResult{doc: doc, result: result}, nil
}

// headThenGet revalidates the cached copy of the document at u with a
// HEAD, and with a GET when the HEAD does not settle it. The two are one
// operation to the breaker, and the last request sent decides its outcome,
// so an upstream whose HEAD is inconclusive and whose GET fails counts as
// failing.
//
// When the HEAD confirms the copy (a 304, or a 200 whose req.DigestHeader
// names the digest of the cached bytes), headThenGet returns the HEAD's
// headers and no response. An outage on the HEAD (see do) is returned as
// the error; the GET is not sent, since where GETs are metered an outage
// is often the meter. Anything else leaves the decision to the GET of the
// same URL, whose result is returned as roundTrip returns it: a changed or
// missing digest, a 404, a refusal, an upstream without HEAD, and a HEAD
// that failed for a reason that is not an outage (a redirect or a token
// realm the Client refuses, which the GET may not meet).
//
// Without head it is roundTrip: there is no copy to confirm, or the
// request names no digest header.
func (c *Client) headThenGet(ctx context.Context, head bool, req DocumentRequest, u string, hdr http.Header, cached meta.Document) (http.Header, *http.Response, func(failed bool), error) {
	if !head {
		resp, done, err := c.roundTrip(ctx, req.kind(), u, hdr)
		return nil, resp, done, err
	}
	if err := c.auth.usable(); err != nil {
		return nil, nil, nil, err
	}
	done, err := c.acquire(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %s: %w", ErrUnavailable, c.repo, err)
	}
	resp, err := c.attempt(ctx, http.MethodHead, req.kind(), u, hdr)
	if err != nil && !errors.Is(err, ErrUnavailable) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// ctx is the fetch's own, bounded by the upstream timeout: running
		// out of it while waiting for a token another request is fetching
		// is the upstream not answering in time, like a request timing out.
		err = fmt.Errorf("%w: %s: %w", ErrUnavailable, c.repo, err)
	}
	switch {
	case err != nil && (errors.Is(err, ErrUnavailable) || ctx.Err() != nil):
		done(upstreamDown(err))
		return nil, nil, nil, err
	case err != nil:
		// Not an outage: the GET decides.
	default:
		if err := c.outage(ctx, done, http.MethodHead, u, resp); err != nil {
			return nil, nil, nil, err
		}
		closeBody(resp)
		if c.confirms(req, resp, cached) {
			done(false)
			return resp.Header, nil, nil, nil
		}
	}
	resp, done, err = c.exchange(ctx, done, http.MethodGet, req.kind(), u, hdr)
	return nil, resp, done, err
}

// confirms reports whether resp, the answer to a HEAD, says the document
// is still the cached one.
func (c *Client) confirms(req DocumentRequest, resp *http.Response, cached meta.Document) bool {
	switch resp.StatusCode {
	case http.StatusNotModified:
		return true
	case http.StatusOK:
		d, err := blob.ParseDigest(resp.Header.Get(req.DigestHeader))
		return err == nil && d == cached.Digest
	}
	return false
}

// revalidated records that upstream confirmed the cached copy, with the
// validators in h, the confirming response's headers.
func (c *Client) revalidated(ctx context.Context, req DocumentRequest, cached meta.Document, h http.Header, u string) (docResult, error) {
	if err := c.indexFile(ctx, req, cached, u, meta.SHA1{}); err != nil {
		return docResult{}, err
	}
	cached.FetchedAt = c.now()
	if v := h.Get("ETag"); v != "" {
		cached.ETag = v
	}
	if v := h.Get("Last-Modified"); v != "" {
		cached.LastModified = v
	}
	if err := c.meta.PutDocument(ctx, cached); err != nil {
		return docResult{}, fmt.Errorf("upstream: %s: record revalidation: %w", c.repo, err)
	}
	if c.onRevalidated != nil {
		c.onRevalidated(ctx, req.Key, cached)
	}
	return docResult{doc: cached, result: CacheRevalidated}, nil
}

// indexFile records d, about to be stored for req and fetched from u, as
// the artifact req.File, with the bytes' SHA-1 if sum is not zero. It does
// nothing for a request without File and for a copy that is indexed
// already.
func (c *Client) indexFile(ctx context.Context, req DocumentRequest, d meta.Document, u string, sum meta.SHA1) error {
	if req.File == nil {
		return nil
	}
	key := *req.File
	key.Repo = c.repo
	got, err := c.meta.GetArtifact(ctx, key)
	switch {
	case err == nil && got.Digest == d.Digest && (sum.IsZero() || got.SHA1 == sum):
		return nil
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
	}
	a := meta.Artifact{ArtifactKey: key, Digest: d.Digest, Size: d.Size, SHA1: sum, UpstreamURL: u, CreatedAt: c.now(), Pin: d.Pin}
	if err := c.meta.PutArtifact(ctx, a); err != nil {
		return fmt.Errorf("upstream: %s: index file %s: %w", c.repo, req.Key, err)
	}
	if c.onCached != nil {
		c.onCached(a)
	}
	return nil
}

func (c *Client) missOr(hadCopy bool, r CacheResult) CacheResult {
	if hadCopy {
		return r
	}
	return CacheMiss
}

// fallback answers an unavailable upstream with the cached copy when it is
// within max_stale, and otherwise returns err.
func (c *Client) fallback(req DocumentRequest, cached meta.Document, have bool, err error) (docResult, error) {
	if have && errors.Is(err, ErrUnavailable) && c.staleUsable(req, cached, c.now()) {
		return docResult{doc: cached, result: CacheStale, cause: err}, nil
	}
	return docResult{}, err
}
