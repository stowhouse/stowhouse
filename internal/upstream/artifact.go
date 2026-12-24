package upstream

import (
	"context"
	"crypto/sha1" //nolint:gosec // The SHA-1 repositories list and people search by; see fetchArtifact.
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Integrity is a digest of an artifact in an algorithm other than SHA-256,
// such as the sha512 in an npm "integrity" field, that the bytes must match.
type Integrity struct {
	// Algorithm names the hash in error messages, for example "sha512".
	Algorithm string
	// New returns a fresh hash.Hash for the algorithm. Required.
	New func() hash.Hash
	// Sum is the expected digest, as raw bytes. Required.
	Sum []byte
}

// ArtifactRequest asks for one immutable artifact file.
type ArtifactRequest struct {
	// Key indexes the artifact in the metadata store. Its Repo is ignored:
	// the Client's repository is used. Coordinates must be valid and have a
	// version, and Filename must be set.
	Key meta.ArtifactKey
	// URL is the upstream URL, absolute or a path under the upstream base
	// URL; see Client.ResolveURL.
	URL string
	// Header is sent with the upstream request. User-Agent is set by the
	// Client.
	Header http.Header
	// Expect, when non-zero, is the SHA-256 the bytes must have (a PyPI
	// "#sha256=" fragment). A stored artifact with a different digest is
	// fetched again rather than served.
	Expect blob.Digest
	// Integrity, when set, is an additional digest the bytes must match.
	Integrity *Integrity
	// MaxBytes, when positive, bounds the artifact's size on top of
	// upstream.max_artifact_bytes (the smaller limit applies), for a
	// protocol that caps it (a Go module zip is at most 500 MiB).
	MaxBytes int64
	// Verify, when set, checks fetched bytes in a way a streaming digest
	// cannot, such as a Go module zip's dirhash, which needs random access
	// to the zip's central directory. On a fetch from upstream the bytes are
	// spooled to a temporary file as they are stored, and Verify is called
	// with that file and its size after Expect and Integrity passed and
	// before the artifact is indexed; an error leaves it unindexed (never
	// served) and is returned from Artifact wrapped. Verify must return an
	// error wrapping ErrIntegrity for content that does not match, so
	// callers can tell it from a failure to check (which should wrap
	// ErrUnavailable when the reference it checks against was
	// unreachable). An indexed artifact passed its Verify when it was
	// fetched and is not verified again.
	Verify func(ctx context.Context, r io.ReaderAt, size int64) error
	// Scope is the bearer scope hint, as for DocumentRequest.Scope.
	Scope string
	// Unread, when set, is asked about the stored artifact before it is
	// opened. True means that the caller will not read it: that the blob
	// store has it is checked, and Body is empty.
	Unread func(a meta.Artifact) bool
	// Metadata marks an artifact that is repository metadata a handler
	// judges a request by (an apt Packages index, an rpm primary), fetched
	// as an artifact because a signed document lists its digest. It is
	// fetched for a request that reads the cache only (CachedOnly) too,
	// as a document is.
	Metadata bool
	// Licences, when set, tells what the artifact's package declares as
	// its licence, to be recorded with it for the licence report (ADR
	// 0089). It is asked once the bytes are stored, and for an artifact
	// that was cached without its licences being recorded. An error is
	// logged, and the artifact served all the same.
	Licences ReadLicences
}

// ReadLicences returns the declared licences of the package of the stored
// artifact a, which it may read from blobs; none, when it declares none.
type ReadLicences func(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error)

// Declares is a ReadLicences for licences the handler knows already.
func Declares(licences []string) ReadLicences {
	return func(context.Context, blob.Store, meta.Artifact) ([]string, error) { return licences, nil }
}

// ErrNotCached is wrapped by Artifact's error, under CachedOnly, for an
// artifact the repository's cache does not hold with the content asked
// for. It wraps ErrNotFound, so a handler answers it as it answers an
// artifact the upstream does not have.
var ErrNotCached = fmt.Errorf("%w: not in the cache, and the request reads the cache only", ErrNotFound)

type cachedOnlyKey struct{}

// CachedOnly returns ctx marking the request it carries as one that reads
// artifacts from the cache only: Artifact answers an artifact that is
// indexed and stored, verified as always, and fails with ErrNotCached for
// any other instead of fetching it. Documents are not affected, nor are
// artifacts that are metadata (ArtifactRequest.Metadata): metadata is
// revalidated and served stale as for any request, so the request is
// judged on what the upstream says now. Promotion from a proxy's cache
// (ADR 0035) pulls through the proxy this way: it copies what the proxy
// holds and must not make it fetch.
func CachedOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, cachedOnlyKey{}, true)
}

func cachedOnly(ctx context.Context) bool {
	on, _ := ctx.Value(cachedOnlyKey{}).(bool)
	return on
}

// Artifact is an artifact ready to be read. The caller must close Body.
type Artifact struct {
	// Body streams the bytes from the blob store, verifying them against
	// the stored SHA-256 and, when the request carried an Integrity that was
	// not already checked on the way in, against that too: a read reaching
	// the end of mismatching content returns an error wrapping ErrIntegrity
	// (or blob.ErrDigestMismatch) instead of io.EOF.
	Body io.ReadCloser
	meta.Artifact
	// Result is CacheHit or CacheMiss.
	Result CacheResult
	// UpstreamModified is the Last-Modified time the upstream sent with
	// the bytes, on a CacheMiss whose response carried a usable one (an
	// HTTP date not after the fetch). Zero otherwise: the artifact index
	// does not keep it, so a CacheHit never has one. A format that serves
	// it records it itself (apt, through PathDate).
	UpstreamModified time.Time
}

// artResult is what a coalesced artifact fetch produces.
type artResult struct {
	art    meta.Artifact
	result CacheResult
	// modified is Artifact.UpstreamModified.
	modified time.Time
}

// Artifact returns the artifact req names: from the blob store when it is
// indexed and present, otherwise fetched from upstream, verified, stored and
// indexed first. Artifacts are immutable, so a stored one is never
// revalidated, and there is no stale or negative caching on this path.
//
// Several stowhouse processes may fetch the same artifact at once into a
// shared store: blob.Store.Put is idempotent for equal content and
// meta.Artifacts.PutArtifact is an upsert, so every one succeeds.
//
// Errors wrap ErrNotFound (upstream 404 or 410), ErrUnavailable,
// ErrTooLarge, ErrIntegrity, ErrURLRefused, *StatusError, or a store error. Bytes that fail
// verification are not indexed; a blob already written for them is left for
// garbage collection, since it may be shared with other content keys.
func (c *Client) Artifact(ctx context.Context, req ArtifactRequest) (*Artifact, error) {
	req.Key.Repo = c.repo
	if req.Key.Filename == "" {
		return nil, errors.New("upstream: artifact filename is required")
	}
	if err := req.Key.Coordinates.Validate(); err != nil {
		return nil, fmt.Errorf("upstream: artifact: %w", err)
	}
	if req.Key.Coordinates.Version == "" {
		return nil, fmt.Errorf("upstream: artifact %s has no version", req.Key.Coordinates)
	}
	if req.Integrity != nil && (req.Integrity.New == nil || len(req.Integrity.Sum) == 0) {
		return nil, errors.New("upstream: artifact integrity needs a hash and a sum")
	}
	u, err := c.ResolveURL(req.URL)
	if err != nil {
		return nil, err
	}
	if !c.ArtifactURLAllowed(u) {
		return nil, fmt.Errorf("%w: %s: artifact URL %s is not on the upstream origin or in upstream.artifact_hosts",
			ErrURLRefused, c.repo, redact(u))
	}

	q := inquiry.From(ctx)
	if q.Allowed(c.repo) && !req.Metadata {
		return c.inquiredContent(ctx, q, req)
	}
	a, err := c.meta.GetArtifact(ctx, req.Key)
	switch {
	case err == nil && matches(a, req.Expect):
		rc, err := c.openArtifact(ctx, req, a)
		if err == nil {
			if q == nil && a.Licences == nil && c.readLicences(ctx, req, &a) {
				if err := c.meta.SetArtifactLicences(ctx, a); err != nil && ctx.Err() == nil {
					c.log.WarnContext(ctx, "upstream: recording an artifact's licences failed", "repo", c.repo, "coords", a.Coordinates.String(), "err", err)
				}
			}
			c.observeCache(ctx, KindArtifact, CacheHit)
			return c.artifact(rc, artResult{art: a, result: CacheHit}, req.Integrity), nil
		}
		if !errors.Is(err, blob.ErrNotFound) {
			return nil, fmt.Errorf("upstream: %s: open artifact %s: %w", c.repo, req.Key.Filename, err)
		}
		// The bytes have gone from the blob store; fetch them again.
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return nil, fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
	}

	if cachedOnly(ctx) && !req.Metadata {
		// The caller asked for what the cache holds and nothing else
		// (CachedOnly): an artifact that is not indexed with this content,
		// or whose bytes have left the blob store, is not fetched.
		return nil, fmt.Errorf("%w: %s %s %s", ErrNotCached, c.repo, req.Key.Coordinates, req.Key.Filename)
	}
	if c.cfg.Offline {
		return nil, c.offline(req.Key.Coordinates.String() + " " + req.Key.Filename)
	}
	if q != nil && (!q.Fetch() || !req.Metadata && q.Judging(c.repo) == req.Key.Coordinates.String()) {
		// The content of the version being judged (a crate, for the
		// licence it states) is not fetched to judge it, whatever the
		// inquiry may ask for; a file that only describes it is.
		return nil, c.notAsked(q, req.Key.Coordinates.String()+" "+req.Key.Filename)
	}
	res, started, err := c.arts.do(withScope(ctx, req.Scope), artifactFlightKey(req.Key), func(ctx context.Context) (artResult, error) {
		return c.fetchArtifact(ctx, req, u)
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			c.observeCache(ctx, KindArtifact, CacheMiss)
		}
		return nil, err
	}
	// A fetch started by another caller verified that caller's
	// expectations, which may differ from these.
	if !matches(res.art, req.Expect) {
		return nil, fmt.Errorf("%w: %s %s: stored content is %s, expected %s",
			ErrIntegrity, c.repo, req.Key.Filename, res.art.Digest, req.Expect)
	}
	rc, err := c.openArtifact(ctx, req, res.art)
	if err != nil {
		return nil, fmt.Errorf("upstream: %s: open artifact %s: %w", c.repo, req.Key.Filename, err)
	}
	c.observeCache(ctx, KindArtifact, res.result)
	integrity := req.Integrity
	if started && res.result == CacheMiss {
		integrity = nil // checked by fetchArtifact before indexing
	}
	return c.artifact(rc, res, integrity), nil
}

// openArtifact opens the stored artifact a for the answer to req.
func (c *Client) openArtifact(ctx context.Context, req ArtifactRequest, a meta.Artifact) (io.ReadCloser, error) {
	if req.Unread != nil && req.Unread(a) {
		_, err := c.blobs.Stat(ctx, a.Digest)
		return http.NoBody, err
	}
	rc, _, err := c.blobs.Get(ctx, a.Digest)
	return rc, err
}

func matches(a meta.Artifact, expect blob.Digest) bool {
	return expect.IsZero() || a.Digest == expect
}

// artifactFlightKey is unique per artifact key; NUL cannot occur in any
// component.
func artifactFlightKey(k meta.ArtifactKey) string {
	return k.Coordinates.String() + "\x00" + k.Filename
}

func (c *Client) artifact(rc io.ReadCloser, r artResult, integrity *Integrity) *Artifact {
	if integrity != nil {
		rc = &integrityReader{rc: rc, h: integrity.New(), want: integrity, what: r.art.Filename}
	}
	return &Artifact{Body: rc, Artifact: r.art, Result: r.result, UpstreamModified: r.modified}
}

// fetchArtifact is the coalesced part of Artifact. It runs detached from the
// caller and bounds itself with the upstream timeout.
func (c *Client) fetchArtifact(ctx context.Context, req ArtifactRequest, u string) (artResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout.Std())
	defer cancel()

	// Check the index again: a fetch that finished just before this one
	// started, here or in another process, may have stored the artifact.
	if a, err := c.meta.GetArtifact(ctx, req.Key); err == nil && matches(a, req.Expect) {
		ok, err := c.blobs.Exists(ctx, a.Digest)
		if err != nil {
			return artResult{}, fmt.Errorf("upstream: %s: check artifact %s: %w", c.repo, req.Key.Filename, err)
		}
		if ok {
			return artResult{art: a, result: CacheHit}, nil
		}
	} else if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return artResult{}, fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
	}

	resp, done, err := c.roundTrip(ctx, KindArtifact, u, req.Header)
	if err != nil {
		return artResult{}, err
	}
	defer closeBody(resp)

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		done(false)
		return artResult{}, fmt.Errorf("%w: %s: %s", ErrNotFound, c.repo, u)
	default:
		done(false)
		return artResult{}, &StatusError{URL: u, Code: resp.StatusCode}
	}

	b, err := newBody(resp, limit(c.cfg.MaxArtifactBytes, req.MaxBytes), u)
	if err != nil {
		done(false)
		return artResult{}, err
	}
	// The SHA-1 is recorded for finding the file by it (ADR 0075), never
	// for checking it.
	h1 := sha1.New() //nolint:gosec // See above.
	r := io.TeeReader(b, h1)
	var h hash.Hash
	if req.Integrity != nil {
		h = req.Integrity.New()
		r = io.TeeReader(r, h)
	}
	var spool *os.File
	if req.Verify != nil {
		spool, err = os.CreateTemp("", "stowhouse-verify-*")
		if err != nil {
			done(false)
			return artResult{}, fmt.Errorf("upstream: %s: spool artifact %s for verification: %w", c.repo, req.Key.Filename, err)
		}
		defer func() {
			_ = spool.Close()
			_ = os.Remove(spool.Name())
		}()
		r = io.TeeReader(r, spool)
	}
	info, err := c.blobs.Put(ctx, r, req.Expect)
	done(b.upstreamFailed())
	switch {
	case err != nil && errors.Is(err, blob.ErrDigestMismatch) && !b.upstreamFailed():
		return artResult{}, fmt.Errorf("%w: %s %s from %s: %w", ErrIntegrity, c.repo, req.Key.Filename, u, err)
	case err != nil:
		return artResult{}, b.wrapReadError(c.repo, "artifact "+req.Key.Filename, err)
	}
	if h != nil && subtle.ConstantTimeCompare(h.Sum(nil), req.Integrity.Sum) != 1 {
		return artResult{}, fmt.Errorf("%w: %s %s from %s: %s digest does not match",
			ErrIntegrity, c.repo, req.Key.Filename, u, req.Integrity.Algorithm)
	}
	if spool != nil {
		n, err := spool.Seek(0, io.SeekCurrent)
		switch {
		case err != nil:
			return artResult{}, fmt.Errorf("upstream: %s: spool of %s: %w", c.repo, req.Key.Filename, err)
		case n != info.Size:
			return artResult{}, fmt.Errorf("upstream: %s: spooled %d of %d bytes of %s for verification",
				c.repo, n, info.Size, req.Key.Filename)
		}
		if err := req.Verify(ctx, spool, info.Size); err != nil {
			return artResult{}, fmt.Errorf("upstream: %s: verify %s from %s: %w", c.repo, req.Key.Filename, u, err)
		}
	}

	now := c.now()
	a := meta.Artifact{
		ArtifactKey: req.Key,
		Digest:      info.Digest,
		Size:        info.Size,
		SHA1:        meta.SHA1(h1.Sum(nil)),
		UpstreamURL: u,
		CreatedAt:   now,
		Pin:         info.Pin,
	}
	c.readLicences(ctx, req, &a)
	if err := c.meta.PutArtifact(ctx, a); err != nil {
		return artResult{}, fmt.Errorf("upstream: %s: index artifact %s: %w", c.repo, req.Key.Filename, err)
	}
	// The upsert keeps the CreatedAt of a row that was already there (a
	// concurrent fetch by another replica, or a blob fetched again under
	// its old row), so report the stored time, which later cache hits
	// report too: a format may expose it as a validator (apt's
	// Last-Modified). A failed read leaves this fetch's own time.
	if stored, err := c.meta.GetArtifact(ctx, req.Key); err == nil {
		a.CreatedAt = stored.CreatedAt
	}
	if c.onCached != nil {
		c.onCached(a)
	}
	return artResult{art: a, result: CacheMiss, modified: upstreamModified(resp.Header, now)}, nil
}

// readLicences sets a.Licences to what req.Licences tells and reports
// whether it did.
func (c *Client) readLicences(ctx context.Context, req ArtifactRequest, a *meta.Artifact) bool {
	if req.Licences == nil {
		return false
	}
	l, err := req.Licences(ctx, c.blobs, *a)
	if err != nil {
		if ctx.Err() == nil {
			c.log.WarnContext(ctx, "upstream: reading an artifact's licences failed", "repo", c.repo, "coords", a.Coordinates.String(), "err", err)
		}
		return false
	}
	a.Licences = meta.DeclaredLicences(l)
	return true
}

// upstreamModified is a response's Last-Modified time, or zero when it has
// none, it does not parse, or it is after now: an origin's clock ahead of
// this one, or a made-up date, which RFC 9110 section 8.8.2.1 tells an
// origin not to send.
func upstreamModified(h http.Header, now time.Time) time.Time {
	t, err := http.ParseTime(h.Get("Last-Modified"))
	if err != nil || t.After(now) || t.Unix() <= 0 {
		return time.Time{}
	}
	return t.UTC()
}

// integrityReader checks an Integrity digest over a stream and replaces
// io.EOF with an ErrIntegrity error when it does not match.
type integrityReader struct {
	rc   io.ReadCloser
	h    hash.Hash
	want *Integrity
	what string
	err  error
}

func (r *integrityReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.rc.Read(p)
	r.h.Write(p[:n])
	if errors.Is(err, io.EOF) && subtle.ConstantTimeCompare(r.h.Sum(nil), r.want.Sum) != 1 {
		err = fmt.Errorf("%w: %s: %s digest does not match", ErrIntegrity, r.what, r.want.Algorithm)
	}
	if err != nil {
		r.err = err
	}
	return n, err
}

func (r *integrityReader) Close() error { return r.rc.Close() }

// PathDate returns the Last-Modified date of the content d at path in the
// Client's repository, recording candidate for it when it has none yet
// (meta.PathDates): no two contents of one path get the same second.
func (c *Client) PathDate(ctx context.Context, path string, d blob.Digest, candidate time.Time) (time.Time, error) {
	if inquiry.Active(ctx) {
		return candidate, nil
	}
	t, err := c.meta.PathDate(ctx, c.repo, path, d, candidate)
	if err != nil {
		return time.Time{}, fmt.Errorf("upstream: %s: date of %s: %w", c.repo, path, err)
	}
	return t, nil
}

// PackageArtifacts returns the indexed artifacts of the package name in
// the Client's repository, of every version and file name, newest
// CreatedAt first, at most limit of them (meta.DefaultArtifactLimit when
// limit is not positive). It reads the index only: nothing is fetched.
func (c *Client) PackageArtifacts(ctx context.Context, name string, limit int) ([]meta.Artifact, error) {
	arts, err := c.meta.ListPackageArtifacts(ctx, c.repo, name, limit)
	if err != nil {
		return nil, fmt.Errorf("upstream: %s: list artifacts of %s: %w", c.repo, name, err)
	}
	return arts, nil
}
