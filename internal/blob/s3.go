package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	// DefaultMultipartThreshold is the blob size above which S3.Put uses a
	// multipart upload instead of a single PutObject.
	DefaultMultipartThreshold = 256 << 20
	// DefaultPartSize is the multipart part size. It grows automatically
	// for blobs that would otherwise need more than s3MaxParts parts.
	DefaultPartSize = 64 << 20

	s3MinPartSize = 5 << 20 // S3's minimum for every part but the last.
	s3MaxPutSize  = 5 << 30 // S3's limit for a single PutObject.
	s3MaxParts    = 10000   // S3's limit on parts per upload.
	abortWait     = 30 * time.Second

	// spoolPrefix starts the name of every Put spool file (see spool.go).
	spoolPrefix = "stowhouse-s3-"

	// deleteSlack is added to the response header timeout to bound one
	// DeleteObject attempt: the time to connect and send the request.
	deleteSlack = 5 * time.Second
	// markerObject is the MarkerStore object's key after the prefix,
	// outside the sha256/ layout so List never sees it.
	markerObject = "stowhouse-gc-owner"
	// moveMarkerObject is the MoveMarkerStore object's, likewise.
	moveMarkerObject = "stowhouse-blob-move"
)

// S3Options configure an S3 store.
type S3Options struct {
	// Endpoint is the absolute http or https URL of the service, without a
	// path. Empty means AWS: https://s3.<Region>.amazonaws.com.
	Endpoint string
	// Region is the SigV4 signing region. Required.
	Region string
	// Bucket is the bucket name. Required.
	Bucket string
	// Prefix is prepended verbatim to every object key; include a trailing
	// '/' to get a directory-like layout ("prod/").
	Prefix string
	// PathStyle addresses objects as <endpoint>/<bucket>/<key>. When false,
	// virtual-hosted style <bucket>.<endpoint host>/<key> is used, which
	// requires DNS (and, over https, a certificate) for that name.
	PathStyle bool
	// Credentials sign every request. Required unless CredentialsProvider
	// is set.
	Credentials Credentials
	// CredentialsProvider, when set, supplies the credentials for each
	// request instead of Credentials: temporary ones from a role, replaced
	// as they expire (see s3creds.go).
	CredentialsProvider CredentialsProvider

	// HTTPClient sends requests. Nil means a client built on a clone of
	// http.DefaultTransport. Redirects are never followed whatever the
	// client's policy: S3 redirects mean a misconfigured region or endpoint,
	// and are reported as errors.
	HTTPClient *http.Client
	// UserAgent is sent on every request. Empty means "stowhouse".
	UserAgent string
	// TempDir holds the local spool file each Put writes while hashing,
	// because the object key is the digest and is known only once all bytes
	// have been read. Empty means os.TempDir().
	TempDir string
	// SSE is the server-side encryption asked for each object. The zero
	// value sends no such header.
	SSE config.S3SSE
	// MultipartThreshold and PartSize tune large uploads; zero means
	// DefaultMultipartThreshold and DefaultPartSize. PartSize below S3's
	// 5 MiB minimum is raised to it.
	MultipartThreshold int64
	PartSize           int64
	// MaxRetries is how many times a request that failed transiently (no
	// response, a 5xx, throttling) is sent again, with exponential backoff
	// and jitter. Zero means DefaultS3MaxRetries; negative means never.
	MaxRetries int
	// ResponseHeaderTimeout bounds the wait for a response's headers after
	// a request is sent, so a stalled endpoint fails (and is retried)
	// instead of hanging the request. Zero means
	// DefaultS3ResponseHeaderTimeout. It applies to the default client
	// only: a caller-supplied HTTPClient keeps its own timeouts.
	// CompleteMultipartUpload is exempt: the service assembles the parts
	// before it answers, which can take minutes on MinIO or Ceph for a
	// large object, so only the caller's context bounds it.
	//
	// It also sets the bound Delete assumes for one attempt, this timeout
	// plus 5s, whichever client is used: Delete sends no attempt when the
	// context's deadline leaves less (ADR 0038, P-1). A caller-supplied
	// HTTPClient must not wait for headers longer than this timeout.
	ResponseHeaderTimeout time.Duration

	// SignedURLs lets SignURL sign. Nil means it never does.
	SignedURLs *SignedURLOptions

	// now returns the signing time; tests inject a fixed clock.
	now func() time.Time
	// sleep waits between retries; tests record the waits instead.
	sleep func(ctx context.Context, d time.Duration) error
}

// S3 is a Store on an S3-compatible object store, accessed with a small
// SigV4 client on net/http (ADR 0006: no AWS SDK).
//
// Object keys are Prefix + "sha256/<first two hex digits>/<64 hex digits>",
// the same layout as FS so a bucket can be seeded from a directory with any
// sync tool. Put spools the content to a local temporary file while hashing
// it, then uploads it with X-Amz-Content-Sha256 set to the digest, so the
// service itself rejects bytes that do not match the key. Blobs above
// MultipartThreshold go up as a multipart upload, each part checked the same
// way.
//
// A missing object is recognised only by 404. Without s3:ListBucket
// permission S3 answers 403 for a missing key: Stat and Get report that as
// an S3Error, and Put treats it as "unknown" and uploads (an idempotent
// PUT the service verifies against X-Amz-Content-Sha256), so ListBucket is
// optional: it only saves redundant uploads.
//
// Every request is idempotent (content-addressed PUTs, HEAD, GET, DELETE,
// and multipart steps keyed by upload id and part number), so a request
// that failed transiently is retried (ADR 0028); see S3Options.MaxRetries.
// A GetObject is retried until its response starts; a body cut short later
// fails the read, as the verifying reader requires.
//
// Spool files are named with spoolPrefix; NewS3 removes ones older than
// staleSpoolAge left in TempDir by a crashed process.
type S3 struct {
	endpoint  *url.URL
	bucket    string
	prefix    string
	pathStyle bool
	region    string
	creds     CredentialsProvider
	client    *http.Client
	// completeClient sends CompleteMultipartUpload: client without the
	// response header timeout (the same client when the caller supplied
	// one).
	completeClient *http.Client
	userAgent      string
	tempDir        string
	threshold      int64
	partSize       int64
	sse            s3Encryption
	now            func() time.Time
	signed         *urlSigning

	retrier
	// deleteBound is the longest one DeleteObject attempt may take.
	deleteBound time.Duration

	pinner Pinner
}

var (
	_ Store       = (*S3)(nil)
	_ Lister      = (*S3)(nil)
	_ MarkerStore = (*S3)(nil)

	_ MoveMarkerStore = (*S3)(nil)
	_ PinnerSetter    = (*S3)(nil)
	_ RetryObserver   = (*S3)(nil)
	_ RangeGetter     = (*S3)(nil)
	_ URLSigner       = (*S3)(nil)
)

// NewS3 returns an S3 store. It sends no request; a wrong bucket or
// credentials show up on first use.
func NewS3(opts S3Options) (*S3, error) {
	if opts.Region == "" {
		return nil, errors.New("blob: s3 region is required")
	}
	if opts.Bucket == "" {
		return nil, errors.New("blob: s3 bucket is required")
	}
	creds := opts.CredentialsProvider
	if creds == nil {
		if opts.Credentials.AccessKeyID == "" || opts.Credentials.SecretAccessKey == "" {
			return nil, errors.New("blob: s3 access key ID and secret access key are required")
		}
		creds = staticCredentials(opts.Credentials)
	}
	if strings.HasPrefix(opts.Prefix, "/") {
		return nil, errors.New("blob: s3 prefix must not start with '/'")
	}
	sse, err := newS3Encryption(opts.SSE)
	if err != nil {
		return nil, err
	}
	ep := opts.Endpoint
	if ep == "" {
		ep = "https://s3." + opts.Region + ".amazonaws.com"
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, fmt.Errorf("blob: s3 endpoint: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("blob: s3 endpoint %q must be an http or https URL with only a scheme and host", ep)
	}
	u.Path, u.RawPath = "", ""

	s := &S3{
		endpoint:  u,
		bucket:    opts.Bucket,
		prefix:    opts.Prefix,
		pathStyle: opts.PathStyle,
		region:    opts.Region,
		creds:     creds,
		userAgent: opts.UserAgent,
		tempDir:   opts.TempDir,
		threshold: opts.MultipartThreshold,
		partSize:  opts.PartSize,
		sse:       sse,
		now:       opts.now,

		retrier: newRetrier(opts.MaxRetries, opts.sleep),
	}
	if s.userAgent == "" {
		s.userAgent = "stowhouse"
	}
	if s.threshold <= 0 {
		s.threshold = DefaultMultipartThreshold
	}
	s.threshold = min(s.threshold, s3MaxPutSize)
	if s.partSize <= 0 {
		s.partSize = DefaultPartSize
	}
	s.partSize = max(s.partSize, s3MinPartSize)
	if s.now == nil {
		s.now = time.Now
	}
	if s.signed, err = newURLSigning(opts.SignedURLs, s.now); err != nil {
		return nil, err
	}
	headerTimeout := opts.ResponseHeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = DefaultS3ResponseHeaderTimeout
	}
	s.deleteBound = headerTimeout + deleteSlack
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var c http.Client
	if opts.HTTPClient != nil {
		c = *opts.HTTPClient
		c.CheckRedirect = noRedirect
		s.client, s.completeClient = &c, &c
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		slow := tr.Clone()
		tr.ResponseHeaderTimeout = headerTimeout
		s.client = &http.Client{Transport: tr, CheckRedirect: noRedirect}
		s.completeClient = &http.Client{Transport: slow, CheckRedirect: noRedirect}
	}
	if err := sweepSpool("s3", s.tempDir, spoolPrefix, time.Now().Add(-staleSpoolAge)); err != nil {
		return nil, err
	}
	return s, nil
}

// SetPinner makes every later Put pin its digest through p after hashing
// and before the existence check or upload, and return the pin in
// Info.Pin. Call it once, before the store is used: it is not safe
// concurrently with Put.
func (s *S3) SetPinner(p Pinner) { s.pinner = p }

// key returns the object key for d.
func (s *S3) key(d Digest) string {
	return blobKey(s.prefix, d)
}

// objectURL returns the request URL for key with the given raw query.
func (s *S3) objectURL(key, rawQuery string) *url.URL {
	return s.objectURLAt(s.endpoint, key, rawQuery)
}

func (s *S3) objectURLAt(endpoint *url.URL, key, rawQuery string) *url.URL {
	u := *endpoint
	if s.pathStyle {
		u.Path = "/" + s.bucket + "/" + key
	} else {
		u.Host = s.bucket + "." + u.Host
		u.Path = "/" + key
	}
	// Send exactly the encoding the signature covers.
	u.RawPath = uriEncode(u.Path, false)
	u.RawQuery = rawQuery
	return &u
}

// preSendKey is the context key of a func() error that do runs after it
// has the credentials and before it sends; an error from it is returned
// and nothing is sent.
type preSendKey struct{}

// do signs and sends one request. body, if non-nil, must yield exactly size
// bytes whose SHA-256 is payloadHash.
func (s *S3) do(ctx context.Context, client *http.Client, method, key, rawQuery string, body io.Reader, size int64, payloadHash string, header http.Header) (*http.Response, error) {
	if body == nil {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, method, s.objectURL(key, rawQuery).String(), body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = size
	if size == 0 {
		req.Body = http.NoBody
	}
	for k, v := range header {
		req.Header[k] = v
	}
	creds, err := s.creds.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	// Fetching credentials can take seconds, so a check that must hold
	// when the request is sent (Delete's deadline) runs after it.
	if check, ok := ctx.Value(preSendKey{}).(func() error); ok {
		if err := check(); err != nil {
			return nil, err
		}
	}
	signer := sigV4Signer{region: s.region, creds: creds}
	signer.sign(req, payloadHash, s.now())
	req.Header.Set("User-Agent", s.userAgent)
	// Without an explicit Accept-Encoding the transport asks for gzip and
	// transparently decompresses, so an object stored with
	// Content-Encoding: gzip would be read back as different bytes with an
	// unknown length. The bytes stored are the blob; ask for them as is.
	req.Header.Set("Accept-Encoding", "identity")
	return client.Do(req)
}

// s3Response is a fully read S3 response other than a GetObject body.
type s3Response struct {
	status        int
	header        http.Header
	contentLength int64
	body          []byte
	// accessKeyID is the key the request was signed with.
	accessKeyID string
}

// call sends a request, retrying it while it fails transiently (see
// withRetries), and reads (at most maxS3ResponseXML of) the response body.
// A status not in ok is returned as an *S3Error. body, if non-nil, returns
// a fresh reader of the payload for each attempt.
func (s *S3) call(ctx context.Context, op, method, key, rawQuery string, body func() io.Reader, size int64, payloadHash string, header http.Header, ok ...int) (s3Response, error) {
	var resp s3Response
	err := s.withRetries(ctx, func() error {
		var err error
		resp, err = s.callOnce(ctx, op, method, key, rawQuery, body, size, payloadHash, header, ok...)
		return err
	})
	return resp, err
}

// callOnce is one attempt of call.
func (s *S3) callOnce(ctx context.Context, op, method, key, rawQuery string, body func() io.Reader, size int64, payloadHash string, header http.Header, ok ...int) (s3Response, error) {
	var r io.Reader
	if body != nil {
		r = body()
	}
	client := s.client
	if op == opCompleteMultipart {
		client = s.completeClient
	}
	resp, err := s.do(ctx, client, method, key, rawQuery, r, size, payloadHash, header)
	if err != nil {
		return s3Response{}, fmt.Errorf("s3 %s: %w", op, &transportError{err})
	}
	defer func() {
		// Drain a little so the connection can be reused, then close.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxS3ResponseXML))
		_ = resp.Body.Close()
	}()
	limit := int64(maxS3ResponseXML)
	if op == opListObjects {
		limit = maxS3ListXML
	}
	b, readErr := readS3BodyLimit(resp.Body, limit)
	if !slices.Contains(ok, resp.StatusCode) {
		e := parseS3Error(op, key, resp.StatusCode, b)
		e.accessKeyID = signedAccessKeyID(resp.Request)
		e.retryAfter = parseRetryAfter(resp.Header)
		return s3Response{}, e
	}
	if readErr != nil {
		return s3Response{}, fmt.Errorf("s3 %s: read response: %w", op, &transportError{readErr})
	}
	return s3Response{
		status: resp.StatusCode, header: resp.Header, contentLength: resp.ContentLength, body: b,
		accessKeyID: signedAccessKeyID(resp.Request),
	}, nil
}

// isStatus reports whether err is an *S3Error with the given status.
func isStatus(err error, status int) bool {
	var e *S3Error
	return errors.As(err, &e) && e.StatusCode == status
}

// Put implements Store. With a Pinner, the digest is pinned after the
// content is hashed and checked, before the existence check or upload; a
// failed pin stores nothing, and a forced pin skips the existence check.
//
// Content whose object is already stored is not uploaded again, unless
// that object has another size than the content: the HeadObject that
// finds it also gives its size, and an object of the wrong size under a
// digest is damaged, so the content replaces it.
func (s *S3) Put(ctx context.Context, r io.Reader, expect Digest) (Info, error) {
	return spoolPut{
		tempDir: s.tempDir, prefix: spoolPrefix, pinner: s.pinner, stat: s.Stat,
		// Without s3:ListBucket S3 answers 403 for a missing key.
		unknown: func(err error) bool { return isStatus(err, http.StatusForbidden) },
		upload: func(ctx context.Context, f *os.File, info Info) error {
			key := s.key(info.Digest)
			if info.Size <= s.threshold {
				return s.putObject(ctx, key, func() io.Reader { return io.NewSectionReader(f, 0, info.Size) }, info)
			}
			return s.putMultipart(ctx, key, f, info.Size)
		},
	}.put(ctx, r, expect)
}

// createObject sends a PutObject and checks that the service encrypted the
// object as asked. When it did not, the object is stored all the same: it is
// not deleted, since another writer may rely on what is under the key.
func (s *S3) createObject(ctx context.Context, key string, body func() io.Reader, size int64, payloadHash string) error {
	const op = "PutObject"
	resp, err := s.call(ctx, op, http.MethodPut, key, "", body, size, payloadHash, s.sse.objectHeader(), http.StatusOK)
	if err != nil {
		return err
	}
	return s.sse.check(op, resp.header)
}

func (s *S3) putObject(ctx context.Context, key string, body func() io.Reader, info Info) error {
	return s.createObject(ctx, key, body, info.Size, info.Digest.Hex())
}

// putMultipart uploads size bytes of f to key in parts, aborting the upload
// on any failure so no orphaned parts are left billing storage.
func (s *S3) putMultipart(ctx context.Context, key string, f *os.File, size int64) (err error) {
	partSize := max(s.partSize, (size+s3MaxParts-1)/s3MaxParts)

	const create = "CreateMultipartUpload"
	resp, err := s.call(ctx, create, http.MethodPost, key, "uploads", nil, 0, emptySHA256, s.sse.objectHeader(), http.StatusOK)
	if err != nil {
		return err
	}
	// Register the abort as soon as an upload exists: from here on any
	// failure, including a response that does not parse, must not leave
	// parts billing storage.
	uploadID, err := parseInitiateMultipart(resp.body)
	if uploadID == "" {
		// The upload was created but its id is unknown, so it cannot be
		// aborted from here. Say so with the request id, so an operator
		// can find it (a bucket lifecycle rule with
		// AbortIncompleteMultipartUpload removes such uploads).
		return fmt.Errorf("orphaned multipart upload for %s (request id %q): %w",
			key, resp.header.Get("X-Amz-Request-Id"), err)
	}
	defer func() {
		if err != nil {
			// Abort even if ctx was cancelled; bound it so a dead endpoint
			// cannot hold Put open.
			actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortWait)
			defer cancel()
			_, aerr := s.call(actx, "AbortMultipartUpload", http.MethodDelete, key, "uploadId="+url.QueryEscape(uploadID),
				nil, 0, emptySHA256, nil, http.StatusNoContent, http.StatusOK, http.StatusNotFound)
			if aerr != nil {
				err = errors.Join(err, aerr)
			}
		}
	}()
	if err != nil {
		return err
	}
	// S3 confirms the encryption here, before any content is sent. MinIO
	// says nothing until the first part, so silence is judged there: still
	// before the object exists.
	confirmed := resp.header.Get(headerSSE) != ""
	if confirmed {
		if err := s.sse.check(create, resp.header); err != nil {
			return err
		}
	}

	uploadQ := "uploadId=" + url.QueryEscape(uploadID)
	var done completeMultipartUpload
	for n, off := 1, int64(0); off < size; n, off = n+1, off+partSize {
		length := min(partSize, size-off)
		ph := sha256.New()
		if _, err := io.Copy(ph, ctxReader{ctx: ctx, r: io.NewSectionReader(f, off, length)}); err != nil {
			return fmt.Errorf("UploadPart %d: hash: %w", n, err)
		}
		q := "partNumber=" + strconv.Itoa(n) + "&" + uploadQ
		resp, err := s.call(ctx, "UploadPart", http.MethodPut, key, q, func() io.Reader { return io.NewSectionReader(f, off, length) }, length,
			hex.EncodeToString(ph.Sum(nil)), nil, http.StatusOK)
		if err != nil {
			return err
		}
		if !confirmed {
			if err := s.sse.check("UploadPart", resp.header); err != nil {
				return err
			}
			confirmed = true
		}
		etag := resp.header.Get("ETag")
		if etag == "" {
			return fmt.Errorf("UploadPart %d: response has no ETag", n)
		}
		done.Parts = append(done.Parts, completedPart{PartNumber: n, ETag: etag})
	}

	payload, err := xml.Marshal(done)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	h := http.Header{"Content-Type": {"application/xml"}}
	// S3 can answer 200 and still fail the completion, with an error
	// document in the body; that error is retried like any other.
	attempts := 0
	return s.withRetries(ctx, func() error {
		attempts++
		resp, err := s.callOnce(ctx, opCompleteMultipart, http.MethodPost, key, uploadQ,
			func() io.Reader { return bytes.NewReader(payload) }, int64(len(payload)), hex.EncodeToString(sum[:]), h, http.StatusOK)
		if err == nil {
			err = parseCompleteMultipart(key, resp.status, resp.body)
			// An error inside a 200 answer is built here, after
			// callOnce: it needs the signing key too, for ExpiredToken.
			if se, ok := errors.AsType[*S3Error](err); ok {
				se.accessKeyID = resp.accessKeyID
			}
		}
		if attempts > 1 && isNoSuchUpload(err) {
			// An earlier attempt may have completed the upload and lost
			// its response, which leaves no upload to complete. The key
			// is the content's digest, so an object of the right size
			// under it is this upload's result.
			return s.completedEarlier(ctx, key, size, err)
		}
		return err
	})
}

// opCompleteMultipart is the CompleteMultipartUpload operation name, which
// callOnce sends through completeClient.
const opCompleteMultipart = "CompleteMultipartUpload"

// isNoSuchUpload reports whether err is an *S3Error with code NoSuchUpload.
func isNoSuchUpload(err error) bool {
	var e *S3Error
	return errors.As(err, &e) && e.Code == "NoSuchUpload"
}

// completedEarlier checks, after a retried CompleteMultipartUpload found
// no upload, whether key already holds an object of size bytes: then an
// earlier attempt completed it and nil is returned. Otherwise it returns
// noUpload, or the HEAD's own failure joined to it.
func (s *S3) completedEarlier(ctx context.Context, key string, size int64, noUpload error) error {
	resp, err := s.call(ctx, "HeadObject", http.MethodHead, key, "", nil, 0, emptySHA256, nil, http.StatusOK)
	switch {
	case err == nil && resp.contentLength == size:
		return nil
	case err == nil:
		return fmt.Errorf("%w (and %q holds %d bytes, not %d)", noUpload, key, resp.contentLength, size)
	case isStatus(err, http.StatusNotFound):
		return noUpload
	default:
		return errors.Join(noUpload, err)
	}
}

// getObjectError is the error of r, a failed answer to a GetObject. A 404 is
// ErrNotFound, unless what is missing is the KMS key of an object that is
// there: MinIO answers that with a 404 too ("kms:KeyNotFound").
func getObjectError(key string, r *http.Response) error {
	b, _ := readS3Body(r.Body)
	e := parseS3Error("GetObject", key, r.StatusCode, b)
	if r.StatusCode == http.StatusNotFound && !strings.HasPrefix(strings.ToLower(e.Code), "kms") {
		return ErrNotFound
	}
	e.accessKeyID = signedAccessKeyID(r.Request)
	e.retryAfter = parseRetryAfter(r.Header)
	return e
}

// Get implements Store.
func (s *S3) Get(ctx context.Context, d Digest) (io.ReadCloser, Info, error) {
	if err := checkDigest(d); err != nil {
		return nil, Info{}, err
	}
	key := s.key(d)
	var resp *http.Response
	err := s.withRetries(ctx, func() error {
		r, err := s.do(ctx, s.client, http.MethodGet, key, "", nil, 0, emptySHA256, nil)
		if err != nil {
			return fmt.Errorf("s3 GetObject: %w", &transportError{err})
		}
		if r.StatusCode != http.StatusOK {
			defer func() { _ = r.Body.Close() }()
			return getObjectError(key, r)
		}
		resp = r
		return nil
	})
	if err != nil {
		return nil, Info{}, fmt.Errorf("blob: get %s: %w", d, err)
	}
	return wholeOf(ctx, d, resp, s.Stat)
}

// GetRange implements RangeGetter with a ranged GetObject, so only the
// range's bytes leave the object store.
func (s *S3) GetRange(ctx context.Context, d Digest, offset, length int64) (io.ReadCloser, Info, error) {
	if err := checkDigest(d); err != nil {
		return nil, Info{}, err
	}
	if err := checkRange(d, offset, length, -1); err != nil {
		return nil, Info{}, err
	}
	key := s.key(d)
	last := offset + length - 1
	header := http.Header{"Range": {"bytes=" + strconv.FormatInt(offset, 10) + "-" + strconv.FormatInt(last, 10)}}
	var resp *http.Response
	err := s.withRetries(ctx, func() error {
		r, err := s.do(ctx, s.client, http.MethodGet, key, "", nil, 0, emptySHA256, header)
		if err != nil {
			return fmt.Errorf("s3 GetObject: %w", &transportError{err})
		}
		switch r.StatusCode {
		case http.StatusPartialContent, http.StatusOK:
			resp = r
			return nil
		}
		defer func() { _ = r.Body.Close() }()
		if r.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			// The object is shorter than offset.
			return fmt.Errorf("%w: %d bytes at offset %d", ErrInvalidRange, length, offset)
		}
		return getObjectError(key, r)
	})
	if err != nil {
		return nil, Info{}, fmt.Errorf("blob: get range of %s: %w", d, err)
	}
	return rangeOf(ctx, "s3 GetObject", d, resp, offset, length, s.Stat)
}

// Stat implements Store.
func (s *S3) Stat(ctx context.Context, d Digest) (Info, error) {
	if err := checkDigest(d); err != nil {
		return Info{}, err
	}
	resp, err := s.call(ctx, "HeadObject", http.MethodHead, s.key(d), "", nil, 0, emptySHA256, nil, http.StatusOK)
	if isStatus(err, http.StatusNotFound) {
		return Info{}, fmt.Errorf("blob: stat %s: %w", d, ErrNotFound)
	}
	if err != nil {
		return Info{}, fmt.Errorf("blob: stat %s: %w", d, err)
	}
	if resp.contentLength < 0 {
		return Info{}, fmt.Errorf("blob: stat %s: response has no Content-Length", d)
	}
	// An absent or unparseable Last-Modified leaves ModTime zero.
	mod, _ := http.ParseTime(resp.header.Get("Last-Modified"))
	return Info{Digest: d, Size: resp.contentLength, ModTime: mod}, nil
}

// Exists implements Store.
func (s *S3) Exists(ctx context.Context, d Digest) (bool, error) {
	_, err := s.Stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Delete implements Store. Before every attempt, retries included, it
// checks the context's deadline: an attempt that might still be in flight
// when the deadline passes is not sent, and the error wraps
// ErrDeleteDeadline (ADR 0038, P-1).
func (s *S3) Delete(ctx context.Context, d Digest) error {
	if err := checkDigest(d); err != nil {
		return err
	}
	guard := func() error { return checkDeleteDeadline(ctx, d, s.deleteBound) }
	// The guard runs before each attempt and again once the attempt has
	// its credentials, immediately before the request is sent.
	sendCtx := context.WithValue(ctx, preSendKey{}, guard)
	err := s.withRetriesGuarded(ctx, guard, func() error {
		_, err := s.callOnce(sendCtx, "DeleteObject", http.MethodDelete, s.key(d), "", nil, 0, emptySHA256, nil,
			http.StatusNoContent, http.StatusOK, http.StatusNotFound)
		return err
	})
	if errors.Is(err, ErrDeleteDeadline) {
		// Already says "blob: delete <digest>".
		return err
	}
	if err != nil {
		return fmt.Errorf("blob: delete %s: %w", d, err)
	}
	return nil
}

// opListObjects is the ListObjectsV2 operation name, whose response callOnce
// reads up to maxS3ListXML.
const opListObjects = "ListObjectsV2"

// List implements Lister with ListObjectsV2 under Prefix + "sha256/". Keys
// that do not fit the blob layout are skipped, so it may fetch several
// pages to fill limit. Unlike Put, List needs s3:ListBucket.
func (s *S3) List(ctx context.Context, after Digest, limit int) ([]Info, error) {
	if err := checkLimit(limit); err != nil {
		return nil, err
	}
	base := s.prefix + Algorithm + "/"
	out, _, err := listPages("s3 "+opListObjects, after, limit, "", func(token string, n int) (listPage, error) {
		q := "list-type=2&max-keys=" + strconv.Itoa(n) + "&prefix=" + uriEncode(base, true)
		switch {
		case token != "":
			q += "&continuation-token=" + uriEncode(token, true)
		case !after.IsZero():
			q += "&start-after=" + uriEncode(s.key(after), true)
		}
		resp, err := s.call(ctx, opListObjects, http.MethodGet, "", q, nil, 0, emptySHA256, nil, http.StatusOK)
		if err != nil {
			return listPage{}, err
		}
		return parseListObjects(s.prefix, resp.body)
	})
	return out, err
}

// ReadMarker implements MarkerStore with GetObject on Prefix +
// "stowhouse-gc-owner".
func (s *S3) ReadMarker(ctx context.Context) ([]byte, error) { return s.readMarker(ctx, markerObject) }

// ReadMoveMarker implements MoveMarkerStore.
func (s *S3) ReadMoveMarker(ctx context.Context) ([]byte, error) {
	return s.readMarker(ctx, moveMarkerObject)
}

func (s *S3) readMarker(ctx context.Context, name string) ([]byte, error) {
	key := s.prefix + name
	var b []byte
	err := s.withRetries(ctx, func() error {
		r, err := s.do(ctx, s.client, http.MethodGet, key, "", nil, 0, emptySHA256, nil)
		if err != nil {
			return fmt.Errorf("s3 GetObject: %w", &transportError{err})
		}
		defer func() { _ = r.Body.Close() }()
		if r.StatusCode != http.StatusOK {
			return getObjectError(key, r)
		}
		b, err = io.ReadAll(io.LimitReader(r.Body, MaxMarkerSize+1))
		if err != nil {
			return fmt.Errorf("s3 GetObject: read response: %w", &transportError{err})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("blob: read marker: %w", err)
	}
	if err := checkMarkerSize("read marker", len(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// WriteMarker implements MarkerStore with PutObject on Prefix +
// "stowhouse-gc-owner". A PutObject replaces an object atomically.
func (s *S3) WriteMarker(ctx context.Context, b []byte) error {
	return s.writeMarker(ctx, markerObject, b)
}

// WriteMoveMarker implements MoveMarkerStore.
func (s *S3) WriteMoveMarker(ctx context.Context, b []byte) error {
	return s.writeMarker(ctx, moveMarkerObject, b)
}

func (s *S3) writeMarker(ctx context.Context, name string, b []byte) error {
	if err := checkMarkerSize("write marker", len(b)); err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	err := s.createObject(ctx, s.prefix+name, func() io.Reader { return bytes.NewReader(b) }, int64(len(b)), hex.EncodeToString(sum[:]))
	if err != nil {
		return fmt.Errorf("blob: write marker: %w", err)
	}
	return nil
}

// Close implements Store. Idle connections are released.
func (s *S3) Close() error {
	s.client.CloseIdleConnections()
	if c, ok := s.creds.(interface{ closeIdle() }); ok {
		c.closeIdle()
	}
	return nil
}
