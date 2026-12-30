package blob

// This file holds what the Azure Blob Storage (azure.go) and Google Cloud
// Storage (gcs.go) stores have in common (ADR 0082). A cloudAPI knows how
// one service spells its requests and answers; cloudStore is the Store on
// top of it, with the guarantees of the S3 store.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/credcache"
)

const (
	// defaultCloudPartSize is the size of the parts a large blob is
	// uploaded in, and the size above which a blob is large.
	defaultCloudPartSize = 64 << 20
	// slowRequestFactor is how many times longer than another answer the
	// answer that completes a large upload may take.
	slowRequestFactor = 5
	// maxUploadRestarts is how often a large upload the service has lost is
	// started again.
	maxUploadRestarts = 2
	// maxCloudResponse bounds a response body other than a blob's or a
	// listing's.
	maxCloudResponse = 64 << 10
	// maxCloudList bounds a page of a listing, at most MaxListLimit names.
	maxCloudList = 16 << 20
)

// CloudOptions are the options the Azure and Google Cloud Storage stores
// share. Each has the meaning of the S3Options field of its name.
type CloudOptions struct {
	Prefix  string
	TempDir string
	// PartSize is the size of the parts a larger blob is uploaded in. Zero
	// means 64 MiB. The store may round it to what the service takes.
	PartSize              int64
	UserAgent             string
	HTTPClient            *http.Client
	MaxRetries            int
	ResponseHeaderTimeout time.Duration
	SignedURLs            *SignedURLOptions

	sleep func(ctx context.Context, d time.Duration) error
	// now is the clock of the token cache and of signatures.
	now func() time.Time
}

// CloudError is an error answer of Azure Blob Storage or Google Cloud
// Storage, or an answer the client did not expect.
type CloudError struct {
	// Store is "azure" or "gcs".
	Store string
	// Op is the operation that failed, for example "Put Blob".
	Op string
	// Key is the blob's or object's name, when the operation had one.
	Key        string
	StatusCode int
	// Code is the service's error code, or the status' text without one.
	Code string
	// Message is the service's message, made safe to log.
	Message   string
	RequestID string

	// noStore says that the container or bucket is missing, not the blob.
	noStore bool
	// retryAfter is how long the service asked to wait, zero for not said.
	retryAfter time.Duration
	// token identifies the access token that was refused.
	token uint64
}

func (e *CloudError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", e.Store, e.Op)
	if e.Key != "" {
		fmt.Fprintf(&b, " %q", e.Key)
	}
	fmt.Fprintf(&b, ": HTTP %d %s", e.StatusCode, e.Code)
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	if e.RequestID != "" {
		fmt.Fprintf(&b, " (request ID %s)", e.RequestID)
	}
	return b.String()
}

// isMissing reports whether err says that the blob, and not the container
// or bucket it would be in, does not exist.
func isMissing(err error) bool {
	var e *CloudError
	return errors.As(err, &e) && e.StatusCode == http.StatusNotFound && !e.noStore
}

// isCloudStatus reports whether err is a CloudError with the given status.
func isCloudStatus(err error, status int) bool {
	var e *CloudError
	return errors.As(err, &e) && e.StatusCode == status
}

// cloudRequest is one request to a service.
type cloudRequest struct {
	op, method, key string
	// path is the decoded path below the endpoint, starting with '/'.
	// segment, when set, is one more segment of it, whose slashes are
	// encoded.
	path, segment string
	query         url.Values
	header        http.Header
	// body, when set, returns a fresh reader of the size bytes to send, for
	// each attempt.
	body func() io.Reader
	size int64
	// slow gives the answer more time: the request completes an upload.
	slow bool
	// ok are the statuses that are not errors.
	ok []int
	// limit bounds the answer's body; zero means maxCloudResponse.
	limit int64
}

// cloudAnswer is a fully read answer.
type cloudAnswer struct {
	status        int
	header        http.Header
	contentLength int64
	body          []byte
}

// source is the content of an upload.
type source struct {
	r      io.ReaderAt
	size   int64
	digest Digest
	// crc32c is the CRC-32C of the content.
	crc32c uint32
}

func (s source) section(off, n int64) func() io.Reader {
	return func() io.Reader { return io.NewSectionReader(s.r, off, n) }
}

// cloudAPI is what differs between the services.
type cloudAPI interface {
	// get and remove are the requests that read and delete an object.
	get(key string) cloudRequest
	remove(key string) cloudRequest
	// stat returns the size and the modification time of an object.
	stat(ctx context.Context, key string) (Info, error)
	// upload stores src under key, visible only once it is complete and
	// has passed the service's integrity check.
	upload(ctx context.Context, key string, src source) error
	// prepare adds what every request of the service carries, and its
	// authorization when there is no access token.
	prepare(req *http.Request)
	// failure reads the service's description of an error into e.
	failure(e *CloudError, header http.Header, body []byte)
	// transient reports whether a CloudError with this code is worth
	// retrying although its status does not say so.
	transient(code string) bool
	// hidden reports whether an error of stat may stand for an object that
	// is not there.
	hidden(err error) bool
}

// cloudStore is a Store on a cloudAPI.
type cloudStore struct {
	name      string // "azure" or "gcs".
	api       cloudAPI
	endpoint  *url.URL
	prefix    string
	tempDir   string
	userAgent string
	// tokens is nil when requests carry no access token.
	tokens       *tokenHolder
	client, slow *http.Client
	signed       *urlSigning
	retrier
	deleteBound time.Duration
	pinner      Pinner
}

// newCloudStore checks what the stores share and removes stale spool
// files. src is nil when requests carry no access token.
func newCloudStore(name, endpoint string, o CloudOptions, tokenName string, src cloudtoken.Source) (*cloudStore, error) {
	fail := func(problem string) (*cloudStore, error) {
		return nil, errors.New("blob: " + name + " " + problem)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return fail("endpoint is not a URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fail("endpoint must be an http or https URL with only a scheme and host")
	}
	if src != nil && u.Scheme != "https" {
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() {
			return fail("endpoint must be https: the requests carry an access token")
		}
	}
	u.Path, u.RawPath = "", ""
	if strings.HasPrefix(o.Prefix, "/") {
		return fail("prefix must not start with '/'")
	}
	s := &cloudStore{
		name: name, endpoint: u, prefix: o.Prefix, tempDir: o.TempDir, userAgent: o.UserAgent,
		retrier: newRetrier(o.MaxRetries, o.sleep),
	}
	if s.userAgent == "" {
		s.userAgent = "stowhouse"
	}
	if s.signed, err = newURLSigning(o.SignedURLs, o.now); err != nil {
		return nil, err
	}
	if src != nil {
		s.tokens = newTokenHolder(name, tokenName, src, o.now)
	}
	headerTimeout := o.ResponseHeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = DefaultS3ResponseHeaderTimeout
	}
	s.deleteBound = headerTimeout + deleteSlack
	// A redirect is an error: none is expected, and the requests carry
	// credentials for the endpoint alone.
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.HTTPClient != nil {
		c := *o.HTTPClient
		c.CheckRedirect = noRedirect
		s.client, s.slow = &c, &c
	} else {
		tr := newTransport()
		slow := tr.Clone()
		tr.ResponseHeaderTimeout = headerTimeout
		slow.ResponseHeaderTimeout = slowRequestFactor * headerTimeout
		s.client = &http.Client{Transport: tr, CheckRedirect: noRedirect}
		s.slow = &http.Client{Transport: slow, CheckRedirect: noRedirect}
	}
	if err := sweepSpool(name, s.tempDir, s.spoolPrefix(), time.Now().Add(-staleSpoolAge)); err != nil {
		return nil, err
	}
	return s, nil
}

// idleConnsPerHost is how many idle connections a store keeps to its
// service, which is one host. net/http's default of 2 makes concurrent
// requests open, and then discard, a TLS connection each.
const idleConnsPerHost = 64

// newTransport returns the transport of a store's requests.
func newTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = idleConnsPerHost
	return tr
}

func (s *cloudStore) spoolPrefix() string { return "stowhouse-" + s.name + "-" }

// partSize returns the part size to use for o, rounded up to a multiple of
// unit.
func (o CloudOptions) partSize(unit int64) int64 {
	n := o.PartSize
	if n <= 0 {
		n = defaultCloudPartSize
	}
	return (n + unit - 1) / unit * unit
}

// bearer is an access token and a number that tells it from the ones
// before and after, so an error can say which one was refused without
// holding it.
type bearer struct {
	value string
	id    uint64
}

// tokenHolder keeps the current access token.
type tokenHolder struct {
	src   cloudtoken.Source
	cache *credcache.Cache[bearer]
	last  atomic.Uint64
}

func newTokenHolder(store, name string, src cloudtoken.Source, now func() time.Time) *tokenHolder {
	t := &tokenHolder{src: src}
	t.cache = credcache.New(credcache.Options[bearer]{
		Fetch: func(ctx context.Context) (bearer, time.Time, error) {
			tok, expires, err := src.Fetch(ctx)
			return bearer{value: tok, id: t.last.Add(1)}, expires, err
		},
		Wrap: func(err error) error { return &CredentialsError{Service: store, Source: name, Err: err} },
		// Survived while the current token is valid, so it is logged here
		// or nobody would know until it expires.
		OnError: func(err error) {
			slog.Warn("blob store credentials refresh failed; the current credentials stay in use until they expire",
				"store", store, "error", err.Error())
		},
		Now: now,
	})
	return t
}

// refused is told that the service answered 401 to token id, and reports
// whether the request is worth sending again with another one. A token
// refused right after it was issued is kept: asking for more would not
// help.
func (t *tokenHolder) refused(id uint64) bool {
	again := true
	t.cache.Drop(func(held bearer, age time.Duration) bool {
		if held.id != id {
			return false // Replaced already.
		}
		again = age >= cloudtoken.MinRefusedAge
		return again
	})
	return again
}

// send sends r once. The caller closes the answer's body.
func (s *cloudStore) send(ctx context.Context, r cloudRequest) (*http.Response, uint64, error) {
	u := *s.endpoint
	u.Path = r.path
	// Send exactly the encoding a signature covers.
	u.RawPath = uriEncode(r.path, false)
	if r.segment != "" {
		u.Path += "/" + r.segment
		u.RawPath += "/" + uriEncode(r.segment, true)
	}
	u.RawQuery = r.query.Encode()
	var body io.Reader = http.NoBody
	if r.body != nil && r.size > 0 {
		body = r.body()
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u.String(), body)
	if err != nil {
		return nil, 0, fmt.Errorf("%s %s: cannot build the request", s.name, r.op)
	}
	req.ContentLength = r.size
	maps.Copy(req.Header, r.header)
	req.Header.Set("User-Agent", s.userAgent)
	// The bytes stored are the blob: no transport may decompress them (see
	// S3.do).
	req.Header.Set("Accept-Encoding", "identity")
	var tok bearer
	if s.tokens != nil {
		if tok, err = s.tokens.cache.Get(ctx); err != nil {
			return nil, 0, fmt.Errorf("%s %s: %w", s.name, r.op, err)
		}
		req.Header.Set("Authorization", "Bearer "+tok.value)
	}
	// Fetching a token can take seconds, so a check that must hold when the
	// request is sent (Delete's deadline) runs after it.
	if check, ok := ctx.Value(preSendKey{}).(func() error); ok {
		if err := check(); err != nil {
			return nil, 0, err
		}
	}
	s.api.prepare(req)
	client := s.client
	if r.slow {
		client = s.slow
	}
	resp, err := client.Do(req) //nolint:gosec // G704: the endpoint is the operator's setting.
	if err != nil {
		// Without the URL, whose query may authorize an upload.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		if holdsSecret(req, err.Error()) {
			err = errors.New("the request failed (details withheld)")
		}
		return nil, 0, fmt.Errorf("%s %s: %w", s.name, r.op, &transportError{err})
	}
	return resp, tok.id, nil
}

// errorFrom builds the CloudError of resp, whose body is body.
func (s *cloudStore) errorFrom(r cloudRequest, resp *http.Response, body []byte, token uint64) *CloudError {
	e := &CloudError{Store: s.name, Op: r.op, Key: r.key, StatusCode: resp.StatusCode, retryAfter: parseRetryAfter(resp.Header), token: token}
	s.api.failure(e, resp.Header, body)
	e.Code, e.Message, e.RequestID = sanitizeText(e.Code, 128), sanitizeText(e.Message, 512), sanitizeText(e.RequestID, 128)
	if e.Code == "" {
		e.Code = strings.ReplaceAll(http.StatusText(resp.StatusCode), " ", "")
		if e.Code == "" {
			e.Code = "UnknownError"
		}
	}
	if holdsSecret(resp.Request, e.Error()) {
		e.Code, e.Message, e.RequestID = "UnknownError", "", ""
	}
	return e
}

// holdsSecret reports whether text repeats what authorized req: its access
// token, or the id of the upload session its URL names. Nothing says that a
// service would, but an error is logged.
func holdsSecret(req *http.Request, text string) bool {
	if req == nil {
		return false
	}
	for _, secret := range []string{strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "), req.URL.Query().Get(uploadIDParam)} {
		if secret != "" && strings.Contains(text, secret) {
			return true
		}
	}
	return false
}

// once sends r once and reads the answer. A status not in r.ok is a
// *CloudError.
func (s *cloudStore) once(ctx context.Context, r cloudRequest) (cloudAnswer, error) {
	resp, token, err := s.send(ctx, r)
	if err != nil {
		return cloudAnswer{}, err
	}
	defer func() {
		// Drain a little so the connection can be reused, then close.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxCloudResponse))
		_ = resp.Body.Close()
	}()
	limit := r.limit
	if limit == 0 {
		limit = maxCloudResponse
	}
	b, readErr := readS3BodyLimit(resp.Body, limit)
	if !slices.Contains(r.ok, resp.StatusCode) {
		return cloudAnswer{}, s.errorFrom(r, resp, b, token)
	}
	if readErr != nil {
		return cloudAnswer{}, fmt.Errorf("%s %s: read response: %w", s.name, r.op, &transportError{readErr})
	}
	return cloudAnswer{status: resp.StatusCode, header: resp.Header, contentLength: resp.ContentLength, body: b}, nil
}

// call is once with retries.
func (s *cloudStore) call(ctx context.Context, r cloudRequest) (cloudAnswer, error) {
	var a cloudAnswer
	err := s.withRetries(ctx, func() error {
		var err error
		a, err = s.once(ctx, r)
		return err
	})
	return a, err
}

func (s *cloudStore) withRetries(ctx context.Context, attempt func() error) error {
	return s.run(ctx, nil, attempt, func(err error) (bool, time.Duration) { return s.again(ctx, err) })
}

// again reports whether err, from a request sent on ctx, is worth another
// attempt, and how long the service asked to wait. It also drops an access
// token the service refused, whether or not there is another attempt.
func (s *cloudStore) again(ctx context.Context, err error) (bool, time.Duration) {
	var ce *CloudError
	isAnswer := errors.As(err, &ce)
	renewed := isAnswer && ce.StatusCode == http.StatusUnauthorized && s.tokens != nil && s.tokens.refused(ce.token)
	if ctx.Err() != nil {
		return false, 0
	}
	// The token holder paces its own attempts.
	var cred *CredentialsError
	if errors.As(err, &cred) || errors.Is(err, ErrDeleteDeadline) {
		return false, 0
	}
	if isAnswer {
		return renewed || ce.StatusCode >= 500 || ce.StatusCode == http.StatusTooManyRequests ||
			ce.StatusCode == http.StatusRequestTimeout || s.api.transient(ce.Code), ce.retryAfter
	}
	var te *transportError
	return errors.As(err, &te), 0
}

func (s *cloudStore) key(d Digest) string { return blobKey(s.prefix, d) }

// SetPinner makes every later Put pin its digest through p (see
// PinnerSetter).
func (s *cloudStore) SetPinner(p Pinner) { s.pinner = p }

// Put implements Store as S3.Put does: the content is spooled and hashed,
// pinned, and uploaded unless it is already stored with the same size.
func (s *cloudStore) Put(ctx context.Context, r io.Reader, expect Digest) (Info, error) {
	crc := crc32.New(castagnoli)
	return spoolPut{
		tempDir: s.tempDir, prefix: s.spoolPrefix(), pinner: s.pinner, stat: s.Stat, unknown: s.api.hidden, tee: crc,
		upload: func(ctx context.Context, f *os.File, info Info) error {
			return s.api.upload(ctx, s.key(info.Digest), source{r: f, size: info.Size, digest: info.Digest, crc32c: crc.Sum32()})
		},
	}.put(ctx, r, expect)
}

// castagnoli is the polynomial of CRC-32C.
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// open sends the read r of d until an answer starts whose status is in
// r.ok, and returns it unread.
func (s *cloudStore) open(ctx context.Context, r cloudRequest) (*http.Response, error) {
	var resp *http.Response
	err := s.withRetries(ctx, func() error {
		got, token, err := s.send(ctx, r)
		if err != nil {
			return err
		}
		if slices.Contains(r.ok, got.StatusCode) {
			resp = got
			return nil
		}
		defer func() { _ = got.Body.Close() }()
		b, _ := readS3BodyLimit(got.Body, maxCloudResponse)
		return s.errorFrom(r, got, b, token)
	})
	if isMissing(err) {
		err = ErrNotFound
	}
	return resp, err
}

// Get implements Store.
func (s *cloudStore) Get(ctx context.Context, d Digest) (io.ReadCloser, Info, error) {
	if err := checkDigest(d); err != nil {
		return nil, Info{}, err
	}
	resp, err := s.open(ctx, s.api.get(s.key(d)))
	if err != nil {
		return nil, Info{}, fmt.Errorf("blob: get %s: %w", d, err)
	}
	return wholeOf(ctx, d, resp, s.Stat)
}

// GetRange implements RangeGetter with a ranged read, so only the range's
// bytes leave the service.
func (s *cloudStore) GetRange(ctx context.Context, d Digest, offset, length int64) (io.ReadCloser, Info, error) {
	if err := checkDigest(d); err != nil {
		return nil, Info{}, err
	}
	if err := checkRange(d, offset, length, -1); err != nil {
		return nil, Info{}, err
	}
	r := s.api.get(s.key(d))
	r.header = http.Header{"Range": {"bytes=" + strconv.FormatInt(offset, 10) + "-" + strconv.FormatInt(offset+length-1, 10)}}
	r.ok = []int{http.StatusOK, http.StatusPartialContent}
	resp, err := s.open(ctx, r)
	if isCloudStatus(err, http.StatusRequestedRangeNotSatisfiable) {
		err = fmt.Errorf("%w: %d bytes at offset %d", ErrInvalidRange, length, offset)
	}
	if err != nil {
		return nil, Info{}, fmt.Errorf("blob: get range of %s: %w", d, err)
	}
	return rangeOf(ctx, s.name+" "+r.op, d, resp, offset, length, s.Stat)
}

// Stat implements Store.
func (s *cloudStore) Stat(ctx context.Context, d Digest) (Info, error) {
	if err := checkDigest(d); err != nil {
		return Info{}, err
	}
	info, err := s.api.stat(ctx, s.key(d))
	if isMissing(err) {
		err = ErrNotFound
	}
	if err != nil {
		return Info{}, fmt.Errorf("blob: stat %s: %w", d, err)
	}
	info.Digest = d
	return info, nil
}

// Exists implements Store.
func (s *cloudStore) Exists(ctx context.Context, d Digest) (bool, error) {
	_, err := s.Stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Delete implements Store. As S3.Delete does, it checks the context's
// deadline before every attempt, and again once the attempt has its token,
// immediately before it is sent (ADR 0038, P-1).
func (s *cloudStore) Delete(ctx context.Context, d Digest) error {
	if err := checkDigest(d); err != nil {
		return err
	}
	guard := func() error { return checkDeleteDeadline(ctx, d, s.deleteBound) }
	sendCtx := context.WithValue(ctx, preSendKey{}, guard)
	err := s.run(ctx, guard, func() error {
		_, err := s.once(sendCtx, s.api.remove(s.key(d)))
		if isMissing(err) {
			return nil
		}
		return err
	}, func(err error) (bool, time.Duration) { return s.again(ctx, err) })
	if errors.Is(err, ErrDeleteDeadline) {
		return err // Already says "blob: delete <digest>".
	}
	if err != nil {
		return fmt.Errorf("blob: delete %s: %w", d, err)
	}
	return nil
}

// ReadMarker implements MarkerStore.
func (s *cloudStore) ReadMarker(ctx context.Context) ([]byte, error) {
	return s.readMarker(ctx, markerObject)
}

// ReadMoveMarker implements MoveMarkerStore.
func (s *cloudStore) ReadMoveMarker(ctx context.Context) ([]byte, error) {
	return s.readMarker(ctx, moveMarkerObject)
}

func (s *cloudStore) readMarker(ctx context.Context, name string) ([]byte, error) {
	r := s.api.get(s.prefix + name)
	r.limit = MaxMarkerSize + 1
	a, err := s.call(ctx, r)
	if isMissing(err) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("blob: read marker: %w", err)
	}
	if err := checkMarkerSize("read marker", len(a.body)); err != nil {
		return nil, err
	}
	return a.body, nil
}

// WriteMarker implements MarkerStore. An upload replaces an object
// atomically.
func (s *cloudStore) WriteMarker(ctx context.Context, b []byte) error {
	return s.writeMarker(ctx, markerObject, b)
}

// WriteMoveMarker implements MoveMarkerStore.
func (s *cloudStore) WriteMoveMarker(ctx context.Context, b []byte) error {
	return s.writeMarker(ctx, moveMarkerObject, b)
}

func (s *cloudStore) writeMarker(ctx context.Context, name string, b []byte) error {
	if err := checkMarkerSize("write marker", len(b)); err != nil {
		return err
	}
	err := s.api.upload(ctx, s.prefix+name, source{r: bytes.NewReader(b), size: int64(len(b)), digest: Sum(b), crc32c: crc32.Checksum(b, castagnoli)})
	if err != nil {
		return fmt.Errorf("blob: write marker: %w", err)
	}
	return nil
}

// Close implements Store. Idle connections are released.
func (s *cloudStore) Close() error {
	s.client.CloseIdleConnections()
	s.slow.CloseIdleConnections()
	if s.tokens != nil {
		if c, ok := s.tokens.src.(interface{ CloseIdle() }); ok {
			c.CloseIdle()
		}
	}
	return nil
}
