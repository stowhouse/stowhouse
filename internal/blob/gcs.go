package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
)

const (
	// gcsChunkUnit divides the size of every chunk of a resumable upload
	// but the last.
	gcsChunkUnit = 256 << 10
	// gcsRateLimitWait is the wait after a 429 that names none. Cloud
	// Storage takes about one write a second to one object, so a retry
	// within the usual backoff would meet the same limit.
	gcsRateLimitWait = time.Second
	// uploadIDParam is the query parameter of a resumable upload's URL that
	// names the session. Who knows it may write to the session.
	uploadIDParam = "upload_id"
	// statusCanceled answers the DELETE of a resumable upload.
	statusCanceled = 499
	// GCSScope is the OAuth 2 scope the store's tokens need.
	GCSScope = "https://www.googleapis.com/auth/devstorage.read_write"
)

// GCSOptions configure a GCS store.
type GCSOptions struct {
	CloudOptions
	// Endpoint is the absolute URL of the JSON API, without a path.
	// Required.
	Endpoint string
	// Bucket is the bucket's name. Required.
	Bucket string
	// Tokens supplies access tokens for Cloud Storage, from what TokenName
	// names in errors. Required.
	Tokens    cloudtoken.Source
	TokenName string
	// URLSigner signs for the service account whose rights a signed URL
	// has. Required with SignedURLs.
	URLSigner GCSURLSigner
}

// GCSURLSigner names a service account and returns a function that signs
// with its key, RSA with SHA-256. *cloudtoken.GoogleKey implements it.
type GCSURLSigner interface {
	Signer() (email string, sign func(data []byte) ([]byte, error), err error)
}

// GCS is a Store on a Google Cloud Storage bucket, accessed over the JSON
// API with a small client on net/http (ADR 0082). Objects have the names of
// the S3 store's keys.
//
// A blob of at most PartSize goes up in one multipart request, a larger one
// in a resumable upload with chunks of PartSize. Both state the CRC-32C of
// the content, computed as it was hashed; Cloud Storage makes the object
// visible only when it has all of it and the checksum matches. A failed
// resumable upload is canceled; one that cannot be ends after a week.
type GCS struct {
	*cloudStore
	bucket string
	// urls signs URLs. Nil when none is signed.
	urls GCSURLSigner
}

var (
	_ Store         = (*GCS)(nil)
	_ Lister        = (*GCS)(nil)
	_ MarkerStore   = (*GCS)(nil)
	_ PinnerSetter  = (*GCS)(nil)
	_ RetryObserver = (*GCS)(nil)
	_ RangeGetter   = (*GCS)(nil)
	_ URLSigner     = (*GCS)(nil)
)

// NewGCS returns a GCS store. It sends no request; a wrong bucket or
// credentials show up on first use.
func NewGCS(o GCSOptions) (*GCS, error) {
	if o.Bucket == "" {
		return nil, errors.New("blob: gcs bucket is required")
	}
	if o.Tokens == nil {
		return nil, errors.New("blob: gcs needs a source of tokens")
	}
	if o.SignedURLs != nil && o.URLSigner == nil {
		return nil, errors.New("blob: gcs can sign URLs only with a service account key")
	}
	s, err := newCloudStore("gcs", o.Endpoint, o.CloudOptions, o.TokenName, o.Tokens)
	if err != nil {
		return nil, err
	}
	s.api = &gcsAPI{store: s, bucket: o.Bucket, partSize: o.partSize(gcsChunkUnit)}
	return &GCS{cloudStore: s, bucket: o.Bucket, urls: o.URLSigner}, nil
}

// gcsAPI is the cloudAPI of Google Cloud Storage.
type gcsAPI struct {
	store    *cloudStore
	bucket   string
	partSize int64
}

func (g *gcsAPI) objects() string { return "/storage/v1/b/" + g.bucket + "/o" }
func (g *gcsAPI) uploads() string { return "/upload" + g.objects() }

func (g *gcsAPI) object(op, method, key string, query url.Values, ok ...int) cloudRequest {
	return cloudRequest{op: op, method: method, key: key, path: g.objects(), segment: key, query: query, ok: ok}
}

func (g *gcsAPI) get(key string) cloudRequest {
	return g.object("objects.get media", http.MethodGet, key, url.Values{"alt": {"media"}}, http.StatusOK)
}

func (g *gcsAPI) remove(key string) cloudRequest {
	return g.object("objects.delete", http.MethodDelete, key, nil, http.StatusNoContent, http.StatusOK)
}

func (g *gcsAPI) prepare(*http.Request) {}

// gcsObject is an object's metadata, as far as it is asked for.
type gcsObject struct {
	Name    string `json:"name"`
	Size    string `json:"size"`
	Updated string `json:"updated"`
}

// info returns the size and modification time o states. ok is false
// without a valid size; an absent or unparseable time leaves ModTime zero.
func (o gcsObject) info() (info Info, ok bool) {
	size, err := parseDecimal(o.Size)
	if err != nil {
		return Info{}, false
	}
	mod, err := time.Parse(time.RFC3339, o.Updated)
	if err != nil {
		mod = time.Time{}
	}
	return Info{Size: size, ModTime: mod}, true
}

func (g *gcsAPI) stat(ctx context.Context, key string) (Info, error) {
	resp, err := g.store.call(ctx, g.object("objects.get", http.MethodGet, key, url.Values{"fields": {"size,updated"}}, http.StatusOK))
	if err != nil {
		return Info{}, err
	}
	var o gcsObject
	if err := json.Unmarshal(resp.body, &o); err != nil {
		return Info{}, fmt.Errorf("parse gcs objects.get response: %w", err)
	}
	info, ok := o.info()
	if !ok {
		return Info{}, errors.New("gcs objects.get: response has no valid size")
	}
	return info, nil
}

// hidden implements cloudAPI: without storage.objects.list, Cloud Storage
// answers 403 for an object that does not exist.
func (g *gcsAPI) hidden(err error) bool { return isCloudStatus(err, http.StatusForbidden) }

func (g *gcsAPI) transient(code string) bool {
	return code == "rateLimitExceeded" || code == "userRateLimitExceeded"
}

func (g *gcsAPI) failure(e *CloudError, h http.Header, body []byte) {
	var doc struct {
		Error struct {
			Message string `json:"message"`
			Errors  []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &doc) == nil {
		e.Message = doc.Error.Message
		if len(doc.Error.Errors) > 0 {
			e.Code = doc.Error.Errors[0].Reason
		}
	} else if strings.HasPrefix(h.Get("Content-Type"), "text/plain") {
		// Media requests are answered in plain text.
		e.Message = string(body)
	}
	e.RequestID = h.Get("X-Guploader-Uploadid")
	if e.Op == opGCSChunk || e.Op == opGCSStatus || e.Op == opGCSStart {
		e.RequestID = "" // The session's id, for an upload.
	}
	// Nothing but the text tells a missing bucket from a missing object.
	e.noStore = strings.Contains(e.Message, "bucket does not exist")
	if e.retryAfter == 0 && e.StatusCode == http.StatusTooManyRequests {
		e.retryAfter = gcsRateLimitWait
	}
}

// gcsMetadata describes an object to create.
type gcsMetadata struct {
	Name        string `json:"name"`
	ContentType string `json:"contentType"`
	CRC32C      string `json:"crc32c"`
}

func metadataOf(key string, src source) ([]byte, error) {
	return json.Marshal(gcsMetadata{Name: key, ContentType: "application/octet-stream",
		CRC32C: base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, src.crc32c))})
}

// upload implements cloudAPI.
func (g *gcsAPI) upload(ctx context.Context, key string, src source) error {
	meta, err := metadataOf(key, src)
	if err != nil {
		return err
	}
	if src.size > g.partSize {
		return g.uploadResumable(ctx, key, src, meta)
	}
	boundary := "stowhouse-" + rand.Text()
	head := []byte("--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + string(meta) +
		"\r\n--" + boundary + "\r\nContent-Type: application/octet-stream\r\n\r\n")
	tail := []byte("\r\n--" + boundary + "--\r\n")
	_, err = g.store.call(ctx, cloudRequest{
		op: "objects.insert", method: http.MethodPost, key: key, path: g.uploads(),
		query:  url.Values{"uploadType": {"multipart"}, "fields": {"name"}},
		header: http.Header{"Content-Type": {"multipart/related; boundary=" + boundary}},
		body: func() io.Reader {
			return io.MultiReader(bytes.NewReader(head), src.section(0, src.size)(), bytes.NewReader(tail))
		},
		size: int64(len(head)) + src.size + int64(len(tail)),
		ok:   []int{http.StatusOK, http.StatusCreated},
	})
	return err
}

// Operation names of a resumable upload.
const (
	opGCSStart  = "objects.insert start"
	opGCSChunk  = "objects.insert chunk"
	opGCSStatus = "objects.insert status"
)

// errSessionLost is a resumable upload the service no longer knows.
var errSessionLost = errors.New("gcs lost the resumable upload")

// uploadResumable uploads src in a resumable upload, and in another one if
// the service loses it.
func (g *gcsAPI) uploadResumable(ctx context.Context, key string, src source, meta []byte) error {
	for restarts := 0; ; restarts++ {
		err := g.tryResumable(ctx, key, src, meta)
		if err == nil || restarts == maxUploadRestarts || !errors.Is(err, errSessionLost) {
			return err
		}
	}
}

func (g *gcsAPI) tryResumable(ctx context.Context, key string, src source, meta []byte) (err error) {
	start := cloudRequest{
		op: opGCSStart, method: http.MethodPost, key: key, path: g.uploads(),
		query: url.Values{"uploadType": {"resumable"}, "fields": {"name"}},
		header: http.Header{"Content-Type": {"application/json; charset=UTF-8"}, "X-Upload-Content-Type": {"application/octet-stream"},
			"X-Upload-Content-Length": {strconv.FormatInt(src.size, 10)}},
		body: func() io.Reader { return bytes.NewReader(meta) }, size: int64(len(meta)),
		ok: []int{http.StatusOK, http.StatusCreated},
	}
	resp, err := g.store.call(ctx, start)
	if err != nil {
		return err
	}
	session, err := g.session(key, resp.header.Get("Location"))
	if err != nil {
		return err
	}
	defer func() {
		if err != nil && !errors.Is(err, errSessionLost) {
			// Cancel even if ctx was, but not for longer than abortWait.
			// A session left behind ends by itself after a week.
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortWait)
			defer cancel()
			r := session
			r.op, r.method, r.ok = "objects.insert cancel", http.MethodDelete,
				[]int{statusCanceled, http.StatusNoContent, http.StatusOK, http.StatusNotFound, http.StatusGone}
			if _, cerr := g.store.once(cctx, r); cerr != nil {
				err = errors.Join(err, cerr)
			}
		}
	}()
	return g.sendChunks(ctx, session, src)
}

// session returns the request template of the resumable upload at location,
// the URL the service gave it. Only its path and query are used: the
// requests go to the configured endpoint whatever host it names. An error
// does not repeat it.
func (g *gcsAPI) session(key, location string) (cloudRequest, error) {
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(u.Path, "/upload/") || u.Query().Get(uploadIDParam) == "" {
		return cloudRequest{}, errors.New("gcs " + opGCSStart + ": the response names no upload session")
	}
	return cloudRequest{key: key, path: u.Path, query: u.Query()}, nil
}

// sendChunks sends src to session, chunk by chunk. After a failure it asks
// how much arrived and goes on from there. Each chunk has the retries of
// one request.
func (g *gcsAPI) sendChunks(ctx context.Context, session cloudRequest, src source) error {
	var (
		off  int64 // The bytes known to have arrived.
		done bool
		ask  bool
	)
	for !done {
		err := g.store.withRetries(ctx, func() error {
			if ask {
				d, stored, err := g.sessionStatus(ctx, session, src.size)
				if err != nil {
					return err
				}
				if done = d; done {
					return nil
				}
				if stored < off || stored > src.size {
					return fmt.Errorf("%w: it holds %d bytes after it took %d", errSessionLost, stored, off)
				}
				off, ask = stored, false
			}
			// Unless what follows says otherwise.
			ask = true
			n := min(g.partSize, src.size-off)
			if n == 0 {
				return fmt.Errorf("gcs %s: %w", opGCSChunk, &transportError{errors.New("all bytes arrived but the object was not created")})
			}
			d, stored, err := g.sendChunk(ctx, session, src, off, n)
			if err != nil {
				return err
			}
			if done = d; done {
				return nil
			}
			if stored <= off || stored > off+n {
				return fmt.Errorf("gcs %s: %w", opGCSChunk, &transportError{fmt.Errorf("sent bytes %d-%d, %d arrived", off, off+n-1, stored)})
			}
			off, ask = stored, false
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *gcsAPI) sendChunk(ctx context.Context, session cloudRequest, src source, off, n int64) (done bool, stored int64, err error) {
	r := session
	r.op, r.method = opGCSChunk, http.MethodPut
	r.header = http.Header{"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", off, off+n-1, src.size)}}
	r.body, r.size = src.section(off, n), n
	r.slow = off+n == src.size
	return g.progress(ctx, r)
}

func (g *gcsAPI) sessionStatus(ctx context.Context, session cloudRequest, size int64) (done bool, stored int64, err error) {
	r := session
	r.op, r.method = opGCSStatus, http.MethodPut
	r.header = http.Header{"Content-Range": {fmt.Sprintf("bytes */%d", size)}}
	return g.progress(ctx, r)
}

// progress sends r to a session once and reads from the answer whether the
// object is complete, or else how many bytes have arrived.
func (g *gcsAPI) progress(ctx context.Context, r cloudRequest) (done bool, stored int64, err error) {
	r.ok = []int{http.StatusOK, http.StatusCreated, http.StatusPermanentRedirect}
	resp, err := g.store.once(ctx, r)
	switch {
	case isCloudStatus(err, http.StatusNotFound), isCloudStatus(err, http.StatusGone):
		return false, 0, fmt.Errorf("%w: %w", errSessionLost, err)
	case err != nil:
		return false, 0, err
	case resp.status != http.StatusPermanentRedirect:
		return true, 0, nil
	}
	v := resp.header.Get("Range")
	if v == "" {
		return false, 0, nil // Nothing has arrived.
	}
	last, ok := strings.CutPrefix(v, "bytes=0-")
	n, perr := parseDecimal(last)
	if !ok || perr != nil {
		return false, 0, fmt.Errorf("gcs %s: unusable Range %q", r.op, sanitizeText(v, 64))
	}
	return false, n + 1, nil
}

// List implements Lister with objects.list under Prefix + "sha256/". It
// needs storage.objects.list.
func (s *GCS) List(ctx context.Context, after Digest, limit int) ([]Info, error) {
	if err := checkLimit(limit); err != nil {
		return nil, err
	}
	g := s.api.(*gcsAPI)
	out, _, err := listPages("gcs objects.list", after, limit, "", func(token string, n int) (listPage, error) {
		q := url.Values{"prefix": {s.prefix + Algorithm + "/"}, "maxResults": {strconv.Itoa(n)},
			"fields": {"kind,nextPageToken,items(name,size,updated)"}}
		if !after.IsZero() {
			// The listing starts at startOffset itself. No name of a blob is
			// between a key and the key with a 0 after it.
			q.Set("startOffset", s.key(after)+"0")
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		resp, err := s.call(ctx, cloudRequest{op: "objects.list", method: http.MethodGet, path: g.objects(), query: q,
			ok: []int{http.StatusOK}, limit: maxCloudList})
		if err != nil {
			return listPage{}, err
		}
		return parseGCSList(s.prefix, resp.body)
	})
	return out, err
}

// parseGCSList parses an objects.list response for a store whose names
// start with prefix, as parseListObjects does S3's.
func parseGCSList(prefix string, body []byte) (listPage, error) {
	var doc struct {
		Kind  string      `json:"kind"`
		Token string      `json:"nextPageToken"`
		Items []gcsObject `json:"items"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return listPage{}, fmt.Errorf("parse gcs objects.list response: %w", err)
	}
	// Any JSON object would otherwise pass for an empty listing.
	if doc.Kind != "storage#objects" {
		return listPage{}, errors.New("parse gcs objects.list response: not a list of objects")
	}
	page := listPage{truncated: doc.Token != "", token: doc.Token}
	for _, o := range doc.Items {
		d, ok := parseBlobKey(prefix, o.Name)
		if !ok {
			continue
		}
		info, ok := o.info()
		if !ok {
			return listPage{}, fmt.Errorf("parse gcs objects.list response: object %q has no valid size", o.Name)
		}
		info.Digest = d
		page.entries = append(page.entries, listEntry{key: o.Name, info: info})
	}
	return page, nil
}
