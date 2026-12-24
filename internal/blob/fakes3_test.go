package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeS3 is an in-memory S3 subset (object PUT/GET/HEAD/DELETE, multipart
// uploads and ListObjectsV2) that checks every request the way S3 does: the
// SigV4 signature recomputed from the request as received, the wire path
// encoding, and the payload SHA-256 against X-Amz-Content-Sha256.
type fakeS3 struct {
	t      *testing.T
	bucket string
	creds  Credentials
	region string
	// virtualHost is the endpoint host for virtual-hosted style; empty
	// means requests must be path style.
	virtualHost string

	mu       sync.Mutex
	objects  map[string][]byte
	modTimes map[string]time.Time // Last-Modified of each object.
	uploads  map[string]map[int][]byte
	nextID   int
	requests []string // "METHOD key?query", for assertions.
	// intercept, when set, may answer a request instead of the fake; it
	// returns false to let the fake handle it.
	intercept func(w http.ResponseWriter, r *http.Request, key string) bool
	// headLies makes HEAD answer 200 for a missing key, with the size of
	// the object deleted from it (deleted), as a stale cache in front of
	// the service might, so a test can show a Put skips it.
	headLies bool
	deleted  map[string]int
	// sse is how the fake treats server-side encryption headers, sseSeen
	// the ones each request in requests carried.
	sse     fakeSSE
	sseSeen []http.Header
}

// fakeModTime is the Last-Modified the fake gives every object unless a
// test sets another.
var fakeModTime = time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)

const fakeTestRegion = "us-test-1"

func newFakeS3(t *testing.T) *fakeS3 {
	return &fakeS3{
		t:        t,
		bucket:   "stow-blobs",
		creds:    Credentials{AccessKeyID: "AKFAKE", SecretAccessKey: "fake/secret", SessionToken: "fake-token"},
		region:   fakeTestRegion,
		objects:  map[string][]byte{},
		modTimes: map[string]time.Time{},
		uploads:  map[string]map[int][]byte{},
	}
}

// start serves the fake and returns S3Options pointing at it. With
// pathStyle false, the endpoint is a fake DNS name and the client's
// transport dials the test server for every host, so the Host header
// carries "<bucket>.<endpoint host>" exactly as it would against AWS.
func (f *fakeS3) start(pathStyle bool) S3Options {
	srv := httptest.NewServer(f)
	f.t.Cleanup(srv.Close)
	opts := S3Options{
		Region:      f.region,
		Bucket:      f.bucket,
		PathStyle:   pathStyle,
		Credentials: f.creds,
		TempDir:     f.t.TempDir(),
		now:         func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) },
		// Retries go straight on; tests of the waits replace this.
		sleep: func(context.Context, time.Duration) error { return nil },
	}
	if pathStyle {
		opts.Endpoint = srv.URL
		return opts
	}
	f.virtualHost = "s3.fake.test"
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	f.t.Cleanup(tr.CloseIdleConnections)
	opts.Endpoint = "http://" + f.virtualHost
	opts.HTTPClient = &http.Client{Transport: tr}
	return opts
}

func (f *fakeS3) fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>REQ1</RequestId></Error>`,
		xmlText(code), xmlText(msg))
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, ok := f.route(r)
	if !ok {
		f.fail(w, http.StatusBadRequest, "InvalidBucketName", "wrong bucket or addressing style")
		return
	}
	if code, msg := f.checkSignature(r); code != "" {
		f.fail(w, http.StatusForbidden, code, msg)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.fail(w, http.StatusBadRequest, "IncompleteBody", err.Error())
		return
	}
	// An intercept may hand the request back to the fake.
	r.Body = io.NopCloser(bytes.NewReader(body))
	sum := sha256.Sum256(body)
	if r.Header.Get(headerAmzContentSHA256) != hex.EncodeToString(sum[:]) {
		f.fail(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "payload hash mismatch")
		return
	}

	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+key+"?"+r.URL.RawQuery)
	f.sseSeen = append(f.sseSeen, sseHeaders(r.Header))
	intercept, sse := f.intercept, f.sse
	f.mu.Unlock()
	if !sse.serve(f, w, r) {
		return
	}
	if intercept != nil && intercept(w, r, key) {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && key == "" && q.Get("list-type") == "2":
		f.list(w, q)
	case r.Method == http.MethodPost && q.Has("uploads"):
		f.nextID++
		id := "upload/" + strconv.Itoa(f.nextID) + "+x"
		f.uploads[id] = map[int][]byte{}
		_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><InitiateMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, xmlText(f.bucket), xmlText(key), xmlText(id))
	case r.Method == http.MethodPut && q.Has("uploadId"):
		parts, ok := f.uploads[q.Get("uploadId")]
		if !ok {
			f.fail(w, http.StatusNotFound, "NoSuchUpload", "")
			return
		}
		n, _ := strconv.Atoi(q.Get("partNumber"))
		parts[n] = body
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	case r.Method == http.MethodPost && q.Has("uploadId"):
		id := q.Get("uploadId")
		parts, ok := f.uploads[id]
		if !ok {
			f.fail(w, http.StatusNotFound, "NoSuchUpload", "")
			return
		}
		var req completeMultipartUpload
		if err := xml.Unmarshal(body, &req); err != nil {
			f.fail(w, http.StatusBadRequest, "MalformedXML", err.Error())
			return
		}
		var obj bytes.Buffer
		for i, p := range req.Parts {
			data, ok := parts[p.PartNumber]
			if !ok || p.PartNumber != i+1 {
				f.fail(w, http.StatusBadRequest, "InvalidPart", "")
				return
			}
			if i < len(req.Parts)-1 && len(data) < s3MinPartSize {
				f.fail(w, http.StatusBadRequest, "EntityTooSmall", "")
				return
			}
			obj.Write(data)
		}
		delete(f.uploads, id)
		f.objects[key] = obj.Bytes()
		f.modTimes[key] = fakeModTime
		_, _ = fmt.Fprint(w, `<?xml version="1.0"?><CompleteMultipartUploadResult><Key>k</Key></CompleteMultipartUploadResult>`)
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		delete(f.uploads, q.Get("uploadId"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		f.objects[key] = body
		f.modTimes[key] = fakeModTime
	case r.Method == http.MethodGet, r.Method == http.MethodHead:
		obj, ok := f.objects[key]
		if !ok {
			if r.Method == http.MethodHead && f.headLies {
				w.Header().Set("Content-Length", strconv.Itoa(f.deleted[key]))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			f.fail(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		w.Header().Set("Last-Modified", f.modTimes[key].Format(http.TimeFormat))
		if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet {
			// One "bytes=N-M" range, as S3 answers it: cut short at the
			// object's end, 416 when it starts past it.
			var first, last int
			if _, err := fmt.Sscanf(v, "bytes=%d-%d", &first, &last); err != nil || first > last {
				f.fail(w, http.StatusBadRequest, "InvalidArgument", "bad Range "+v)
				return
			}
			if first >= len(obj) {
				f.fail(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable")
				return
			}
			last = min(last, len(obj)-1)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, len(obj)))
			w.Header().Set("Content-Length", strconv.Itoa(last-first+1))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(obj[first : last+1])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(obj)
		}
	case r.Method == http.MethodDelete:
		delete(f.objects, key)
		delete(f.modTimes, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		f.fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "")
	}
}

// list answers a ListObjectsV2 request: keys under prefix in byte order,
// after start-after or the continuation token (the fake's token is the
// last key returned, reversed so it is visibly opaque), at most max-keys
// of them. The caller holds f.mu.
func (f *fakeS3) list(w http.ResponseWriter, q url.Values) {
	maxKeys := 1000
	if v := q.Get("max-keys"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			f.fail(w, http.StatusBadRequest, "InvalidArgument", "bad max-keys")
			return
		}
		maxKeys = min(n, 1000)
	}
	after := q.Get("start-after")
	if q.Has("continuation-token") {
		after = reverseString(q.Get("continuation-token"))
	}
	keys := make([]string, 0, len(f.objects))
	for k := range f.objects {
		if strings.HasPrefix(k, q.Get("prefix")) && k > after {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	truncated := len(keys) > maxKeys
	if truncated {
		keys = keys[:maxKeys]
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	fmt.Fprintf(&b, "<Name>%s</Name><Prefix>%s</Prefix><KeyCount>%d</KeyCount><MaxKeys>%d</MaxKeys><IsTruncated>%t</IsTruncated>",
		xmlText(f.bucket), xmlText(q.Get("prefix")), len(keys), maxKeys, truncated)
	if truncated {
		fmt.Fprintf(&b, "<NextContinuationToken>%s</NextContinuationToken>", xmlText(reverseString(keys[len(keys)-1])))
	}
	for _, k := range keys {
		fmt.Fprintf(&b, `<Contents><Key>%s</Key><LastModified>%s</LastModified><ETag>"e"</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass></Contents>`,
			xmlText(k), f.modTimes[k].Format("2006-01-02T15:04:05.000Z"), len(f.objects[k]))
	}
	b.WriteString("</ListBucketResult>")
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, b.String())
}

// reverseString returns s with its bytes in reverse order.
func reverseString(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

// route extracts the object key, enforcing the configured addressing style
// and S3's single URI encoding of the path on the wire.
func (f *fakeS3) route(r *http.Request) (string, bool) {
	wirePath, _, _ := strings.Cut(r.RequestURI, "?")
	if wirePath != uriEncode(r.URL.Path, false) {
		return "", false
	}
	if f.virtualHost != "" {
		if r.Host != f.bucket+"."+f.virtualHost {
			return "", false
		}
		return strings.TrimPrefix(r.URL.Path, "/"), true
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/"+f.bucket+"/")
	return rest, ok
}

// checkSignature recomputes the signature over the headers the request
// claims to have signed, as S3 does.
func (f *fakeS3) checkSignature(r *http.Request) (code, msg string) {
	auth := r.Header.Get("Authorization")
	_, sigPart, ok := strings.Cut(auth, ",Signature=")
	if !ok {
		return "AccessDenied", "no signature"
	}
	_, signedPart, _ := strings.Cut(auth, "SignedHeaders=")
	signedPart, _, _ = strings.Cut(signedPart, ",")
	check, err := http.NewRequest(r.Method, "http://placeholder", http.NoBody) //nolint:noctx // Never sent.
	if err != nil {
		return "InternalError", err.Error()
	}
	check.URL.Path = r.URL.Path
	check.URL.RawQuery = r.URL.RawQuery
	check.Host = r.Host
	for _, h := range strings.Split(signedPart, ";") {
		if h == "host" {
			continue
		}
		vals := r.Header.Values(h)
		if len(vals) == 0 {
			return "AccessDenied", "signed header " + h + " missing"
		}
		check.Header[http.CanonicalHeaderKey(h)] = vals
	}
	when, err := time.Parse(amzDateFormat, r.Header.Get(headerAmzDate))
	if err != nil {
		return "AccessDenied", "bad x-amz-date"
	}
	if f.creds.SessionToken != "" && r.Header.Get(headerAmzSecurityToken) != f.creds.SessionToken {
		return "InvalidToken", "session token missing"
	}
	s := sigV4Signer{region: f.region, creds: f.creds}
	s.sign(check, r.Header.Get(headerAmzContentSHA256), when)
	_, want, _ := strings.Cut(check.Header.Get("Authorization"), ",Signature=")
	if subtle.ConstantTimeCompare([]byte(want), []byte(sigPart)) != 1 {
		return "SignatureDoesNotMatch", "signature mismatch"
	}
	return "", ""
}

// xmlText escapes s for use as XML character data.
func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (f *fakeS3) object(key string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objects[key]
	return b, ok
}

func (f *fakeS3) setObject(key string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = b
	f.modTimes[key] = fakeModTime
}

func (f *fakeS3) setModTime(key string, t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.modTimes[key] = t
}

func (f *fakeS3) deleteObject(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleted == nil {
		f.deleted = map[string]int{}
	}
	f.deleted[key] = len(f.objects[key])
	delete(f.objects, key)
	delete(f.modTimes, key)
}

func (f *fakeS3) setHeadLies(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headLies = v
}

func (f *fakeS3) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fakeS3) openUploads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads)
}
