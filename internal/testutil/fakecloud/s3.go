package fakecloud

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// S3 is one bucket with path-style addressing, for tests of what is built
// on the store. It checks the payload hash and which access key signed, but
// the signature only of a presigned URL, and takes no multipart uploads; the
// tests of the S3 store itself have a stricter fake.
type S3 struct {
	objects
	// Bucket is its name.
	Bucket string
	// AccessKeyID is the one access key accepted.
	AccessKeyID string
	// SecretAccessKey, SessionToken and Region are what a presigned URL has
	// to be signed with.
	SecretAccessKey, SessionToken, Region string
	// Now is the clock presigned URLs expire by.
	Now func() time.Time
}

// NewS3 returns an empty bucket.
func NewS3(tb TB) *S3 {
	return &S3{objects: newObjects(tb), Bucket: "stowhouse-blobs", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: "fake/secret+key", Region: "us-east-1", Now: time.Now}
}

// ServeHTTP implements http.Handler.
func (s *S3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, ok := strings.CutPrefix(r.URL.Path, "/"+s.Bucket+"/")
	if !ok {
		s3Error(w, http.StatusNotFound, "NoSuchBucket")
		return
	}
	signed := r.URL.Query().Has("X-Amz-Signature")
	if signed {
		if code := s.checkSigned(r); code != "" {
			status := http.StatusForbidden
			if code == "InvalidArgument" || code == "AuthorizationQueryParametersError" {
				status = http.StatusBadRequest
			}
			s3Error(w, status, code)
			return
		}
	} else if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="+s.AccessKeyID+"/") {
		s3Error(w, http.StatusForbidden, "InvalidAccessKeyId")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s3Error(w, http.StatusBadRequest, "IncompleteBody")
		return
	}
	if sum := sha256.Sum256(body); !signed && r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
		s.tb.Errorf("%s %s: wrong x-amz-content-sha256", r.Method, key)
		s3Error(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if s.intercepted(w, r, key) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && key == "" && q.Get("list-type") == "2":
		s.list(w, q)
	case q.Has("uploads") || q.Has("uploadId"):
		s.tb.Errorf("%s %s: this fake takes no multipart uploads", r.Method, key)
		s3Error(w, http.StatusNotImplemented, "NotImplemented")
	case r.Method == http.MethodPut:
		s.objects.objects[key] = &object{data: body, modTime: s.modTime}
	case r.Method == http.MethodDelete:
		delete(s.objects.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet, r.Method == http.MethodHead:
		obj, ok := s.objects.objects[key]
		if !ok {
			s3Error(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		first, last, status := span(r.Header.Get("Range"), len(obj.data))
		if status == http.StatusRequestedRangeNotSatisfiable {
			s3Error(w, status, "InvalidRange")
			return
		}
		if status == http.StatusPartialContent {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, len(obj.data)))
		}
		if signed {
			override(w, q, s3Overrides)
		}
		w.Header().Set("Last-Modified", obj.modTime.Format(http.TimeFormat))
		w.Header().Set("Content-Length", strconv.Itoa(last-first+1))
		w.WriteHeader(status)
		if r.Method == http.MethodGet {
			_, _ = w.Write(obj.data[first : last+1])
		}
	default:
		s3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code) //nolint:gosec // A test server's own codes.
}

// list answers ListObjectsV2. The caller holds s.mu.
func (s *S3) list(w http.ResponseWriter, q url.Values) {
	type contents struct {
		Key          string
		LastModified string
		Size         int
	}
	var out struct {
		XMLName               xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		KeyCount              int
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
		Contents              []contents
	}
	limit := 1000
	if n, err := strconv.Atoi(q.Get("max-keys")); err == nil {
		limit = min(n, limit)
	}
	start := q.Get("start-after") + "\x00" // The first key after it.
	if q.Get("start-after") == "" {
		start = ""
	}
	if t := q.Get("continuation-token"); t != "" {
		start = strings.TrimPrefix(t, "from:")
	}
	keys, next := s.page(q.Get("prefix"), start, limit)
	for _, k := range keys {
		obj := s.objects.objects[k]
		out.Contents = append(out.Contents, contents{k, obj.modTime.Format("2006-01-02T15:04:05.000Z"), len(obj.data)})
	}
	out.KeyCount = len(keys)
	if next != "" {
		out.IsTruncated, out.NextContinuationToken = true, "from:"+next
	}
	b, err := xml.Marshal(out)
	if err != nil {
		s.tb.Errorf("listing: %v", err)
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write(append([]byte(xml.Header), b...))
}
