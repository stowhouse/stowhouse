package oci

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// objectServer is the part of the S3 API the blob store uses for a small
// blob (PutObject, HeadObject, GetObject with Range), in memory. It does
// not check signatures: internal/blob's own fake does. It is here so that
// the handlers run over the real S3 store, whose Put leaves an object that
// is already stored as it is.
type objectServer struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
}

func (o *objectServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	key := r.URL.Path
	switch r.Method {
	case http.MethodPut:
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		o.objects[key] = b
		o.puts++
	case http.MethodGet, http.MethodHead:
		b, ok := o.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// key returns the key of d's object, which must be stored.
func (o *objectServer) key(t testing.TB, d blob.Digest) string {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	for k := range o.objects {
		if strings.HasSuffix(k, d.Hex()) {
			return k
		}
	}
	t.Fatalf("no object of %s", d)
	return ""
}

func (o *objectServer) object(t testing.TB, d blob.Digest) string {
	t.Helper()
	k := o.key(t, d)
	o.mu.Lock()
	defer o.mu.Unlock()
	return string(o.objects[k])
}

func (o *objectServer) set(t testing.TB, d blob.Digest, content string) {
	t.Helper()
	k := o.key(t, d)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.objects[k] = []byte(content)
}

func (o *objectServer) putCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.puts
}

// newS3Env is newEnv with its blobs in the S3 store, over an objectServer.
func newS3Env(t *testing.T) (*env, *objectServer) {
	t.Helper()
	e := newEnv(t, true)
	o := &objectServer{objects: map[string][]byte{}}
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	s3, err := blob.NewS3(blob.S3Options{Endpoint: srv.URL, Region: "us-test-1", Bucket: "stow-blobs", PathStyle: true,
		Credentials: blob.Credentials{AccessKeyID: "AKTEST", SecretAccessKey: "secret"}, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s3.Close() })
	testutil.Pin(s3, e.store)
	e.blobs.Store = s3
	return e, o
}

// An object truncated in S3 is found by a range read (its size is not the
// link's) and repaired by the next upload of its digest, whichever way
// the client uploads it: the upload's content was hashed to that digest,
// so it replaces the object, and the final PUT links it. Before, the S3
// store left the truncated object in place, and the push kept failing or
// linked the damaged blob.
func TestUploadRepairsTruncatedS3Object(t *testing.T) {
	const content = "sound layer!" // 12 bytes
	d := blob.Sum([]byte(content))
	query := "?digest=" + d.String()
	uploads := map[string]func(e *env, name string) *httptest.ResponseRecorder{
		"monolithic POST": func(e *env, name string) *httptest.ResponseRecorder {
			return e.push(http.MethodPost, repoImages, name+"/blobs/uploads/"+query, tokWriter, content)
		},
		"streamed PATCH, empty PUT": func(e *env, name string) *httptest.ResponseRecorder {
			loc := e.path(repoImages, e.push(http.MethodPost, repoImages, name+"/blobs/uploads/", tokWriter, ""))
			want(t, "streamed PATCH", e.send(http.MethodPatch, repoImages, loc, tokWriter, content, -1), http.StatusAccepted)
			return e.push(http.MethodPut, repoImages, loc+query, tokWriter, "")
		},
		"POST, PUT with the blob": func(e *env, name string) *httptest.ResponseRecorder {
			loc := e.path(repoImages, e.push(http.MethodPost, repoImages, name+"/blobs/uploads/", tokWriter, ""))
			return e.push(http.MethodPut, repoImages, loc+query, tokWriter, content)
		},
		"chunks, PUT with the last": func(e *env, name string) *httptest.ResponseRecorder {
			loc := e.path(repoImages, e.push(http.MethodPost, repoImages, name+"/blobs/uploads/", tokWriter, ""))
			want(t, "first chunk", e.push(http.MethodPatch, repoImages, loc, tokWriter, content[:5], "Content-Range", "0-4"), http.StatusAccepted)
			return e.push(http.MethodPut, repoImages, loc+query, tokWriter, content[5:], "Content-Range", "5-11")
		},
	}
	for what, upload := range uploads {
		t.Run(what, func(t *testing.T) {
			e, o := newS3Env(t)
			e.pushImage(repoImages, "app", "1.0", time.Now())
			e.uploadBlob(repoImages, "app", tokWriter, content)
			path := "app/blobs/" + d.String()
			want(t, "range of the sound blob", e.get(repoImages, path, "", "Range", "bytes=0-4"), http.StatusPartialContent)

			o.set(t, d, content[:4])
			rec := e.get(repoImages, path, "", "Range", "bytes=0-1")
			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "so") {
				t.Fatalf("range of the truncated blob = %d %q, want a 500 with none of it", rec.Code, rec.Body.String())
			}

			want(t, "upload over the truncated object", upload(e, "other"), http.StatusCreated)
			if got := o.object(t, d); got != content {
				t.Errorf("object after the upload = %q, want %q", got, content)
			}
			if l, err := e.store.GetOCIBlobLink(t.Context(), repoImages, "other", d); err != nil || l.Size != int64(len(content)) {
				t.Errorf("link = size %d, %v; want %d", l.Size, err, len(content))
			}
			for _, name := range []string{"app", "other"} {
				rec = e.get(repoImages, name+"/blobs/"+d.String(), "", "Range", "bytes=6-")
				want(t, "range of "+name+" after the repair", rec, http.StatusPartialContent)
				if rec.Body.String() != "layer!" {
					t.Errorf("range of %s after the repair = %q", name, rec.Body.String())
				}
				rec = e.get(repoImages, name+"/blobs/"+d.String(), "")
				want(t, "whole blob of "+name+" after the repair", rec, http.StatusOK)
				if rec.Body.String() != content {
					t.Errorf("whole blob of %s after the repair = %q", name, rec.Body.String())
				}
			}

			// A sound object is not uploaded again.
			before := o.putCount()
			e.uploadBlob(repoImages, "third", tokWriter, content)
			if n := o.putCount() - before; n != 0 {
				t.Errorf("an upload over a sound object sent %d PutObjects, want 0", n)
			}
		})
	}
}
