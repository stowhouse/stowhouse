package blob

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// chunkOf reports whether r sends a chunk of a resumable upload.
func chunkOf(r *http.Request) bool {
	return r.Method == http.MethodPut && !strings.HasPrefix(r.Header.Get("Content-Range"), "bytes */")
}

func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i >> 10)
	}
	return b
}

// TestGCSResumable checks chunk by chunk what goes on after the service
// kept a part of a chunk, or a connection failed after it kept some.
func TestGCSResumable(t *testing.T) {
	content := patterned(3<<20 + 11)
	put := func(t *testing.T, s *GCS, f *fakecloud.GCS) {
		t.Helper()
		info, err := s.Put(t.Context(), bytes.NewReader(content), Digest{})
		if err != nil {
			t.Fatalf("Put: %v; requests %q", err, f.Requests())
		}
		if got, ok := f.Object(s.key(info.Digest)); !ok || !bytes.Equal(got, content) {
			t.Error("object missing or wrong")
		}
		if open, canceled := f.Sessions(); open != 0 || canceled != 0 {
			t.Errorf("%d uploads left open, %d canceled", open, canceled)
		}
	}
	t.Run("plain", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		put(t, s, f)
		if n := f.Count("PUT"); n != 4 {
			t.Errorf("%d requests to the session, want 4 chunks", n)
		}
	})
	t.Run("parts of chunks kept", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		f.KeepOfChunk(512 << 10)
		put(t, s, f)
	})
	t.Run("answer lost", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		n := 0
		f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if !chunkOf(r) {
				return false
			}
			if n++; n != 2 {
				return false
			}
			// The chunk arrives; the answer does not.
			intercept := f.SetIntercept(nil)
			f.ServeHTTP(discardResponse{}, r)
			f.SetIntercept(intercept)
			hangUp(w)
			return true
		})
		put(t, s, f)
		if n != 4 {
			t.Errorf("%d chunks sent, want 4: what had arrived was sent again", n)
		}
	})
	t.Run("nothing kept", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if chunkOf(r) {
				w.WriteHeader(http.StatusPermanentRedirect)
				return true
			}
			return false
		})
		if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); err == nil {
			t.Error("Put that makes no progress succeeded")
		}
		if n := f.Count("PUT"); n > 2*(1+DefaultS3MaxRetries) {
			t.Errorf("%d requests without progress", n)
		}
		if open, canceled := f.Sessions(); open != 0 || canceled != 1 {
			t.Errorf("%d uploads left open, %d canceled", open, canceled)
		}
	})
	t.Run("lost once", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		n := 0
		f.SetIntercept(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
			if chunkOf(r) {
				if n++; n == 3 {
					f.DropSessions()
				}
			}
			return false
		})
		put(t, s, f)
		if got := f.Count("POST", "uploadType=resumable"); got != 2 {
			t.Errorf("%d uploads started, want 2", got)
		}
	})
	t.Run("lost always", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		f.SetIntercept(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
			if chunkOf(r) {
				f.DropSessions()
			}
			return false
		})
		if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); !errors.Is(err, errSessionLost) || strings.Contains(err.Error(), "do-not-print") {
			t.Errorf("Put = %v, want errSessionLost", err)
		}
		if got := f.Count("POST", "uploadType=resumable"); got != 1+maxUploadRestarts {
			t.Errorf("%d uploads started, want %d", got, 1+maxUploadRestarts)
		}
	})
	t.Run("goes backwards", func(t *testing.T) {
		// The second chunk fails, and then the service says it holds less
		// than it took: that upload is given up for another one.
		s, f := newTestGCS(t, nil)
		chunks, asked := 0, 0
		f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			switch {
			case chunkOf(r):
				if chunks++; chunks == 2 {
					hangUp(w)
					return true
				}
			case r.Method == http.MethodPut:
				if asked++; asked == 1 {
					w.Header().Set("Range", "bytes=0-9")
					w.WriteHeader(http.StatusPermanentRedirect)
					return true
				}
			}
			return false
		})
		if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); err != nil {
			t.Fatal(err)
		}
		if got, _ := f.Object(s.key(Sum(content))); !bytes.Equal(got, content) {
			t.Error("object missing or wrong")
		}
		if got := f.Count("POST", "uploadType=resumable"); got != 2 || asked != 1 {
			t.Errorf("%d uploads started, asked %d times; want 2 and 1", got, asked)
		}
	})
	t.Run("caller gives up", func(t *testing.T) {
		s, f := newTestGCS(t, nil)
		ctx, cancel := context.WithCancel(t.Context())
		f.SetIntercept(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
			if chunkOf(r) {
				cancel()
			}
			return false
		})
		if _, err := s.Put(ctx, bytes.NewReader(content), Digest{}); !errors.Is(err, context.Canceled) {
			t.Errorf("Put = %v, want context.Canceled", err)
		}
		if open, canceled := f.Sessions(); open != 0 || canceled != 1 {
			t.Errorf("%d uploads left open, %d canceled", open, canceled)
		}
		assertEmptyDir(t, s.tempDir)
	})
}

// discardResponse is a ResponseWriter whose answer goes nowhere.
type discardResponse struct{}

func (discardResponse) Header() http.Header         { return http.Header{} }
func (discardResponse) Write(b []byte) (int, error) { return len(b), nil }
func (discardResponse) WriteHeader(int)             {}

// TestGCSBadSession checks that an unusable upload URL is refused, and that
// its host is never asked.
func TestGCSBadSession(t *testing.T) {
	for _, location := range []string{"", "https://evil.example/collect?upload_id=ID-do-not-print", "/upload/x", "://ID-do-not-print"} {
		s, f := newTestGCS(t, nil)
		f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if r.URL.Query().Get("uploadType") != "resumable" {
				return false
			}
			w.Header().Set("Location", location)
			return true
		})
		_, err := s.Put(t.Context(), bytes.NewReader(make([]byte, 2<<20)), Digest{})
		if err == nil || !strings.Contains(err.Error(), "names no upload session") || strings.Contains(err.Error(), "do-not-print") {
			t.Errorf("Location %q: Put = %v", location, err)
		}
	}
}

// TestGCSWithoutListPermission checks an identity that may not list: a
// missing object is answered with 403, which must not keep Put from storing
// it nor pass for "not found".
func TestGCSWithoutListPermission(t *testing.T) {
	s, f := newTestGCS(t, nil)
	f.NoList = true
	d := Sum([]byte("new"))
	if _, err := s.Stat(t.Context(), d); !isCloudStatus(err, http.StatusForbidden) || errors.Is(err, ErrNotFound) {
		t.Errorf("Stat = %v", err)
	}
	if _, err := s.Put(t.Context(), strings.NewReader("new"), Digest{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, ok := f.Object(s.key(d)); !ok {
		t.Error("object not stored")
	}
	if _, err := s.List(t.Context(), Digest{}, 1); !isCloudStatus(err, http.StatusForbidden) {
		t.Errorf("List = %v", err)
	}
}

// TestGCSRateLimits checks the two forms of throttling peculiar to Cloud
// Storage: a 403 with a reason, and one write a second to one object.
func TestGCSRateLimits(t *testing.T) {
	var w waits
	s, f := newTestGCS(t, func(o *GCSOptions) { o.sleep = w.sleep })
	f.SetIntercept(failFirst(1, anyRequest, func(w http.ResponseWriter) {
		fakecloud.GCSError(w, http.StatusForbidden, "userRateLimitExceeded", "slow down")
	}))
	if _, err := s.Exists(t.Context(), Sum(nil)); err != nil {
		t.Errorf("Exists through a 403 rate limit: %v", err)
	}
	f.SetIntercept(failFirst(1, anyRequest, func(w http.ResponseWriter) {
		fakecloud.GCSError(w, http.StatusTooManyRequests, "rateLimitExceeded", "slow down")
	}))
	if err := s.WriteMarker(t.Context(), []byte("again")); err != nil {
		t.Fatal(err)
	}
	if got := w.all(); len(got) != 2 || got[1] < gcsRateLimitWait {
		t.Errorf("waits = %v, want the second at least %v", got, gcsRateLimitWait)
	}
}

func TestGCSListStartsAfter(t *testing.T) {
	s, f := newTestGCS(t, func(o *GCSOptions) { o.Prefix = "prod/" })
	want := putBlobs(t, s, 9)
	before := len(f.Requests())
	infos, err := s.List(t.Context(), want[6], 5)
	if err != nil || len(infos) != 2 || infos[0].Digest != want[7] {
		t.Fatalf("List = %+v, %v", infos, err)
	}
	reqs := f.Requests()[before:]
	if len(reqs) != 1 || !strings.Contains(reqs[0], "startOffset="+uriEncode(s.key(want[6]), true)+"0") {
		t.Errorf("requests %q do not start after %s", reqs, want[6])
	}
}

func TestParseGCSError(t *testing.T) {
	g := &gcsAPI{}
	for _, tt := range []struct {
		name, contentType, body string
		missing                 bool
		code, message           string
	}{
		{"object", "application/json", `{"error":{"code":404,"message":"No such object: b/k","errors":[{"reason":"notFound"}]}}`, true, "notFound", "No such object: b/k"},
		{"bucket", "application/json", `{"error":{"code":404,"message":"The specified bucket does not exist.","errors":[{"reason":"notFound"}]}}`, false, "notFound", "The specified bucket does not exist."},
		{"media", "text/plain; charset=utf-8", "No such object: b/k", true, "", "No such object: b/k"},
		{"media bucket", "text/plain", "The specified bucket does not exist.", false, "", "The specified bucket does not exist."},
		{"html", "text/html", "<html>", true, "", ""},
	} {
		e := &CloudError{StatusCode: http.StatusNotFound}
		g.failure(e, http.Header{"Content-Type": {tt.contentType}}, []byte(tt.body))
		if isMissing(e) != tt.missing || e.Code != tt.code || e.Message != tt.message {
			t.Errorf("%s: %+v", tt.name, e)
		}
	}
}

func TestGCSPartSize(t *testing.T) {
	for in, want := range map[int64]int64{0: defaultCloudPartSize, 1: gcsChunkUnit, gcsChunkUnit: gcsChunkUnit, gcsChunkUnit + 1: 2 * gcsChunkUnit} {
		if got := (CloudOptions{PartSize: in}).partSize(gcsChunkUnit); got != want {
			t.Errorf("partSize(%d) = %d, want %d", in, got, want)
		}
	}
}
