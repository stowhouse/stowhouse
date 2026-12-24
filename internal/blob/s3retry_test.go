package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// waits records the backoff waits of an S3 store instead of sleeping.
type waits struct {
	mu sync.Mutex
	ds []time.Duration
}

func (w *waits) sleep(_ context.Context, d time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ds = append(w.ds, d)
	return nil
}

func (w *waits) all() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Duration(nil), w.ds...)
}

// failFirst returns an intercept that answers the first n requests
// matching match with fail, and lets every other request through.
func failFirst(n int, match func(*http.Request) bool, fail func(http.ResponseWriter)) func(http.ResponseWriter, *http.Request, string) bool {
	var mu sync.Mutex
	seen := 0
	return func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if !match(r) {
			return false
		}
		mu.Lock()
		seen++
		failing := seen <= n
		mu.Unlock()
		if failing {
			fail(w)
		}
		return failing
	}
}

func method(m string) func(*http.Request) bool {
	return func(r *http.Request) bool { return r.Method == m && !r.URL.Query().Has("uploadId") }
}

func status(code int, s3code string, hdr ...string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Set(hdr[i], hdr[i+1])
		}
		w.WriteHeader(code)
		if s3code != "" {
			_, _ = fmt.Fprintf(w, `<Error><Code>%s</Code><Message>m</Message></Error>`, s3code)
		}
	}
}

// hangUp closes the connection without answering: a reset or a proxy
// dropping the request.
func hangUp(w http.ResponseWriter) {
	c, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = c.Close()
	}
}

func (f *fakeS3) countRequests(prefix string) int {
	n := 0
	for _, r := range f.log() {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func TestRetryableS3(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	transport := fmt.Errorf("s3 Op: %w", &transportError{io.ErrUnexpectedEOF})
	for _, c := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"nil", ctx, nil, false},
		{"transport", ctx, transport, true},
		{"transport, canceled", canceled, transport, false},
		{"500", ctx, &S3Error{StatusCode: 500}, true},
		{"503", ctx, &S3Error{StatusCode: 503}, true},
		{"429", ctx, &S3Error{StatusCode: 429}, true},
		{"400 RequestTimeout", ctx, &S3Error{StatusCode: 400, Code: "RequestTimeout"}, true},
		{"200 SlowDown", ctx, &S3Error{StatusCode: 200, Code: "SlowDown"}, true},
		{"200 InternalError", ctx, &S3Error{StatusCode: 200, Code: "InternalError"}, true},
		{"403", ctx, &S3Error{StatusCode: 403, Code: "AccessDenied"}, false},
		{"404", ctx, &S3Error{StatusCode: 404}, false},
		{"not found", ctx, ErrNotFound, false},
		{"other", ctx, errors.New("parse"), false},
	} {
		if got := retryableS3(c.ctx, c.err); got != c.want {
			t.Errorf("%s: retryableS3 = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestS3Backoff(t *testing.T) {
	for n, ceiling := range map[int]time.Duration{0: backoffBase, 1: 2 * backoffBase, 3: 8 * backoffBase, 10: backoffMax, 40: backoffMax} {
		for range 50 {
			if d := retryBackoff(n, 0); d <= 0 || d > ceiling {
				t.Fatalf("retryBackoff(%d) = %v, want in (0, %v]", n, d, ceiling)
			}
		}
	}
	if d := retryBackoff(0, 3*time.Second); d != 3*time.Second {
		t.Errorf("with Retry-After 3s: %v", d)
	}
	if d := retryBackoff(0, time.Hour); d != maxRetryAfter {
		t.Errorf("with Retry-After 1h: %v, want the %v cap", d, maxRetryAfter)
	}
}

func TestParseRetryAfter(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"":                              0,
		"2":                             2 * time.Second,
		"0":                             0,
		"-1":                            0,
		"Wed, 21 Oct 2026 07:28:00 GMT": 0,
		"999999":                        time.Hour,
	} {
		if got := parseRetryAfter(http.Header{"Retry-After": {v}}); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestSleepContext(t *testing.T) {
	if err := sleepContext(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

// TestS3RetriesTransientFailures checks every operation succeeds through
// transient failures of each kind: a 5xx, throttling, and a dropped
// connection.
func TestS3RetriesTransientFailures(t *testing.T) {
	ctx := context.Background()
	content := []byte("retried content")
	for _, fault := range []struct {
		name string
		fail func(http.ResponseWriter)
	}{
		{"503", status(http.StatusServiceUnavailable, "ServiceUnavailable")},
		{"500", status(http.StatusInternalServerError, "InternalError")},
		{"429", status(http.StatusTooManyRequests, "")},
		{"SlowDown", status(http.StatusServiceUnavailable, "SlowDown")},
		{"dropped connection", hangUp},
	} {
		t.Run(fault.name, func(t *testing.T) {
			var w waits
			s, f := newTestS3(t, true, func(o *S3Options) { o.sleep = w.sleep })
			for _, m := range []string{http.MethodHead, http.MethodPut, http.MethodGet, http.MethodDelete} {
				f.intercept = failFirst(2, method(m), fault.fail)
				switch m {
				case http.MethodHead, http.MethodPut:
					info, err := s.Put(ctx, bytes.NewReader(content), Digest{})
					if err != nil {
						t.Fatalf("Put through failing %s: %v", m, err)
					}
					if got, ok := f.object(s.key(info.Digest)); !ok || !bytes.Equal(got, content) {
						t.Fatalf("object after Put through failing %s: %q", m, got)
					}
					if m == http.MethodHead {
						// Remove it so the next Put uploads again.
						f.intercept = nil
						if err := s.Delete(ctx, info.Digest); err != nil {
							t.Fatal(err)
						}
					}
				case http.MethodGet:
					rc, _, err := s.Get(ctx, Sum(content))
					if err != nil {
						t.Fatalf("Get through failing GET: %v", err)
					}
					got, err := io.ReadAll(rc)
					_ = rc.Close()
					if err != nil || !bytes.Equal(got, content) {
						t.Fatalf("Get = %q, %v", got, err)
					}
				case http.MethodDelete:
					if err := s.Delete(ctx, Sum(content)); err != nil {
						t.Fatalf("Delete through failing DELETE: %v", err)
					}
					if _, ok := f.object(s.key(Sum(content))); ok {
						t.Fatal("object still there after Delete")
					}
				}
			}
			if len(w.all()) < 4 {
				t.Errorf("waited %d times, want at least one per operation", len(w.all()))
			}
		})
	}
}

// TestS3RetriesMultipart checks a failed part and a completion that
// answered 200 with an error document are retried, and the upload
// completes.
func TestS3RetriesMultipart(t *testing.T) {
	var w waits
	s, f := newTestS3(t, true, func(o *S3Options) { o.MultipartThreshold, o.PartSize, o.sleep = 1, 1, w.sleep })
	part2 := failFirst(1, func(r *http.Request) bool { return r.URL.Query().Get("partNumber") == "2" }, status(500, "InternalError"))
	complete := failFirst(1, func(r *http.Request) bool { return r.Method == http.MethodPost && r.URL.Query().Has("uploadId") },
		func(w http.ResponseWriter) {
			_, _ = io.WriteString(w, `<?xml version="1.0"?>`+"\n"+`<Error><Code>InternalError</Code><Message>m</Message></Error>`)
		})
	f.intercept = func(w http.ResponseWriter, r *http.Request, key string) bool {
		return part2(w, r, key) || complete(w, r, key)
	}
	content := bytes.Repeat([]byte{7}, 2*s3MinPartSize+1)
	info, err := s.Put(context.Background(), bytes.NewReader(content), Digest{})
	if err != nil {
		t.Fatalf("Put: %v; requests %q", err, f.log())
	}
	if got, ok := f.object(s.key(info.Digest)); !ok || !bytes.Equal(got, content) {
		t.Fatal("object missing or wrong after retried multipart upload")
	}
	if n := len(w.all()); n != 2 {
		t.Errorf("waited %d times, want 2", n)
	}
}

// TestS3RetryLimits checks what is not retried, and that retrying stops:
// a permanent error is sent once, a persistent 5xx 1+MaxRetries times,
// MaxRetries -1 disables retries, and a canceled wait ends them.
func TestS3RetryLimits(t *testing.T) {
	ctx := context.Background()
	d := Sum([]byte("x"))
	always := func(fail func(http.ResponseWriter)) func(http.ResponseWriter, *http.Request, string) bool {
		return failFirst(1<<30, func(*http.Request) bool { return true }, fail)
	}

	s, f := newTestS3(t, true, nil)
	f.intercept = always(status(http.StatusForbidden, "AccessDenied"))
	if _, _, err := s.Get(ctx, d); err == nil {
		t.Fatal("Get with 403 succeeded")
	}
	if n := f.countRequests("GET"); n != 1 {
		t.Errorf("403 sent %d times, want 1", n)
	}
	f.intercept = nil
	if _, _, err := s.Get(ctx, d); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing = %v", err)
	}
	if n := f.countRequests("GET"); n != 2 {
		t.Errorf("404 retried: %d GETs in all, want 2", n)
	}

	s, f = newTestS3(t, true, nil)
	var retries int
	s.SetRetryHook(func() { retries++ })
	f.intercept = always(status(http.StatusServiceUnavailable, "SlowDown"))
	_, _, err := s.Get(ctx, d)
	var se *S3Error
	if !errors.As(err, &se) || se.Code != "SlowDown" {
		t.Fatalf("persistent 503 = %v", err)
	}
	if n := f.countRequests("GET"); n != 1+DefaultS3MaxRetries {
		t.Errorf("persistent 503 sent %d times, want %d", n, 1+DefaultS3MaxRetries)
	}
	if retries != DefaultS3MaxRetries {
		t.Errorf("retry hook called %d times, want %d", retries, DefaultS3MaxRetries)
	}

	s, f = newTestS3(t, true, func(o *S3Options) { o.MaxRetries = -1 })
	f.intercept = always(status(http.StatusInternalServerError, "InternalError"))
	if _, err := s.Stat(ctx, d); err == nil {
		t.Fatal("Stat with 500 succeeded")
	}
	if n := f.countRequests("HEAD"); n != 1 {
		t.Errorf("MaxRetries -1: sent %d times, want 1", n)
	}

	s, f = newTestS3(t, true, func(o *S3Options) {
		o.sleep = func(context.Context, time.Duration) error { return context.Canceled }
	})
	f.intercept = always(status(http.StatusInternalServerError, "InternalError"))
	if err := s.Delete(ctx, d); !errors.As(err, &se) || se.StatusCode != http.StatusInternalServerError {
		t.Fatalf("canceled wait: %v, want the 500", err)
	}
	if n := f.countRequests("DELETE"); n != 1 {
		t.Errorf("canceled wait: sent %d times, want 1", n)
	}
}

// TestS3RetryAfter checks a throttling response's Retry-After sets the wait.
func TestS3RetryAfter(t *testing.T) {
	var w waits
	s, f := newTestS3(t, true, func(o *S3Options) { o.sleep = w.sleep })
	f.intercept = failFirst(1, method(http.MethodHead), status(http.StatusServiceUnavailable, "SlowDown", "Retry-After", "2"))
	if _, err := s.Put(context.Background(), strings.NewReader("throttled"), Digest{}); err != nil {
		t.Fatal(err)
	}
	if got := w.all(); len(got) != 1 || got[0] != 2*time.Second {
		t.Errorf("waits = %v, want [2s]", got)
	}
	f.intercept = failFirst(1, method(http.MethodGet), status(http.StatusTooManyRequests, "", "Retry-After", "3"))
	rc, _, err := s.Get(context.Background(), Sum([]byte("throttled")))
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()
	if got := w.all(); len(got) != 2 || got[1] != 3*time.Second {
		t.Errorf("waits = %v, want [2s 3s]", got)
	}
}

// TestS3ResponseHeaderTimeout checks a stalled endpoint fails the attempt
// after ResponseHeaderTimeout, and the retry succeeds.
func TestS3ResponseHeaderTimeout(t *testing.T) {
	s, f := newTestS3(t, true, func(o *S3Options) { o.ResponseHeaderTimeout = 250 * time.Millisecond })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.intercept = failFirst(1, method(http.MethodHead), func(http.ResponseWriter) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	})
	start := time.Now()
	if _, err := s.Put(context.Background(), strings.NewReader("stalled"), Digest{}); err != nil {
		t.Fatalf("Put through a stalled HEAD: %v", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("Put took %v; the stalled attempt was not cut off", d)
	}
	if n := f.countRequests("HEAD"); n != 2 {
		t.Errorf("HEAD sent %d times, want 2", n)
	}
}

// TestS3DefaultTimeouts checks NewS3's defaults for the new options.
func TestS3DefaultTimeouts(t *testing.T) {
	s, _ := newTestS3(t, true, nil)
	if s.maxRetries != DefaultS3MaxRetries {
		t.Errorf("maxRetries = %d", s.maxRetries)
	}
	if tr := s.client.Transport.(*http.Transport); tr.ResponseHeaderTimeout != DefaultS3ResponseHeaderTimeout {
		t.Errorf("ResponseHeaderTimeout = %v", tr.ResponseHeaderTimeout)
	}
	if tr := s.completeClient.Transport.(*http.Transport); tr.ResponseHeaderTimeout != 0 {
		t.Errorf("CompleteMultipartUpload header timeout = %v, want none", tr.ResponseHeaderTimeout)
	}
	if s.completeClient.CheckRedirect == nil {
		t.Error("CompleteMultipartUpload client follows redirects")
	}
	opts := newFakeS3(t).start(true)
	opts.sleep = nil
	s, err := NewS3(opts)
	if err != nil {
		t.Fatal(err)
	}
	if s.sleep == nil {
		t.Error("no default sleep")
	}
	s, _ = newTestS3(t, false, nil)
	if s.completeClient != s.client {
		t.Error("a caller-supplied client is not used for CompleteMultipartUpload")
	}
}

// TestS3CompleteSlowerThanHeaderTimeout checks a CompleteMultipartUpload
// that takes longer than ResponseHeaderTimeout to answer (a slow
// S3-compatible store assembling parts) is waited for, not retried.
func TestS3CompleteSlowerThanHeaderTimeout(t *testing.T) {
	s, f := newTestS3(t, true, func(o *S3Options) {
		o.MultipartThreshold, o.PartSize, o.ResponseHeaderTimeout = 1, 1, time.Second
	})
	f.intercept = func(_ http.ResponseWriter, r *http.Request, _ string) bool {
		if r.Method == http.MethodPost && r.URL.Query().Has("uploadId") {
			time.Sleep(1500 * time.Millisecond)
		}
		return false
	}
	content := bytes.Repeat([]byte{3}, 2*s3MinPartSize+1)
	if _, err := s.Put(context.Background(), bytes.NewReader(content), Digest{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if n := f.countRequests("POST"); n != 2 {
		t.Errorf("%d POSTs (create + complete), want 2: the slow completion was retried", n)
	}
}

// completeOnce returns an intercept for the first CompleteMultipartUpload
// only, which runs first(f, r) and then drops the connection without an
// answer; later requests reach the fake.
func completeOnce(f *fakeS3, first func(*fakeS3, *http.Request)) func(http.ResponseWriter, *http.Request, string) bool {
	var mu sync.Mutex
	done := false
	return func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.Method != http.MethodPost || !r.URL.Query().Has("uploadId") {
			return false
		}
		mu.Lock()
		if done {
			mu.Unlock()
			return false
		}
		done = true
		mu.Unlock()
		first(f, r)
		hangUp(w)
		return true
	}
}

// TestS3CompleteResponseLost checks a CompleteMultipartUpload whose
// response is lost after S3 completed the upload: the retry finds no
// upload (NoSuchUpload), and the Put succeeds because the object is there
// with the expected size. When the object is not there, or has another
// size, the Put fails and the upload is aborted.
func TestS3CompleteResponseLost(t *testing.T) {
	ctx := context.Background()
	content := bytes.Repeat([]byte{5}, 2*s3MinPartSize+1)
	key := func(s *S3) string { return s.key(Sum(content)) }
	opts := func(o *S3Options) { o.MultipartThreshold, o.PartSize = 1, 1 }

	t.Run("completed", func(t *testing.T) {
		s, f := newTestS3(t, true, opts)
		f.intercept = completeOnce(f, func(f *fakeS3, r *http.Request) {
			// S3 completes the upload; its answer never arrives.
			f.ServeHTTP(httptest.NewRecorder(), r)
		})
		info, err := s.Put(ctx, bytes.NewReader(content), Digest{})
		if err != nil {
			t.Fatalf("Put: %v; requests %q", err, f.log())
		}
		if got, ok := f.object(key(s)); !ok || !bytes.Equal(got, content) || info.Size != int64(len(content)) {
			t.Fatal("object missing or wrong")
		}
		if f.countRequests("HEAD "+key(s)) < 2 {
			t.Errorf("the object was not checked after NoSuchUpload; requests %q", f.log())
		}
		if f.countRequests("DELETE") != 0 {
			t.Errorf("a successful upload was aborted; requests %q", f.log())
		}
	})

	for _, c := range []struct {
		name   string
		object []byte // left under the key by the lost attempt; nil: none
		want   string
	}{
		{"upload gone, no object", nil, "NoSuchUpload"},
		{"upload gone, object of another size", []byte("short"), "holds 5 bytes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, f := newTestS3(t, true, opts)
			f.intercept = completeOnce(f, func(f *fakeS3, r *http.Request) {
				f.mu.Lock()
				delete(f.uploads, r.URL.Query().Get("uploadId"))
				f.mu.Unlock()
				if c.object != nil {
					f.setObject(key(s), c.object)
				}
			})
			_, err := s.Put(ctx, bytes.NewReader(content), Digest{})
			if err == nil || !isNoSuchUpload(err) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Put = %v, want NoSuchUpload mentioning %q", err, c.want)
			}
			if f.countRequests("DELETE "+key(s)+"?uploadId=") != 1 {
				t.Errorf("failed upload not aborted; requests %q", f.log())
			}
		})
	}

	t.Run("NoSuchUpload on the first attempt", func(t *testing.T) {
		s, f := newTestS3(t, true, opts)
		f.setObject(key(s)+"-unrelated", content)
		f.intercept = failFirst(1, func(r *http.Request) bool { return r.Method == http.MethodPost && r.URL.Query().Has("uploadId") },
			status(http.StatusNotFound, "NoSuchUpload"))
		if _, err := s.Put(ctx, bytes.NewReader(content), Digest{}); !isNoSuchUpload(err) {
			t.Fatalf("Put = %v, want NoSuchUpload", err)
		}
		if n := f.countRequests("HEAD " + key(s)); n != 1 {
			t.Errorf("object checked %d times after a first-attempt NoSuchUpload, want 1 (the pre-upload check)", n)
		}
	})

	t.Run("HEAD fails", func(t *testing.T) {
		s, f := newTestS3(t, true, func(o *S3Options) { opts(o); o.MaxRetries = 1 })
		lost := completeOnce(f, func(f *fakeS3, r *http.Request) {
			f.mu.Lock()
			delete(f.uploads, r.URL.Query().Get("uploadId"))
			f.mu.Unlock()
		})
		var heads atomic.Int32
		f.intercept = func(w http.ResponseWriter, r *http.Request, k string) bool {
			if r.Method == http.MethodHead {
				if heads.Add(1) > 1 {
					status(http.StatusForbidden, "")(w)
					return true
				}
			}
			return lost(w, r, k)
		}
		_, err := s.Put(ctx, bytes.NewReader(content), Digest{})
		if !isNoSuchUpload(err) || !strings.Contains(err.Error(), "HeadObject") || !strings.Contains(err.Error(), "403") {
			t.Fatalf("Put = %v, want NoSuchUpload joined with the 403", err)
		}
	})
}
