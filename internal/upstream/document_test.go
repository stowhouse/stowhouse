package upstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

const etag = `"v1"`

// errStatus in a test table means "want a *StatusError".
var errStatus = errors.New("want *StatusError")

// versioned serves body with ETag etag, answering a matching If-None-Match
// with 304.
func versioned(body, tag string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

func failing(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func docReq() DocumentRequest {
	return DocumentRequest{Key: "/express", URL: "/express"}
}

func TestDocumentLifecycle(t *testing.T) {
	type step struct {
		name      string
		advance   time.Duration
		handler   http.HandlerFunc
		wantBody  string
		wantErr   error
		wantRes   CacheResult
		wantStale bool
		wantHits  int64 // cumulative upstream requests
	}
	tests := []struct {
		name   string
		mutate func(*config.Upstream)
		steps  []step
	}{
		{
			name: "fresh, revalidated, refreshed",
			steps: []step{
				{name: "miss", handler: versioned("one", etag), wantBody: "one", wantRes: CacheMiss, wantHits: 1},
				{name: "hit within ttl", advance: 4 * time.Minute, wantBody: "one", wantRes: CacheHit, wantHits: 1},
				{name: "304 after ttl", advance: 2 * time.Minute, wantBody: "one", wantRes: CacheRevalidated, wantHits: 2},
				{name: "fresh again after 304", advance: 4 * time.Minute, wantBody: "one", wantRes: CacheHit, wantHits: 2},
				{name: "new body", advance: 2 * time.Minute, handler: versioned("two", `"v2"`), wantBody: "two", wantRes: CacheRefreshed, wantHits: 3},
			},
		},
		{
			name: "stale within max_stale, error beyond",
			steps: []step{
				{name: "miss", handler: versioned("one", etag), wantBody: "one", wantRes: CacheMiss, wantHits: 1},
				{name: "500 serves stale", advance: 30 * time.Minute, handler: failing(http.StatusInternalServerError), wantBody: "one", wantRes: CacheStale, wantStale: true, wantHits: 2},
				{name: "429 serves stale", handler: failing(http.StatusTooManyRequests), wantBody: "one", wantRes: CacheStale, wantStale: true, wantHits: 3},
				{name: "beyond max_stale", advance: time.Hour, handler: failing(http.StatusBadGateway), wantErr: ErrUnavailable, wantHits: 4},
			},
		},
		{
			name:   "max_stale zero never serves stale",
			mutate: func(c *config.Upstream) { c.MaxStale = 0 },
			steps: []step{
				{name: "miss", handler: versioned("one", etag), wantBody: "one", wantRes: CacheMiss, wantHits: 1},
				{name: "500", advance: 6 * time.Minute, handler: failing(http.StatusInternalServerError), wantErr: ErrUnavailable, wantHits: 2},
			},
		},
		{
			name:   "metadata_ttl zero revalidates every time",
			mutate: func(c *config.Upstream) { c.MetadataTTL = 0 },
			steps: []step{
				{name: "miss", handler: versioned("one", etag), wantBody: "one", wantRes: CacheMiss, wantHits: 1},
				{name: "304", wantBody: "one", wantRes: CacheRevalidated, wantHits: 2},
			},
		},
		{
			name: "negative cache",
			steps: []step{
				{name: "404", handler: failing(http.StatusNotFound), wantErr: ErrNotFound, wantRes: CacheMiss, wantHits: 1},
				{name: "cached 404", advance: 59 * time.Second, wantErr: ErrNotFound, wantRes: CacheNegativeHit, wantHits: 1},
				{name: "expired 404 refetched", advance: 2 * time.Second, handler: versioned("one", etag), wantBody: "one", wantRes: CacheMiss, wantHits: 2},
				// A 404/410 while the positive copy is within max_stale keeps
				// that copy as the stale fallback instead of a negative entry.
				{name: "410 keeps the copy", advance: 6 * time.Minute, handler: failing(http.StatusGone), wantErr: ErrNotFound, wantRes: CacheRefreshed, wantHits: 3},
				{name: "410 again asks upstream", wantErr: ErrNotFound, wantRes: CacheRefreshed, wantHits: 4},
				{name: "outage serves the kept copy", handler: failing(http.StatusServiceUnavailable), wantBody: "one", wantRes: CacheStale, wantStale: true, wantHits: 5},
				{name: "410 past max_stale is cached", advance: time.Hour, handler: failing(http.StatusGone), wantErr: ErrNotFound, wantRes: CacheRefreshed, wantHits: 6},
				{name: "cached 410", wantErr: ErrNotFound, wantRes: CacheNegativeHit, wantHits: 6},
			},
		},
		{
			name:   "negative_ttl zero",
			mutate: func(c *config.Upstream) { c.NegativeTTL = 0 },
			steps: []step{
				{name: "404", handler: failing(http.StatusNotFound), wantErr: ErrNotFound, wantRes: CacheMiss, wantHits: 1},
				{name: "404 again", wantErr: ErrNotFound, wantRes: CacheMiss, wantHits: 2},
			},
		},
		{
			name: "other status is an error without stale",
			steps: []step{
				{name: "miss", handler: versioned("one", etag), wantBody: "one", wantRes: CacheMiss, wantHits: 1},
				{name: "403", advance: 6 * time.Minute, handler: failing(http.StatusForbidden), wantErr: errStatus, wantHits: 2},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, tt.mutate)
			for _, s := range tt.steps {
				f.clock.Advance(s.advance)
				if s.handler != nil {
					f.handle(s.handler)
				}
				d, err := f.client.Document(context.Background(), docReq())
				switch {
				case s.wantErr == nil:
					if err != nil {
						t.Fatalf("%s: %v", s.name, err)
					}
					if got := readAll(t, d.Body); got != s.wantBody {
						t.Errorf("%s: body %q, want %q", s.name, got, s.wantBody)
					}
					if d.Result != s.wantRes || d.Stale != s.wantStale {
						t.Errorf("%s: result %s stale %v, want %s %v", s.name, d.Result, d.Stale, s.wantRes, s.wantStale)
					}
					if d.Stale && d.UpstreamErr == nil {
						t.Errorf("%s: stale document without UpstreamErr", s.name)
					}
				case errors.Is(s.wantErr, errStatus):
					if _, ok := errors.AsType[*StatusError](err); !ok {
						t.Fatalf("%s: err %v, want *StatusError", s.name, err)
					}
				default:
					if !errors.Is(err, s.wantErr) {
						t.Fatalf("%s: err %v, want %v", s.name, err, s.wantErr)
					}
					if s.wantRes != "" && f.obs.lastCache() != s.wantRes {
						t.Errorf("%s: observed %s, want %s", s.name, f.obs.lastCache(), s.wantRes)
					}
				}
				if got := f.hits.Load(); got != s.wantHits {
					t.Errorf("%s: %d upstream requests, want %d", s.name, got, s.wantHits)
				}
			}
		})
	}
}

func TestDocumentRequestHeaders(t *testing.T) {
	f := newFixture(t, nil)
	var mu sync.Mutex
	var got []http.Header
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		mu.Unlock()
		if r.URL.EscapedPath() != "/@types%2fnode" {
			t.Errorf("path %q", r.URL.EscapedPath())
		}
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Last-Modified", "Sat, 21 Nov 2026 10:00:00 GMT")
		w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
		_, _ = io.WriteString(w, "{}")
	})
	req := DocumentRequest{
		Key:    "/@types%2fnode#abbreviated",
		URL:    "@types%2fnode",
		Header: http.Header{"Accept": {"application/vnd.npm.install-v1+json"}},
	}
	d, err := f.client.Document(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, d.Body)
	if d.ContentType != "application/vnd.npm.install-v1+json" || d.ETag != etag || d.LastModified == "" {
		t.Errorf("document headers %q %q %q", d.ContentType, d.ETag, d.LastModified)
	}
	if !d.FetchedAt.Equal(t0) || d.Size != 2 || d.Digest.IsZero() {
		t.Errorf("FetchedAt %v size %d digest %v", d.FetchedAt, d.Size, d.Digest)
	}
	f.clock.Advance(10 * time.Minute)
	d, err = f.client.Document(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, d.Body)
	if !d.FetchedAt.Equal(t0.Add(10 * time.Minute)) {
		t.Errorf("FetchedAt after 304 = %v", d.FetchedAt)
	}

	if len(got) != 2 {
		t.Fatalf("%d requests, want 2", len(got))
	}
	for i, h := range got {
		if h.Get("User-Agent") != "stowhouse/1.2.3" {
			t.Errorf("request %d User-Agent %q", i, h.Get("User-Agent"))
		}
		if h.Get("Accept") != "application/vnd.npm.install-v1+json" {
			t.Errorf("request %d Accept %q", i, h.Get("Accept"))
		}
	}
	if got[0].Get("If-None-Match") != "" || got[0].Get("If-Modified-Since") != "" {
		t.Errorf("first request was conditional: %v", got[0])
	}
	if got[1].Get("If-None-Match") != etag || got[1].Get("If-Modified-Since") != "Sat, 21 Nov 2026 10:00:00 GMT" {
		t.Errorf("revalidation headers: %v", got[1])
	}
	if req.Header.Get("If-None-Match") != "" {
		t.Error("caller's header was modified")
	}
}

func TestDocumentSizeLimit(t *testing.T) {
	tests := []struct {
		name    string
		limit   int64
		body    string
		chunked bool
		wantErr error
	}{
		{"unlimited", 0, strings.Repeat("x", 1000), false, nil},
		{"at limit", 10, "0123456789", false, nil},
		{"declared over limit", 10, "0123456789A", false, ErrTooLarge},
		{"streamed over limit", 10, "0123456789A", true, ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, func(c *config.Upstream) { c.MaxMetadataBytes = tt.limit })
			f.handle(func(w http.ResponseWriter, _ *http.Request) {
				if tt.chunked {
					_, _ = io.WriteString(w, tt.body[:5])
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, tt.body[5:])
					return
				}
				w.Header().Set("Content-Length", "11")
				if len(tt.body) != 11 {
					w.Header().Del("Content-Length")
				}
				_, _ = io.WriteString(w, tt.body)
			})
			d, err := f.client.Document(context.Background(), docReq())
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				if f.meta.hasDoc("npm", "/express") {
					t.Error("oversized document was cached")
				}
				if f.client.BreakerState() != BreakerClosed || len(f.obs.breaker) != 0 {
					t.Error("size limit counted against the breaker")
				}
				return
			}
			if got := readAll(t, d.Body); got != tt.body {
				t.Errorf("body %q", got)
			}
		})
	}
}

func TestDocumentTimeoutServesStale(t *testing.T) {
	f := newFixture(t, func(c *config.Upstream) { c.Timeout = config.Duration(100 * time.Millisecond) })
	f.handle(versioned("one", etag))
	d, err := f.client.Document(context.Background(), docReq())
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, d.Body)

	release := make(chan struct{})
	defer close(release)
	f.handle(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	f.clock.Advance(10 * time.Minute)
	d, err = f.client.Document(context.Background(), docReq())
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, d.Body); got != "one" || !d.Stale || !errors.Is(d.UpstreamErr, context.DeadlineExceeded) {
		t.Errorf("body %q stale %v cause %v", got, d.Stale, d.UpstreamErr)
	}
}

func TestDocumentBreaker(t *testing.T) {
	f := newFixture(t, nil) // threshold 3, open for 30s
	f.handle(versioned("one", etag))
	d, err := f.client.Document(context.Background(), docReq())
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, d.Body)
	f.clock.Advance(10 * time.Minute)
	f.handle(failing(http.StatusServiceUnavailable))

	for i := range 3 {
		d, err := f.client.Document(context.Background(), docReq())
		if err != nil || !d.Stale {
			t.Fatalf("failure %d: err %v", i, err)
		}
		readAll(t, d.Body)
	}
	if f.client.BreakerState() != BreakerOpen {
		t.Fatalf("breaker %s after 3 failures", f.client.BreakerState())
	}
	// Open: stale is served without asking upstream; uncached documents fail fast.
	d, err = f.client.Document(context.Background(), docReq())
	if err != nil || !d.Stale || !errors.Is(d.UpstreamErr, ErrBreakerOpen) {
		t.Fatalf("open breaker: err %v doc %+v", err, d)
	}
	readAll(t, d.Body)
	if _, err := f.client.Document(context.Background(), DocumentRequest{Key: "/other", URL: "/other"}); !errors.Is(err, ErrBreakerOpen) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("uncached with open breaker: %v", err)
	}
	if got := f.hits.Load(); got != 4 {
		t.Fatalf("%d upstream requests, want 4", got)
	}

	// Half-open probe fails: open again.
	f.clock.Advance(31 * time.Second)
	d, err = f.client.Document(context.Background(), docReq())
	if err != nil || !d.Stale {
		t.Fatalf("failed probe: %v", err)
	}
	readAll(t, d.Body)
	if f.client.BreakerState() != BreakerOpen || f.hits.Load() != 5 {
		t.Fatalf("after failed probe: %s, %d requests", f.client.BreakerState(), f.hits.Load())
	}

	// Half-open probe succeeds: closed.
	f.clock.Advance(31 * time.Second)
	f.handle(versioned("one", etag))
	d, err = f.client.Document(context.Background(), docReq())
	if err != nil || d.Result != CacheRevalidated {
		t.Fatalf("successful probe: err %v", err)
	}
	readAll(t, d.Body)
	if f.client.BreakerState() != BreakerClosed {
		t.Fatalf("after successful probe: %s", f.client.BreakerState())
	}
	want := []transition{
		{BreakerClosed, BreakerOpen},
		{BreakerOpen, BreakerHalfOpen}, {BreakerHalfOpen, BreakerOpen},
		{BreakerOpen, BreakerHalfOpen}, {BreakerHalfOpen, BreakerClosed},
	}
	if len(f.obs.breaker) != len(want) {
		t.Fatalf("transitions %v, want %v", f.obs.breaker, want)
	}
	for i := range want {
		if f.obs.breaker[i] != want[i] {
			t.Errorf("transition %d = %v, want %v", i, f.obs.breaker[i], want[i])
		}
	}
}

func TestDocumentCoalescing(t *testing.T) {
	f := newFixture(t, nil)
	release := make(chan struct{})
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = io.WriteString(w, "shared")
	})
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			d, err := f.client.Document(context.Background(), docReq())
			if err != nil {
				errs <- err
				return
			}
			defer d.Body.Close()
			b, err := io.ReadAll(d.Body)
			if err == nil && string(b) != "shared" {
				err = errors.New("wrong body " + string(b))
			}
			if err != nil {
				errs <- err
			}
		})
	}
	// Give the goroutines time to join the flight before upstream answers.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := f.hits.Load(); got != 1 {
		t.Errorf("%d upstream requests, want 1", got)
	}
}

func TestDocumentCallerCancelKeepsFetch(t *testing.T) {
	f := newFixture(t, nil)
	release := make(chan struct{})
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = io.WriteString(w, "kept")
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.client.Document(ctx, docReq())
		done <- err
	}()
	for f.hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(release)
	// The detached fetch completes and fills the cache.
	deadline := time.Now().Add(5 * time.Second)
	for !f.meta.hasDoc("npm", "/express") {
		if time.Now().After(deadline) {
			t.Fatal("cache was not filled after the caller cancelled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	d, err := f.client.Document(context.Background(), docReq())
	if err != nil || d.Result != CacheHit {
		t.Fatalf("after cancel: err %v", err)
	}
	if got := readAll(t, d.Body); got != "kept" {
		t.Errorf("body %q", got)
	}
}

// TestDocumentNoStore: a NoStore request's 200 is returned from memory
// and leaves no document row, whether the caller waits for it or goes
// away while the detached fetch runs; a 404 is remembered as usual, and a
// found copy cached under the key before is dropped.
func TestDocumentNoStore(t *testing.T) {
	f := newFixture(t, nil)
	req := docReq()
	req.NoStore = true
	cached := func() bool {
		_, err := f.meta.GetDocument(context.Background(), f.client.Repo(), req.Key)
		return err == nil
	}
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "answer")
	})
	for i := range 2 {
		d, err := f.client.Document(context.Background(), req)
		if err != nil || d.Result != CacheMiss || d.ContentType != "text/plain" || d.Size != 6 || d.Digest != blob.Sum([]byte("answer")) {
			t.Fatalf("call %d: %+v, %v", i, d, err)
		}
		if got := readAll(t, d.Body); got != "answer" {
			t.Errorf("call %d: body %q", i, got)
		}
	}
	if cached() || f.hits.Load() != 2 {
		t.Fatalf("cached: %v, %d upstream requests, want none and 2", cached(), f.hits.Load())
	}

	// The caller goes away mid-fetch: the fetch completes detached, and
	// still writes nothing.
	release := make(chan struct{})
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = io.WriteString(w, "late")
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.client.Document(ctx, req)
		done <- err
	}()
	for f.hits.Load() < 3 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(release)
	// Wait for the detached fetch itself, not for another Document call:
	// a second NoStore call would drop a row the fetch wrongly left, and
	// hide it.
	deadline := time.Now().Add(5 * time.Second)
	for flying := true; flying; {
		if time.Now().After(deadline) {
			t.Fatal("the detached fetch did not finish")
		}
		time.Sleep(time.Millisecond)
		f.client.docs.mu.Lock()
		_, flying = f.client.docs.calls[req.Key]
		f.client.docs.mu.Unlock()
	}
	if f.hits.Load() != 3 {
		t.Fatalf("%d upstream requests, want 3", f.hits.Load())
	}
	if cached() {
		t.Fatal("a fetch whose caller went away cached a NoStore document")
	}

	// A found copy cached before the key was NoStore is not used, and the
	// fetch drops it.
	if _, err := f.client.Document(context.Background(), docReq()); err != nil || !cached() {
		t.Fatalf("plain request: cached %v, %v", cached(), err)
	}
	n := f.hits.Load()
	if _, err := f.client.Document(context.Background(), req); err != nil || f.hits.Load() != n+1 || cached() {
		t.Fatalf("over a cached copy: cached %v, %d upstream requests, %v", cached(), f.hits.Load()-n, err)
	}

	// A 404 is remembered for negative_ttl, as for any document.
	f.handle(func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	n = f.hits.Load()
	for range 2 {
		if _, err := f.client.Document(context.Background(), req); !errors.Is(err, ErrNotFound) {
			t.Fatalf("404: %v", err)
		}
	}
	if f.hits.Load() != n+1 || !cached() {
		t.Errorf("404: %d upstream requests, remembered %v", f.hits.Load()-n, cached())
	}

	// Over the size limit is refused, not truncated.
	req.MaxBytes = 3
	f.clock.Advance(48 * time.Hour)
	f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "too long") })
	if _, err := f.client.Document(context.Background(), req); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
}

// TestDocumentNoStoreDropsLegacyRow: a found copy cached under a NoStore
// key before is dropped by the next fetch whatever state it is in and
// whatever upstream answers: also when its blob has gone, and when
// upstream answers 404 with no negative cache to overwrite it.
func TestDocumentNoStoreDropsLegacyRow(t *testing.T) {
	ctx := context.Background()
	noStore := docReq()
	noStore.NoStore = true
	seed := func(t *testing.T, mutate func(*config.Upstream)) (*fixture, func() bool) {
		t.Helper()
		f := newFixture(t, mutate)
		f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "legacy") })
		d, err := f.client.Document(ctx, docReq())
		if err != nil {
			t.Fatal(err)
		}
		_ = d.Body.Close()
		cached := func() bool {
			_, err := f.meta.GetDocument(ctx, f.client.Repo(), noStore.Key)
			return err == nil
		}
		if !cached() {
			t.Fatal("no legacy row")
		}
		return f, cached
	}
	t.Run("blob gone", func(t *testing.T) {
		f, cached := seed(t, nil)
		if err := f.blobs.Delete(ctx, blob.Sum([]byte("legacy"))); err != nil {
			t.Fatal(err)
		}
		if _, err := f.client.Document(ctx, noStore); err != nil {
			t.Fatal(err)
		}
		if cached() {
			t.Error("the legacy row whose blob has gone was left")
		}
	})
	for _, status := range []int{http.StatusNotFound, http.StatusGone} {
		t.Run(http.StatusText(status)+" without a negative cache", func(t *testing.T) {
			f, cached := seed(t, func(c *config.Upstream) { c.NegativeTTL = 0 })
			f.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
			if _, err := f.client.Document(ctx, noStore); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err %v, want ErrNotFound", err)
			}
			if cached() {
				t.Error("the legacy row was left after upstream answered not found")
			}
		})
	}
	t.Run("404 with a negative cache", func(t *testing.T) {
		f, _ := seed(t, nil)
		f.handle(func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
		if _, err := f.client.Document(ctx, noStore); !errors.Is(err, ErrNotFound) {
			t.Fatalf("err %v, want ErrNotFound", err)
		}
		if d, err := f.meta.GetDocument(ctx, f.client.Repo(), noStore.Key); err != nil || !d.NotFound {
			t.Errorf("row after a 404 = %+v, %v; want the remembered 404", d, err)
		}
	})
}

func TestDocumentMissingBlobRefetches(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(versioned("one", etag))
	d, err := f.client.Document(context.Background(), docReq())
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, d.Body)
	if err := f.blobs.Delete(context.Background(), d.Digest); err != nil {
		t.Fatal(err)
	}
	d, err = f.client.Document(context.Background(), docReq())
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, d.Body); got != "one" || d.Result != CacheMiss {
		t.Errorf("body %q result %s", got, d.Result)
	}
	if f.hits.Load() != 2 {
		t.Errorf("%d upstream requests, want 2 (unconditional refetch)", f.hits.Load())
	}
}

func TestDocumentMetaReadError(t *testing.T) {
	f := newFixture(t, nil)
	boom := errors.New("db down")
	f.meta.readErr = boom
	if _, err := f.client.Document(context.Background(), docReq()); !errors.Is(err, boom) {
		t.Fatalf("err %v, want %v", err, boom)
	}
	if _, err := f.client.Document(context.Background(), DocumentRequest{URL: "/x"}); err == nil {
		t.Fatal("empty key accepted")
	}
}

// TestDocumentFreshness checks the per-request freshness overrides: an
// immutable document is never revalidated, a TTL replaces metadata_ttl,
// and MaxBytes bounds the size below the operator limit.
func TestDocumentFreshness(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(versioned(`{"v":1}`, `"1"`))
	get := func(req DocumentRequest) {
		t.Helper()
		d, err := f.client.Document(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readAll(t, d.Body)
	}

	immutable := DocumentRequest{Key: "immutable", URL: "/immutable", Immutable: true}
	get(immutable)
	f.clock.Advance(1000 * time.Hour)
	get(immutable)
	if n := f.hits.Load(); n != 1 {
		t.Errorf("immutable document: %d upstream requests, want 1", n)
	}

	short := DocumentRequest{Key: "short", URL: "/short", TTL: time.Minute}
	get(short)
	f.clock.Advance(30 * time.Second)
	get(short)
	if n := f.hits.Load(); n != 2 {
		t.Errorf("within TTL: %d upstream requests, want 2", n)
	}
	f.clock.Advance(time.Minute)
	get(short)
	if n := f.hits.Load(); n != 3 {
		t.Errorf("past TTL (under metadata_ttl): %d upstream requests, want 3", n)
	}

	_, err := f.client.Document(context.Background(), DocumentRequest{Key: "small", URL: "/small", MaxBytes: 3})
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("MaxBytes: err %v, want ErrTooLarge", err)
	}
}

func TestForget(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "body") })
	req := docReq()
	req.Immutable = true
	fetch := func() {
		t.Helper()
		d, err := f.client.Document(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		_ = d.Body.Close()
	}
	fetch()
	fetch()
	if got := f.hits.Load(); got != 1 {
		t.Fatalf("%d upstream requests before Forget, want 1", got)
	}
	if err := f.client.Forget(context.Background(), req.Key); err != nil {
		t.Fatal(err)
	}
	fetch()
	if got := f.hits.Load(); got != 2 {
		t.Errorf("%d upstream requests after Forget, want 2", got)
	}
	if err := f.client.Forget(context.Background(), "/missing"); err != nil {
		t.Errorf("Forget of an uncached document: %v", err)
	}
}

// TestReplaceDocument checks that a body fetched with NoStore under a key of
// its own takes the place of a cached copy, validators included.
func TestReplaceDocument(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(versioned("one", etag))
	req := docReq()
	req.Immutable = true
	d, err := f.client.Document(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, d.Body)

	f.handle(versioned("two!", `"v2"`))
	d, err = f.client.Document(t.Context(), DocumentRequest{Key: "other", URL: req.URL, NoStore: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.client.ReplaceDocument(t.Context(), req.Key, d, []byte(readAll(t, d.Body))); err != nil {
		t.Fatal(err)
	}
	d, err = f.client.Document(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if body := readAll(t, d.Body); body != "two!" || d.ETag != `"v2"` || d.Result != CacheHit {
		t.Errorf("after the replacement: %q, ETag %s, %v", body, d.ETag, d.Result)
	}
}
