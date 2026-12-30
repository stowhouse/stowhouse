package load

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func contextCanceled(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx, cancel
}

// replica is a fake backend: /readyz answers ready, every other path
// answers its name, counting requests.
type replica struct {
	name  string
	srv   *httptest.Server
	ready atomic.Bool
	hits  atomic.Int64
	// handle, when set, answers non-readyz requests instead.
	handle func(w http.ResponseWriter, r *http.Request)
}

func newReplica(t *testing.T, name string) *replica {
	t.Helper()
	x := &replica{name: name}
	x.ready.Store(true)
	x.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			if !x.ready.Load() {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, "ok")
			return
		}
		x.hits.Add(1)
		if x.handle != nil {
			x.handle(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Host", r.Host)
		_, _ = io.WriteString(w, name+" "+r.Method+" "+r.URL.RequestURI()+" "+string(b)) //nolint:gosec // G705: a test backend echoing to the test.
	}))
	t.Cleanup(x.srv.Close)
	return x
}

func newTestBalancer(t *testing.T, rs ...*replica) (*Balancer, *httptest.Server) {
	t.Helper()
	b := NewBalancer(BalancerOptions{CheckInterval: 20 * time.Millisecond})
	for _, r := range rs {
		if err := b.Add(r.name, r.srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	b.Check(t.Context())
	front := httptest.NewServer(b)
	t.Cleanup(front.Close)
	return b, front
}

func send(t *testing.T, method, url, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: body: %v", method, url, err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func TestBalancerRoundRobin(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	lb, front := newTestBalancer(t, a, b)
	if got := lb.Ready(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("Ready = %v", got)
	}
	for range 4 {
		code, body, h := send(t, http.MethodPost, front.URL+"/p?q=1", "data")
		if code != http.StatusOK || !strings.HasSuffix(body, " POST /p?q=1 data") || h.Get("X-Host") != strings.TrimPrefix(front.URL, "http://") {
			t.Fatalf("POST = %d %q host %q", code, body, h.Get("X-Host"))
		}
	}
	if a.hits.Load() != 2 || b.hits.Load() != 2 {
		t.Errorf("hits a=%d b=%d, want 2 each", a.hits.Load(), b.hits.Load())
	}
}

func TestBalancerEjectsUnready(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	lb, front := newTestBalancer(t, a, b)
	b.ready.Store(false)
	lb.Check(t.Context())
	if got := lb.Ready(); !slices.Equal(got, []string{"a"}) || lb.Ejections() != 1 {
		t.Fatalf("Ready = %v, ejections %d", got, lb.Ejections())
	}
	for range 3 {
		send(t, http.MethodGet, front.URL+"/x", "")
	}
	if b.hits.Load() != 0 {
		t.Errorf("unready backend got %d requests", b.hits.Load())
	}
	// With nothing ready, every backend gets traffic.
	a.ready.Store(false)
	lb.Check(t.Context())
	if code, _, _ := send(t, http.MethodGet, front.URL+"/x", ""); code != http.StatusOK {
		t.Errorf("GET with no ready backend = %d", code)
	}
}

func TestBalancerNewBackendWaitsForReadiness(t *testing.T) {
	a := newReplica(t, "a")
	lb, front := newTestBalancer(t, a)
	c := newReplica(t, "c")
	if err := lb.Add("c", c.srv.URL); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		send(t, http.MethodGet, front.URL+"/x", "")
	}
	if c.hits.Load() != 0 {
		t.Fatalf("backend added but not checked got %d requests", c.hits.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { lb.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(lb.Ready(), "c") {
		if time.Now().After(deadline) {
			t.Fatal("new backend never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	for range 4 {
		send(t, http.MethodGet, front.URL+"/x", "")
	}
	if c.hits.Load() == 0 {
		t.Error("ready new backend got no requests")
	}
	lb.Remove("c")
	if got := lb.Ready(); !slices.Equal(got, []string{"a"}) {
		t.Errorf("after Remove, Ready = %v", got)
	}
}

// A check cut short by its context says nothing about the backend, which
// keeps its place in rotation.
func TestBalancerCancelledCheckKeepsReady(t *testing.T) {
	probing := make(chan struct{})
	var hang atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			close(probing)
			<-r.Context().Done()
		}
	}))
	t.Cleanup(srv.Close)
	lb := NewBalancer(BalancerOptions{})
	if err := lb.Add("a", srv.URL); err != nil {
		t.Fatal(err)
	}
	lb.Check(t.Context())
	hang.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-probing; cancel() }()
	lb.Check(ctx)
	if got := lb.Ready(); !slices.Equal(got, []string{"a"}) || lb.Ejections() != 0 {
		t.Errorf("after a cancelled check, Ready = %v, ejections %d", got, lb.Ejections())
	}
}

func TestBalancerAddRejectsBadURL(t *testing.T) {
	lb := NewBalancer(BalancerOptions{})
	for _, u := range []string{"", "no-scheme", "http://"} {
		if err := lb.Add("x", u); err == nil {
			t.Errorf("Add(%q) accepted", u)
		}
	}
	// Replacing keeps one entry.
	if err := lb.Add("x", "http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if err := lb.Add("x", "http://127.0.0.1:2"); err != nil {
		t.Fatal(err)
	}
	if len(lb.backends) != 1 || lb.backends[0].url.Host != "127.0.0.1:2" {
		t.Errorf("backends = %+v", lb.backends)
	}
}

func TestBalancerRetriesIdempotentOnConnectionFailure(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	lb, front := newTestBalancer(t, a, b)
	// a dies without the balancer noticing: still marked ready.
	a.srv.Close()
	for range 4 {
		code, body, _ := send(t, http.MethodGet, front.URL+"/x", "")
		if code != http.StatusOK || !strings.HasPrefix(body, "b ") {
			t.Fatalf("GET = %d %q", code, body)
		}
	}
	if lb.Retries() != 1 || !slices.Equal(lb.Ready(), []string{"b"}) {
		t.Errorf("retries %d, ready %v; want 1 retry and a ejected", lb.Retries(), lb.Ready())
	}
}

func TestBalancerNeverRetriesWrites(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	lb, front := newTestBalancer(t, a, b)
	a.srv.Close()
	code, body, h := send(t, http.MethodPut, front.URL+"/x", "v")
	if code != http.StatusBadGateway || h.Get(BalancerErrorHeader) == "" || !strings.Contains(body, "load balancer") {
		t.Fatalf("PUT to a dead backend = %d %q", code, body)
	}
	if lb.Retries() != 0 || b.hits.Load() != 0 {
		t.Errorf("write retried: retries %d, b hits %d", lb.Retries(), b.hits.Load())
	}
	// The client sees that as ambiguous.
	_, err := Target{URL: front.URL}.Fetch(t.Context(), http.DefaultClient, http.MethodPut, "/x", []byte("v"), nil)
	if err != nil && Classify(err) != Ambiguous {
		t.Errorf("Fetch through the balancer = %v", err)
	}
}

func TestBalancerRetriesBodyCutShort(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	a.handle = func(w http.ResponseWriter, _ *http.Request) {
		// Promise more than is sent, then drop the connection.
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	lb, front := newTestBalancer(t, a, b)
	for range 2 {
		code, body, _ := send(t, http.MethodGet, front.URL+"/x", "")
		if code != http.StatusOK || !strings.HasPrefix(body, "b ") {
			t.Fatalf("GET = %d %q", code, body)
		}
	}
	if lb.Retries() != 1 {
		t.Errorf("retries %d, want 1", lb.Retries())
	}
}

func TestBalancerGivesUpAfterOneRetry(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	lb, front := newTestBalancer(t, a, b)
	a.srv.Close()
	b.srv.Close()
	code, _, h := send(t, http.MethodGet, front.URL+"/x", "")
	if code != http.StatusBadGateway || h.Get(BalancerErrorHeader) == "" || lb.Retries() != 1 {
		t.Fatalf("GET with both dead = %d, retries %d", code, lb.Retries())
	}
	// No backend at all.
	lb.Remove("a")
	lb.Remove("b")
	if code, body, _ := send(t, http.MethodGet, front.URL+"/x", ""); code != http.StatusBadGateway || !strings.Contains(body, "no backend") {
		t.Errorf("GET with no backend = %d %q", code, body)
	}
}

func TestBalancerStreamsLargeBodies(t *testing.T) {
	big := strings.Repeat("z", 3000)
	a := newReplica(t, "a")
	a.handle = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, big) }
	lb := NewBalancer(BalancerOptions{MaxBuffer: 100})
	if err := lb.Add("a", a.srv.URL); err != nil {
		t.Fatal(err)
	}
	lb.Check(t.Context())
	front := httptest.NewServer(lb)
	defer front.Close()
	code, body, _ := send(t, http.MethodGet, front.URL+"/big", "")
	if code != http.StatusOK || body != big {
		t.Errorf("GET big = %d, %d bytes", code, len(body))
	}
	code, body, _ = send(t, http.MethodHead, front.URL+"/big", "")
	if code != http.StatusOK || body != "" {
		t.Errorf("HEAD big = %d %q", code, body)
	}
}

func TestBalancerProbeFailures(t *testing.T) {
	lb := NewBalancer(BalancerOptions{})
	if err := lb.Add("dead", "http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	lb.Check(t.Context())
	if len(lb.Ready()) != 0 {
		t.Errorf("unreachable backend is ready")
	}
	// A URL that cannot make a request.
	lb.backends[0].url.Host = "bad host"
	if lb.probe(t.Context(), lb.backends[0]) {
		t.Error("probe of a bad URL passed")
	}
}

func TestBalancerConcurrent(t *testing.T) {
	a, b := newReplica(t, "a"), newReplica(t, "b")
	lb, front := newTestBalancer(t, a, b)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go lb.Run(ctx)
	var wg sync.WaitGroup
	var bad atomic.Int64
	for range 8 {
		wg.Go(func() {
			for range 20 {
				r, err := (Target{URL: front.URL}).Fetch(ctx, http.DefaultClient, http.MethodGet, "/x", nil, nil)
				if err != nil || r.Code != http.StatusOK {
					bad.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d failed requests", bad.Load())
	}
}

func TestBalancerRefusesHugeRequestBody(t *testing.T) {
	a := newReplica(t, "a")
	lb, _ := newTestBalancer(t, a)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/x", io.LimitReader(zeros{}, MaxBody+2))
	lb.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || a.hits.Load() != 0 {
		t.Errorf("huge body = %d, hits %d", rec.Code, a.hits.Load())
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
