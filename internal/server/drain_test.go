package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// gatedBlobs holds back reads of one blob until released, so a test can
// keep a download in flight for as long as it needs.
type gatedBlobs struct {
	blob.Store
	mu      sync.Mutex
	digest  blob.Digest
	started chan struct{}
	release chan struct{}
}

// SetPinner passes the server's pinner to the wrapped store.
func (g *gatedBlobs) SetPinner(p blob.Pinner) { g.Store.(blob.PinnerSetter).SetPinner(p) }

func (g *gatedBlobs) gate(d blob.Digest) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.digest, g.started, g.release = d, make(chan struct{}), make(chan struct{})
}

func (g *gatedBlobs) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	rc, info, err := g.Store.Get(ctx, d)
	g.mu.Lock()
	gated := err == nil && d == g.digest
	started, release := g.started, g.release
	g.mu.Unlock()
	if !gated {
		return rc, info, err
	}
	close(started)
	return &gatedReader{ReadCloser: rc, release: release}, info, nil
}

type gatedReader struct {
	io.ReadCloser
	release <-chan struct{}
}

func (r *gatedReader) Read(p []byte) (int, error) {
	<-r.release
	return r.ReadCloser.Read(p)
}

// getURL sends a GET from a goroutine of t, which must not call t.Fatal.
func getURL(t *testing.T, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

// TestShutdownDrainUnderLoad checks a shutdown loses no request: while
// clients keep sending requests through the drain delay, every one is
// answered, and a download in flight when shutdown began completes in
// full after the drain, within the shutdown grace.
func TestShutdownDrainUnderLoad(t *testing.T) {
	const drain = time.Second
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.config(t, "public")
	cfg.Server.ShutdownDrainDelay = config.Duration(drain)
	gated := &gatedBlobs{}
	o := fakeOptions(cfg, store)
	o.OpenBlobs = func(ctx context.Context, c config.Blob) (blob.Store, error) {
		bs, err := blob.New(ctx, c)
		gated.Store = bs
		return gated, err
	}
	r := start(t, o)
	r.waitReady(t)

	const tarball = "/repository/npm/is-number/-/is-number-7.0.0.tgz"
	code, want := r.get(t, tarball)
	if code != http.StatusOK {
		t.Fatalf("warm-up GET %s = %d", tarball, code)
	}
	gated.gate(blob.Sum([]byte(want)))

	type result struct {
		code int
		body string
		err  error
	}
	slow := make(chan result, 1)
	go func() {
		resp, err := getURL(t, r.url+tarball)
		if err != nil {
			slow <- result{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		slow <- result{code: resp.StatusCode, body: string(b), err: err}
	}()
	select {
	case <-gated.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow download never reached the blob store")
	}

	r.cancel()
	shutdownAt := time.Now()
	var sent, failed atomic.Int64
	var sawDraining atomic.Bool
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for time.Since(shutdownAt) < drain*7/10 {
				for _, path := range []string{"/repository/npm/app-lib", "/healthz", "/readyz"} {
					resp, err := getURL(t, r.url+path)
					sent.Add(1)
					if err != nil {
						failed.Add(1)
						t.Errorf("GET %s during the drain: %v", path, err)
						continue
					}
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					switch {
					case path == "/readyz" && resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(body), "shutting down"):
						sawDraining.Store(true)
					case resp.StatusCode != http.StatusOK:
						failed.Add(1)
						t.Errorf("GET %s during the drain = %d", path, resp.StatusCode)
					}
				}
			}
		})
	}
	wg.Wait()
	if !sawDraining.Load() {
		t.Error("/readyz never answered 503 shutting down during the drain")
	}
	if sent.Load() == 0 || failed.Load() != 0 {
		t.Errorf("%d of %d requests during the drain failed", failed.Load(), sent.Load())
	}

	// Let the drain end, so the listener is closed and the server waits
	// for the download, then let the download finish.
	time.Sleep(time.Until(shutdownAt.Add(drain + 300*time.Millisecond)))
	close(gated.release)
	select {
	case res := <-slow:
		if res.err != nil || res.code != http.StatusOK || res.body != want {
			t.Errorf("in-flight download = %d, %d bytes, %v; want 200 with the %d-byte tarball", res.code, len(res.body), res.err, len(want))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the in-flight download did not finish")
	}
	if err := r.stop(t); err != nil {
		t.Fatalf("Serve returned %v", err)
	}
}
