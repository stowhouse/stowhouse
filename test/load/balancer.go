package load

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// BalancerOptions configures a Balancer.
type BalancerOptions struct {
	// CheckInterval is how often every backend's /readyz is checked;
	// 250 ms when zero.
	CheckInterval time.Duration
	// MaxBuffer is the most of an idempotent response the Balancer reads
	// before it starts answering, so that a body cut short within it can
	// still be retried; 8 MiB when zero.
	MaxBuffer int64
	// Transport sends requests to backends; a fresh http.Transport when
	// nil.
	Transport http.RoundTripper
}

// Balancer is a round-robin reverse proxy over stowhouse replicas, the
// load balancer of the HA exit test. It behaves like a Kubernetes Service
// behind ingress-nginx with proxy_next_upstream "error":
//
//   - a backend whose /readyz does not answer 200 is ejected until it does
//     (a new backend starts ejected, so it gets traffic only once ready);
//     one whose connection fails is ejected at once, until its next check
//     passes;
//   - an idempotent request (GET, HEAD) whose connection fails, before or
//     during the response, is sent once more to another backend; the
//     response is buffered (up to MaxBuffer) so nothing reached the client
//     before the retry;
//   - any other request is sent once; if its connection fails the client
//     gets a 502 with BalancerErrorHeader set, since the outcome is
//     unknown;
//   - when no backend is ready, requests go to every backend.
type Balancer struct {
	opts    BalancerOptions
	retries atomic.Int64
	ejected atomic.Int64

	mu       sync.Mutex
	backends []*backend
	next     int
}

type backend struct {
	name  string
	url   *url.URL
	ready bool
}

// NewBalancer returns a Balancer with no backends.
func NewBalancer(o BalancerOptions) *Balancer {
	if o.CheckInterval <= 0 {
		o.CheckInterval = 250 * time.Millisecond
	}
	if o.MaxBuffer <= 0 {
		o.MaxBuffer = 8 << 20
	}
	if o.Transport == nil {
		o.Transport = &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     30 * time.Second,
		}
	}
	return &Balancer{opts: o}
}

// Add adds a backend at base URL rawURL, ejected until its first
// readiness check passes. A backend of the same name is replaced.
func (b *Balancer) Add(name, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("load: backend %s: bad URL %q", name, rawURL)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.backends = slices.DeleteFunc(b.backends, func(x *backend) bool { return x.name == name })
	b.backends = append(b.backends, &backend{name: name, url: u})
	return nil
}

// Remove removes the backend name, if present.
func (b *Balancer) Remove(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.backends = slices.DeleteFunc(b.backends, func(x *backend) bool { return x.name == name })
}

// Ready returns the names of the backends currently in rotation.
func (b *Balancer) Ready() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, x := range b.backends {
		if x.ready {
			out = append(out, x.name)
		}
	}
	return out
}

// Retries is the number of requests sent again after a connection failure.
func (b *Balancer) Retries() int64 { return b.retries.Load() }

// Ejections is the number of times a ready backend was taken out of
// rotation.
func (b *Balancer) Ejections() int64 { return b.ejected.Load() }

// Run checks every backend's readiness every CheckInterval until ctx
// ends. Check runs one round.
func (b *Balancer) Run(ctx context.Context) {
	t := time.NewTicker(b.opts.CheckInterval)
	defer t.Stop()
	for {
		b.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Check checks every backend's /readyz once, concurrently. A backend whose
// check fails because ctx ended stays as it was.
func (b *Balancer) Check(ctx context.Context) {
	b.mu.Lock()
	list := slices.Clone(b.backends)
	b.mu.Unlock()
	var wg sync.WaitGroup
	for _, x := range list {
		wg.Go(func() {
			ready := b.probe(ctx, x)
			if !ready && ctx.Err() != nil {
				return
			}
			b.setReady(x, ready)
		})
	}
	wg.Wait()
}

func (b *Balancer) probe(ctx context.Context, x *backend) bool {
	ctx, cancel := context.WithTimeout(ctx, max(b.opts.CheckInterval, time.Second))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, x.url.JoinPath("/readyz").String(), nil)
	if err != nil {
		return false
	}
	resp, err := b.opts.Transport.RoundTrip(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (b *Balancer) setReady(x *backend, ready bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if x.ready && !ready {
		b.ejected.Add(1)
	}
	x.ready = ready
}

// pick returns the next backend in rotation not in tried: a ready one,
// or any when none is ready; nil when there is none left to try.
func (b *Balancer) pick(tried []*backend) *backend {
	b.mu.Lock()
	defer b.mu.Unlock()
	anyReady := slices.ContainsFunc(b.backends, func(x *backend) bool { return x.ready })
	n := len(b.backends)
	for i := range n {
		x := b.backends[(b.next+i)%n]
		if slices.Contains(tried, x) || (anyReady && !x.ready) {
			continue
		}
		b.next = (b.next + i + 1) % n
		return x
	}
	return nil
}

// ServeHTTP implements http.Handler.
func (b *Balancer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(body) > MaxBody {
		http.Error(w, "load balancer: cannot read the request body", http.StatusBadRequest)
		return
	}
	idempotent := r.Method == http.MethodGet || r.Method == http.MethodHead
	attempts := 1
	if idempotent {
		attempts = 2
	}
	var tried []*backend
	var lastErr error
	for range attempts {
		x := b.pick(tried)
		if x == nil {
			break
		}
		if len(tried) > 0 {
			b.retries.Add(1)
		}
		tried = append(tried, x)
		done, err := b.forward(w, r, x, body, idempotent)
		if done {
			return
		}
		lastErr = err
		b.setReady(x, false)
		if r.Context().Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no backend")
	}
	w.Header().Set(BalancerErrorHeader, "1")
	http.Error(w, "load balancer: "+lastErr.Error(), http.StatusBadGateway)
}

// forward sends r to x. It reports done once it has started answering the
// client (whatever happens after); otherwise the connection failed, and
// nothing was written to w.
func (b *Balancer) forward(w http.ResponseWriter, r *http.Request, x *backend, body []byte, buffer bool) (done bool, err error) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	u := *x.url
	u.Path, u.RawPath, u.RawQuery = r.URL.Path, r.URL.RawPath, r.URL.RawQuery
	out.URL = &u
	out.Host = r.Host
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	if len(body) == 0 {
		out.Body = http.NoBody
	}
	resp, err := b.opts.Transport.RoundTrip(out)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var rest io.Reader = resp.Body
	var head []byte
	if buffer {
		head, err = io.ReadAll(io.LimitReader(resp.Body, b.opts.MaxBuffer))
		if err != nil {
			return false, fmt.Errorf("%s: response cut short: %w", x.name, err)
		}
	}
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if _, err := w.Write(head); err != nil {
		return true, err
	}
	// A failure from here on reaches the client as a body cut short.
	_, err = io.Copy(w, rest)
	return true, err
}
