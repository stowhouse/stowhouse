package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

const digestHeader = "Docker-Content-Digest"

// methods records the methods of the requests a fixture's upstream saw.
type methods struct {
	mu   sync.Mutex
	seen []string
}

func (m *methods) add(r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen = append(m.seen, r.Method)
}

// take returns the methods seen since the last call.
func (m *methods) take() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := strings.Join(m.seen, " ")
	m.seen = nil
	return s
}

// registry serves body as an OCI registry serves a manifest: with its
// digest in Docker-Content-Digest and as its ETag, to GET and HEAD. head,
// when not nil, answers a HEAD instead.
func registry(m *methods, body string, head http.HandlerFunc) http.HandlerFunc {
	d := blob.Sum([]byte(body)).String()
	return func(w http.ResponseWriter, r *http.Request) {
		m.add(r)
		if r.Method == http.MethodHead && head != nil {
			head(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == `"`+d+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set(digestHeader, d)
		w.Header().Set("ETag", `"`+d+`"`)
		_, _ = io.WriteString(w, body)
	}
}

func headReq() DocumentRequest {
	return DocumentRequest{
		Key: "manifests/app:1.0", URL: "/v2/app/manifests/1.0",
		Header:       http.Header{"Accept": {"application/vnd.oci.image.index.v1+json"}},
		DigestHeader: digestHeader,
	}
}

func TestDocumentHeadRevalidation(t *testing.T) {
	header := func(name, value string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.Header().Set(name, value) }
	}
	tests := []struct {
		name string
		// second is the upstream at the revalidation; the first fetch is
		// always of "one".
		second      func(*methods) http.HandlerFunc
		wantMethods string
		wantBody    string
		wantRes     CacheResult
		wantErr     error
	}{
		{
			name:        "same digest needs no GET",
			second:      func(m *methods) http.HandlerFunc { return registry(m, "one", nil) },
			wantMethods: "HEAD", wantBody: "one", wantRes: CacheRevalidated,
		},
		{
			name:        "moved tag is fetched",
			second:      func(m *methods) http.HandlerFunc { return registry(m, "two", nil) },
			wantMethods: "HEAD GET", wantBody: "two", wantRes: CacheRefreshed,
		},
		{
			name: "HEAD answering 304",
			second: func(m *methods) http.HandlerFunc {
				return registry(m, "one", failing(http.StatusNotModified))
			},
			wantMethods: "HEAD", wantBody: "one", wantRes: CacheRevalidated,
		},
		{
			name: "no digest header falls back to the conditional GET",
			second: func(m *methods) http.HandlerFunc {
				return registry(m, "one", failing(http.StatusOK))
			},
			wantMethods: "HEAD GET", wantBody: "one", wantRes: CacheRevalidated,
		},
		{
			name: "an unparsable digest is not a match",
			second: func(m *methods) http.HandlerFunc {
				return registry(m, "one", header(digestHeader, "sha512:"+strings.Repeat("0", 128)))
			},
			wantMethods: "HEAD GET", wantBody: "one", wantRes: CacheRevalidated,
		},
		{
			name: "a lying header cannot keep a moved tag",
			second: func(m *methods) http.HandlerFunc {
				// The HEAD names another digest than the bytes of the GET:
				// the bytes received decide.
				return registry(m, "two", header(digestHeader, blob.Sum([]byte("three")).String()))
			},
			wantMethods: "HEAD GET", wantBody: "two", wantRes: CacheRefreshed,
		},
		{
			name: "405 falls back to GET",
			second: func(m *methods) http.HandlerFunc {
				return registry(m, "one", failing(http.StatusMethodNotAllowed))
			},
			wantMethods: "HEAD GET", wantBody: "one", wantRes: CacheRevalidated,
		},
		{
			name: "501 falls back to GET",
			second: func(m *methods) http.HandlerFunc {
				return registry(m, "two", failing(http.StatusNotImplemented))
			},
			wantMethods: "HEAD GET", wantBody: "two", wantRes: CacheRefreshed,
		},
		{
			name: "404 to the HEAD lets the GET decide",
			second: func(m *methods) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					m.add(r)
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantMethods: "HEAD GET", wantErr: ErrNotFound,
		},
		{
			name: "rate-limited HEAD serves stale without a GET",
			second: func(m *methods) http.HandlerFunc {
				return registry(m, "two", failing(http.StatusTooManyRequests))
			},
			wantMethods: "HEAD", wantBody: "one", wantRes: CacheStale,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, nil)
			m := &methods{}
			f.handle(registry(m, "one", nil))
			d, err := f.client.Document(context.Background(), headReq())
			if err != nil {
				t.Fatal(err)
			}
			_ = d.Body.Close()
			if got := m.take(); got != "GET" {
				t.Fatalf("first fetch sent %q, want one GET", got)
			}

			f.clock.Advance(6 * time.Minute)
			f.handle(tt.second(m))
			d, err = f.client.Document(context.Background(), headReq())
			if got := m.take(); got != tt.wantMethods {
				t.Errorf("revalidation sent %q, want %q", got, tt.wantMethods)
			}
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := readAll(t, d.Body); got != tt.wantBody || d.Result != tt.wantRes {
				t.Errorf("body %q result %s, want %q %s", got, d.Result, tt.wantBody, tt.wantRes)
			}
			if d.Digest != blob.Sum([]byte(tt.wantBody)) {
				t.Errorf("digest %s is not the body's", d.Digest)
			}
			if tt.wantRes == CacheStale {
				return
			}
			// Whatever confirmed or replaced the copy, it is fresh again.
			f.clock.Advance(4 * time.Minute)
			d, err = f.client.Document(context.Background(), headReq())
			if err != nil {
				t.Fatal(err)
			}
			_ = d.Body.Close()
			if got := m.take(); got != "" || d.Result != CacheHit {
				t.Errorf("within ttl: sent %q, result %s", got, d.Result)
			}
		})
	}
}

// A HEAD carries the request's headers and the validators, and is not
// sent when there is nothing to revalidate or the request names no digest
// header.
func TestDocumentHeadRequest(t *testing.T) {
	f := newFixture(t, func(c *config.Upstream) { c.NegativeTTL = 0 })
	m := &methods{}
	var head http.Header
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		m.add(r)
		w.WriteHeader(http.StatusNotFound)
	})
	if _, err := f.client.Document(context.Background(), headReq()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err %v, want ErrNotFound", err)
	}
	if _, err := f.client.Document(context.Background(), headReq()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err %v, want ErrNotFound", err)
	}
	if got := m.take(); got != "GET GET" {
		t.Errorf("without a cached copy: %q, want GETs only", got)
	}

	inner := registry(m, "one", nil)
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			head = r.Header.Clone()
		}
		inner(w, r)
	})
	for range 2 {
		d, err := f.client.Document(context.Background(), headReq())
		if err != nil {
			t.Fatal(err)
		}
		_ = d.Body.Close()
		f.clock.Advance(6 * time.Minute)
	}
	if got := m.take(); got != "GET HEAD" {
		t.Fatalf("sent %q, want GET HEAD", got)
	}
	if head.Get("Accept") != "application/vnd.oci.image.index.v1+json" || head.Get("If-None-Match") == "" ||
		!strings.HasPrefix(head.Get("User-Agent"), "stowhouse/") {
		t.Errorf("HEAD headers %v", head)
	}

	// The same document without DigestHeader revalidates with a GET.
	req := headReq()
	req.DigestHeader = ""
	d, err := f.client.Document(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	if got := m.take(); got != "GET" || d.Result != CacheRevalidated {
		t.Errorf("without DigestHeader: sent %q, result %s", got, d.Result)
	}
}

// A HEAD the upstream does not implement is no breaker failure: an
// upstream without HEAD keeps being asked with GETs.
func TestDocumentHeadNotImplementedKeepsBreakerClosed(t *testing.T) {
	f := newFixture(t, func(c *config.Upstream) { c.MetadataTTL = 0 })
	m := &methods{}
	f.handle(registry(m, "one", failing(http.StatusNotImplemented)))
	for i := range 6 {
		d, err := f.client.Document(context.Background(), headReq())
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_ = d.Body.Close()
		if d.Stale {
			t.Fatalf("request %d served stale", i)
		}
	}
	if got := m.take(); got != "GET"+strings.Repeat(" HEAD GET", 5) {
		t.Errorf("sent %q", got)
	}
}

// A bearer challenge to the HEAD is answered like one to a GET.
func TestDocumentHeadBearer(t *testing.T) {
	f := newFixture(t, nil)
	m := &methods{}
	inner := registry(m, "one", nil)
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"token":"t0k","expires_in":1}`)
		case r.Header.Get("Authorization") != "Bearer t0k":
			m.add(r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.srv.URL+`/token",service="reg",scope="repository:app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			inner(w, r)
		}
	})
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	m.take()
	f.clock.Advance(6 * time.Minute) // past the ttl and the token's life
	d, err = f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	if got := m.take(); d.Result != CacheRevalidated || strings.Contains(got, "GET") {
		t.Errorf("sent %q, result %s; want HEADs only, revalidated", got, d.Result)
	}
}

// A HEAD that cannot confirm the copy and the GET that follows are one
// breaker operation, and the GET's outcome is the one counted: failing
// GETs behind an inconclusive HEAD open the breaker at the threshold, and
// a half-open probe is not closed by the HEAD alone.
func TestDocumentHeadAndGetCountOnceWithBreaker(t *testing.T) {
	for _, head := range []struct {
		name string
		h    http.HandlerFunc
	}{
		{"501", failing(http.StatusNotImplemented)},
		{"another digest", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(digestHeader, blob.Sum([]byte("two")).String())
		}},
	} {
		t.Run(head.name, func(t *testing.T) {
			f := newFixture(t, func(c *config.Upstream) { c.MetadataTTL = 0 })
			m := &methods{}
			f.handle(registry(m, "one", nil))
			d, err := f.client.Document(context.Background(), headReq())
			if err != nil {
				t.Fatal(err)
			}
			_ = d.Body.Close()
			m.take()

			f.handle(func(w http.ResponseWriter, r *http.Request) {
				m.add(r)
				if r.Method == http.MethodHead {
					head.h(w, r)
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			})
			stale := func(what string) {
				t.Helper()
				d, err := f.client.Document(context.Background(), headReq())
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				_ = d.Body.Close()
				if !d.Stale {
					t.Fatalf("%s: not served stale", what)
				}
			}
			for range 3 { // the failure threshold
				stale("failing GET")
			}
			if got := m.take(); got != "HEAD GET HEAD GET HEAD GET" {
				t.Fatalf("sent %q", got)
			}
			if s := f.client.breaker.State(); s != BreakerOpen {
				t.Fatalf("breaker %s after %d failed GETs, want open", s, 3)
			}
			stale("open breaker")
			if got := m.take(); got != "" {
				t.Errorf("an open breaker let %q through", got)
			}
			// The probe's HEAD is inconclusive and its GET fails: open again.
			f.clock.Advance(31 * time.Second)
			stale("failed probe")
			if got := m.take(); got != "HEAD GET" {
				t.Errorf("probe sent %q", got)
			}
			if s := f.client.breaker.State(); s != BreakerOpen {
				t.Errorf("breaker %s after a failed probe, want open", s)
			}
		})
	}
}

// A HEAD that fails for a reason other than an outage (a redirect the
// Client refuses to follow) does not abort the revalidation: the GET of
// the same URL decides.
func TestDocumentHeadRefusedRedirectFallsBackToGet(t *testing.T) {
	f := newFixture(t, nil)
	m := &methods{}
	inner := registry(m, "one", nil)
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			m.add(r)
			http.Redirect(w, r, "https://elsewhere.example/v2/app/manifests/1.0", http.StatusTemporaryRedirect)
			return
		}
		inner(w, r)
	})
	for _, want := range []struct {
		methods string
		res     CacheResult
	}{{"GET", CacheMiss}, {"HEAD GET", CacheRevalidated}} {
		d, err := f.client.Document(context.Background(), headReq())
		if err != nil {
			t.Fatalf("%s: %v", want.methods, err)
		}
		_ = d.Body.Close()
		if got := m.take(); got != want.methods || d.Result != want.res {
			t.Errorf("sent %q, result %s; want %q, %s", got, d.Result, want.methods, want.res)
		}
		f.clock.Advance(6 * time.Minute)
	}
}

// A HEAD the upstream challenges and whose token realm refuses to issue a
// token (403) is no outage either: the GET of the same URL decides, here
// served without a token, and the copy is not served stale.
func TestDocumentHeadTokenRealmForbiddenFallsBackToGet(t *testing.T) {
	f := newFixture(t, nil)
	m := &methods{}
	inner := registry(m, "one", nil)
	var tokens atomic.Int64
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			tokens.Add(1)
			w.WriteHeader(http.StatusForbidden)
		case r.Method == http.MethodHead:
			m.add(r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.srv.URL+`/token",service="reg",scope="repository:app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			inner(w, r)
		}
	})
	for _, want := range []struct {
		methods string
		res     CacheResult
		tokens  int64
	}{{"GET", CacheMiss, 0}, {"HEAD GET", CacheRevalidated, 1}, {"HEAD GET", CacheRevalidated, 2}} {
		d, err := f.client.Document(context.Background(), headReq())
		if err != nil {
			t.Fatalf("%s: %v", want.methods, err)
		}
		if got := readAll(t, d.Body); got != "one" || d.Stale {
			t.Errorf("body %q stale %v", got, d.Stale)
		}
		if got := m.take(); got != want.methods || d.Result != want.res || tokens.Load() != want.tokens {
			t.Errorf("sent %q, result %s, %d token requests; want %q, %s, %d",
				got, d.Result, tokens.Load(), want.methods, want.res, want.tokens)
		}
		f.clock.Advance(6 * time.Minute)
	}
	if st := f.client.BreakerState(); st != BreakerClosed {
		t.Errorf("breaker is %s after refused token requests, want closed", st)
	}
}

// The same realm when the GET is challenged too: the GET's refusal is the
// answer, an error naming the realm's 403. It is not an outage, so the
// cached copy is not served stale and the breaker stays closed.
func TestDocumentHeadTokenRealmForbiddenGetRefusedToo(t *testing.T) {
	f := newFixture(t, nil)
	m := &methods{}
	inner := registry(m, "one", nil)
	var challenge atomic.Bool
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.WriteHeader(http.StatusForbidden)
		case challenge.Load():
			m.add(r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.srv.URL+`/token",service="reg",scope="repository:app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			inner(w, r)
		}
	})
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	m.take()
	f.clock.Advance(6 * time.Minute)
	challenge.Store(true)
	for i := range 4 { // more than the breaker's threshold
		_, err := f.client.Document(context.Background(), headReq())
		var se *StatusError
		if !errors.As(err, &se) || se.Code != http.StatusForbidden || errors.Is(err, ErrUnavailable) {
			t.Fatalf("request %d: err = %v, want the realm's 403 and no outage", i, err)
		}
		if got := m.take(); got != "HEAD GET" {
			t.Errorf("request %d: sent %q, want HEAD GET", i, got)
		}
	}
	if st := f.client.BreakerState(); st != BreakerClosed {
		t.Errorf("breaker is %s after refused token requests, want closed", st)
	}
}

// An upstream that answers every HEAD with 401, token or not, but serves
// an authenticated GET: the token the HEAD was refused with is not held
// against the realm, so the GET that follows authenticates.
func TestDocumentHeadRefusedTokenLeavesGetAuthenticated(t *testing.T) {
	f := newFixture(t, nil)
	m := &methods{}
	inner := registry(m, "one", nil)
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"token":"t0k","expires_in":1}`)
		case r.Method == http.MethodHead || r.Header.Get("Authorization") != "Bearer t0k":
			m.add(r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.srv.URL+`/token",service="reg",scope="repository:app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			inner(w, r)
		}
	})
	for i := range 2 {
		d, err := f.client.Document(context.Background(), headReq())
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if got := readAll(t, d.Body); got != "one" || d.Stale {
			t.Errorf("request %d: body %q stale %v", i, got, d.Stale)
		}
		f.clock.Advance(6 * time.Minute) // past the ttl and the token's life
	}
}

// bearerRegistry challenges every request for a bearer token and counts
// the token requests. accept decides, per request carrying the current
// token, whether it is served; slow makes token requests after the first
// hang until the request is given up.
type bearerRegistry struct {
	f      *fixture
	m      *methods
	life   int
	accept func(*http.Request) bool
	slow   bool
	tokens atomic.Int64
}

func (b *bearerRegistry) handler(body string) http.HandlerFunc {
	inner := registry(b.m, body, nil)
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			if n := b.tokens.Add(1); n > 1 && b.slow {
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
				return
			}
			_, _ = fmt.Fprintf(w, `{"token":"tok%d","expires_in":%d}`, b.tokens.Load(), b.life)
		case !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok") || !b.accept(r):
			b.m.add(r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+b.f.srv.URL+`/token",service="reg",scope="repository:app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			inner(w, r)
		}
	}
}

// The fetch's own deadline passing while the HEAD waits for a token is an
// outage like a timed-out request: the cached copy is served stale.
func TestDocumentHeadDeadlineInTokenLookupServesStale(t *testing.T) {
	f := newFixture(t, func(c *config.Upstream) { c.Timeout = config.Duration(300 * time.Millisecond) })
	b := &bearerRegistry{f: f, m: &methods{}, life: 1, slow: true, accept: func(*http.Request) bool { return true }}
	f.handle(b.handler("one"))
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	f.clock.Advance(6 * time.Minute) // past the ttl and the token's life
	d, err = f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatalf("revalidation with a hanging token realm: %v", err)
	}
	if got := readAll(t, d.Body); got != "one" || !d.Stale {
		t.Errorf("body %q stale %v, want the stale copy", got, d.Stale)
	}
}

// An upstream that refuses every HEAD but serves a GET with the token the
// Client holds: the HEAD's 401 does not send the Client to the realm for
// another token.
func TestDocumentHeadRefusalKeepsSentToken(t *testing.T) {
	f := newFixture(t, nil)
	b := &bearerRegistry{f: f, m: &methods{}, life: 36000, accept: func(r *http.Request) bool { return r.Method != http.MethodHead }}
	f.handle(b.handler("one"))
	for i := range 3 {
		d, err := f.client.Document(context.Background(), headReq())
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_ = d.Body.Close()
		f.clock.Advance(6 * time.Minute)
	}
	if n := b.tokens.Load(); n != 1 {
		t.Errorf("%d token requests, want 1: a refused HEAD asked the realm again", n)
	}
}

// A token fetched for a HEAD and refused by the HEAD and by the GET after
// it is a fresh token refused: the realm's refusal window starts, so the
// next request does not ask the realm again.
func TestDocumentHeadFreshTokenRefusedByGetStartsRefusalWindow(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(registry(&methods{}, "one", nil))
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()

	b := &bearerRegistry{f: f, m: &methods{}, life: 36000, accept: func(*http.Request) bool { return false }}
	f.handle(b.handler("one"))
	f.clock.Advance(6 * time.Minute)
	for i := range 2 {
		var se *StatusError
		if _, err := f.client.Document(context.Background(), headReq()); !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: err %v, want a 401 StatusError", i, err)
		}
	}
	if n := b.tokens.Load(); n != 1 {
		t.Errorf("%d token requests, want 1: the refusal window did not start", n)
	}
}

// cacheThenChallenge caches headReq's document from an upstream that asks
// for nothing, then puts b in its place and moves past the ttl.
func cacheThenChallenge(t *testing.T, f *fixture, b *bearerRegistry) {
	t.Helper()
	f.handle(registry(&methods{}, "one", nil))
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	f.handle(b.handler("one"))
	f.clock.Advance(6 * time.Minute)
}

// wantRefused asks for headReq's document twice and wants a 401 each
// time: the second request shows what the first one left behind, usually
// the realm's refusal window.
func wantRefused(t *testing.T, f *fixture) {
	t.Helper()
	for i := range 2 {
		var se *StatusError
		if _, err := f.client.Document(context.Background(), headReq()); !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: err %v, want a 401 StatusError", i, err)
		}
	}
}

// A token fetched for a HEAD that then ends without saying anything about
// the token (a redirect the Client refuses, an upstream without HEAD, a
// status a middleware ahead of the authenticator produced) is still fresh
// to the GET that follows: its refusal there starts the refusal window,
// without another token being fetched first.
func TestDocumentHeadInconclusiveKeepsTokenFresh(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	for name, head := range map[string]http.HandlerFunc{
		"refused redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/v2/app/manifests/1.0", http.StatusTemporaryRedirect)
		},
		"403": status(http.StatusForbidden),
		"404": status(http.StatusNotFound),
		"405": status(http.StatusMethodNotAllowed),
		"501": status(http.StatusNotImplemented),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, nil)
			b := &bearerRegistry{f: f, m: &methods{}, life: 36000, accept: func(*http.Request) bool { return false }}
			challenge := b.handler("one")
			cacheThenChallenge(t, f, b)
			f.handle(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok") {
					head(w, r)
					return
				}
				challenge(w, r)
			})
			wantRefused(t, f)
			if n := b.tokens.Load(); n != 1 {
				t.Errorf("%d token requests, want 1: the token was not fresh to the GET", n)
			}
		})
	}
}

// learnThenExpire has the Client learn the directory's scope with a token
// that then expires, so the next HEAD fetches a token and the GET after it
// sends that token unasked.
func learnThenExpire(t *testing.T, f *fixture, b *bearerRegistry) {
	t.Helper()
	b.life, b.accept = 1, func(*http.Request) bool { return true }
	f.handle(b.handler("two"))
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	b.life = 36000
	f.clock.Advance(6 * time.Minute) // past the ttl and the token's life
}

// A GET that sends unasked the token a HEAD fetched and was refused with,
// and is refused too, is a fresh token refused: the refusal window starts
// before the realm is asked for a replacement.
func TestDocumentUnprovenTokenSentUnaskedStartsRefusalWindow(t *testing.T) {
	f := newFixture(t, nil)
	b := &bearerRegistry{f: f, m: &methods{}}
	learnThenExpire(t, f, b)
	b.accept = func(*http.Request) bool { return false }
	wantRefused(t, f)
	if n := b.tokens.Load(); n != 2 {
		t.Errorf("%d token requests, want 2: one to learn the scope, one for the HEAD", n)
	}
}

// A GET that sends unasked the token a HEAD was refused with, and
// succeeds, proves the token. When the upstream refuses it later, it is a
// held token refused: it is renewed once, not answered with a refusal
// window as a fresh one would be.
func TestDocumentUnprovenTokenProvedByUnaskedGet(t *testing.T) {
	f := newFixture(t, nil)
	b := &bearerRegistry{f: f, m: &methods{}}
	learnThenExpire(t, f, b)
	b.accept = func(r *http.Request) bool { return r.Method != http.MethodHead }
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	if b.m.take() == "" || b.tokens.Load() != 2 {
		t.Fatalf("%d token requests, want 2", b.tokens.Load())
	}
	bc := bearerChallenge{realm: f.srv.URL + "/token", service: "reg", scopes: []string{"repository:app:pull"}}
	if f.client.auth.unproven(bc, "tok2") {
		t.Error("the token is still unproven after a GET succeeded with it")
	}

	b.accept = func(*http.Request) bool { return false }
	f.clock.Advance(6 * time.Minute)
	wantRefused(t, f)
	if n := b.tokens.Load(); n != 3 {
		t.Errorf("%d token requests, want 3: a proven token that is refused is renewed once", n)
	}
}

// A request that succeeded with an older token does not prove the token
// cached since.
func TestBearerWorkedProvesOnlyItsToken(t *testing.T) {
	f := newFixture(t, nil)
	a := f.client.auth
	bc := bearerChallenge{realm: f.srv.URL + "/token", service: "reg", scopes: []string{"repository:app:pull"}}
	u, err := url.Parse(f.srv.URL + "/v2/app/manifests/1.0")
	if err != nil {
		t.Fatal(err)
	}
	a.tokens.put(bc.key(), cachedToken{value: "new", expires: f.clock.Now().Add(time.Hour)}, nil)
	a.headInconclusive(bc, "new")

	a.bearerWorked(u, bc, "old")
	a.proved(bc.key(), "old")
	if !a.unproven(bc, "new") {
		t.Fatal("a success with an older token proved the newer one")
	}
	a.bearerWorked(u, bc, "new")
	if a.unproven(bc, "new") {
		t.Error("a success with the token did not prove it")
	}
}

// Acceptance is permanent for a token's issuance: a HEAD that was still in
// flight when a request succeeded with the token, and then settles
// nothing, does not mark it unproven again.
func TestProvedTokenStaysProven(t *testing.T) {
	f := newFixture(t, nil)
	a := f.client.auth
	bc := bearerChallenge{realm: f.srv.URL + "/token", service: "reg", scopes: []string{"repository:app:pull"}}
	a.tokens.put(bc.key(), cachedToken{value: "tok", expires: f.clock.Now().Add(time.Hour)}, nil)
	a.proved(bc.key(), "tok")
	a.headInconclusive(bc, "tok")
	if a.unproven(bc, "tok") {
		t.Error("an inconclusive HEAD unproved a token the upstream had accepted")
	}
}

// Only the upstream's own answer to a request proves what it carried: a
// HEAD proves nothing unless the upstream answered the HEAD itself.
func TestProves(t *testing.T) {
	for _, tc := range []struct {
		status    int
		get, head bool
	}{
		{http.StatusOK, true, true},
		{http.StatusNotModified, true, true},
		{http.StatusUnauthorized, false, false},
		{http.StatusForbidden, true, false},
		{http.StatusNotFound, true, false},
		{http.StatusMethodNotAllowed, true, false},
		{http.StatusNotImplemented, true, false},
		{http.StatusServiceUnavailable, true, false},
	} {
		if got := proves(http.MethodGet, tc.status); got != tc.get {
			t.Errorf("proves(GET, %d) = %v, want %v", tc.status, got, tc.get)
		}
		if got := proves(http.MethodHead, tc.status); got != tc.head {
			t.Errorf("proves(HEAD, %d) = %v, want %v", tc.status, got, tc.head)
		}
	}
}

// A request that succeeds with the token a HEAD fetched, while that HEAD
// is still in flight, accepts the token for good: the HEAD timing out
// afterwards does not make it unproven again, so when the upstream later
// stops taking the token the GET renews it instead of opening the refusal
// window with a token the upstream had accepted.
func TestDocumentProvedTokenSurvivesLateHeadTimeout(t *testing.T) {
	f := newFixture(t, func(c *config.Upstream) { c.Timeout = config.Duration(500 * time.Millisecond) })
	b := &bearerRegistry{f: f, m: &methods{}}
	learnThenExpire(t, f, b)

	// The revalidation's HEAD hangs with the token it has just fetched,
	// until the fetch's own deadline gives up on it. A request for another
	// document in the same directory succeeds with that token meanwhile.
	headSent := make(chan struct{})
	var once sync.Once
	b.accept = func(*http.Request) bool { return true }
	challenge := b.handler("two")
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok") {
			once.Do(func() { close(headSent) })
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		challenge(w, r)
	})
	stale := make(chan error, 1)
	go func() {
		d, err := f.client.Document(context.Background(), headReq())
		if err == nil {
			_ = d.Body.Close()
		}
		stale <- err
	}()
	<-headSent
	sib := DocumentRequest{Key: "manifests/app:2.0", URL: "/v2/app/manifests/2.0", Header: headReq().Header}
	d, err := f.client.Document(context.Background(), sib)
	if err != nil {
		t.Fatalf("the sibling document, which the HEAD's token should serve: %v", err)
	}
	_ = d.Body.Close()
	if err := <-stale; err != nil {
		t.Fatalf("revalidation with a hanging HEAD: %v", err)
	}
	if n := b.tokens.Load(); n != 2 {
		t.Fatalf("%d token requests, want 2: one to learn the scope, one for the HEAD", n)
	}

	// The upstream stops taking the token. It was accepted, so it is
	// renewed once; only the refusal of the new one opens the window.
	b.accept = func(*http.Request) bool { return false }
	f.handle(b.handler("two"))
	f.clock.Advance(6 * time.Minute)
	wantRefused(t, f)
	if n := b.tokens.Load(); n != 3 {
		t.Errorf("%d token requests, want 3: an accepted token that is refused is renewed once", n)
	}
}

// The Basic retry may be a HEAD, and a 405 to it says nothing about the
// credentials: Basic must not be recorded as working, or the GET that
// follows sends it unasked to a path that answers only a bearer challenge.
func TestHeadBasicRetryInconclusiveKeepsBearerPath(t *testing.T) {
	t.Setenv("REG_USER", "alice")
	t.Setenv("REG_PASS", "s3cret-pass")
	f := newFixture(t, func(c *config.Upstream) { c.Credentials = basicCreds })

	// A bearer token works for /v2 once, so Basic stops going there
	// unasked; then the token expires and the copy goes stale.
	b := &bearerRegistry{f: f, m: &methods{}, life: 1, accept: func(*http.Request) bool { return true }}
	f.handle(b.handler("one"))
	d, err := f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Body.Close()
	f.clock.Advance(6 * time.Minute)

	// The revalidation's HEAD is challenged for Basic alone, by something
	// that then answers the Basic retry with a 405. The GET after it needs
	// a bearer token, and answers Basic unasked with a 403.
	var basicGet atomic.Bool
	m := &methods{}
	inner := registry(m, "one", nil)
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"token":"tok-2","expires_in":36000}`)
		case r.Method == http.MethodHead && strings.HasPrefix(auth, "Basic "):
			w.WriteHeader(http.StatusMethodNotAllowed)
		case r.Method == http.MethodHead:
			w.Header().Set("WWW-Authenticate", `Basic realm="reg"`)
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(auth, "Basic "):
			basicGet.Store(true)
			w.WriteHeader(http.StatusForbidden)
		case auth == "Bearer tok-2":
			inner(w, r)
		default:
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.srv.URL+`/token",service="reg",scope="repository:app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	d, err = f.client.Document(context.Background(), headReq())
	if err != nil {
		t.Fatalf("revalidation after a 405 to the Basic HEAD: %v", err)
	}
	if got := readAll(t, d.Body); got != "one" {
		t.Errorf("body %q, want %q", got, "one")
	}
	if basicGet.Load() {
		t.Error("the GET sent Basic unasked: a 405 to a HEAD passed for Basic having worked")
	}
}
