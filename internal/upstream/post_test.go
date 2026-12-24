package upstream

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestPost(t *testing.T) {
	t.Setenv("STOWHOUSE_POST_TEST_TOKEN", "sekret")
	f := newFixture(t, func(c *config.Upstream) {
		c.Credentials = &config.UpstreamCredentials{TokenEnv: "STOWHOUSE_POST_TEST_TOKEN"} //nolint:gosec // G101: a variable name.
	})
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/ask" || r.Header.Get("Authorization") != "Bearer sekret" ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s %s %v", r.Method, r.URL, r.Header)
		}
		_, _ = w.Write(append([]byte("got "), b...))
	})
	if b, err := f.client.Post(t.Context(), "/ask", []byte("{}"), 100); err != nil || string(b) != "got {}" {
		t.Fatalf("Post = %q, %v", b, err)
	}
	if _, err := f.client.Post(t.Context(), "/ask", []byte(strings.Repeat("x", 100)), 100); !errors.Is(err, ErrTooLarge) {
		t.Errorf("long answer: %v, want ErrTooLarge", err)
	}
	for _, code := range []int{404, 405, 410, 501} {
		f.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		if _, err := f.client.Post(t.Context(), "/ask", nil, 100); !errors.Is(err, ErrNotFound) {
			t.Errorf("%d: %v, want ErrNotFound", code, err)
		}
	}
}

// TestPostBreaker: failing questions do not open the breaker, and an open
// one refuses them.
func TestPostBreaker(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	for range 10 {
		var se *StatusError
		if _, err := f.client.Post(t.Context(), "/ask", nil, 100); !errors.As(err, &se) || se.Code != http.StatusBadGateway {
			t.Fatalf("Post = %v, want a 502", err)
		}
	}
	if s := f.client.breaker.State(); s != BreakerClosed {
		t.Fatalf("breaker %v after failed posts", s)
	}
	for range 3 {
		done, err := f.client.breaker.acquire()
		if err != nil {
			t.Fatal(err)
		}
		done(true)
	}
	n := f.hits.Load()
	if _, err := f.client.Post(t.Context(), "/ask", nil, 100); !errors.Is(err, ErrBreakerOpen) || f.hits.Load() != n {
		t.Errorf("Post with an open breaker = %v, %d requests", err, f.hits.Load()-n)
	}
	// Once its time is up a question goes out, but is not the probe.
	f.clock.Advance(testConfig().Breaker.OpenFor.Std())
	f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") })
	if _, err := f.client.Post(t.Context(), "/ask", nil, 100); err != nil || f.client.breaker.State() != BreakerOpen {
		t.Errorf("Post after open_for = %v, breaker %v", err, f.client.breaker.State())
	}
}

// postTransport is an http.RoundTripper of a function.
type postTransport func(*http.Request) (*http.Response, error)

func (f postTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestPostForm: a form goes to the upstream's own origin with its
// credentials, to a host of artifact_hosts without, and nowhere else.
func TestPostForm(t *testing.T) {
	t.Setenv("STOWHOUSE_POST_TEST_TOKEN", "sekret")
	f := newFixture(t, func(c *config.Upstream) {
		c.Credentials = &config.UpstreamCredentials{TokenEnv: "STOWHOUSE_POST_TEST_TOKEN"} //nolint:gosec // G101: a variable name.
		c.ArtifactHosts = []string{"advisories.example"}
	})
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer sekret" {
			t.Errorf("%s %s %v: %v", r.Method, r.URL, r.Header, err)
		}
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, strings.Join(r.PostForm["packages[]"], ",")) //nolint:gosec // The client is this test.
	})
	form := url.Values{"packages[]": {"a/b", "c/d"}}
	base := f.client.base
	if b, err := f.client.PostForm(t.Context(), base+"/ask", form, 100); err != nil || string(b) != "a/b,c/d" {
		t.Fatalf("PostForm = %q, %v", b, err)
	}
	for _, u := range []string{base + "/away", "https://elsewhere.example/", "http://advisories.example/"} {
		if _, err := f.client.PostForm(t.Context(), u, form, 100); !errors.Is(err, ErrURLRefused) {
			t.Errorf("PostForm(%s) = %v, want ErrURLRefused", u, err)
		}
	}
	var seen *http.Request
	f.client.http = &http.Client{Transport: postTransport(func(r *http.Request) (*http.Response, error) {
		seen = r
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	if _, err := f.client.PostForm(t.Context(), "https://advisories.example/x", form, 100); err != nil {
		t.Fatal(err)
	}
	if seen.URL.Host != "advisories.example" || seen.Header.Get("Authorization") != "" {
		t.Errorf("%s with Authorization %q", seen.URL, seen.Header.Get("Authorization"))
	}
}
