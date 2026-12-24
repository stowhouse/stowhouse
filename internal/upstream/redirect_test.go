package upstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// routes is an http.RoundTripper answering from a table keyed by absolute
// URL: a value starting with "->" is a 302 to the rest, anything else a 200
// with that body. It records every URL requested.
type routes struct {
	mu   sync.Mutex
	m    map[string]string
	seen []string
}

func (r *routes) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.seen = append(r.seen, req.URL.String())
	v, ok := r.m[req.URL.String()]
	r.mu.Unlock()
	resp := &http.Response{Request: req, Header: http.Header{}, StatusCode: http.StatusNotFound, Body: http.NoBody}
	switch {
	case !ok:
	case strings.HasPrefix(v, "->"):
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", v[2:])
	default:
		resp.StatusCode = http.StatusOK
		resp.Body = io.NopCloser(strings.NewReader(v))
		resp.ContentLength = int64(len(v))
	}
	return resp, nil
}

func (r *routes) requested(u string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.seen {
		if s == u {
			return true
		}
	}
	return false
}

// routesBase is the upstream URL of every routes-backed Client.
const routesBase = "http://registry.example"

func newRoutesClient(t *testing.T, rt *routes, hc *http.Client) *Client {
	t.Helper()
	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })
	cfg := testConfig()
	cfg.URL = routesBase
	cfg.ArtifactHosts = []string{"files.example"}
	if hc == nil {
		hc = &http.Client{}
	}
	hc.Transport = rt
	c, err := New(Options{Repo: "npm", Config: cfg, Blobs: blobs, Meta: newFakeMeta(), HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRedirects checks that upstream never follows a redirect blindly:
// documents stay on the upstream origin, artifacts on the artifact
// allowlist, no hop downgrades https to http, and at most MaxRedirects hops
// are followed, also for a caller-supplied http.Client.
func TestRedirects(t *testing.T) {
	const base = routesBase
	loop := func(n int) map[string]string {
		m := map[string]string{}
		for i := range n {
			m[base+"/hop"+strconv.Itoa(i)] = "->" + base + "/hop" + strconv.Itoa(i+1)
		}
		m[base+"/hop"+strconv.Itoa(n)] = "end"
		return m
	}
	tests := []struct {
		name     string
		kind     Kind
		m        map[string]string
		start    string
		wantErr  bool
		notAsked string // a URL that must never be requested
	}{
		{name: "document same origin", kind: KindMetadata, start: "/a",
			m: map[string]string{base + "/a": "->/b", base + "/b": "doc"}},
		{name: "document cross origin", kind: KindMetadata, start: "/a", wantErr: true,
			m:        map[string]string{base + "/a": "->http://169.254.169.254/latest", "http://169.254.169.254/latest": "secret"},
			notAsked: "http://169.254.169.254/latest"},
		{name: "document to artifact host", kind: KindMetadata, start: "/a", wantErr: true,
			m:        map[string]string{base + "/a": "->https://files.example/x", "https://files.example/x": "doc"},
			notAsked: "https://files.example/x"},
		{name: "artifact to artifact host", kind: KindArtifact, start: "/a.tgz",
			m: map[string]string{base + "/a.tgz": "->https://files.example/a.tgz", "https://files.example/a.tgz": tarball}},
		{name: "artifact to other host", kind: KindArtifact, start: "/a.tgz", wantErr: true,
			m:        map[string]string{base + "/a.tgz": "->https://evil.example/a.tgz", "https://evil.example/a.tgz": tarball},
			notAsked: "https://evil.example/a.tgz"},
		{name: "artifact to artifact host on other port", kind: KindArtifact, start: "/a.tgz", wantErr: true,
			m:        map[string]string{base + "/a.tgz": "->https://files.example:8443/a.tgz", "https://files.example:8443/a.tgz": tarball},
			notAsked: "https://files.example:8443/a.tgz"},
		{name: "artifact https to http downgrade", kind: KindArtifact, start: "/a.tgz", wantErr: true,
			m: map[string]string{
				base + "/a.tgz":               "->https://files.example/a.tgz",
				"https://files.example/a.tgz": "->" + base + "/b.tgz",
				base + "/b.tgz":               tarball,
			},
			notAsked: base + "/b.tgz"},
		{name: "five hops", kind: KindMetadata, start: "/hop0", m: loop(5)},
		{name: "six hops", kind: KindMetadata, start: "/hop0", m: loop(6), wantErr: true, notAsked: base + "/hop6"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := &routes{m: tc.m}
			c := newRoutesClient(t, rt, nil)
			var err error
			if tc.kind == KindArtifact {
				req := artReq(t)
				req.URL = tc.start
				var a *Artifact
				if a, err = c.Artifact(t.Context(), req); err == nil {
					_ = a.Body.Close()
				}
			} else {
				var d *Document
				if d, err = c.Document(t.Context(), DocumentRequest{Key: "k", URL: tc.start}); err == nil {
					_ = d.Body.Close()
				}
			}
			if tc.wantErr {
				if !errors.Is(err, ErrURLRefused) {
					t.Fatalf("err = %v, want ErrURLRefused", err)
				}
				if errors.Is(err, ErrUnavailable) {
					t.Errorf("refused redirect counted as unavailable: %v", err)
				}
			} else if err != nil {
				t.Fatalf("err = %v", err)
			}
			if tc.notAsked != "" && rt.requested(tc.notAsked) {
				t.Errorf("requested %s", tc.notAsked)
			}
		})
	}
}

// TestRedirectsInjectedClient checks the redirect rule holds for a caller's
// http.Client and that the caller's own CheckRedirect still runs after it.
func TestRedirectsInjectedClient(t *testing.T) {
	const base = routesBase
	rt := &routes{m: map[string]string{base + "/a": "->http://evil.example/x", "http://evil.example/x": "x"}}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	c := newRoutesClient(t, rt, hc)
	if _, err := c.Document(t.Context(), DocumentRequest{Key: "k", URL: "/a"}); !errors.Is(err, ErrURLRefused) {
		t.Fatalf("permissive caller CheckRedirect: err = %v, want ErrURLRefused", err)
	}
	if hc.CheckRedirect == nil {
		t.Error("New modified the caller's http.Client")
	}

	errMine := errors.New("caller refused")
	rt2 := &routes{m: map[string]string{base + "/a": "->/b", base + "/b": "doc"}}
	c2 := newRoutesClient(t, rt2, &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return errMine }})
	if _, err := c2.Document(t.Context(), DocumentRequest{Key: "k", URL: "/a"}); !errors.Is(err, errMine) {
		t.Fatalf("caller CheckRedirect not consulted: %v", err)
	}
}

// TestArtifactURLRefused checks Artifact refuses a first URL off the
// allowlist without requesting it.
func TestArtifactURLRefused(t *testing.T) {
	rt := &routes{m: map[string]string{"http://10.0.0.1/a.tgz": tarball}}
	c := newRoutesClient(t, rt, nil)
	req := artReq(t)
	req.URL = "http://10.0.0.1/a.tgz"
	if _, err := c.Artifact(t.Context(), req); !errors.Is(err, ErrURLRefused) {
		t.Fatalf("err = %v, want ErrURLRefused", err)
	}
	if rt.requested("http://10.0.0.1/a.tgz") {
		t.Error("requested a refused URL")
	}
}

// TestRedirectErrorsWithoutQuery: the query of a URL an upstream redirects
// to may be a signature, so no error has it.
func TestRedirectErrorsWithoutQuery(t *testing.T) {
	for name, to := range map[string]string{
		"refused": "https://evil.example/a.tgz?sig=SECRETSIG",
		"failed":  "https://files.example/a.tgz?sig=SECRETSIG",
	} {
		rt := &routes{m: map[string]string{routesBase + "/a.tgz": "->" + to}}
		c := newRoutesClient(t, rt, nil)
		c.http.Transport = unreachable{rt: rt, host: "files.example"}
		req := artReq(t)
		req.URL = "/a.tgz"
		_, err := c.Artifact(t.Context(), req)
		if err == nil || strings.Contains(err.Error(), "SECRETSIG") || !strings.Contains(err.Error(), ".example/a.tgz") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// unreachable refuses the connections to host.
type unreachable struct {
	rt   http.RoundTripper
	host string
}

func (f unreachable) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == f.host {
		return nil, errors.New("connection refused")
	}
	return f.rt.RoundTrip(r)
}

// TestArtifactUnread: an artifact the caller will not read is stored and
// checked to be there, and not opened.
func TestArtifactUnread(t *testing.T) {
	rt := &routes{m: map[string]string{routesBase + "/a.tgz": tarball}}
	c := newRoutesClient(t, rt, nil)
	req := artReq(t)
	req.URL = "/a.tgz"
	asked := 0
	req.Unread = func(a meta.Artifact) bool {
		asked++
		return a.Size == int64(len(tarball))
	}
	for i := range 3 {
		a, err := c.Artifact(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(a.Body); err != nil || len(b) != 0 || a.Size != int64(len(tarball)) {
			t.Errorf("read %d bytes, %v; size %d", len(b), err, a.Size)
		}
		if err := a.Body.Close(); err != nil {
			t.Error(err)
		}
		if i == 1 {
			// Lost by the store: fetched again.
			if err := c.blobs.Delete(t.Context(), a.Digest); err != nil {
				t.Fatal(err)
			}
		}
		if ok, err := c.blobs.Exists(t.Context(), a.Digest); i != 1 && (err != nil || !ok) {
			t.Errorf("answered without the blob: %v", err)
		}
	}
	if len(rt.seen) != 2 || asked != 4 {
		t.Errorf("%d upstream requests, asked %d times; want 2 and 4", len(rt.seen), asked)
	}
}
