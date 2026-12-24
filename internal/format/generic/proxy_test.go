package generic

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// web is the internet of a proxy test: files by URL, answered with an ETag
// and Last-Modified, and redirects. It is an http.RoundTripper.
type web struct {
	mu        sync.Mutex
	files     map[string]string
	redirects map[string]string
	headers   map[string]http.Header // extra response headers by URL
	plain     bool                   // send no validators
	down      bool
	log       []string // "<url> <status>" of each request
	accept    []string // Accept-Encoding of each request
}

var webModified = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func (x *web) RoundTrip(req *http.Request) (*http.Response, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	u := req.URL.String()
	if x.down {
		x.log = append(x.log, u+" down")
		return nil, errors.New("connection refused")
	}
	x.accept = append(x.accept, req.Header.Get("Accept-Encoding"))
	rec := httptest.NewRecorder()
	body, ok := x.files[u]
	for k, v := range x.headers[u] {
		rec.Header()[k] = v
	}
	etag := `"up-` + blob.Sum([]byte(body)).Hex()[:8] + `"`
	switch to := x.redirects[u]; {
	case to != "":
		rec.Header().Set("Location", to)
		rec.WriteHeader(http.StatusFound)
	case !ok:
		rec.WriteHeader(http.StatusNotFound)
	case !x.plain && req.Header.Get("If-None-Match") == etag:
		rec.WriteHeader(http.StatusNotModified)
	default:
		if !x.plain {
			rec.Header().Set("ETag", etag)
			rec.Header().Set("Last-Modified", webModified.Format(http.TimeFormat))
		}
		_, _ = io.WriteString(rec, body)
	}
	x.log = append(x.log, u+" "+http.StatusText(rec.Code))
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func (x *web) set(f func()) {
	x.mu.Lock()
	defer x.mu.Unlock()
	f()
}

// asked returns the requests since the last call.
func (x *web) asked() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := x.log
	x.log = nil
	return out
}

const upBase = "https://up.example/dist"

type proxyEnv struct {
	t     *testing.T
	web   *web
	store *testutil.Store
	audit *testutil.SyncBuffer
	now   time.Time
	repo  config.Repository
	h     http.Handler
	fills int
	// downloads and touches are the uses the handler recorded.
	downloads, touches int
}

// newProxyEnv is the generic proxy "raw" of upBase with block's extra
// fields.
func newProxyEnv(t *testing.T, block string) *proxyEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
auth: {anonymous_read: true}
repositories:
  - name: raw
    format: generic
    type: proxy
` + block))
	if err != nil {
		t.Fatal(err)
	}
	e := &proxyEnv{t: t, web: &web{files: map[string]string{}, redirects: map[string]string{}, headers: map[string]http.Header{}},
		store: testutil.NewStore(), audit: &testutil.SyncBuffer{}, now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), repo: cfg.Repositories[0]}
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	up, err := upstream.New(upstream.Options{Repo: "raw", Config: e.repo.Upstream, Blobs: blobs, Meta: e.store,
		HTTPClient: &http.Client{Transport: e.web}, Now: func() time.Time { return e.now }, OnCached: func(meta.Artifact) { e.fills++ }})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.New(policy.Options{Repo: "raw", Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	if e.h, err = (Format{}).NewHandler(e.repo, format.Deps{Upstream: up, Blobs: blobs, Policy: eng, Audit: rec, Access: e, Logger: slog.New(slog.DiscardHandler)}); err != nil {
		t.Fatal(err)
	}
	return e
}

// Touch and Download make the environment its handler's format.Toucher.
func (e *proxyEnv) Touch(string, coord.Coordinates)    { e.touches++ }
func (e *proxyEnv) Download(string, coord.Coordinates) { e.downloads++ }

func (e *proxyEnv) do(method, path string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, "/repository/raw/"+path, http.NoBody)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *proxyEnv) want(path string, status int, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(http.MethodGet, path)
	if rec.Code != status || (body != "" && rec.Body.String() != body) {
		e.t.Fatalf("GET %s = %d %q, want %d %q", path, rec.Code, rec.Body.String(), status, body)
	}
	return rec
}

func (e *proxyEnv) wantAsked(want ...string) {
	e.t.Helper()
	if got := e.web.asked(); !slices.Equal(got, want) {
		e.t.Fatalf("upstream requests = %q, want %q", got, want)
	}
}

const upstreamBlock = "    upstream: {url: '" + upBase + "/', metadata_ttl: 5m, max_stale: 1h, negative_ttl: 1m, artifact_hosts: [cdn.example]}\n"

func TestProxyRevalidation(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	u := upBase + "/v1/tool.tgz"
	e.web.files[u] = "one"
	e.web.headers[u] = http.Header{"Content-Type": {"application/gzip"}}

	rec := e.want("v1/tool.tgz", 200, "one")
	sum := blob.Sum([]byte("one")).Hex()
	want := map[string]string{"Content-Type": "application/gzip", "Content-Length": "3", "Etag": `"` + sum + `"`, "X-Checksum-Sha256": sum,
		"Last-Modified": webModified.Format(http.TimeFormat), "Cache-Control": "no-cache", "Accept-Ranges": "bytes", "Content-Security-Policy": "sandbox; default-src 'none'",
		"X-Content-Type-Options": "nosniff"}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	e.want("v1/tool.tgz", 200, "one")
	e.wantAsked(u + " OK")
	if e.web.accept[0] != "identity" {
		t.Errorf("Accept-Encoding = %q: a compressed answer would not be the file", e.web.accept[0])
	}
	if rec := e.do(http.MethodGet, "v1/tool.tgz", "If-None-Match", want["Etag"]); rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "v1/tool.tgz", "If-Match", `"other"`); rec.Code != http.StatusPreconditionFailed {
		t.Errorf("If-Match = %d", rec.Code)
	}

	// Past the TTL: a 304, then a replaced file.
	e.now = e.now.Add(6 * time.Minute)
	e.want("v1/tool.tgz", 200, "one")
	e.wantAsked(u + " Not Modified")
	e.web.set(func() { e.web.files[u] = "two!" })
	e.want("v1/tool.tgz", 200, "one")
	e.now = e.now.Add(6 * time.Minute)
	e.want("v1/tool.tgz", 200, "two!")
	e.wantAsked(u + " OK")

	// One index row per path, of the current content, so the cache budget
	// counts what is stored.
	arts, err := e.store.ListPackageArtifacts(t.Context(), "raw", "v1/tool.tgz", 0)
	if err != nil || len(arts) != 1 || arts[0].Size != 4 || arts[0].Filename != "tool.tgz" || arts[0].UpstreamURL != u || e.fills != 2 {
		t.Errorf("index = %+v, %v; %d fills", arts, err, e.fills)
	}

	// Down: stale within max_stale, then 503.
	e.web.set(func() { e.web.down = true })
	e.now = e.now.Add(time.Hour)
	e.want("v1/tool.tgz", 200, "two!")
	e.want("v1/other.tgz", 503, "")
	e.now = e.now.Add(10 * time.Minute)
	e.want("v1/tool.tgz", 503, "")
	if log := e.audit.String(); !strings.Contains(log, `"cache":"stale"`) || !strings.Contains(log, `"cache":"refreshed"`) {
		t.Errorf("audit lacks the cache results:\n%s", log)
	}
}

// A file with no validators is fetched again whole past its TTL.
func TestProxyWithoutValidators(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.web.plain = true
	e.web.files[upBase+"/a"] = "x"
	rec := e.want("a", 200, "x")
	if rec.Header().Get("Last-Modified") != "" || rec.Header().Get("ETag") == "" {
		t.Errorf("headers %v", rec.Header())
	}
	e.now = e.now.Add(6 * time.Minute)
	e.want("a", 200, "x")
	e.wantAsked(upBase+"/a OK", upBase+"/a OK")
}

func TestProxyNotFound(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.want("gone", 404, "")
	e.want("gone", 404, "")
	e.wantAsked(upBase + "/gone Not Found")
	e.web.set(func() { e.web.files[upBase+"/gone"] = "back" })
	e.now = e.now.Add(2 * time.Minute)
	e.want("gone", 200, "back")
}

func TestProxyImmutableAndPinned(t *testing.T) {
	good := blob.Sum([]byte("good")).Hex()
	e := newProxyEnv(t, upstreamBlock+"    generic: {immutable: ['v*/**'], checksums: {pin/a.tgz: "+good+", pin/b.tgz: "+good+"}}\n")
	e.web.files[upBase+"/v1/x"] = "x"
	e.web.files[upBase+"/pin/a.tgz"] = "good"
	e.web.files[upBase+"/pin/b.tgz"] = "evil"
	for _, p := range []string{"v1/x", "pin/a.tgz"} {
		if cc := e.want(p, 200, "").Header().Get("Cache-Control"); cc != immutableCaching {
			t.Errorf("%s: Cache-Control %q", p, cc)
		}
	}
	e.web.asked()

	// A mismatch is refused, counted as no content and never cached.
	for range 2 {
		if rec := e.want("pin/b.tgz", 502, ""); strings.Contains(rec.Body.String(), "evil") {
			t.Error("the mismatching content reached the client")
		}
	}
	e.wantAsked(upBase+"/pin/b.tgz OK", upBase+"/pin/b.tgz OK")
	if log := e.audit.String(); !strings.Contains(log, config.RuleGenericChecksum) {
		t.Errorf("no audit event of the mismatch:\n%s", log)
	}
	if arts, _ := e.store.ListPackageArtifacts(t.Context(), "raw", "pin/b.tgz", 0); len(arts) != 0 {
		t.Errorf("indexed %+v", arts)
	}

	// Long after every TTL, with upstream down, the others are still served.
	e.web.set(func() { e.web.down = true })
	e.now = e.now.Add(1000 * time.Hour)
	e.want("v1/x", 200, "x")
	e.want("pin/a.tgz", 200, "good")
	e.wantAsked()

	for path, fixed := range map[string]bool{"v1/x": true, "pin/a.tgz": true, "w/x": false} {
		if names, got := (Format{}).CachedPackage(e.repo, path); got != fixed || !slices.Equal(names, []string{path}) {
			t.Errorf("CachedPackage(%s) = %q, %t", path, names, got)
		}
	}
}

// A pin added after a file was cached applies to the cached copy.
func TestProxyPinAfterCaching(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.web.files[upBase+"/a"] = "old"
	e.want("a", 200, "old")
	e.repo.Generic = &config.GenericSettings{Checksums: map[string]string{"a": blob.Sum([]byte("new")).Hex()}}
	deps := e.h.(*ProxyHandler).deps
	var err error
	if e.h, err = NewProxy(e.repo, deps); err != nil {
		t.Fatal(err)
	}
	e.want("a", 502, "")
	e.web.set(func() { e.web.down = true })
	e.want("a", 503, "") // not even stale
	e.web.set(func() { e.web.down = false; e.web.files[upBase+"/a"] = "new" })
	e.now = e.now.Add(time.Hour) // the breaker
	e.want("a", 200, "new")
}

func TestProxyRedirects(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	signed := "https://cdn.example/obj/1?sig=abc"
	e.web.files[signed] = "asset"
	e.web.files["https://evil.example/x"] = "evil"
	e.web.files["http://cdn.example/x"] = "plain"
	maps.Copy(e.web.redirects, map[string]string{
		upBase + "/ok":        signed,
		upBase + "/refused":   "https://evil.example/x",
		upBase + "/downgrade": "http://cdn.example/x",
		upBase + "/internal":  "https://169.254.169.254/latest",
		upBase + "/loop":      upBase + "/loop",
	})
	e.want("ok", 200, "asset")
	e.want("ok", 200, "asset")
	e.wantAsked(upBase+"/ok Found", signed+" OK")
	for _, p := range []string{"refused", "downgrade", "internal"} {
		e.want(p, 502, "")
		e.wantAsked(upBase + "/" + p + " Found")
	}
	e.want("loop", 502, "")
}

func TestProxyRange(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.web.files[upBase+"/f"] = "0123456789"
	etag := `"` + blob.Sum([]byte("0123456789")).Hex() + `"`
	for _, tt := range []struct {
		hdr       []string
		status    int
		body, rng string
	}{
		{[]string{"Range", "bytes=2-4"}, 206, "234", "bytes 2-4/10"},
		{[]string{"Range", "bytes=7-"}, 206, "789", "bytes 7-9/10"},
		{[]string{"Range", "bytes=7-", "If-Range", etag}, 206, "789", "bytes 7-9/10"},
		{[]string{"Range", "bytes=7-", "If-Range", `"old"`}, 200, "0123456789", ""},
		{[]string{"Range", "bytes=7-", "If-Range", webModified.Format(http.TimeFormat)}, 200, "0123456789", ""},
		{[]string{"Range", "bytes=0-1,4-5"}, 200, "0123456789", ""},
		{[]string{"Range", "bytes=10-"}, 416, "", "bytes */10"},
	} {
		rec := e.do(http.MethodGet, "f", tt.hdr...)
		if rec.Code != tt.status || rec.Header().Get("Content-Range") != tt.rng || tt.body != "" && rec.Body.String() != tt.body {
			t.Errorf("%q = %d %q %q", tt.hdr, rec.Code, rec.Header().Get("Content-Range"), rec.Body.String())
		}
	}
	rec := e.do(http.MethodHead, "f", "Range", "bytes=2-4")
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != "10" {
		t.Errorf("HEAD = %d %v", rec.Code, rec.Header())
	}
	e.wantAsked(upBase + "/f OK")
}

// TestProxyRangeCountsOnce fetches a file whole and in parts: each complete
// fetch is one download, whichever part ends it.
func TestProxyRangeCountsOnce(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.web.files[upBase+"/f"] = "0123456789"
	for _, tt := range []struct {
		method, rng        string
		downloads, touches int
	}{
		{http.MethodGet, "", 1, 0},
		{http.MethodGet, "bytes=0-3", 0, 1},
		{http.MethodGet, "bytes=4-7", 0, 1},
		{http.MethodGet, "bytes=8-100", 1, 0},
		{http.MethodGet, "bytes=0-1,4-5", 1, 0}, // answered whole
		{http.MethodGet, "bytes=10-", 0, 0},
		{http.MethodHead, "bytes=8-", 0, 0},
	} {
		e.downloads, e.touches = 0, 0
		var hdr []string
		if tt.rng != "" {
			hdr = []string{"Range", tt.rng}
		}
		if e.do(tt.method, "f", hdr...); e.downloads != tt.downloads || e.touches != tt.touches {
			t.Errorf("%s %q: %d downloads and %d other uses, want %d and %d", tt.method, tt.rng, e.downloads, e.touches, tt.downloads, tt.touches)
		}
	}
}

func TestProxyPaths(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.web.files[upBase+"/a%2Bb/c%25d.tgz"] = "x"
	// Spellings of one path are one upstream URL and one cache entry.
	e.want("a+b/c%25d.tgz", 200, "x")
	e.want("a%2Bb/%63%25d.tgz", 200, "x")
	e.wantAsked(upBase + "/a%2Bb/c%25d.tgz OK")
	for path, status := range map[string]int{
		"../secret": 400, "a/../../secret": 400, "%2e%2e/secret": 400, "a%2Fb": 400, "a//b": 400, `a%5Cb`: 400, "a%00b": 400, "a%0d%0ab": 400,
		"": 404, "dir/": 404, "a?x=1": 400, "a?": 400,
		// What is cached is not what upstream has.
		"dir/?archive=zip": 400, "?archive=tar": 400, "dir/?recursive=1": 404, "dir/?recursive=2": 400, "a?archive=zip": 400,
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/raw/"+path, http.NoBody)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Errorf("GET %q = %d, want %d", path, rec.Code, status)
		}
	}
	e.wantAsked()
	if rec := e.do(http.MethodDelete, "dir/?recursive=1"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE of a folder = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "a"); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("PUT = %d", rec.Code)
	}
}

func TestProxyLimitsAndPatterns(t *testing.T) {
	e := newProxyEnv(t, "    upstream: {url: '"+upBase+"', max_artifact_bytes: 4, max_metadata_bytes: 1, include: ['pub/**'], exclude: ['pub/secret/**']}\n")
	e.web.files[upBase+"/pub/big"] = "12345"
	e.web.files[upBase+"/pub/ok"] = "1234"
	e.want("pub/big", 502, "")
	e.want("pub/ok", 200, "1234")
	e.web.asked()
	e.want("other/x", 403, "")
	e.want("pub/SECRET/x", 403, "")
	e.wantAsked()
	if log := e.audit.String(); strings.Count(log, config.RuleUpstreamPatterns) != 2 {
		t.Errorf("audit:\n%s", log)
	}
}

// Evicting a cached file (retention's DeleteArtifactsIf) drops its
// document, so the blob is free and the next request fetches it again.
func TestProxyEviction(t *testing.T) {
	e := newProxyEnv(t, upstreamBlock)
	e.web.files[upBase+"/a"] = "x"
	e.want("a", 200, "x")
	e.web.asked()
	far := time.Now().Add(1000 * time.Hour)
	if _, err := e.store.DeleteArtifactsIf(t.Context(), meta.CachedCond{Repo: "raw", Ecosystem: "generic", Name: "a", Version: cachedVersion,
		CreatedBefore: far, UnusedBefore: far}); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.store.DigestReferenced(t.Context(), blob.Sum([]byte("x"))); ok || err != nil {
		t.Errorf("the evicted blob is still referenced: %t %v", ok, err)
	}
	e.want("a", 200, "x")
	e.wantAsked(upBase + "/a OK")
}
