package oci

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Test proxy repositories, all of one fake registry.
const (
	repoHub  = "hub"    // no rules
	repoAge  = "hubage" // min-age 7d, enforcing
	repoDryP = "hubdry" // min-age 7d, dry-run
)

// manualClock is the clock of the upstream clients and policy engines.
type manualClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// artifactStore is testutil.Store whose artifact index fails with err
// when it is set: every read, or with only set, the reads of that
// version (digest).
type artifactStore struct {
	*testutil.Store
	mu   sync.Mutex
	err  error
	only string
	// docErr fails the document reads of keys starting with docPrefix.
	docErr    error
	docPrefix string
	// beforeForget and afterForget, when set, run around the next delete
	// of a document, conditional or not, and are cleared by it: what
	// another request or replica does to the document at that moment.
	// onGet runs before each document read.
	beforeForget, afterForget func()
	onGet                     func(key string)
}

// forgetHooks returns the hooks of the delete that is about to run.
func (s *artifactStore) forgetHooks() (before, after func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before, after = s.beforeForget, s.afterForget
	s.beforeForget, s.afterForget = nil, nil
	nop := func() {}
	if before == nil {
		before = nop
	}
	if after == nil {
		after = nop
	}
	return before, after
}

func (s *artifactStore) DeleteDocument(ctx context.Context, repo, key string) error {
	before, after := s.forgetHooks()
	before()
	defer after()
	return s.Store.DeleteDocument(ctx, repo, key)
}

func (s *artifactStore) DeleteDocumentIf(ctx context.Context, d meta.Document) (bool, error) {
	before, after := s.forgetHooks()
	before()
	defer after()
	return s.Store.DeleteDocumentIf(ctx, d)
}

func (s *artifactStore) GetDocument(ctx context.Context, repo, key string) (meta.Document, error) {
	s.mu.Lock()
	err, prefix, onGet := s.docErr, s.docPrefix, s.onGet
	s.mu.Unlock()
	if onGet != nil {
		onGet(key)
	}
	if err != nil && strings.HasPrefix(key, prefix) {
		return meta.Document{}, err
	}
	return s.Store.GetDocument(ctx, repo, key)
}

func (s *artifactStore) GetArtifact(ctx context.Context, k meta.ArtifactKey) (meta.Artifact, error) {
	s.mu.Lock()
	err, only := s.err, s.only
	s.mu.Unlock()
	if err != nil && (only == "" || only == k.Coordinates.Version) {
		return meta.Artifact{}, err
	}
	return s.Store.GetArtifact(ctx, k)
}

// switchWriter is an audit output that fails while failing is set.
type switchWriter struct {
	testutil.SyncBuffer
	mu      sync.Mutex
	failing bool
}

func (w *switchWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	failing := w.failing
	w.mu.Unlock()
	if failing {
		return 0, errors.New("audit disk full")
	}
	return w.SyncBuffer.Write(p)
}

func (w *switchWriter) fail(on bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.failing = on
}

func (s *artifactStore) setErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

// proxyEnv is a set of oci proxies of one fake registry behind the
// authentication middleware and error translation the server mounts them
// with.
type proxyEnv struct {
	t        *testing.T
	reg      *fakeupstream.OCI
	clock    *manualClock
	store    *artifactStore
	blobs    *brokenBlobs
	audit    *switchWriter
	registry *metrics.Registry
	handlers map[string]http.Handler
	proxies  map[string]*ProxyHandler
}

func newProxyEnv(t *testing.T) *proxyEnv {
	t.Helper()
	reg := fakeupstream.NewOCI(t)
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: hub, format: oci, type: proxy, upstream: {url: %[1]q}}
  - {name: hubage, format: oci, type: proxy, upstream: {url: %[1]q}, policy: [min-age]}
  - {name: hubdry, format: oci, type: proxy, upstream: {url: %[1]q}, policy: [min-age], dry_run: true}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
auth:
  tokens:
    - {name: reader, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`, reg.URL, auth.Hash(tokReader))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	e := &proxyEnv{
		t: t, reg: reg, clock: &manualClock{t: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)},
		store: &artifactStore{Store: testutil.NewStore()}, audit: &switchWriter{}, registry: metrics.NewRegistry(),
		handlers: map[string]http.Handler{}, proxies: map[string]*ProxyHandler{},
	}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	e.blobs = &brokenBlobs{Store: fs}
	m := metrics.New(e.registry)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range cfg.Repositories {
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo), Now: e.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		up, err := upstream.New(upstream.Options{Repo: repo.Name, Config: repo.Upstream, Blobs: e.blobs, Meta: e.store, Now: e.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		h, err := Format{}.NewHandler(repo, format.Deps{Upstream: up, Blobs: e.blobs, Policy: eng, Audit: rec, Metrics: m, Auth: authn})
		if err != nil {
			t.Fatal(err)
		}
		e.proxies[repo.Name] = h.(*ProxyHandler)
		e.handlers[repo.Name] = TranslateErrors(authn.Middleware(repo.Name, h))
	}
	return e
}

func (e *proxyEnv) do(method, repo, path string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, MountPath(repo)+path, nil)
	req.SetBasicAuth("ci", tokReader)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

func (e *proxyEnv) get(repo, path string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodGet, repo, path, hdr...)
}

// upstreamRequests counts the fake registry's requests whose method and
// path start with prefix ("GET /v2/acme/app/manifests/").
func (e *proxyEnv) upstreamRequests(prefix string) int {
	n := 0
	for _, r := range e.reg.Requests() {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func (e *proxyEnv) metrics() string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	return b.String()
}

func TestProxyPull(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")

	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "index by tag", rec, http.StatusOK)
	if rec.Header().Get("Docker-Content-Digest") != img.Index || rec.Header().Get("Content-Type") != MediaTypeImageIndex ||
		rec.Header().Get(APIVersionHeader) != APIVersion {
		t.Fatalf("index headers %v", rec.Header())
	}
	if blob.Sum(rec.Body.Bytes()).String() != img.Index {
		t.Fatal("index body does not match its digest")
	}

	rec = e.do(http.MethodHead, repoHub, "acme/app/manifests/1.0")
	want(t, "HEAD by tag", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Docker-Content-Digest") != img.Index || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD: body %d bytes, headers %v", rec.Body.Len(), rec.Header())
	}
	rec = e.get(repoHub, "acme/app/manifests/1.0", "If-None-Match", `"`+img.Index+`"`)
	want(t, "If-None-Match", rec, http.StatusNotModified)

	rec = e.get(repoHub, "acme/app/manifests/"+img.Manifests[0])
	want(t, "child by digest", rec, http.StatusOK)
	if rec.Header().Get("Content-Type") != MediaTypeImageManifest || rec.Header().Get("Docker-Content-Digest") != img.Manifests[0] {
		t.Fatalf("child headers %v", rec.Header())
	}
	// The index by digest is served from the bytes the tag fetched.
	before := e.upstreamRequests("GET /v2/acme/app/manifests/")
	want(t, "index by digest", e.get(repoHub, "acme/app/manifests/"+img.Index), http.StatusOK)
	if n := e.upstreamRequests("GET /v2/acme/app/manifests/"); n != before {
		t.Errorf("index by digest asked the upstream again (%d -> %d)", before, n)
	}

	challenges := e.reg.Challenges()
	for _, d := range img.Blobs[:2] {
		rec := e.get(repoHub, "acme/app/blobs/"+d)
		want(t, "blob "+d, rec, http.StatusOK)
		if blob.Sum(rec.Body.Bytes()).String() != d || rec.Header().Get("Docker-Content-Digest") != d {
			t.Fatalf("blob %s: body or header does not match", d)
		}
	}
	if n := e.reg.Challenges(); n != challenges {
		t.Errorf("blob requests met %d more 401s; the pull scope should go up front", n-challenges)
	}
	if n := e.reg.TokenRequests(); n != 1 {
		t.Errorf("token requests = %d, want 1 for one image", n)
	}

	// Range, HEAD and If-None-Match on a cached blob.
	layer := img.Blobs[1]
	whole := e.get(repoHub, "acme/app/blobs/"+layer).Body.String()
	rec = e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=2-")
	want(t, "range", rec, http.StatusPartialContent)
	if !strings.HasPrefix(rec.Header().Get("Content-Range"), "bytes 2-") {
		t.Errorf("Content-Range %q", rec.Header().Get("Content-Range"))
	}
	if rec.Body.String() != whole[2:] || e.blobs.ranges.Load() != 1 {
		t.Errorf("range body %q of %q, %d ranged store reads", rec.Body.String(), whole, e.blobs.ranges.Load())
	}
	// A blob that is not the size it was indexed with is refused before
	// any of a range is sent.
	e.blobs.resized = true
	rec = e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=1-2")
	e.blobs.resized = false
	wantError(t, "range of a resized blob", rec, http.StatusInternalServerError, CodeUnknown)
	if rec.Header().Get("Content-Range") != "" {
		t.Errorf("range of a resized blob: Content-Range %q", rec.Header().Get("Content-Range"))
	}
	// So is one whose ranged read fails and whose whole read reports
	// another size: the fallback sends nothing either.
	e.blobs.resized, e.blobs.rangeFails = true, true
	rec = e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=1-2")
	e.blobs.resized, e.blobs.rangeFails = false, false
	wantError(t, "fallback range of a resized blob", rec, http.StatusInternalServerError, CodeUnknown)
	// A ranged read that fails otherwise falls back to the whole blob,
	// opened again after the reader the artifact came with was closed.
	gets := e.blobs.gets.Load()
	e.blobs.rangeFails = true
	rec = e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=1-2")
	e.blobs.rangeFails = false
	want(t, "range after a failed ranged read", rec, http.StatusPartialContent)
	if rec.Body.String() != whole[1:3] || e.blobs.gets.Load() != gets+2 {
		t.Errorf("range after a failed ranged read: %q, %d whole reads, want 2", rec.Body.String(), e.blobs.gets.Load()-gets)
	}
	// A store without ranged reads serves the range from a whole read,
	// and refuses a resized blob before sending any of it too.
	hub := e.proxies[repoHub]
	hub.deps.Blobs = wholeBlobs{e.blobs}
	ranges := e.blobs.ranges.Load()
	rec = e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=1-2")
	want(t, "range of a whole read", rec, http.StatusPartialContent)
	if rec.Body.String() != whole[1:3] || e.blobs.ranges.Load() != ranges {
		t.Errorf("range of a whole read: %q, %d ranged store reads", rec.Body.String(), e.blobs.ranges.Load()-ranges)
	}
	e.blobs.resized = true
	rec = e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=1-2")
	e.blobs.resized = false
	hub.deps.Blobs = e.blobs
	wantError(t, "range of a whole read of a resized blob", rec, http.StatusInternalServerError, CodeUnknown)
	if rec.Header().Get("Content-Range") != "" {
		t.Errorf("range of a whole read of a resized blob: Content-Range %q", rec.Header().Get("Content-Range"))
	}
	wantError(t, "range past the end", e.get(repoHub, "acme/app/blobs/"+layer, "Range", "bytes=99999-"),
		http.StatusRequestedRangeNotSatisfiable, CodeSizeInvalid)
	rec = e.do(http.MethodHead, repoHub, "acme/app/blobs/"+layer)
	want(t, "HEAD blob", rec, http.StatusOK)
	if rec.Body.Len() != 0 {
		t.Error("HEAD blob has a body")
	}
	want(t, "blob If-None-Match", e.get(repoHub, "acme/app/blobs/"+layer, "If-None-Match", `"`+layer+`"`), http.StatusNotModified)
	if n := e.reg.BlobGets("acme/app", layer); n != 1 {
		t.Errorf("upstream blob GETs = %d, want 1 (cached after)", n)
	}

	// Everything served so far comes from the cache with the upstream down.
	e.reg.Down(http.StatusServiceUnavailable, "")
	want(t, "cached tag while down", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "cached child while down", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusOK)
	want(t, "cached blob while down", e.get(repoHub, "acme/app/blobs/"+layer), http.StatusOK)

	if !strings.Contains(e.audit.String(), `"action":"serve"`) {
		t.Errorf("no serve audit events:\n%s", e.audit.String())
	}
	if !strings.Contains(e.metrics(), `stowhouse_blob_bytes_served_total{repo="hub"}`) {
		t.Error("blob bytes not counted")
	}
}

func TestProxyStaleAndNegative(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)

	// Past metadata_ttl with the upstream down: stale.
	e.reg.Down(http.StatusServiceUnavailable, "")
	e.clock.Advance(10 * time.Minute)
	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "stale", rec, http.StatusOK)
	if rec.Header().Get("Docker-Content-Digest") != img.Index {
		t.Error("stale answer has another digest")
	}
	// Past max_stale: nothing to serve.
	e.clock.Advance(48 * time.Hour)
	wantError(t, "past max_stale", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusServiceUnavailable, CodeUnknown)
	// Nothing ever cached: 503 too (the breaker is open by now).
	wantError(t, "uncached", e.get(repoHub, "acme/app/manifests/2.0"), http.StatusServiceUnavailable, CodeUnknown)
	wantError(t, "uncached blob", e.get(repoHub, "acme/app/blobs/"+blob.Sum([]byte("x")).String()), http.StatusServiceUnavailable, CodeUnknown)

	// A missing tag is remembered for negative_ttl.
	e.reg.Down(0, "")
	e.clock.Advance(time.Hour) // let the breaker close
	wantError(t, "missing tag", e.get(repoHub, "acme/app/manifests/9.9"), http.StatusNotFound, CodeManifestUnknown)
	n := e.upstreamRequests("GET /v2/acme/app/manifests/9.9")
	wantError(t, "missing tag again", e.get(repoHub, "acme/app/manifests/9.9"), http.StatusNotFound, CodeManifestUnknown)
	if e.upstreamRequests("GET /v2/acme/app/manifests/9.9") != n {
		t.Error("a cached 404 asked the upstream again")
	}
	wantError(t, "missing digest", e.get(repoHub, "acme/app/manifests/"+blob.Sum([]byte("nope")).String()), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "missing blob", e.get(repoHub, "acme/app/blobs/"+blob.Sum([]byte("nope")).String()), http.StatusNotFound, CodeBlobUnknown)
}

func TestProxyRateLimit(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.reg.Down(http.StatusTooManyRequests, "120")
	wantError(t, "rate limited", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusTooManyRequests, CodeTooManyRequests)
	// The breaker holds every request back until the Retry-After.
	e.reg.Down(0, "")
	n := len(e.reg.Requests())
	wantError(t, "inside Retry-After", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusServiceUnavailable, CodeUnknown)
	if len(e.reg.Requests()) != n {
		t.Error("a request went upstream inside the Retry-After window")
	}
	e.clock.Advance(121 * time.Second)
	want(t, "after Retry-After", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
}

func TestProxyUpstreamRefusals(t *testing.T) {
	e := newProxyEnv(t)
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		e.reg.Down(code, "")
		wantError(t, fmt.Sprint(code), e.get(repoHub, "acme/private/manifests/1.0"), http.StatusBadGateway, CodeDenied)
	}
	e.reg.Down(http.StatusTeapot, "")
	wantError(t, "unexpected status", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusBadGateway, CodeUnknown)
}

func TestProxyDigestMismatch(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.reg.Tamper(img.Manifests[0], []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}`))
	e.reg.Tamper(img.Blobs[1], []byte("not the layer"))
	wantError(t, "tampered manifest", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusBadGateway, CodeUnknown)
	wantError(t, "tampered blob", e.get(repoHub, "acme/app/blobs/"+img.Blobs[1]), http.StatusBadGateway, CodeUnknown)
	// Nothing was cached: the genuine content is fetched once it is back.
	e.reg.Tamper(img.Manifests[0], nil)
	e.reg.Tamper(img.Blobs[1], nil)
	want(t, "genuine manifest", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusOK)
	want(t, "genuine blob", e.get(repoHub, "acme/app/blobs/"+img.Blobs[1]), http.StatusOK)
	if !strings.Contains(e.audit.String(), `"rule":"oci-digest"`) {
		t.Errorf("no oci-digest refusal audited:\n%s", e.audit.String())
	}
	if !strings.Contains(e.metrics(), `stowhouse_integrity_failures_total{repo="hub"} 2`) {
		t.Errorf("integrity failures not counted:\n%s", e.metrics())
	}
}

func TestProxyMinAge(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")
	rec := e.get(repoAge, "acme/app/manifests/1.0")
	wantError(t, "fresh index", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "min-age") || !strings.Contains(rec.Body.String(), img.Index) {
		t.Errorf("refusal %s does not name the rule and digest", rec.Body.String())
	}
	if !strings.Contains(e.audit.String(), `"decision":"deny"`) {
		t.Errorf("refusal not audited:\n%s", e.audit.String())
	}
	// The dry-run repository serves it and says what policy would do.
	rec = e.get(repoDryP, "acme/app/manifests/1.0")
	want(t, "dry run", rec, http.StatusOK)
	if rec.Header().Get(format.PolicyHeader) != "dry-run would-refuse min-age" {
		t.Errorf("%s = %q", format.PolicyHeader, rec.Header().Get(format.PolicyHeader))
	}

	// A week later: the index and its children, recorded when the index
	// was first seen, have come of age. The arm64 manifest was never
	// fetched before.
	e.clock.Advance(8 * 24 * time.Hour)
	want(t, "aged index", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "aged child", e.get(repoAge, "acme/app/manifests/"+img.Manifests[1]), http.StatusOK)

	// The first sighting is recorded once: moving the tag to new content
	// starts a new clock for the new digest only.
	newer := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.clock.Advance(10 * time.Minute) // past metadata_ttl
	wantError(t, "moved tag", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusForbidden, CodeDenied)
	want(t, "old digest still aged", e.get(repoAge, "acme/app/manifests/"+img.Index), http.StatusOK)
	if newer.Index == img.Index {
		t.Fatal("the new image has the old digest")
	}
}

func TestProxyLibraryPrefix(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "library/busybox", "latest", "linux/amd64")
	e.proxies[repoHub].library = true
	rec := e.get(repoHub, "busybox/manifests/latest")
	want(t, "short name", rec, http.StatusOK)
	if rec.Header().Get("Docker-Content-Digest") != img.Index {
		t.Error("short name served another manifest")
	}
	n := e.upstreamRequests("GET /v2/library/busybox/manifests/latest")
	want(t, "long name", e.get(repoHub, "library/busybox/manifests/latest"), http.StatusOK)
	if e.upstreamRequests("GET /v2/library/busybox/manifests/latest") != n {
		t.Error("the long name asked the upstream again: one image is cached once")
	}
	want(t, "short tags", e.get(repoHub, "busybox/tags/list"), http.StatusOK)

	h := &ProxyHandler{library: true}
	for in, out := range map[string]string{"alpine": "library/alpine", "library/alpine": "library/alpine", "acme/app": "acme/app"} {
		if got := h.upstreamName(in); got != out {
			t.Errorf("upstreamName(%q) = %q, want %q", in, got, out)
		}
	}
	if (&ProxyHandler{}).upstreamName("alpine") != "alpine" {
		t.Error("prefix added off Docker Hub")
	}
}

func TestNewProxy(t *testing.T) {
	e := newProxyEnv(t)
	for host, library := range map[string]bool{
		"https://registry-1.docker.io": true, "https://INDEX.docker.io/": true, "https://ghcr.io": false, e.reg.URL: false,
	} {
		h, err := NewProxy(config.Repository{Name: "x", Format: config.FormatOCI, Type: config.TypeProxy, Upstream: config.Upstream{URL: host}},
			e.proxies[repoHub].deps)
		if err != nil || h.library != library {
			t.Errorf("%s: library %v, %v", host, h != nil && h.library, err)
		}
	}
	if _, err := NewProxy(config.Repository{Name: "x", Format: config.FormatNPM}, e.proxies[repoHub].deps); err == nil {
		t.Error("npm repository accepted")
	}
	if _, err := NewProxy(config.Repository{Name: "x", Format: config.FormatOCI}, format.Deps{}); err == nil {
		t.Error("missing deps accepted")
	}
}

func TestProxyRoutesAndMethods(t *testing.T) {
	e := newProxyEnv(t)
	wantError(t, "upload", e.do(http.MethodPost, repoHub, "acme/app/blobs/uploads/"), http.StatusMethodNotAllowed, CodeUnsupported)
	rec := e.do(http.MethodPut, repoHub, "acme/app/manifests/1.0")
	wantError(t, "put", rec, http.StatusMethodNotAllowed, CodeUnsupported)
	if rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("Allow %q", rec.Header().Get("Allow"))
	}
	wantError(t, "bad name", e.get(repoHub, "Acme/manifests/1.0"), http.StatusBadRequest, CodeNameInvalid)
	wantError(t, "no route", e.get(repoHub, "acme"), http.StatusNotFound, CodeNameUnknown)
	wantError(t, "bad digest", e.get(repoHub, "acme/app/blobs/sha256:xyz"), http.StatusBadRequest, CodeDigestInvalid)
	wantError(t, "bad referrers digest", e.get(repoHub, "acme/app/referrers/nope"), http.StatusBadRequest, CodeDigestInvalid)
	wantError(t, "bad tag", e.get(repoHub, "acme/app/manifests/-x"), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "bad n", e.get(repoHub, "acme/app/tags/list?n=x"), http.StatusBadRequest, CodeUnsupported)

	// Outside its mount.
	rec = httptest.NewRecorder()
	e.proxies[repoHub].ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/other/x/manifests/1", nil))
	wantError(t, "outside mount", rec, http.StatusNotFound, CodeNameUnknown)
}

func TestProxyInvalidManifest(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.PutManifest("acme/old", "v1", "application/vnd.docker.distribution.manifest.v1+prettyjws", []byte(`{"schemaVersion":1,"name":"acme/old"}`))
	wantError(t, "schema 1", e.get(repoHub, "acme/old/manifests/v1"), http.StatusBadGateway, CodeManifestInvalid)
}

func TestProxyStoreFailure(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.store.setErr(errors.New("database down"))
	wantError(t, "tag", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusInternalServerError, CodeUnknown)
	wantError(t, "digest", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusInternalServerError, CodeUnknown)
}

func TestProxyTags(t *testing.T) {
	e := newProxyEnv(t)
	for _, tag := range []string{"1.0", "1.1", "2.0", "latest"} {
		e.reg.AddImage(t, "acme/app", tag, "linux/amd64")
	}
	rec := e.get(repoHub, "acme/app/tags/list")
	want(t, "all tags", rec, http.StatusOK)
	var list tagList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Name != "hub/acme/app" || strings.Join(list.Tags, ",") != "1.0,1.1,2.0,latest" || rec.Header().Get("Link") != "" {
		t.Fatalf("listing %+v, Link %q", list, rec.Header().Get("Link"))
	}
	rec = e.get(repoHub, "acme/app/tags/list?n=2")
	want(t, "page 1", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `"tags":["1.0","1.1"]`) ||
		rec.Header().Get("Link") != `</v2/hub/acme/app/tags/list?last=1.1&n=2>; rel="next"` {
		t.Fatalf("page 1: %s, Link %q", rec.Body.String(), rec.Header().Get("Link"))
	}
	rec = e.get(repoHub, "acme/app/tags/list?n=2&last=1.1")
	if !strings.Contains(rec.Body.String(), `"tags":["2.0","latest"]`) {
		t.Fatalf("page 2: %s", rec.Body.String())
	}
	rec = e.get(repoHub, "acme/app/tags/list?n=10&last=latest")
	if !strings.Contains(rec.Body.String(), `"tags":[]`) || rec.Header().Get("Link") != "" {
		t.Fatalf("past the end: %s, Link %q", rec.Body.String(), rec.Header().Get("Link"))
	}
	wantError(t, "unknown image", e.get(repoHub, "acme/none/tags/list"), http.StatusNotFound, CodeNameUnknown)
}

// fakeTagList serves one tag listing body for every request.
func fakeTagList(t *testing.T, body string) *proxyEnv {
	t.Helper()
	e := newProxyEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	cfg := config.Upstream{URL: srv.URL, Timeout: config.Duration(5 * time.Second), MetadataTTL: config.Duration(time.Minute),
		Breaker: config.Breaker{FailureThreshold: 3, OpenFor: config.Duration(time.Second)}}
	up, err := upstream.New(upstream.Options{Repo: repoHub, Config: cfg, Blobs: e.proxies[repoHub].deps.Blobs, Meta: e.store})
	if err != nil {
		t.Fatal(err)
	}
	e.proxies[repoHub].up = up
	return e
}

func TestProxyTagsFromUpstream(t *testing.T) {
	e := fakeTagList(t, `{"name":"acme/app","tags":["ok","bad tag","-x","also.ok"]}`)
	rec := e.get(repoHub, "acme/app/tags/list")
	want(t, "filtered", rec, http.StatusOK)
	// Dropped, and listed in byte order whatever the upstream's (OCI-P2).
	if !strings.Contains(rec.Body.String(), `"tags":["also.ok","ok"]`) {
		t.Errorf("invalid tags not dropped: %s", rec.Body.String())
	}
	// An upstream ignoring n is cut to n, with a Link.
	rec = e.get(repoHub, "acme/app/tags/list?n=1")
	if !strings.Contains(rec.Body.String(), `"tags":["also.ok"]`) || rec.Header().Get("Link") == "" {
		t.Errorf("n=1: %s, Link %q", rec.Body.String(), rec.Header().Get("Link"))
	}
	rec = e.get(repoHub, "acme/app/tags/list?n=0")
	if !strings.Contains(rec.Body.String(), `"tags":[]`) || rec.Header().Get("Link") != "" {
		t.Errorf("n=0: %s, Link %q", rec.Body.String(), rec.Header().Get("Link"))
	}

	e = fakeTagList(t, `{"name":"acme/app","tags":null}`)
	rec = e.get(repoHub, "acme/app/tags/list")
	if !strings.Contains(rec.Body.String(), `"tags":[]`) {
		t.Errorf("null tags: %s", rec.Body.String())
	}
	e = fakeTagList(t, `not json`)
	wantError(t, "invalid listing", e.get(repoHub, "acme/app/tags/list"), http.StatusBadGateway, CodeUnknown)
	e = fakeTagList(t, `{"tags":["a"],"tags":["b"]}`)
	wantError(t, "duplicate member", e.get(repoHub, "acme/app/tags/list"), http.StatusBadGateway, CodeUnknown)
}

func TestProxyReferrers(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	wantError(t, "no referrers API", e.get(repoHub, "acme/app/referrers/"+img.Index), http.StatusNotFound, CodeNameUnknown)

	e.reg.SetReferrers("acme/app", img.Manifests[0], fakeupstream.OCIReferrersIndex("application/vnd.dev.sigstore.bundle.v0.3+json", "application/spdx+json"))
	sub := img.Manifests[0]
	rec := e.get(repoHub, "acme/app/referrers/"+sub)
	want(t, "referrers", rec, http.StatusOK)
	if rec.Header().Get("Content-Type") != MediaTypeImageIndex || rec.Header().Get("OCI-Filters-Applied") != "" {
		t.Errorf("headers %v", rec.Header())
	}
	m, err := ParseManifest(MediaTypeImageIndex, rec.Body.Bytes())
	if err != nil || len(m.Manifests) != 2 {
		t.Fatalf("referrers %s: %v", rec.Body.String(), err)
	}
	if !strings.Contains(rec.Body.String(), "org.example.note") {
		t.Error("descriptor annotations not passed through")
	}
	rec = e.get(repoHub, "acme/app/referrers/"+sub+"?artifactType=application/spdx%2Bjson")
	want(t, "filtered referrers", rec, http.StatusOK)
	m, err = ParseManifest(MediaTypeImageIndex, rec.Body.Bytes())
	if err != nil || len(m.Manifests) != 1 || m.Manifests[0].ArtifactType != "application/spdx+json" ||
		rec.Header().Get("OCI-Filters-Applied") != "artifactType" {
		t.Fatalf("filtered %s: %v %v", rec.Body.String(), err, rec.Header())
	}
	rec = e.do(http.MethodHead, repoHub, "acme/app/referrers/"+sub)
	want(t, "HEAD referrers", rec, http.StatusOK)
	if rec.Body.Len() != 0 {
		t.Error("HEAD referrers has a body")
	}

	// A referrers answer that is not an OCI index is refused.
	other := e.reg.AddImage(t, "acme/app", "2.0", "linux/arm64").Index // never asked before, so not negatively cached
	e.reg.SetReferrers("acme/app", other, []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","manifests":[]}`))
	wantError(t, "docker list", e.get(repoHub, "acme/app/referrers/"+other), http.StatusBadGateway, CodeManifestInvalid)

	// The subject is fetched and judged first: a digest the upstream holds
	// no manifest of has no referrers to list.
	notManifest := img.Blobs[0]
	e.reg.SetReferrers("acme/app", notManifest, fakeupstream.OCIReferrersIndex("application/spdx+json"))
	wantError(t, "subject not a manifest", e.get(repoHub, "acme/app/referrers/"+notManifest), http.StatusNotFound, CodeManifestUnknown)
}

// TestProxyReferrersUnknownSubject: the referrers of a subject the
// upstream does not hold are an empty index when the upstream has the
// referrers API (spec v1.1: never 404), and 404 when it has not. The
// upstream is asked once per image, not per digest.
func TestProxyReferrersUnknownSubject(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	none, other := blob.Sum([]byte("none")).String(), blob.Sum([]byte("other")).String()
	wantError(t, "no referrers API", e.get(repoHub, "acme/app/referrers/"+none), http.StatusNotFound, CodeManifestUnknown)

	e.reg.SetReferrersAPI(true)
	e.clock.Advance(48 * time.Hour) // past the cached 404 of the probe
	empty := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		want(t, what, rec, http.StatusOK)
		if rec.Header().Get("Content-Type") != MediaTypeImageIndex {
			t.Errorf("%s: Content-Type %q", what, rec.Header().Get("Content-Type"))
		}
		m, err := ParseManifest(MediaTypeImageIndex, rec.Body.Bytes())
		if err != nil || len(m.Manifests) != 0 || !strings.Contains(rec.Body.String(), `"manifests":[]`) {
			t.Errorf("%s: %s: %v", what, rec.Body.String(), err)
		}
	}
	empty("unknown subject", e.get(repoHub, "acme/app/referrers/"+none))
	empty("unknown image", e.get(repoHub, "acme/nothing/referrers/"+none))
	rec := e.get(repoHub, "acme/app/referrers/"+none+"?artifactType=application/spdx%2Bjson")
	empty("filtered", rec)
	if rec.Header().Get("OCI-Filters-Applied") != "artifactType" {
		t.Errorf("filtered: headers %v", rec.Header())
	}
	rec = e.do(http.MethodHead, repoHub, "acme/app/referrers/"+none)
	want(t, "HEAD", rec, http.StatusOK)
	if rec.Body.Len() != 0 {
		t.Error("HEAD has a body")
	}

	// What the upstream lists for a subject it does not hold is not passed
	// on (nothing judged the subject), and it is not asked per digest.
	e.reg.SetReferrers("acme/app", other, fakeupstream.OCIReferrersIndex("application/spdx+json"))
	n := e.upstreamRequests("GET /v2/acme/app/referrers/")
	if n != 2 { // the probe, before and after the upstream got the API
		t.Errorf("the upstream was asked for referrers of acme/app %d times, want 2", n)
	}
	empty("another unknown subject", e.get(repoHub, "acme/app/referrers/"+other))
	if got := e.upstreamRequests("GET /v2/acme/app/referrers/"); got != n {
		t.Errorf("the upstream was asked for referrers %d more times", got-n)
	}

	// The probe is never cached as a document: a registry with the API
	// answers 200 for any image name, and positive documents are never
	// swept, so a reader could otherwise add a row per name it makes up.
	for _, name := range []string{"acme/app", "acme/nothing"} {
		if _, err := e.store.GetDocument(t.Context(), repoHub, "referrers-api/"+name); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("the probe of %s left a cached document: %v", name, err)
		}
	}

	// A 200 that is not an image index is not the referrers API.
	e.reg.SetReferrers("acme/junk", referrersProbe.String(), []byte(`<html>`))
	wantError(t, "junk probe answer", e.get(repoHub, "acme/junk/referrers/"+none), http.StatusNotFound, CodeManifestUnknown)

	// The marker for a group is set on a group's read only.
	if got := e.get(repoHub, "acme/app/referrers/"+none).Header().Get(format.HeaderOCISubjectUnknown); got != "" {
		t.Errorf("a direct read carries %s: %q", format.HeaderOCISubjectUnknown, got)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, MountPath(repoHub)+"acme/app/referrers/"+none, nil)
	req.Header.Set("Authorization", "Bearer "+tokReader)
	req = req.WithContext(auth.WithReadAuthorized(req.Context(), repoHub, "all"))
	rec = httptest.NewRecorder()
	e.handlers[repoHub].ServeHTTP(rec, req)
	empty("a group's read", rec)
	if got := rec.Header().Get(format.HeaderOCISubjectUnknown); got != "1" {
		t.Errorf("a group's read: %s = %q", format.HeaderOCISubjectUnknown, got)
	}

	// A failed probe is the answer, not an empty listing: the subject's
	// manifest is 404, the referrers API fails.
	e.reg.ReferrersDown(http.StatusInternalServerError)
	wantError(t, "probe fails", e.get(repoHub, "acme/probe/referrers/"+none), http.StatusServiceUnavailable, CodeUnknown)
	e.reg.ReferrersDown(http.StatusUnauthorized)
	wantError(t, "probe refused", e.get(repoHub, "acme/probe2/referrers/"+none), http.StatusBadGateway, CodeDenied)
	e.reg.ReferrersDown(0)

	// The whole upstream down is an upstream failure too.
	e.reg.Down(http.StatusServiceUnavailable, "")
	rec = e.get(repoHub, "acme/down/referrers/"+none)
	if rec.Code < 500 {
		t.Errorf("upstream down = %d %s", rec.Code, rec.Body.String())
	}
}

// TestProxyReferrersProbeMemory: a 200 to the referrers probe is
// remembered in memory, not in the document cache, for referrersAPITTL
// and for a bounded number of images.
func TestProxyReferrersProbeMemory(t *testing.T) {
	e := newProxyEnv(t)
	h := e.proxies[repoHub]
	h.now = e.clock.Now
	e.reg.SetReferrersAPI(true)
	none := blob.Sum([]byte("none")).String()
	probes := func() int { return e.upstreamRequests("GET /v2/acme/app/referrers/") }

	want(t, "first", e.get(repoHub, "acme/app/referrers/"+none), http.StatusOK)
	want(t, "remembered", e.get(repoHub, "acme/app/referrers/"+none), http.StatusOK)
	if n := probes(); n != 1 {
		t.Errorf("%d probes within the window, want 1", n)
	}
	// Past the window the upstream is asked again, and its answer counts.
	e.clock.Advance(referrersAPITTL + time.Second)
	e.reg.SetReferrersAPI(false)
	wantError(t, "the API gone", e.get(repoHub, "acme/app/referrers/"+none), http.StatusNotFound, CodeManifestUnknown)
	if n := probes(); n != 2 {
		t.Errorf("%d probes after the window, want 2", n)
	}

	// The memory is bounded: expired entries go first, then any.
	for i := range maxReferrersAPI + 10 {
		h.rememberProbe(fmt.Sprintf("img/%d", i), true)
	}
	if n := len(h.probes); n > maxReferrersAPI {
		t.Errorf("%d probe answers remembered, more than %d", n, maxReferrersAPI)
	}
	e.clock.Advance(referrersAPITTL + time.Second)
	h.rememberProbe("img/new", false)
	if n := len(h.probes); n != 1 {
		t.Errorf("%d probe answers left after all expired, want 1", n)
	}
}

func TestFilterReferrers(t *testing.T) {
	if _, err := filterReferrers([]byte(`nope`), ""); err == nil {
		t.Error("invalid JSON accepted")
	}
	if _, err := filterReferrers([]byte(`{"schemaVersion":1,"manifests":[]}`), ""); err == nil {
		t.Error("schema 1 index accepted")
	}
	b, err := filterReferrers([]byte(`{"schemaVersion":2,"manifests":[]}`), "x")
	if err != nil || string(b) != `{"schemaVersion":2,"mediaType":"`+MediaTypeImageIndex+`","manifests":[]}` {
		t.Errorf("empty: %s %v", b, err)
	}
}

func TestParseUpstreamManifest(t *testing.T) {
	cfg := blob.Sum([]byte("c"))
	noType := fmt.Sprintf(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":1},"layers":[]}`, cfg)
	m, err := parseUpstreamManifest([]byte(noType))
	if err != nil || m.MediaType != MediaTypeImageManifest {
		t.Errorf("image manifest without mediaType: %+v %v", m, err)
	}
	m, err = parseUpstreamManifest([]byte(`{"schemaVersion":2,"manifests":[]}`))
	if err != nil || m.MediaType != MediaTypeImageIndex {
		t.Errorf("index without mediaType: %+v %v", m, err)
	}
	m, err = parseUpstreamManifest([]byte(`{"schemaVersion":2,"mediaType":"` + MediaTypeDockerManifestList + `","manifests":[]}`))
	if err != nil || m.MediaType != MediaTypeDockerManifestList {
		t.Errorf("docker list: %+v %v", m, err)
	}
	for _, bad := range []string{`nope`, `{"schemaVersion":1}`, strings.Repeat(" ", MaxManifestBytes+1)} {
		if _, err := parseUpstreamManifest([]byte(bad)); err == nil {
			t.Errorf("%.20q accepted", bad)
		}
	}
	if errText(errors.New("x")) != "unreadable manifest" || errText(invalidManifest("m")) != "m" {
		t.Error("errText")
	}
}

func TestProxyAuditFailure(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.audit.fail(true)
	want(t, "manifest", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "blob", e.get(repoHub, "acme/app/blobs/"+img.Blobs[0]), http.StatusOK)
	wantError(t, "refusal", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusForbidden, CodeDenied)
	e.reg.Tamper(img.Blobs[1], []byte("x"))
	wantError(t, "integrity", e.get(repoHub, "acme/app/blobs/"+img.Blobs[1]), http.StatusBadGateway, CodeUnknown)
}

func TestProxyLinkFailure(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")
	e.store.mu.Lock()
	e.store.docErr, e.store.docPrefix = errors.New("database down"), "via/"
	e.store.mu.Unlock()
	wantError(t, "index records its children", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusInternalServerError, CodeUnknown)
	wantError(t, "child reads its index", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusInternalServerError, CodeUnknown)
	e = newProxyEnv(t)
	img = e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")
	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	e.store.mu.Lock()
	e.store.err, e.store.only = errors.New("database down"), img.Index
	e.store.mu.Unlock()
	wantError(t, "child reads its index's entry", e.get(repoHub, "acme/app/manifests/"+img.Manifests[1]), http.StatusInternalServerError, CodeUnknown)
	// An index entry gone from the store: the child counts from itself.
	e.store.mu.Lock()
	e.store.err = fmt.Errorf("artifact: %w", meta.ErrNotFound)
	e.store.mu.Unlock()
	want(t, "child of a forgotten index", e.get(repoHub, "acme/app/manifests/"+img.Manifests[1]), http.StatusOK)
}

// TestProxyDecoyIndex is the attack a first-seen time recorded for content
// that was never fetched would allow: the upstream lists manifest M in a
// decoy index, lets it age unfetched, then moves a tag to M. A pull of
// that tag must count from when M itself was first fetched.
func TestProxyDecoyIndex(t *testing.T) {
	e := newProxyEnv(t)
	evil := e.reg.AddImage(t, "acme/app", "evil-staging", "linux/amd64")
	m := evil.Manifests[0]
	idx := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":1}]}`,
		MediaTypeImageIndex, MediaTypeImageManifest, m)
	e.reg.PutManifest("acme/app", "decoy", MediaTypeImageIndex, []byte(idx))
	// Day 0: the decoy index is pulled (refused for now); M is not.
	wantError(t, "decoy index", e.get(repoAge, "acme/app/manifests/decoy"), http.StatusForbidden, CodeDenied)
	// Day 8: the decoy has come of age, and the upstream moves a tag to M.
	e.clock.Advance(8 * 24 * time.Hour)
	want(t, "decoy index aged", e.get(repoAge, "acme/app/manifests/decoy"), http.StatusOK)
	body := e.reg.Manifest(t, "acme/app", m)
	e.reg.PutManifest("acme/app", "latest", MediaTypeImageManifest, body)
	rec := e.get(repoAge, "acme/app/manifests/latest")
	wantError(t, "tag moved to a manifest first fetched now", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), m) {
		t.Errorf("refusal %s does not name M", rec.Body.String())
	}
	// Still refused once M has been fetched by digest as part of the index.
	want(t, "M as the aged index's child", e.get(repoAge, "acme/app/manifests/"+m), http.StatusOK)
	wantError(t, "the tag again", e.get(repoAge, "acme/app/manifests/latest"), http.StatusForbidden, CodeDenied)
}

// TestProxyBlockedIndexLinksNothing checks that an index policy refuses
// records no links: its children are dated by their own first fetch until
// a client is served the index.
func TestProxyBlockedIndexLinksNothing(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")
	wantError(t, "fresh index", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusForbidden, CodeDenied)
	child, err := blob.ParseDigest(img.Manifests[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := e.proxies[repoAge].up.Linked(t.Context(), viaKey("acme/app", child)); err != nil || ok {
		t.Fatalf("blocked index linked its child: %v, %v", ok, err)
	}
	// Day 8, the index not served again: the child, never fetched, starts
	// its own clock.
	e.clock.Advance(8 * 24 * time.Hour)
	wantError(t, "child of a blocked index", e.get(repoAge, "acme/app/manifests/"+img.Manifests[1]), http.StatusForbidden, CodeDenied)
	// Once the aged index is served, its other child counts from it.
	want(t, "aged index", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "child of a served index", e.get(repoAge, "acme/app/manifests/"+img.Manifests[0]), http.StatusOK)
}

// TestProxyNoServeFromSharedStore checks that a digest present in the
// shared blob store (another repository's private manifest) is not served
// through the proxy without the upstream serving it, even when an
// upstream index lists it.
func TestProxyNoServeFromSharedStore(t *testing.T) {
	e := newProxyEnv(t)
	private := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}`)
	d := blob.Sum(private)
	if _, err := e.blobs.Put(t.Context(), bytes.NewReader(private), d); err != nil {
		t.Fatal(err)
	}
	idx := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d}]}`,
		MediaTypeImageIndex, MediaTypeImageManifest, d, len(private))
	e.reg.PutManifest("acme/app", "1.0", MediaTypeImageIndex, []byte(idx))
	want(t, "index listing the private digest", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	before := e.upstreamRequests("GET /v2/acme/app/manifests/" + d.String())
	wantError(t, "private digest", e.get(repoHub, "acme/app/manifests/"+d.String()), http.StatusNotFound, CodeManifestUnknown)
	if e.upstreamRequests("GET /v2/acme/app/manifests/"+d.String()) == before {
		t.Error("the private digest was answered without asking the upstream")
	}
	wantError(t, "private digest as a blob", e.get(repoHub, "acme/app/blobs/"+d.String()), http.StatusNotFound, CodeBlobUnknown)
	if n := e.reg.BlobGets("acme/app", d.String()); n != 0 {
		t.Errorf("fake counted %d blob GETs of an unknown blob", n)
	}
}

func TestProxyRefusalRemembered(t *testing.T) {
	e := newProxyEnv(t)
	e.proxies[repoHub].now = e.clock.Now
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	img := e.reg.AddImage(t, "acme/app", "2.0", "linux/amd64")
	e.reg.Down(http.StatusUnauthorized, "")
	for _, path := range []string{"acme/app/manifests/1.0", "acme/app/blobs/" + img.Blobs[0], "acme/app/tags/list", "acme/app/referrers/" + img.Index} {
		wantError(t, "refused "+path, e.get(repoHub, path), http.StatusBadGateway, CodeDenied)
	}
	e.reg.Down(0, "")
	n := len(e.reg.Requests())
	for _, path := range []string{"acme/app/manifests/1.0", "acme/app/blobs/" + img.Blobs[0], "acme/app/tags/list", "acme/app/referrers/" + img.Index} {
		wantError(t, "remembered "+path, e.get(repoHub, path), http.StatusBadGateway, CodeDenied)
	}
	if len(e.reg.Requests()) != n {
		t.Error("a remembered refusal asked the upstream again")
	}
	want(t, "another path", e.get(repoHub, "acme/app/manifests/2.0"), http.StatusOK)
	e.clock.Advance(refusalTTL + time.Second)
	want(t, "after the window", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)

	// The memory is bounded: expired entries go first, then any.
	h := e.proxies[repoHub]
	for i := range maxRefusals + 5 {
		h.rememberRefusal(fmt.Sprint("k", i), &upstream.StatusError{Code: http.StatusForbidden})
	}
	if len(h.refusals) > maxRefusals {
		t.Errorf("%d refusals remembered, cap %d", len(h.refusals), maxRefusals)
	}
	e.clock.Advance(refusalTTL + time.Second)
	h.rememberRefusal("fresh", &upstream.StatusError{Code: http.StatusForbidden})
	if len(h.refusals) != 1 {
		t.Errorf("expired refusals kept: %d", len(h.refusals))
	}
}

// TestProxyRefusalRetried checks that a client retrying a refused path
// more often than the memory's window does not keep the refusal alive:
// only an answer from the upstream is remembered.
func TestProxyRefusalRetried(t *testing.T) {
	e := newProxyEnv(t)
	e.proxies[repoHub].now = e.clock.Now
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.reg.Down(http.StatusUnauthorized, "")
	served := time.Duration(-1)
	for at := time.Duration(0); at <= 60*time.Second; at += 10 * time.Second {
		if at == 20*time.Second {
			e.reg.Down(0, "")
		}
		if rec := e.get(repoHub, "acme/app/manifests/1.0"); rec.Code == http.StatusOK {
			served = at
			break
		}
		e.clock.Advance(10 * time.Second)
	}
	if served < 0 || served > 50*time.Second {
		t.Fatalf("served at %v, want by 50s", served)
	}
}

func TestProxyTagsPaging(t *testing.T) {
	e := newProxyEnv(t)
	var want []string
	for i := range 25 {
		tag := fmt.Sprintf("v%02d", i)
		want = append(want, tag)
		e.reg.PutManifest("acme/app", tag, MediaTypeImageManifest, []byte(`{}`+tag))
	}
	e.reg.CapTagPages(10)
	rec := e.get(repoHub, "acme/app/tags/list")
	var list tagList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if strings.Join(list.Tags, ",") != strings.Join(want, ",") || rec.Header().Get("Link") != "" {
		t.Fatalf("unpaged listing through a capped upstream: %v, Link %q", list.Tags, rec.Header().Get("Link"))
	}
	rec = e.get(repoHub, "acme/app/tags/list?n=12&last=v05")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if strings.Join(list.Tags, ",") != strings.Join(want[6:18], ",") ||
		rec.Header().Get("Link") != `</v2/hub/acme/app/tags/list?last=v17&n=12>; rel="next"` {
		t.Fatalf("page: %v, Link %q", list.Tags, rec.Header().Get("Link"))
	}
	// last must be a tag: no cache row, no upstream request otherwise.
	n := len(e.reg.Requests())
	for _, bad := range []string{strings.Repeat("a", 129), "-x", "a%20b"} {
		wantError(t, "last "+bad, e.get(repoHub, "acme/app/tags/list?last="+bad), http.StatusBadRequest, CodeUnsupported)
	}
	if len(e.reg.Requests()) != n {
		t.Error("an invalid last reached the upstream")
	}
}

// pagingEnv is a proxy env whose hub repository's upstream serves the tag
// listing pages, by last, in pages; any other last is 404.
func pagingEnv(t *testing.T, pages map[string]string) *proxyEnv {
	t.Helper()
	e := newProxyEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := pages[r.URL.Query().Get("last")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, b)
	}))
	t.Cleanup(srv.Close)
	cfg := config.Upstream{URL: srv.URL, Timeout: config.Duration(5 * time.Second), MetadataTTL: config.Duration(time.Minute),
		Breaker: config.Breaker{FailureThreshold: 3, OpenFor: config.Duration(time.Second)}}
	up, err := upstream.New(upstream.Options{Repo: repoHub, Config: cfg, Blobs: e.proxies[repoHub].deps.Blobs, Meta: e.store})
	if err != nil {
		t.Fatal(err)
	}
	e.proxies[repoHub].up = up
	return e
}

// TestProxyTagsPagingPastInvalid pages an upstream listing with tags
// outside the spec's grammar: stowhouse drops them, pages past one inside
// a page, and stops at a page whose last tag is one (it is never sent
// upstream as last).
func TestProxyTagsPagingPastInvalid(t *testing.T) {
	e := pagingEnv(t, map[string]string{
		"":      `{"tags":["a","b~bad","c"]}`,
		"c":     `{"tags":["d","e~bad"]}`,
		"e~bad": `{"tags":["f"]}`,
	})
	rec := e.get(repoHub, "acme/app/tags/list")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tags":["a","c","d"]`) {
		t.Errorf("listing %d %s", rec.Code, rec.Body.String())
	}
	rec = e.get(repoHub, "acme/app/tags/list?n=2")
	if !strings.Contains(rec.Body.String(), `"tags":["a","c"]`) || rec.Header().Get("Link") == "" {
		t.Errorf("n=2: %s, Link %q", rec.Body.String(), rec.Header().Get("Link"))
	}
	// A 404 past the first page ends the listing.
	e = pagingEnv(t, map[string]string{"": `{"tags":["a","b"]}`})
	rec = e.get(repoHub, "acme/app/tags/list")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tags":["a","b"]`) {
		t.Errorf("404 past the first page: %d %s", rec.Code, rec.Body.String())
	}
}

// TestProxyTagsCaseInsensitiveUpstream pages an upstream that lists its
// tags case-insensitively ("a" before "B"), as the spec's main branch
// allows, over three pages: the listing is complete and in byte order,
// and a client paging it with n and last sees every tag once.
func TestProxyTagsCaseInsensitiveUpstream(t *testing.T) {
	e := pagingEnv(t, map[string]string{
		"":  `{"tags":["a","B"]}`,
		"B": `{"tags":["c","D"]}`,
		"D": `{"tags":["e","F"]}`,
		"F": `{"tags":[]}`,
	})
	list := func(path string) ([]string, string) {
		t.Helper()
		rec := e.get(repoHub, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		var l tagList
		if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		return l.Tags, rec.Header().Get("Link")
	}
	if tags, link := list("acme/app/tags/list"); strings.Join(tags, ",") != "B,D,F,a,c,e" || link != "" {
		t.Errorf("listing %v, Link %q", tags, link)
	}
	var got []string
	path := "acme/app/tags/list?n=2"
	for range 4 {
		tags, link := list(path)
		got = append(got, tags...)
		if link == "" {
			break
		}
		next := strings.TrimPrefix(strings.TrimSuffix(link, `>; rel="next"`), "<"+MountPath(repoHub))
		if next == link {
			t.Fatalf("Link %q", link)
		}
		path = next
	}
	if strings.Join(got, ",") != "B,D,F,a,c,e" {
		t.Errorf("paged by the client: %v", got)
	}
}

// TestProxyTagsUpstreamLoops stops at a page whose last tag was already
// seen, so an upstream that answers every last with the same page ends
// the listing instead of spending maxTagPages requests on it.
func TestProxyTagsUpstreamLoops(t *testing.T) {
	e := pagingEnv(t, map[string]string{"": `{"tags":["b","a"]}`, "a": `{"tags":["c","a"]}`})
	rec := e.get(repoHub, "acme/app/tags/list")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tags":["a","b","c"]`) {
		t.Errorf("listing %d %s", rec.Code, rec.Body.String())
	}
}

func TestProxyCorruptCache(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	e.reg.SetReferrers("acme/app", img.Index, fakeupstream.OCIReferrersIndex("a"))
	e.blobs.corrupt = true
	wantError(t, "tag", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusInternalServerError, CodeUnknown)
	wantError(t, "digest", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusInternalServerError, CodeUnknown)
	wantError(t, "tags", e.get(repoHub, "acme/app/tags/list"), http.StatusInternalServerError, CodeUnknown)
	wantError(t, "referrers", e.get(repoHub, "acme/app/referrers/"+img.Index), http.StatusInternalServerError, CodeUnknown)
	func() {
		defer func() {
			if err, _ := recover().(error); !errors.Is(err, http.ErrAbortHandler) {
				t.Errorf("corrupt blob stream: recovered %v, want http.ErrAbortHandler", err)
			}
		}()
		e.get(repoHub, "acme/app/blobs/"+img.Blobs[1])
	}()
}

func TestProxyClientGone(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, MountPath(repoHub)+"acme/app/manifests/1.0", nil)
	req.SetBasicAuth("ci", tokReader)
	rec := httptest.NewRecorder()
	e.handlers[repoHub].ServeHTTP(rec, req)
	if rec.Body.Len() != 0 {
		t.Errorf("a gone client was answered %d %s", rec.Code, rec.Body.String())
	}
	// The fetch carries on detached; this request joins it (or reads what
	// it cached), so it is done before the test's directories go.
	want(t, "next client", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
}

// A cached tag is revalidated with a HEAD and the upstream's
// Docker-Content-Digest: a GET, which Docker Hub counts against the pull
// limit, is sent only when the tag has moved (ADR 0030).
func TestProxyTagRevalidatesWithHead(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = " /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	// The first pull's GETs include the one its bearer challenge answered.
	gets := e.upstreamRequests("GET" + tagPath)
	if h := e.upstreamRequests("HEAD" + tagPath); gets == 0 || h != 0 {
		t.Fatalf("first pull: %d GETs and %d HEADs, want GETs only", gets, h)
	}

	// Past metadata_ttl, tag unchanged: HEADs (the token has expired, so
	// one meets the challenge first), no GET.
	e.clock.Advance(10 * time.Minute)
	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "revalidated", rec, http.StatusOK)
	if rec.Header().Get("Docker-Content-Digest") != img.Index || blob.Sum(rec.Body.Bytes()).String() != img.Index {
		t.Error("revalidated answer is not the cached index")
	}
	if g, h := e.upstreamRequests("GET"+tagPath), e.upstreamRequests("HEAD"+tagPath); g != gets || h == 0 {
		t.Errorf("unchanged tag: %d new GETs and %d HEADs, want HEADs only", g-gets, h)
	}
	heads := e.upstreamRequests("HEAD" + tagPath)
	// Fresh again: nothing goes upstream.
	want(t, "fresh", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	if h := e.upstreamRequests("HEAD" + tagPath); h != heads {
		t.Errorf("a fresh tag asked the upstream again (%d more HEADs)", h-heads)
	}

	// The tag moves: the HEAD names another digest, so the GET follows.
	moved := e.reg.AddImage(t, "acme/app", "1.0", "linux/arm64")
	if moved.Index == img.Index {
		t.Fatal("fixture: the moved tag has the same digest")
	}
	e.clock.Advance(10 * time.Minute)
	rec = e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "moved", rec, http.StatusOK)
	if rec.Header().Get("Docker-Content-Digest") != moved.Index || blob.Sum(rec.Body.Bytes()).String() != moved.Index {
		t.Error("a moved tag was answered with the old index")
	}
	if g, h := e.upstreamRequests("GET"+tagPath), e.upstreamRequests("HEAD"+tagPath); g != gets+1 || h == heads {
		t.Errorf("moved tag: %d new GETs and %d new HEADs, want one GET after a HEAD", g-gets, h-heads)
	}
}

// A cached tag whose stored bytes no longer match their digest is not
// confirmed for ever by HEADs that name that digest: the unreadable copy
// is forgotten and the manifest fetched again, which rewrites the blob,
// also in a store that leaves a blob it already holds as it is.
func TestProxyCorruptTagIsFetchedAgain(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = "GET /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	gets := e.upstreamRequests(tagPath)

	e.clock.Advance(10 * time.Minute)
	e.blobs.corruptStored.Store(true)
	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "corrupt copy", rec, http.StatusOK)
	if blob.Sum(rec.Body.Bytes()).String() != img.Index {
		t.Error("the answer is not the index")
	}
	if n := e.upstreamRequests(tagPath); n != gets+1 {
		t.Errorf("the corrupt copy cost %d GETs of the tag, want 1", n-gets)
	}
	if e.blobs.corruptStored.Load() {
		t.Error("the fetch did not ask the blob store to rewrite the manifest")
	}
	want(t, "repaired copy", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	if n := e.upstreamRequests(tagPath); n != gets+1 {
		t.Errorf("the repaired copy cost %d more GETs of the tag", n-gets-1)
	}
}

// Readers that found a tag's cached copy corrupt share one repair, and a
// reader that comes to repair it after another has done so leaves the
// repaired document where it is.
func TestProxyCorruptTagIsRepairedOnce(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = "GET /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	gets := e.upstreamRequests(tagPath)
	h, req := e.proxies[repoHub], tagRequest("acme/app", "1.0")

	e.blobs.corruptStored.Store(true)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			// Each reader has read the corrupt copy.
			doc, body, err := h.repairTag(t.Context(), req, "acme/app", "1.0")
			if err != nil {
				t.Errorf("repair: %v", err)
				return
			}
			if doc.Digest.String() != img.Index || blob.Sum(body).String() != img.Index {
				t.Errorf("repair answered %s", doc.Digest)
			}
		})
	}
	wg.Wait()
	if n := e.upstreamRequests(tagPath); n != gets+1 {
		t.Errorf("8 readers of a corrupt tag cost %d GETs, want 1", n-gets)
	}

	// A reader that saw the corrupt copy before the repair and acts on it
	// only now: the repaired document is still the cached one.
	doc, _, err := h.repairTag(t.Context(), req, "acme/app", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Result != upstream.CacheHit {
		t.Errorf("a late reader's result is %s, want the repaired copy from the cache", doc.Result)
	}
	if n := e.upstreamRequests(tagPath); n != gets+1 {
		t.Errorf("a late reader cost %d more GETs: it forgot the repaired copy", n-gets-1)
	}
}

// storedSince replaces the cached document of the tag with the one another
// writer would have stored after a fetch of its own at a later time.
func (e *proxyEnv) storedSince(repo, key string) {
	e.t.Helper()
	d, err := e.store.Store.GetDocument(e.t.Context(), repo, key)
	if err != nil {
		e.t.Error(err)
		return
	}
	e.clock.Advance(time.Second)
	d.FetchedAt = e.clock.Now()
	if err := e.store.PutDocument(e.t.Context(), d); err != nil {
		e.t.Error(err)
	}
}

// A document stored between a repair's read of the corrupt copy and its
// delete (by the repair of the handler behind the attestation source, by
// an ordinary refresh, by another replica) is not deleted with it: the
// repair forgets only the copy it read. With the upstream down, the
// document stored since is what answers.
func TestProxyCorruptTagRepairKeepsADocumentStoredSince(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = "GET /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	gets := e.upstreamRequests(tagPath)
	req := tagRequest("acme/app", "1.0")

	e.blobs.corruptStored.Store(true)
	e.store.mu.Lock()
	e.store.beforeForget = func() {
		// Another writer repaired the tag: the bytes are rewritten and
		// its document, of the same digest, is the stored one. Then the
		// upstream goes down.
		e.blobs.corruptStored.Store(false)
		e.storedSince(repoHub, req.Key)
		e.reg.Down(http.StatusServiceUnavailable, "")
	}
	e.store.mu.Unlock()
	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "corrupt copy, repaired by another writer meanwhile", rec, http.StatusOK)
	if blob.Sum(rec.Body.Bytes()).String() != img.Index {
		t.Error("the answer is not the index")
	}
	if n := e.upstreamRequests(tagPath); n != gets {
		t.Errorf("%d GETs of the tag, want none: the document stored since was deleted", n-gets)
	}
	if _, err := e.store.Store.GetDocument(t.Context(), repoHub, req.Key); err != nil {
		t.Errorf("the document stored since: %v", err)
	}
}

// The fetch a repair's read joins after the copy is forgotten was started
// by a request that knows nothing of the corruption. It writes the bytes
// over the corrupt ones all the same, so the tag is repaired by this
// request and one GET, not by the next request and a second.
func TestProxyCorruptTagRepairReachesAJoinedFetch(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = "GET /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	gets := e.upstreamRequests(tagPath)
	h, req := e.proxies[repoHub], tagRequest("acme/app", "1.0")

	e.blobs.corruptStored.Store(true)
	// The other request's fetch waits in the blob store, its body not yet
	// stored, until the repair has come to read the tag again.
	inPut, joined := make(chan struct{}), make(chan struct{})
	other := make(chan error, 1)
	e.blobs.mu.Lock()
	e.blobs.onPut = func() {
		close(inPut)
		<-joined
	}
	e.blobs.mu.Unlock()
	e.store.mu.Lock()
	e.store.afterForget = func() {
		go func() {
			d, err := h.up.Document(context.WithoutCancel(t.Context()), req)
			if err == nil {
				_ = d.Body.Close()
			}
			other <- err
		}()
		<-inPut
		var once sync.Once
		e.store.mu.Lock()
		e.store.onGet = func(key string) {
			if key == req.Key {
				once.Do(func() { close(joined) })
			}
		}
		e.store.mu.Unlock()
	}
	e.store.mu.Unlock()

	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "corrupt copy", rec, http.StatusOK)
	if blob.Sum(rec.Body.Bytes()).String() != img.Index {
		t.Error("the answer is not the index")
	}
	if err := <-other; err != nil {
		t.Errorf("the other request: %v", err)
	}
	if e.blobs.corruptStored.Load() {
		t.Error("the joined fetch did not ask the blob store to rewrite the manifest")
	}
	if n := e.upstreamRequests(tagPath); n != gets+1 {
		t.Errorf("the repair cost %d GETs of the tag, want 1", n-gets)
	}
}

// A copy that is corrupt again after the repair forgot one (another
// replica, which does not rewrite, stored a document over the same bytes;
// a revalidation that began earlier confirmed them) is forgotten in its
// turn, within the same repair.
func TestProxyCorruptTagRepairForgetsACorruptCopyStoredSince(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = "GET /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	gets := e.upstreamRequests(tagPath)
	req := tagRequest("acme/app", "1.0")

	e.blobs.corruptStored.Store(true)
	e.store.mu.Lock()
	e.store.beforeForget = func() { e.storedSince(repoHub, req.Key) }
	e.store.mu.Unlock()
	rec := e.get(repoHub, "acme/app/manifests/1.0")
	want(t, "corrupt copy, stored again meanwhile", rec, http.StatusOK)
	if blob.Sum(rec.Body.Bytes()).String() != img.Index {
		t.Error("the answer is not the index")
	}
	if e.blobs.corruptStored.Load() {
		t.Error("the manifest was not rewritten")
	}
	if n := e.upstreamRequests(tagPath); n != gets+1 {
		t.Errorf("the repair cost %d GETs of the tag, want 1", n-gets)
	}
}

// A store that stays corrupt whatever is written ends the repair after
// repairAttempts fetches: it is an error, not a loop.
func TestProxyCorruptTagRepairGivesUp(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	const tagPath = "GET /v2/acme/app/manifests/1.0"
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	gets := e.upstreamRequests(tagPath)
	e.blobs.corrupt = true
	wantError(t, "tag", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusInternalServerError, CodeUnknown)
	if n := e.upstreamRequests(tagPath); n != gets+repairAttempts {
		t.Errorf("a tag that stays corrupt cost %d GETs, want %d", n-gets, repairAttempts)
	}
}

// A panic during the repair of a corrupt tag is an error for its readers,
// not the end of the process: the repair runs in a goroutine net/http's
// recovery does not cover.
func TestProxyCorruptTagRepairRecoversPanic(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	h, req := e.proxies[repoHub], tagRequest("acme/app", "1.0")

	e.blobs.panicGet.Store(true)
	_, _, err := h.repairTag(t.Context(), req, "acme/app", "1.0")
	if err == nil || !strings.Contains(err.Error(), "panic during repair") {
		t.Fatalf("repair with a panicking blob store: err = %v, want the panic as an error", err)
	}
	e.blobs.panicGet.Store(false)
	if _, _, err := h.repairTag(t.Context(), req, "acme/app", "1.0"); err != nil {
		t.Errorf("repair after the panic: %v", err)
	}
}

// A repair whose blob store has stopped answering ends at its own
// deadline, although it is detached from the request that started it, so
// the next reader of the tag starts a repair instead of joining a stuck
// one.
func TestProxyCorruptTagRepairIsBounded(t *testing.T) {
	e := newProxyEnv(t)
	e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	want(t, "first", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	h, req := e.proxies[repoHub], tagRequest("acme/app", "1.0")
	// The first read of a tag past metadata_ttl and the fetch after the
	// copy is forgotten each get the whole upstream timeout (the default,
	// one minute).
	if want := 2*time.Minute + repairSlack; h.repairTimeout != want {
		t.Fatalf("repairTimeout = %s, want %s: twice the upstream timeout and %s", h.repairTimeout, want, repairSlack)
	}
	h.repairTimeout = 50 * time.Millisecond

	e.blobs.hangGet.Store(true)
	done := make(chan error, 1)
	go func() {
		_, _, err := h.repairTag(context.WithoutCancel(t.Context()), req, "acme/app", "1.0")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("repair with a hanging blob store: err = %v, want its deadline", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a repair with a hanging blob store did not end")
	}
	e.blobs.hangGet.Store(false)
	if _, _, err := h.repairTag(t.Context(), req, "acme/app", "1.0"); err != nil {
		t.Errorf("repair after the stall: %v", err)
	}
}

// The handler behind an oci proxy's attestation source repairs a corrupt
// cached tag like the one that serves the repository: its repair has a
// deadline that has not passed before it starts. So does a handler whose
// repairTimeout was never set.
func TestProxyCorruptTagRepairedByAttestationSource(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	src, err := Format{}.AttestationSource(config.Repository{Name: repoHub}, format.Deps{Upstream: e.proxies[repoHub].up})
	if err != nil {
		t.Fatal(err)
	}
	h := src.(*evidenceSource).st.(proxyEvidence).h
	if _, err := h.manifestByTag(t.Context(), "acme/app", "1.0"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"as constructed", "zero repairTimeout"} {
		e.blobs.corruptStored.Store(true)
		f, err := h.manifestByTag(t.Context(), "acme/app", "1.0")
		if err != nil {
			t.Fatalf("%s: a corrupt tag was not repaired: %v", name, err)
		}
		if f.d.String() != img.Index || e.blobs.corruptStored.Load() {
			t.Errorf("%s: answered %s, still corrupt %v", name, f.d, e.blobs.corruptStored.Load())
		}
		h.repairTimeout = 0
	}
}
