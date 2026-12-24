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
	"sync/atomic"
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
)

// Tokens of the test configuration.
const (
	tokReader = "stw_oci_reader" // read on every repository
	tokScoped = "stw_oci_scoped" // read on acme/* images
	tokWriter = "stw_oci_writer" // read and write on every repository
	tokAdmin  = "stw_oci_admin"  // read, write and delete on every repository
	tokAcme   = "stw_oci_acme"   // read and write on acme/* images
	tokImages = "stw_oci_images" // read, write and delete on images only
)

// Test repositories, all oci and hosted.
const (
	repoImages = "images" // no rules
	repoAged   = "aged"   // min-age 7d, enforcing
	repoDry    = "dry"    // min-age 7d, dry-run
	repoFrozen = "frozen" // v* tags immutable, 64-byte blobs
	repoRO     = "ro"     // read_only
)

// members resolves repositories to the env's handlers, as the server's
// router does for groups and cross-repository mounts.
type members struct{ e *env }

func (m members) Member(name string) (format.Member, bool) {
	h, ok := m.e.handlers[name]
	if !ok {
		return format.Member{}, false
	}
	return format.Member{Name: name, Type: config.TypeHosted, Format: config.FormatOCI, Handler: h}, true
}

// failingStore is testutil.Store whose oci reads fail with err when it is
// set, each only when its method's name is in failing.
type failingStore struct {
	*testutil.Store
	err     error
	failing map[string]bool
}

func (s *failingStore) fail(method string) error {
	if s.err != nil && s.failing[method] {
		return s.err
	}
	return nil
}

func (s *failingStore) GetOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error) {
	if err := s.fail("GetOCITag"); err != nil {
		return blob.Digest{}, err
	}
	return s.Store.GetOCITag(ctx, repo, name, tag)
}

func (s *failingStore) GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, error) {
	if err := s.fail("GetOCIManifest"); err != nil {
		return meta.OCIManifest{}, err
	}
	return s.Store.GetOCIManifest(ctx, repo, name, d)
}

func (s *failingStore) GetOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIBlobLink, error) {
	if err := s.fail("GetOCIBlobLink"); err != nil {
		return meta.OCIBlobLink{}, err
	}
	return s.Store.GetOCIBlobLink(ctx, repo, name, d)
}

func (s *failingStore) ListOCITags(ctx context.Context, f meta.OCITagFilter) ([]string, error) {
	if err := s.fail("ListOCITags"); err != nil {
		return nil, err
	}
	return s.Store.ListOCITags(ctx, f)
}

func (s *failingStore) HasOCIName(ctx context.Context, repo, name string) (bool, error) {
	if err := s.fail("HasOCIName"); err != nil {
		return false, err
	}
	return s.Store.HasOCIName(ctx, repo, name)
}

// brokenBlobs is a blob store whose Get streams failing content when
// broken is set, and content that fails its digest check at its end, as
// the stores report corruption, when corrupt is set.
//
// It reads ranges as the store it wraps does (blob.RangeGetter). A ranged
// read is not checked against the digest, so corrupt does not fail it;
// it fails when broken or rangeFails is set. gets and ranges count the
// reads of each kind.
type brokenBlobs struct {
	blob.Store
	broken, corrupt bool
	// corruptStored makes every Get corrupt until a Put asks for its
	// content to be rewritten (blob.WithRewrite), as an object corrupted
	// in S3 stays corrupt until it is uploaded again: a plain Put of
	// content that is already stored uploads nothing there.
	corruptStored atomic.Bool
	// panicGet makes Get panic; hangGet makes it wait for its context to
	// end and return that error, as a store that has stopped answering.
	panicGet, hangGet atomic.Bool
	rangeFails        bool
	resized           bool // Get and GetRange report another size
	// statShort makes Stat report a blob that many bytes shorter, as a
	// store does that kept a truncated blob when it was put again, or
	// whose blob was truncated after the put.
	statShort    int64
	gets, ranges atomic.Int64
	// onPut, when set, runs once at the start of the next Put.
	mu    sync.Mutex
	onPut func()
}

func (b *brokenBlobs) Put(ctx context.Context, r io.Reader, expect blob.Digest) (blob.Info, error) {
	b.mu.Lock()
	onPut := b.onPut
	b.onPut = nil
	b.mu.Unlock()
	if onPut != nil {
		onPut()
	}
	info, err := b.Store.Put(ctx, r, expect)
	if err == nil && blob.Rewrite(ctx) {
		b.corruptStored.Store(false)
	}
	return info, err
}

func (b *brokenBlobs) GetRange(ctx context.Context, d blob.Digest, offset, length int64) (io.ReadCloser, blob.Info, error) {
	b.ranges.Add(1)
	if b.broken || b.rangeFails {
		return nil, blob.Info{}, io.ErrUnexpectedEOF
	}
	rc, info, err := b.Store.(blob.RangeGetter).GetRange(ctx, d, offset, length)
	if b.resized {
		info.Size++
	}
	return rc, info, err
}

// wholeBlobs hides a store's ranged read.
type wholeBlobs struct{ blob.Store }

// corruptReader passes r and reports a digest mismatch instead of its end.
type corruptReader struct{ io.ReadCloser }

func (c corruptReader) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		err = blob.ErrDigestMismatch
	}
	return n, err
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (errReader) Close() error             { return nil }

func (b *brokenBlobs) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	info, err := b.Store.Stat(ctx, d)
	info.Size -= b.statShort
	return info, err
}

func (b *brokenBlobs) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	b.gets.Add(1)
	if b.broken {
		return errReader{}, blob.Info{}, nil
	}
	if b.panicGet.Load() {
		panic("brokenBlobs: Get")
	}
	if b.hangGet.Load() {
		<-ctx.Done()
		return nil, blob.Info{}, ctx.Err()
	}
	rc, info, err := b.Store.Get(ctx, d)
	if err == nil && (b.corrupt || b.corruptStored.Load()) {
		rc = corruptReader{rc}
	}
	if b.resized {
		info.Size++
	}
	return rc, info, err
}

// env is a set of oci hosted repositories behind the authentication
// middleware the server mounts them with, and the error translation of
// the server's /v2/ router.
type env struct {
	t        testing.TB
	cfg      *config.Config
	store    *failingStore
	blobs    *brokenBlobs
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handlers map[string]http.Handler
	// deps are the handlers' dependencies but Policy, for gate.
	deps format.Deps
	// now is the handlers' clock; nil keeps time.Now.
	now func() time.Time
}

// fakeClock is a manually advanced clock safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// freezeClock rebuilds every handler on a clock stopped at the present,
// which moves only when the test advances it.
func (e *env) freezeClock() *fakeClock {
	e.t.Helper()
	clk := &fakeClock{t: time.Now()}
	e.now = clk.Now
	for _, repo := range e.cfg.Repositories {
		e.mount(repo.Name, e.cfg.RulesFor(repo), e.cfg.DryRunFor(repo))
	}
	return clk
}

// setVar sets *p to v until the test ends. Tests that change package
// variables do not run in parallel.
func setVar[T any](t testing.TB, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func newEnv(t testing.TB, anonymous bool) *env {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: aged, format: oci, type: hosted, policy: [min-age]}
  - {name: dry, format: oci, type: hosted, policy: [min-age], dry_run: true}
  - {name: frozen, format: oci, type: hosted, hosted: {max_upload_bytes: 64}, oci: {immutable_tags: ["v*"]}}
  - {name: ro, format: oci, type: hosted, hosted: {deployment: read_only}}
  - {name: quota, format: oci, type: hosted, quota: {max_bytes: 30}}
  - {name: nsquota, format: oci, type: hosted, quota: {namespaces: {team: 30}}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
auth:
  anonymous_read: %t
  tokens:
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read], paths: ["acme/*"]}
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: admin, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: acme, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme/*"]}
    - {name: imgs, sha256: %s, repositories: [images], scopes: [read, write, delete]}
`, anonymous, auth.Hash(tokReader), auth.Hash(tokScoped), auth.Hash(tokWriter), auth.Hash(tokAdmin), auth.Hash(tokAcme), auth.Hash(tokImages))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	// Tests send short chunks; TestUploadLimits checks the minimum.
	setVar(t, &minChunkBytes, 1)
	e := &env{t: t, cfg: cfg, store: &failingStore{Store: testutil.NewStore()}, audit: &testutil.SyncBuffer{},
		registry: metrics.NewRegistry(), handlers: map[string]http.Handler{}}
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
	e.deps = format.Deps{Hosted: e.store, OCI: e.store, Blobs: e.blobs, Audit: rec, Metrics: m, Auth: authn, Members: members{e}, Usage: e.store}
	for _, repo := range cfg.Repositories {
		e.mount(repo.Name, cfg.RulesFor(repo), cfg.DryRunFor(repo))
	}
	return e
}

// mount (re)builds the handler of repo with a policy engine of rules.
func (e *env) mount(repo string, rules []config.Rule, dryRun bool) {
	e.t.Helper()
	r, ok := e.cfg.Repository(repo)
	if !ok {
		e.t.Fatalf("no repository %s", repo)
	}
	eng, err := policy.New(policy.Options{Repo: repo, Rules: rules, Store: e.store, DryRun: dryRun})
	if err != nil {
		e.t.Fatal(err)
	}
	deps := e.deps
	deps.Policy = eng
	h, err := Format{}.NewHostedHandler(r, deps)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.now != nil {
		h.(*Handler).now = e.now
	}
	e.handlers[repo] = TranslateErrors(deps.Auth.WritableMiddleware(repo, h))
}

// gate rebuilds repo's handler with testutil.PublishGateRule, which
// refuses publishes of names containing "blocked", in dry run or not.
func (e *env) gate(repo string, dryRun bool) {
	e.t.Helper()
	e.mount(repo, []config.Rule{testutil.PublishGateRule()}, dryRun)
}

// do sends method to /v2/<repo>/<path> with token (none if "") and hdr
// pairs.
func (e *env) do(method, repo, path, token string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, MountPath(repo)+path, nil)
	if token != "" {
		req.SetBasicAuth("ci", token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

func (e *env) get(repo, path, token string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodGet, repo, path, token, hdr...)
}

// putBlob stores content in the blob store and links it under name with
// its size, as an upload does.
func (e *env) putBlob(repo, name, content string) blob.Digest {
	e.t.Helper()
	return e.linkBlob(repo, name, content, int64(len(content)))
}

// linkBlob stores content in the blob store and links it under name with
// size: 0 for a link not measured yet, as one written before sizes were
// recorded.
func (e *env) linkBlob(repo, name, content string, size int64) blob.Digest {
	e.t.Helper()
	ctx := e.t.Context()
	d := blob.Sum([]byte(content))
	info, err := e.blobs.Put(ctx, strings.NewReader(content), d)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: repo, Name: name, Digest: d, CreatedAt: time.Now(), CreatedBy: "seed", Size: size, Pin: info.Pin}); err != nil {
		e.t.Fatal(err)
	}
	return d
}

// putManifest stores body as a manifest of name, tagged tag (none if ""),
// stored at at, the way a push will: its blob, then its row.
func (e *env) putManifest(repo, name, tag, mediaType, body string, at time.Time) blob.Digest {
	e.t.Helper()
	ctx := e.t.Context()
	m, err := ParseManifest(mediaType, []byte(body))
	if err != nil {
		e.t.Fatalf("seed manifest: %v", err)
	}
	d := blob.Sum([]byte(body))
	info, err := e.blobs.Put(ctx, strings.NewReader(body), d)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.store.PutOCIManifest(ctx, meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: repo, Name: name, Digest: d, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
			Subject: m.Subject, Size: int64(len(body))},
		Refs: m.Refs(), Tag: tag, Actor: "seed", Time: at, Pin: info.Pin,
	})
	if err != nil {
		e.t.Fatalf("seed manifest: %v", err)
	}
	return d
}

// pushImage seeds an image of name with one layer, tagged tag, and
// returns its manifest's digest and body.
func (e *env) pushImage(repo, name, tag string, at time.Time) (blob.Digest, string) {
	e.t.Helper()
	cfg := e.putBlob(repo, name, `{"architecture":"amd64","os":"linux"}`)
	layer := e.putBlob(repo, name, "layer of "+name)
	body := imageManifest(cfg, layer)
	return e.putManifest(repo, name, tag, MediaTypeImageManifest, body, at), body
}

// imageManifest is an OCI image manifest of a config and layers, each of
// size 1.
func imageManifest(cfg blob.Digest, layers ...blob.Digest) string {
	var ls []string
	for _, l := range layers {
		ls = append(ls, fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":1}`, l))
	}
	return fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":1},"layers":[%s]}`,
		MediaTypeImageManifest, cfg, strings.Join(ls, ","))
}

// want fails unless rec has status code.
func want(t testing.TB, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %s", what, rec.Code, code, rec.Body.String())
	}
}

// wantError fails unless rec has status code and the spec's error body
// with errCode.
func wantError(t testing.TB, what string, rec *httptest.ResponseRecorder, code int, errCode string) {
	t.Helper()
	want(t, what, rec, code)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("%s: Content-Type %q", what, ct)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Errors) != 1 || body.Errors[0].Code != errCode {
		t.Errorf("%s: body %s (%v), want code %s", what, rec.Body.String(), err, errCode)
	}
}

func (e *env) metrics() string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	return b.String()
}
