package upstream

import (
	"cmp"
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

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeMeta is an in-memory MetaStore. Like the real stores it upserts, and
// it lets a test fail reads.
type fakeMeta struct {
	mu      sync.Mutex
	docs    map[string]meta.Document
	arts    map[string]meta.Artifact
	readErr error
	putErr  error // fails PutArtifact
}

func newFakeMeta() *fakeMeta {
	return &fakeMeta{docs: map[string]meta.Document{}, arts: map[string]meta.Artifact{}}
}

func docKey(repo, key string) string { return repo + "\x00" + key }

func artKey(k meta.ArtifactKey) string {
	return k.Repo + "\x00" + k.Coordinates.String() + "\x00" + k.Filename
}

func (m *fakeMeta) GetDocument(_ context.Context, repo, key string) (meta.Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return meta.Document{}, m.readErr
	}
	d, ok := m.docs[docKey(repo, key)]
	if !ok {
		return meta.Document{}, meta.ErrNotFound
	}
	return d, nil
}

func (m *fakeMeta) PutDocument(_ context.Context, d meta.Document) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.FetchedAt.IsZero() || (d.NotFound != d.Digest.IsZero()) {
		return meta.ErrInvalid
	}
	m.docs[docKey(d.Repo, d.Key)] = d
	return nil
}

func (m *fakeMeta) DeleteDocument(_ context.Context, repo, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.docs, docKey(repo, key))
	return nil
}

func (m *fakeMeta) DeleteDocumentIf(_ context.Context, d meta.Document) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	have, ok := m.docs[docKey(d.Repo, d.Key)]
	if !ok || !meta.SameDocument(have, d) {
		return false, nil
	}
	delete(m.docs, docKey(d.Repo, d.Key))
	return true, nil
}

func (m *fakeMeta) DeleteExpiredNegatives(_ context.Context, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, d := range m.docs {
		if d.NotFound && d.FetchedAt.Before(before) {
			delete(m.docs, k)
			n++
		}
	}
	return n, nil
}

func (m *fakeMeta) ListDocumentKeys(_ context.Context, repo, after string, limit int) ([]meta.DocumentKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []meta.DocumentKey
	for _, d := range m.docs {
		if d.Repo == repo && d.Key > after {
			out = append(out, meta.DocumentKey{Key: d.Key, NotFound: d.NotFound})
		}
	}
	slices.SortFunc(out, func(a, b meta.DocumentKey) int { return strings.Compare(a.Key, b.Key) })
	return out[:min(len(out), limit)], nil
}

func (m *fakeMeta) ExpireDocuments(_ context.Context, repo string, keys []string, to time.Time) (expired, negatives int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range keys {
		k := docKey(repo, key)
		d, ok := m.docs[k]
		switch {
		case !ok:
		case d.NotFound:
			delete(m.docs, k)
			negatives++
		default:
			if d.FetchedAt.After(to) {
				d.FetchedAt = to
				m.docs[k] = d
			}
			expired++
		}
	}
	return expired, negatives, nil
}

func (m *fakeMeta) GetArtifact(_ context.Context, k meta.ArtifactKey) (meta.Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return meta.Artifact{}, m.readErr
	}
	a, ok := m.arts[artKey(k)]
	if !ok {
		return meta.Artifact{}, meta.ErrNotFound
	}
	return a, nil
}

func (m *fakeMeta) PutArtifact(_ context.Context, a meta.Artifact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return m.putErr
	}
	if a.Digest.IsZero() || a.Filename == "" || a.Repo == "" {
		return meta.ErrInvalid
	}
	if old, ok := m.arts[artKey(a.ArtifactKey)]; ok {
		a.CreatedAt = old.CreatedAt
	}
	m.arts[artKey(a.ArtifactKey)] = a
	return nil
}

func (m *fakeMeta) SetArtifactLicences(_ context.Context, a meta.Artifact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return m.putErr
	}
	if old, ok := m.arts[artKey(a.ArtifactKey)]; ok && old.Digest == a.Digest && old.Licences == nil {
		old.Licences = meta.DeclaredLicences(a.Licences)
		m.arts[artKey(a.ArtifactKey)] = old
	}
	return nil
}

func (m *fakeMeta) PathDate(_ context.Context, repo, path string, d blob.Digest, candidate time.Time) (time.Time, error) {
	if err := meta.ValidatePathDate(repo, path, d, candidate); err != nil {
		return time.Time{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return time.Time{}, m.readErr
	}
	return candidate.UTC().Truncate(time.Second), nil
}

func (m *fakeMeta) ListPackageArtifacts(_ context.Context, repo, name string, limit int) ([]meta.Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return nil, m.readErr
	}
	out := []meta.Artifact{}
	for _, a := range m.arts {
		if a.Repo == repo && a.Coordinates.Name == name {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b meta.Artifact) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(a.Filename, b.Filename))
	})
	if limit <= 0 {
		limit = meta.DefaultArtifactLimit
	}
	return out[:min(len(out), limit)], nil
}

func (m *fakeMeta) DigestReferenced(_ context.Context, d blob.Digest) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, doc := range m.docs {
		if doc.Digest == d {
			return true, nil
		}
	}
	for _, a := range m.arts {
		if a.Digest == d {
			return true, nil
		}
	}
	return false, nil
}

func (m *fakeMeta) hasDoc(repo, key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.docs[docKey(repo, key)]
	return ok
}

// clock is a manually advanced clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// recorder is an Observer that records every event.
type recorder struct {
	mu       sync.Mutex
	requests []RequestEvent
	cache    []CacheResult
	breaker  []transition
}

func (r *recorder) ObserveRequest(e RequestEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, e)
}

func (r *recorder) ObserveCache(_ string, _ Kind, res CacheResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache = append(r.cache, res)
}

func (r *recorder) ObserveBreaker(_ string, from, to BreakerState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.breaker = append(r.breaker, transition{from, to})
}

func (r *recorder) lastCache() CacheResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) == 0 {
		return ""
	}
	return r.cache[len(r.cache)-1]
}

// fixture is a Client wired to an httptest upstream whose handler a test
// can swap, a fake metadata store, an fs blob store and a manual clock.
type fixture struct {
	t       *testing.T
	client  *Client
	meta    *fakeMeta
	blobs   blob.Store
	clock   *clock
	obs     *recorder
	srv     *httptest.Server
	hits    atomic.Int64
	mu      sync.Mutex
	handler http.HandlerFunc
}

var t0 = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

func testConfig() config.Upstream {
	return config.Upstream{
		Timeout:     config.Duration(5 * time.Second),
		MetadataTTL: config.Duration(5 * time.Minute),
		MaxStale:    config.Duration(time.Hour),
		NegativeTTL: config.Duration(time.Minute),
		Breaker:     config.Breaker{FailureThreshold: 3, OpenFor: config.Duration(30 * time.Second)},
	}
}

func newFixture(t *testing.T, mutate func(*config.Upstream)) *fixture {
	t.Helper()
	f := &fixture{t: t, meta: newFakeMeta(), clock: &clock{t: t0}, obs: &recorder{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		f.mu.Lock()
		h := f.handler
		f.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(f.srv.Close)

	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })
	f.blobs = blobs

	cfg := testConfig()
	cfg.URL = f.srv.URL
	if mutate != nil {
		mutate(&cfg)
	}
	f.client, err = New(Options{
		Repo:       "npm",
		Config:     cfg,
		Blobs:      blobs,
		Meta:       f.meta,
		HTTPClient: f.srv.Client(),
		Now:        f.clock.Now,
		Version:    "1.2.3",
		Observer:   f.obs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) handle(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handler = h
}

func readAll(t *testing.T, rc io.ReadCloser) string {
	t.Helper()
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// nopBlobs is a blob.Store for tests that never touch it.
type nopBlobs struct{ blob.Store }
