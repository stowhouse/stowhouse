package upstream

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// setOffline replaces f's client by an offline one on the same cache.
func (f *fixture) setOffline(mutate func(*config.Upstream)) {
	f.t.Helper()
	cfg := testConfig()
	cfg.URL, cfg.Offline = f.srv.URL, true
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(Options{Repo: "npm", Config: cfg, Blobs: f.blobs, Meta: f.meta, HTTPClient: f.srv.Client(), Now: f.clock.Now, Observer: f.obs})
	if err != nil {
		f.t.Fatal(err)
	}
	f.client = c
}

func TestOfflineDocument(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			http.NotFound(w, r)
			return
		}
		serve("doc")(w, r)
	})
	ctx := t.Context()
	doc := func(key string) (*Document, error) {
		return f.client.Document(ctx, DocumentRequest{Key: key, URL: "/" + key})
	}
	if d, err := doc("lib"); err != nil || readAll(t, d.Body) != "doc" {
		t.Fatal(err)
	}
	if _, err := doc("gone"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	f.setOffline(func(u *config.Upstream) { u.MaxStale = 0 })
	hits, before := f.hits.Load(), maps.Clone(f.meta.docs)

	// Fresh: as online, a cached 404 included.
	d, err := doc("lib")
	if err != nil || readAll(t, d.Body) != "doc" || d.Stale || f.obs.lastCache() != CacheHit {
		t.Errorf("fresh: %+v, %v, %s", d, err, f.obs.lastCache())
	}
	if _, err := doc("gone"); !errors.Is(err, ErrNotFound) {
		t.Errorf("fresh 404: %v", err)
	}

	// Far past metadata_ttl and max_stale.
	f.clock.Advance(1000 * time.Hour)
	d, err = doc("lib")
	if err != nil || readAll(t, d.Body) != "doc" || !d.Stale || !errors.Is(d.UpstreamErr, ErrOffline) || f.obs.lastCache() != CacheOffline {
		t.Errorf("old: %+v, %v, %s", d, err, f.obs.lastCache())
	}
	for _, key := range []string{"gone", "never"} {
		if _, err := doc(key); !errors.Is(err, ErrOffline) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: err = %v, want ErrOffline", key, err)
		}
	}
	if _, err := f.client.Document(ctx, DocumentRequest{Key: "lib", URL: "/lib", NoStore: true}); !errors.Is(err, ErrOffline) {
		t.Errorf("NoStore: err = %v", err)
	}
	if !maps.EqualFunc(before, f.meta.docs, func(a, b meta.Document) bool { return a.NotFound == b.NotFound && a.FetchedAt.Equal(b.FetchedAt) }) {
		t.Errorf("being offline changed the cache: %+v, was %+v", f.meta.docs, before)
	}
	if n := f.hits.Load(); n != hits {
		t.Errorf("%d requests reached the upstream", n-hits)
	}
	if len(f.obs.breaker) > 0 {
		t.Errorf("breaker transitions %v", f.obs.breaker)
	}

	// A copy whose body has gone is not a copy.
	digest := f.meta.docs[docKey("npm", "lib")].Digest
	if err := f.blobs.Delete(ctx, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := doc("lib"); !errors.Is(err, ErrOffline) {
		t.Errorf("without its blob: err = %v", err)
	}
}

func TestOfflineArtifactAndPost(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	a, err := f.client.Artifact(t.Context(), artReq(t))
	if err != nil || readAll(t, a.Body) != tarball {
		t.Fatal(err)
	}
	f.setOffline(nil)
	hits := f.hits.Load()
	f.clock.Advance(1000 * time.Hour)
	if a, err = f.client.Artifact(t.Context(), artReq(t)); err != nil || readAll(t, a.Body) != tarball {
		t.Errorf("cached: %v", err)
	}
	other := artReq(t)
	other.Key.Filename, other.URL = "other.tgz", "/other.tgz"
	if _, err := f.client.Artifact(t.Context(), other); !errors.Is(err, ErrOffline) {
		t.Errorf("not cached: err = %v", err)
	}
	if _, err := f.client.Artifact(CachedOnly(t.Context()), other); !errors.Is(err, ErrNotCached) {
		t.Errorf("not cached, cache only: err = %v", err)
	}
	if _, err := f.client.Post(t.Context(), "/audit", []byte("{}"), 100); !errors.Is(err, ErrOffline) {
		t.Errorf("Post: err = %v", err)
	}
	if n := f.hits.Load(); n != hits {
		t.Errorf("%d requests reached the upstream", n-hits)
	}
}

// TestOfflineTransport: whatever asks the client's HTTP client, nothing
// leaves.
func TestOfflineTransport(t *testing.T) {
	f := newFixture(t, nil)
	f.setOffline(nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.client.http.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrOffline) || f.hits.Load() != 0 {
		t.Errorf("err = %v, %d hits", err, f.hits.Load())
	}
}
