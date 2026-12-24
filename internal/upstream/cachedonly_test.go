package upstream

import (
	"context"
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestArtifactCachedOnly: under CachedOnly an artifact comes from the
// cache or not at all. Nothing is fetched, whether the artifact was never
// cached or is cached with other content than the request expects.
func TestArtifactCachedOnly(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	req := artReq(t)
	only := CachedOnly(context.Background())

	if _, err := f.client.Artifact(only, req); !errors.Is(err, ErrNotCached) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("not cached: err = %v, want ErrNotCached wrapping ErrNotFound", err)
	}
	if n := f.hits.Load(); n != 0 {
		t.Fatalf("%d upstream requests for an artifact that is not cached, want 0", n)
	}

	a, err := f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, a.Body)
	a, err = f.client.Artifact(only, req)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a.Body); got != tarball || a.Result != CacheHit {
		t.Errorf("cached: body %q result %s", got, a.Result)
	}

	// The cache holds other content than the request expects: a pull
	// would fetch again; a cache-only read finds nothing.
	req.Expect = blob.Sum([]byte("new"))
	f.handle(serve("new"))
	if _, err := f.client.Artifact(only, req); !errors.Is(err, ErrNotCached) {
		t.Errorf("other content: err = %v, want ErrNotCached", err)
	}
	if n := f.hits.Load(); n != 1 {
		t.Errorf("%d upstream requests, want 1 (the plain fetch)", n)
	}

	// Metadata fetched as an artifact is fetched all the same.
	req.Metadata = true
	a, err = f.client.Artifact(only, req)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a.Body); got != "new" || f.hits.Load() != 2 {
		t.Errorf("metadata: body %q after %d upstream requests, want it fetched", got, f.hits.Load())
	}
}
