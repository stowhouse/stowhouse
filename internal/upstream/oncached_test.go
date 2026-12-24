package upstream

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestArtifactOnCached checks Options.OnCached is called once per cache
// fill, with the indexed artifact, and never for a hit or a failed fetch.
func TestArtifactOnCached(t *testing.T) {
	f := newFixture(t, nil)
	var calls atomic.Int64
	var size atomic.Int64
	c, err := New(Options{
		Repo: "npm", Config: f.client.cfg, Blobs: f.blobs, Meta: f.meta, HTTPClient: f.srv.Client(), Now: f.clock.Now,
		OnCached: func(a meta.Artifact) { calls.Add(1); size.Store(a.Size) },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.handle(failing(http.StatusNotFound))
	if _, err := c.Artifact(context.Background(), artReq(t)); err == nil {
		t.Fatal("a 404 was served")
	}
	if calls.Load() != 0 {
		t.Fatal("OnCached called for a failed fetch")
	}
	f.clock.Advance(f.client.cfg.NegativeTTL.Std() * 2)
	f.handle(serve(tarball))
	for range 2 { // a fill, then a hit
		a, err := c.Artifact(context.Background(), artReq(t))
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, a.Body)
	}
	if calls.Load() != 1 || size.Load() != int64(len(tarball)) {
		t.Errorf("OnCached calls = %d, size %d", calls.Load(), size.Load())
	}
}
