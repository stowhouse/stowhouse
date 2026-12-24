package server

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestBlobGCWiring checks the server pins every Put through the metadata
// store and runs blob garbage collection with the readiness probe blob as
// a root (ADR 0038).
func TestBlobGCWiring(t *testing.T) {
	if ProbeDigest() != blob.Sum(probeContent) {
		t.Fatal("ProbeDigest is not the probe blob's digest")
	}
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.config(t, "public"), store))
	r.waitReady(t)
	info, err := r.srv.blobs.Put(t.Context(), strings.NewReader("pinned"), blob.Digest{})
	if err != nil || info.Pin == 0 {
		t.Fatalf("Put = %+v, %v; want a pin", info, err)
	}
	if x, err := store.ExplainBlob(t.Context(), info.Digest); err != nil || x.LivePins != 1 {
		t.Fatalf("explain = %+v, %v", x, err)
	}
	rep, err := r.srv.blobGC.Do(t.Context(), gc.Request{Trigger: gc.TriggerCLI})
	if err != nil || rep.Mode != meta.GCModeDryRun || rep.Listed < 2 {
		t.Fatalf("run = %+v, %v", rep, err)
	}
	// A root is never marked.
	if x, err := store.ExplainBlob(t.Context(), probeDigest); err != nil || x.Candidate != nil {
		t.Fatalf("probe blob explain = %+v, %v", x, err)
	}
}
