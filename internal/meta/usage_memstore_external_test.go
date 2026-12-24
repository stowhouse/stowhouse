package meta_test

import (
	"context"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryUsage holds testutil.Store to the usage conformance suite
// Postgres passes.
func TestInMemoryUsage(t *testing.T) {
	for name, fn := range meta.UsageConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryUnsizedBlobLinks covers the in-memory store's stand-in for
// links written before sizes were recorded.
func TestInMemoryUnsizedBlobLinks(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	link := func(name, content string) blob.Digest {
		t.Helper()
		d := blob.Sum([]byte(content))
		if err := meta.AutoPin(s).LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "oci", Name: name, Digest: d, Size: int64(len(content)),
			CreatedAt: time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC), CreatedBy: "ci"}); err != nil {
			t.Fatal(err)
		}
		return d
	}
	a, b := link("a", "aaaa"), link("b", "bb")
	if s.UnsizeBlobLink("oci", "missing", a) {
		t.Fatal("UnsizeBlobLink of a missing link reported true")
	}
	if !s.UnsizeBlobLink("oci", "a", a) || !s.UnsizeBlobLink("oci", "b", b) {
		t.Fatal("UnsizeBlobLink of a link reported false")
	}
	if u, _ := s.GetUsage(ctx, "oci"); u.Bytes != 0 || u.Files != 2 {
		t.Fatalf("usage with unmeasured links = %+v", u)
	}
	first, err := s.UnsizedBlobLinks(ctx, meta.UnsizedBlobLink{}, 1)
	if err != nil || len(first) != 1 || first[0].Name != "a" {
		t.Fatalf("UnsizedBlobLinks page 1 = %+v, %v", first, err)
	}
	rest, err := s.UnsizedBlobLinks(ctx, first[0], 0)
	if err != nil || len(rest) != 1 || rest[0].Name != "b" {
		t.Fatalf("UnsizedBlobLinks page 2 = %+v, %v", rest, err)
	}
	if err := s.SetBlobLinkSize(ctx, first[0], 4); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBlobLinkSize(ctx, first[0], 40); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.GetUsage(ctx, "oci"); u.Bytes != 4 {
		t.Fatalf("usage after measuring = %+v, want 4 bytes", u)
	}
	if err := s.DeleteOCIBlobLink(ctx, "oci", "b", b); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.UnsizedBlobLinks(ctx, meta.UnsizedBlobLink{}, 0); len(left) != 0 {
		t.Fatalf("a deleted link is still unmeasured: %+v", left)
	}
}
