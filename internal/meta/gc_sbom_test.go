package meta

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// testSBOMVersusDeleting stores an SBOM whose document GC is deleting:
// A has decided on the digest, so neither an existing-reference claim nor
// a pin taken before can prove it present. The write is refused with
// ErrBlobUnpinned and stores nothing; once the delete is done, a new
// upload (a forced pin, as a Put after a delete takes) stores it.
func testSBOMVersusDeleting(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "document")
	early, _ := gcPin(t, s, d, gcShort)
	gcWait()
	run, dc := gcDeleting(t, s, d, time.Hour)
	sb := testSBOM(t, "npm:@acme/lib@1.0.0", "artifact", "document")
	sb.DocumentDigest = d
	for _, pin := range []blob.PinID{0, early} {
		sb.Pin = pin
		if _, _, err := s.PutSBOM(ctx, sb, sbomComponents); !errors.Is(err, ErrBlobUnpinned) {
			t.Fatalf("pin %d during the delete: %v, want ErrBlobUnpinned", pin, err)
		}
	}
	if got, err := s.ListSBOMsByDigest(ctx, sb.ArtifactDigest); err != nil || len(got) != 0 {
		t.Fatalf("a refused SBOM was stored: %+v, %v", got, err)
	}
	if err := s.FinishBlobDelete(ctx, run, d, dc.Deadline); err != nil {
		t.Fatal(err)
	}
	if refs := blobRefs(t, s, d); len(refs) != 0 {
		t.Fatalf("references to the deleted document: %v", refs)
	}
	p, force := gcPin(t, s, d, time.Hour)
	if !force {
		t.Fatal("the pin after the delete does not force the upload")
	}
	sb.Pin = p
	if _, created, err := s.PutSBOM(ctx, sb, sbomComponents); err != nil || !created {
		t.Fatalf("upload after the delete: created %t, %v", created, err)
	}
}

// testSBOMKeepsDocument: a stored SBOM keeps its document blob: once the
// upload's pin is dead, M refuses the digest, explain names
// sboms.document_digest, and the reference scan lists it.
func testSBOMKeepsDocument(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "document")
	p, release := gcPinHeld(t, s, d)
	sb := testSBOM(t, "npm:@acme/lib@1.0.0", "artifact", "document")
	sb.DocumentDigest, sb.Pin = d, p
	if _, _, err := s.PutSBOM(ctx, sb, sbomComponents); err != nil {
		t.Fatal(err)
	}
	release()
	if n, err := s.MarkBlobs(ctx, []GCMark{{Digest: d, Size: sb.DocumentSize, MTime: t0}}); err != nil || n != 0 {
		t.Fatalf("mark of a referenced document = %d, %v", n, err)
	}
	if refs := blobRefs(t, s, d); !slices.Contains(refs, "sboms.document_digest") {
		t.Fatalf("explain references = %v", refs)
	}
	got, err := s.ListReferencedDigests(ctx, blob.Digest{}, 100)
	if err != nil || !slices.Contains(got, d) {
		t.Fatalf("referenced digests = %v, %v", got, err)
	}
}
