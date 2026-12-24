package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryBlobScrub runs the blob scrub's conformance suite on the
// in-memory store the gc package's tests use.
func TestInMemoryBlobScrub(t *testing.T) {
	for name, fn := range meta.BlobScrubConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
