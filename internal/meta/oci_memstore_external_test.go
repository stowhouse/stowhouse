package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryOCI holds testutil.Store to the oci conformance suite
// Postgres passes, which the oci format handler's tests rely on.
func TestInMemoryOCI(t *testing.T) {
	for name, fn := range meta.OCIConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
