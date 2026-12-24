package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryRetention holds testutil.Store to the retention conformance
// suite Postgres passes.
func TestInMemoryRetention(t *testing.T) {
	for name, fn := range meta.RetentionConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
