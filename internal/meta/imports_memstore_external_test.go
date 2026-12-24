package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryImports holds testutil.Store to the import conformance
// suite Postgres passes.
func TestInMemoryImports(t *testing.T) {
	for name, fn := range meta.ImportConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
