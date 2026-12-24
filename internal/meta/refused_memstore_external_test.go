package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryListRefused holds testutil.Store to the ListRefused tests
// Postgres passes, which the API and UI tests rely on.
func TestInMemoryListRefused(t *testing.T) {
	for name, fn := range meta.RefusedConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
