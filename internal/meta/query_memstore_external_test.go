package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryQueries holds testutil.Store to the answers Postgres gives,
// which the query, server and client tests rely on.
func TestInMemoryQueries(t *testing.T) {
	for name, fn := range meta.QueryConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
