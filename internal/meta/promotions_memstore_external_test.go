package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryPromotions holds testutil.Store to the promotion conformance
// suite Postgres passes.
func TestInMemoryPromotions(t *testing.T) {
	for name, fn := range meta.PromotionConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
