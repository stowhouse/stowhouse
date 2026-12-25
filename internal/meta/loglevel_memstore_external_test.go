package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryLogLevel holds testutil.Store to the suite Postgres passes.
func TestInMemoryLogLevel(t *testing.T) {
	for name, fn := range meta.LogLevelConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
