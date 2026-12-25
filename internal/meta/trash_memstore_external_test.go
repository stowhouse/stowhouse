package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryTrash holds testutil.Store to the trash conformance suite
// Postgres passes, which the server, admin and retention tests rely on.
func TestInMemoryTrash(t *testing.T) {
	for name, fn := range meta.TrashConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
