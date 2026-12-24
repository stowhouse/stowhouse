package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryHeldNames holds testutil.Store to the held name conformance
// suite Postgres passes, which the policy, admin and server tests rely on.
func TestInMemoryHeldNames(t *testing.T) {
	for name, fn := range meta.HeldNameConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
