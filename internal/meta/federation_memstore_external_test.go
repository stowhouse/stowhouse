package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryFederation holds testutil.Store to the federation rule
// conformance suite Postgres passes, which the auth, admin and server
// tests rely on.
func TestInMemoryFederation(t *testing.T) {
	for name, fn := range meta.FederationConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
