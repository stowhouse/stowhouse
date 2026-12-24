package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryReleases holds testutil.Store to the release suite Postgres
// passes, which the releases and server tests rely on.
func TestInMemoryReleases(t *testing.T) {
	for name, fn := range meta.ReleaseConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
