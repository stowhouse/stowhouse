package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryBuilds holds testutil.Store to the build record suite Postgres
// passes, which the builds, retention and server tests rely on.
func TestInMemoryBuilds(t *testing.T) {
	for name, fn := range meta.BuildConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
