package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryReplication holds testutil.Store to the replication
// conformance suite Postgres passes.
func TestInMemoryReplication(t *testing.T) {
	for name, fn := range meta.ReplicationConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
