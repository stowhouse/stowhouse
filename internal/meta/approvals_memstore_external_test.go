package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemoryPolicyApprovals holds testutil.Store to the runtime approval
// conformance suite Postgres passes, which the admin, API and server
// tests rely on.
func TestInMemoryPolicyApprovals(t *testing.T) {
	for name, fn := range meta.PolicyApprovalConformance {
		t.Run(name, func(t *testing.T) { fn(t, testutil.NewStore()) })
	}
}
