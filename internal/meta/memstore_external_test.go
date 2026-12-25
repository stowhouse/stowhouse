package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemorySessions holds testutil.Store, which server tests use as
// replicas' shared database, to the session conformance suite Postgres
// passes, so the two cannot drift apart.
func TestInMemorySessions(t *testing.T) {
	for name, fn := range meta.SessionConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryUsers holds testutil.Store to the user, bootstrap and token
// owner conformance suite Postgres passes.
func TestInMemoryUsers(t *testing.T) {
	for name, fn := range meta.UserConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryRoleBindings holds testutil.Store to the role binding
// conformance suite Postgres passes.
func TestInMemoryRoleBindings(t *testing.T) {
	for name, fn := range meta.RoleBindingConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryAccess holds testutil.Store to the conformance suite of
// custom roles, groups of users and bindings with a scope that Postgres
// passes.
func TestInMemoryAccess(t *testing.T) {
	for name, fn := range meta.AccessConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryProjects holds testutil.Store to the conformance suite of
// projects that Postgres passes.
func TestInMemoryProjects(t *testing.T) {
	for name, fn := range meta.ProjectConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemorySCIM holds testutil.Store to the conformance suite of what
// provisioning clients store that Postgres passes.
func TestInMemorySCIM(t *testing.T) {
	for name, fn := range meta.SCIMConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryRuntimeRepositories holds testutil.Store to the
// runtime-repository conformance suite Postgres passes.
func TestInMemoryRuntimeRepositories(t *testing.T) {
	for name, fn := range meta.RuntimeConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryBrowse holds testutil.Store to the browsing conformance
// suite Postgres passes, which the admin API tests rely on.
func TestInMemoryBrowse(t *testing.T) {
	for name, fn := range meta.BrowseConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryHostedIndexes holds testutil.Store to the shared index
// conformance suite Postgres passes, which the hosted apt handler's
// replica tests rely on.
func TestInMemoryHostedIndexes(t *testing.T) {
	for name, fn := range meta.HostedIndexConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryHosted holds testutil.Store to the hosted content and robot
// token conformance suite Postgres passes, which the hosted format
// handlers' tests rely on.
func TestInMemoryHosted(t *testing.T) {
	for name, fn := range meta.HostedConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemorySearch holds testutil.Store to the package search conformance
// suite Postgres passes, so that search behaves the same without Postgres.
func TestInMemorySearch(t *testing.T) {
	for name, fn := range meta.SearchConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryAttestations holds testutil.Store to the attestation
// conformance suite Postgres passes.
func TestInMemoryAttestations(t *testing.T) {
	for name, fn := range meta.AttestationConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryExport holds testutil.Store to the export snapshot
// conformance suite Postgres passes, which the bundle tests rely on.
func TestInMemoryExport(t *testing.T) {
	for name, fn := range meta.ExportConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryFirstSeen holds testutil.Store to the first-seen conformance
// suite Postgres passes, so min-age counts the same without Postgres.
func TestInMemoryFirstSeen(t *testing.T) {
	for name, fn := range meta.FirstSeenConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryPathDates holds testutil.Store to the path date conformance
// suite Postgres passes, so apt handler tests date files the same way.
func TestInMemoryPathDates(t *testing.T) {
	for name, fn := range meta.PathDateConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryDocuments holds testutil.Store to the cached document
// conformance suite Postgres passes.
func TestInMemoryDocuments(t *testing.T) {
	for name, fn := range meta.DocumentConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryExploits holds testutil.Store to the exploit feed and known
// advisory conformance suite Postgres passes, which the policy and server
// tests rely on.
func TestInMemoryExploits(t *testing.T) {
	for name, fn := range meta.ExploitConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
