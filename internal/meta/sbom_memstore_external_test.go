package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestInMemorySBOMs holds testutil.Store to the SBOM conformance suite
// Postgres passes.
func TestInMemorySBOMs(t *testing.T) {
	for name, fn := range meta.SBOMConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryInspections holds testutil.Store to the content inspection
// conformance suite Postgres passes.
func TestInMemoryInspections(t *testing.T) {
	for name, fn := range meta.InspectionConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}

// TestInMemoryScans holds testutil.Store to the scan conformance suite
// Postgres passes.
func TestInMemoryScans(t *testing.T) {
	for name, fn := range meta.ScanConformance {
		t.Run(name, func(t *testing.T) { fn(t, meta.AutoPin(testutil.NewStore())) })
	}
}
