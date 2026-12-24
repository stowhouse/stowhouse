package server

import (
	"os"
	"testing"

	"github.com/stowhouse/stowhouse/internal/scan"
)

// TestMain runs the scanner sandbox helper when the scan loop re-executes
// this test binary as it would the stowhouse binary (ADR 0051).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == scan.SandboxCommand {
		os.Exit(scan.SandboxMain(os.Args[2:], os.Stderr))
	}
	os.Exit(m.Run())
}
