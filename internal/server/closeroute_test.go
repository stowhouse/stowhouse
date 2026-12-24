package server

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil/wasmtest"
	"github.com/stowhouse/stowhouse/internal/wasmpolicy"
)

// TestCloseRouteClosesEngine checks a replaced or removed route gives back
// its policy engine's wasm instance pools, and that a group route, which
// has no engine, closes cleanly.
func TestCloseRouteClosesEngine(t *testing.T) {
	b := wasmtest.Output(`{"verdict":"allow"}`).Bytes()
	path := filepath.Join(t.TempDir(), "plugin.wasm")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	rule := config.Rule{Name: "plugin", Type: config.RuleWASM, OnError: config.FailClosed,
		Params: &config.WASMParams{Module: path, SHA256: hex.EncodeToString(sum[:])}}

	base := wasmpolicy.OpenPools()
	eng, err := policy.New(policy.Options{Repo: "closeroute", Rules: []config.Rule{rule}, Store: newFakeStore()})
	if err != nil {
		t.Fatal(err)
	}
	if n := wasmpolicy.OpenPools(); n != base+1 {
		t.Fatalf("%d pools open, want %d", n, base+1)
	}
	s := &Server{}
	s.closeRoute(&repoRoute{policy: eng})
	if n := wasmpolicy.OpenPools(); n != base {
		t.Errorf("after closeRoute: %d pools open, want %d", n, base)
	}
	s.closeRoute(&repoRoute{}) // a group: no engine
}
