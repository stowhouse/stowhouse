package ui

import (
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRuleFormOmitsFileOnlyTypes checks the rule form does not offer a type
// the runtime rules API refuses (wasm), nor its parameter block.
func TestRuleFormOmitsFileOnlyTypes(t *testing.T) {
	if slices.Contains(ruleTypes(), config.RuleWASM) || slices.Contains(ruleBlocks(), "wasm") {
		t.Errorf("form offers types %v, blocks %v", ruleTypes(), ruleBlocks())
	}
	if !slices.Contains(ruleTypes(), config.RuleMinAge) {
		t.Errorf("form types %v lack %s", ruleTypes(), config.RuleMinAge)
	}
}
