package server

import (
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// TestRuleTypeRegistriesMatch checks every rule type the configuration
// accepts can be built by the policy engine, and the reverse, in the
// binary the server links (ADR 0024): a type registered on one side only
// would validate and then fail at startup or apply.
func TestRuleTypeRegistriesMatch(t *testing.T) {
	cfgTypes := slices.Sorted(slices.Values(config.RuleTypes()))
	if got := policy.RuleTypeNames(); !slices.Equal(cfgTypes, got) {
		t.Errorf("config rule types %v, policy rule types %v", cfgTypes, got)
	}
}

// TestRuleTypeStagesMatch: validation refuses a rule for a stage its type is
// never judged at, going by config.RuleType.Stages, so that must be what the
// engine does.
func TestRuleTypeStagesMatch(t *testing.T) {
	for _, name := range config.RuleTypes() {
		typ, _ := config.LookupRuleType(name)
		for _, s := range config.RuleStages {
			if got, want := typ.JudgesAt(s), policy.TypeJudgesAt(name, s); got != want {
				t.Errorf("%s at %s: config says %t, the engine %t", name, s, got, want)
			}
		}
	}
}
