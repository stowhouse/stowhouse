package meta

import "testing"

// FederationConformance exposes the federation rule tests the way
// OCIConformance does, for the in-memory store server tests use as
// replicas' shared database.
var FederationConformance = map[string]func(t *testing.T, s Store){
	"FederationRules":          testFederationRules,
	"FederationRuleValidation": testFederationRuleValidation,
	"FederationRuleConcurrent": testFederationRuleConcurrent,
	"FederationRuleRecreate":   testFederationRuleRecreate,
}
