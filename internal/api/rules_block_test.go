package api_test

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// apiBlockParams is the parameter block of a rule type only these tests
// register, standing in for the M4 rule types (ADR 0024).
type apiBlockParams struct {
	Allow []string `yaml:"allow"`
}

func init() {
	config.RegisterRuleType(config.RuleType{
		Name: "api-test-block", Block: "api_test_block",
		NewParams: func() any { return &apiBlockParams{} },
	})
}

// TestRuleParameterBlock checks the rules API takes and serves a rule's
// parameter block with the file's field names, and refuses unknown fields
// in it.
func TestRuleParameterBlock(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	rule := map[string]any{"name": "lic", "type": "api-test-block", "api_test_block": map[string]any{"allow": []string{"MIT"}}}
	r := e.do(t, http.MethodPost, "/api/v1/rules", h, rule)
	expect(t, "create", r, http.StatusCreated, "")
	got, _ := getRule(t, e, "lic")
	if want := map[string]any{"allow": []any{"MIT"}}; !reflect.DeepEqual(got.Config["api_test_block"], want) {
		t.Errorf("served block = %#v, want %#v", got.Config["api_test_block"], want)
	}
	bad := map[string]any{"name": "lic2", "type": "api-test-block", "api_test_block": map[string]any{"deny": []string{"GPL"}}}
	expect(t, "unknown block field", e.do(t, http.MethodPost, "/api/v1/rules", h, bad), http.StatusBadRequest, "")
	wrong := map[string]any{"name": "lic3", "type": "min-age", "min_age": "1h", "api_test_block": map[string]any{}}
	expect(t, "block on another type", e.do(t, http.MethodPost, "/api/v1/rules", h, wrong), http.StatusBadRequest, "api_test_block")
}
