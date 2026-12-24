package ui_test

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// uiBlockParams is the parameter block of a rule type only these tests
// register, standing in for the M4 rule types (ADR 0024).
type uiBlockParams struct {
	Allow []string `yaml:"allow"`
}

type uiBlockRule struct{}

func (uiBlockRule) Evaluate(context.Context, *policy.Input) (policy.Outcome, error) {
	return policy.Outcome{Verdict: policy.Allow, Reason: "ok"}, nil
}

func (uiBlockRule) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

func init() {
	config.RegisterRuleType(config.RuleType{
		Name: "ui-test-block", Block: "ui_test_block",
		NewParams: func() any { return &uiBlockParams{} },
		Validate: func(r config.Rule, add func(path, msg string)) {
			if p, _ := r.Params.(*uiBlockParams); p == nil || len(p.Allow) == 0 {
				add("ui_test_block.allow", "must not be empty")
			}
		},
	})
	policy.RegisterRule("ui-test-block", policy.RuleType{
		New: func(config.Rule, policy.RuleDeps) (policy.Rule, error) { return uiBlockRule{}, nil }, StageInvariant: true,
	})
}

// TestRuleFormParameterBlock edits a rule's parameter block as JSON
// through the rule form: shown when a type has a block, parsed strictly,
// validated by the type with the error on the field, and shown on the
// rule page and back in the edit form.
func TestRuleFormParameterBlock(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "new rule form", e.get(t, "/ui/policies/new", admin), http.StatusOK,
		`<textarea id="params" name="params"`, "ui_test_block:", `<option value="ui-test-block">`)

	for _, tc := range []struct {
		what   string
		params string
		want   []string
	}{
		{"not JSON", `{allow`, []string{`id="params-error"`, "not a JSON object"}},
		{"unknown field", `{"deny": []}`, []string{`id="params-error"`, "field deny not found"}},
		{"type validation", `{"allow": []}`, []string{`id="params-error"`, "ui_test_block.allow: must not be empty"}},
	} {
		form := url.Values{"csrf": {csrf}, "name": {"lic"}, "type": {"ui-test-block"}, "on_error": {"fail-closed"}, "params": {tc.params}}
		expect(t, tc.what, e.post(t, "/ui/policies/new", form, admin), http.StatusBadRequest, append([]string{"Not saved."}, tc.want...)...)
	}
	expect(t, "block on a type without one", e.post(t, "/ui/policies/new",
		url.Values{"csrf": {csrf}, "name": {"x"}, "type": {"osv-malicious"}, "params": {`{"allow": ["MIT"]}`}}, admin),
		http.StatusBadRequest, `id="params-error"`, "takes no parameter block")

	form := url.Values{"csrf": {csrf}, "name": {"lic"}, "type": {"ui-test-block"}, "on_error": {"fail-closed"}, "params": {`{"allow": ["MIT"]}`}}
	r := e.post(t, "/ui/policies/new", form, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	got, err := e.srv.Admin().GetRule(t.Context(), "lic")
	if err != nil || !reflect.DeepEqual(got.Config.Params, &uiBlockParams{Allow: []string{"MIT"}}) {
		t.Fatalf("stored rule = %+v, %v", got, err)
	}
	expect(t, "rule page", e.get(t, "/ui/rules/lic", admin), http.StatusOK, "<dt>Parameters</dt>", "&#34;MIT&#34;")
	expect(t, "edit form", e.get(t, "/ui/rules/lic/edit", admin), http.StatusOK, "&#34;allow&#34;: [", "&#34;MIT&#34;")
}
