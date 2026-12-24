package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// testParams is the parameter block of the rule types the tests register.
type testParams struct {
	Allow []string          `yaml:"allow"`
	Limit int               `yaml:"limit,omitempty"`
	Inner *testInner        `yaml:"inner,omitempty"`
	Items []testInner       `yaml:"items,omitempty"`
	Tags  map[string]string `yaml:"tags,omitempty"`
}

type testInner struct {
	Name string `yaml:"name"`
}

type otherParams struct {
	On bool `yaml:"on"`
}

// withTestRuleTypes registers two block-carrying rule types for the test
// and restores the built-in registry afterwards, so that other tests (and
// testdata/rules.golden) see only the built-in types.
func withTestRuleTypes(t testing.TB) {
	t.Helper()
	ruleTypes.mu.Lock()
	saved := slices.Clone(ruleTypes.list)
	ruleTypes.mu.Unlock()
	t.Cleanup(func() {
		ruleTypes.mu.Lock()
		ruleTypes.list = saved
		ruleTypes.mu.Unlock()
	})
	RegisterRuleType(RuleType{
		Name:      "test-block",
		Block:     "test_block",
		NewParams: func() any { return &testParams{} },
		Validate: func(r Rule, add func(path, msg string)) {
			p, _ := r.Params.(*testParams)
			if p == nil {
				add("test_block", "required for type test-block")
				return
			}
			if p.Limit < 0 {
				add("test_block.limit", "must not be negative")
			}
		},
	})
	RegisterRuleType(RuleType{Name: "test-other", Block: "test_other", NewParams: func() any { return &otherParams{} }})
}

func TestRegisterRuleType(t *testing.T) {
	withTestRuleTypes(t)
	if got := RuleTypes(); !slices.Equal(got, []string{RuleOSVMalicious, RuleMinAge, RuleDependencyConfusion, RuleLicence, RuleOSVVulnerability, RulePackageList, RuleVulnerability, RuleWASM, "test-block", "test-other"}) {
		t.Errorf("RuleTypes() = %v", got)
	}
	if rt, ok := LookupRuleType("test-block"); !ok || rt.Block != "test_block" {
		t.Errorf("LookupRuleType = %+v, %v", rt, ok)
	}
	if _, ok := LookupRuleType("nope"); ok {
		t.Error("LookupRuleType(nope) found a type")
	}
	np := func() any { return &otherParams{} }
	for name, rt := range map[string]RuleType{
		"empty name":       {},
		"block, no params": {Name: "x1", Block: "x1"},
		"block is a field": {Name: "x2", Block: "min_age", NewParams: np},
		"duplicate name":   {Name: RuleMinAge},
		"duplicate block":  {Name: "x3", Block: "test_block", NewParams: np},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			RegisterRuleType(rt)
		})
	}
}

func TestOrList(t *testing.T) {
	if got := orList([]string{"a", "b"}); got != "a or b" {
		t.Errorf("two: %q", got)
	}
	if got := orList([]string{"a", "b", "c"}); got != "one of a, b, c" {
		t.Errorf("three: %q", got)
	}
}

func TestRuleBlockParse(t *testing.T) {
	withTestRuleTypes(t)
	file := minimal + `
policy:
  rules:
    - name: blk
      type: test-block
      test_block:
        allow: [MIT, Apache-2.0]
        limit: 3
        inner: {name: i}
        items: [{name: a}]
`
	cfg := mustParse(t, file)
	r, _ := cfg.Rule("blk")
	want := &testParams{Allow: []string{"MIT", "Apache-2.0"}, Limit: 3, Inner: &testInner{Name: "i"}, Items: []testInner{{Name: "a"}}}
	if !reflect.DeepEqual(r.Params, want) {
		t.Errorf("params = %#v, want %#v", r.Params, want)
	}

	for name, tt := range map[string]struct {
		rules string
		want  string // substring of the error
	}{
		"unknown block field": {"    - name: a\n      type: test-block\n      test_block: {allow: [], nope: 1}\n",
			"line 16: field nope not found in type config.testParams"},
		"unknown nested field": {"    - name: a\n      type: test-block\n      test_block:\n        items: [{name: a, x: 1}]\n",
			"line 17: field x not found in type config.testInner"},
		"wrong block value type": {"    - name: a\n      type: test-block\n      test_block: {limit: lots}\n",
			"cannot unmarshal !!str `lots` into int"},
		"duplicate block": {"    - name: a\n      type: test-block\n      test_block: {}\n      test_block: {}\n",
			`line 17: mapping key "test_block" already defined at line 16`},
		"two blocks": {"    - name: a\n      type: test-block\n      test_block: {}\n      test_other: {}\n",
			"line 17: a rule has one parameter block, not both test_block and test_other"},
		"unknown field beside a block": {"    - name: a\n      type: test-block\n      test_block: {}\n      what: 1\n",
			"line 17: field what not found in type config.Rule"},
		"block on the wrong type": {"    - name: a\n      type: test-other\n      test_block: {}\n",
			"policy.rules[0].test_block: set only for type test-block"},
		"missing block": {"    - name: a\n      type: test-block\n",
			"policy.rules[0].test_block: required for type test-block"},
		"empty block is no block": {"    - name: a\n      type: test-block\n      test_block:\n",
			"policy.rules[0].test_block: required for type test-block"},
		"null block is no block": {"    - name: a\n      type: test-block\n      test_block: null\n",
			"policy.rules[0].test_block: required for type test-block"},
		"null block twice": {"    - name: a\n      type: test-block\n      test_block: ~\n      test_block: {}\n",
			`mapping key "test_block" already defined`},
		"type validation": {"    - name: a\n      type: test-block\n      test_block: {limit: -1}\n",
			"policy.rules[0].test_block.limit: must not be negative"},
		"type list": {"    - name: a\n      type: nope\n",
			`policy.rules[0].type: must be one of osv-malicious, min-age, dependency-confusion, licence, osv-vulnerability, package-list, vulnerability, wasm, test-block, test-other, got "nope"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimal + "\npolicy:\n  rules:\n" + tt.rules))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestRuleBlockValidateParams(t *testing.T) {
	withTestRuleTypes(t)
	cfg := mustParse(t, runtimeBase)
	_, err := cfg.MergeRuntimeRule(Rule{Name: "x", Type: RuleOSVMalicious, Params: &struct{ A int }{}})
	if !slices.Equal(fieldPaths(err), []string{"type"}) || !strings.Contains(err.Error(), "belong to no rule type") {
		t.Errorf("unregistered params: %v", err)
	}
	eff, err := cfg.MergeRuntimeRule(Rule{Name: "x", Type: "test-block", Params: &testParams{Allow: []string{"MIT"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cfg.MergeRuntimeRule(Rule{Name: "x", Type: "test-block", Params: &testParams{Limit: -2}})
	if !slices.Equal(fieldPaths(err), []string{"test_block.limit"}) {
		t.Errorf("runtime block validation: %v", err)
	}

	// JSON round trip, as runtime rules are stored and served.
	b, err := MarshalRuleJSON(eff)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"dry_run":false,"name":"x","on_error":"fail-closed","test_block":{"allow":["MIT"]},"type":"test-block"}`; string(b) != want {
		t.Errorf("JSON = %s, want %s", b, want)
	}
	back, err := ParseRuleJSON(b)
	if err != nil || !reflect.DeepEqual(back, eff) {
		t.Errorf("round trip = %+v, %v; want %+v", back, err, eff)
	}
	if _, err := ParseRuleJSON([]byte(`{"name":"x","test_block":{"zzz":1}}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown block field in JSON: %v", err)
	}

	// The YAML export carries the block and parses back.
	y, err := MarshalRulesYAML([]Rule{eff})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(y), "      test_block:\n        allow:\n          - MIT\n") {
		t.Errorf("YAML export:\n%s", y)
	}
	got := mustParse(t, minimal+string(y))
	if !reflect.DeepEqual(got.Policy.Rules, []Rule{eff}) {
		t.Errorf("exported rules parse to %+v", got.Policy.Rules)
	}

	if _, err := MarshalRuleJSON(Rule{Name: "x", Params: &struct{}{}}); err == nil {
		t.Error("MarshalRuleJSON of unregistered params succeeded")
	}
}

func TestRuleParamsJSON(t *testing.T) {
	withTestRuleTypes(t)
	for _, tt := range []struct {
		r    Rule
		want string
	}{
		{Rule{Name: "a", Type: RuleMinAge, MinAge: Duration(72 * time.Hour), OnError: FailOpen, DryRun: true}, `{"min_age":"72h0m0s"}`},
		{Rule{Name: "a", Type: RuleOSVMalicious, OnError: FailClosed}, `{}`},
		{Rule{Name: "a", Type: "test-block", Params: &testParams{Tags: map[string]string{"z": "1", "a": "2"}, Allow: []string{"x"}}},
			`{"test_block":{"allow":["x"],"tags":{"a":"2","z":"1"}}}`},
	} {
		got, err := RuleParamsJSON(tt.r)
		if err != nil || string(got) != tt.want {
			t.Errorf("RuleParamsJSON(%+v) = %s, %v; want %s", tt.r, got, err, tt.want)
		}
	}
	if _, err := RuleParamsJSON(Rule{Name: "a", Params: 7}); err == nil {
		t.Error("unregistered params encoded")
	}
}

func TestParseRuleParams(t *testing.T) {
	withTestRuleTypes(t)
	p, err := ParseRuleParams("test-block", []byte(` {"allow": ["MIT"], "limit": 2} `))
	if err != nil || !reflect.DeepEqual(p, &testParams{Allow: []string{"MIT"}, Limit: 2}) {
		t.Errorf("ParseRuleParams = %#v, %v", p, err)
	}
	if p, err := ParseRuleParams(RuleMinAge, []byte("  \n")); p != nil || err != nil {
		t.Errorf("empty = %v, %v", p, err)
	}
	for name, tt := range map[string]struct{ typ, in string }{
		"type without block": {RuleMinAge, `{}`},
		"unknown type":       {"nope", `{}`},
		"not an object":      {"test-block", `[1]`},
		"not JSON":           {"test-block", `{allow`},
		"unknown field":      {"test-block", `{"nope": 1}`},
		"duplicate key":      {"test-block", `{"limit": 1, "limit": 2}`},
		"wrong type":         {"test-block", `{"limit": "x"}`},
	} {
		if _, err := ParseRuleParams(tt.typ, []byte(tt.in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestMarshalRuleParamsJSON(t *testing.T) {
	withTestRuleTypes(t)
	if s, err := MarshalRuleParamsJSON(Rule{Name: "a", Type: RuleMinAge}); s != "" || err != nil {
		t.Errorf("no params = %q, %v", s, err)
	}
	s, err := MarshalRuleParamsJSON(Rule{Name: "a", Type: "test-block", Params: &testParams{Allow: []string{"MIT"}, Limit: 1}})
	if want := "{\n  \"allow\": [\n    \"MIT\"\n  ],\n  \"limit\": 1\n}"; err != nil || s != want {
		t.Errorf("params = %q, %v; want %q", s, err, want)
	}
	if _, err := MarshalRuleParamsJSON(Rule{Name: "a", Params: &struct{}{}}); err == nil {
		t.Error("unregistered params encoded")
	}
	// What it writes, ParseRuleParams reads.
	back, err := ParseRuleParams("test-block", []byte(s))
	if err != nil || !reflect.DeepEqual(back, &testParams{Allow: []string{"MIT"}, Limit: 1}) {
		t.Errorf("round trip = %#v, %v", back, err)
	}
}

// TestRuleBlockNullDecodes checks "block:" and "block: null" decode to no
// parameters, as an omitted block does, and "block: {}" to an empty one.
func TestRuleBlockNullDecodes(t *testing.T) {
	withTestRuleTypes(t)
	for in, wantNil := range map[string]bool{
		`{"name":"a","type":"test-other","test_other":null}`: true,
		`{"name":"a","type":"test-other"}`:                   true,
		`{"name":"a","type":"test-other","test_other":{}}`:   false,
	} {
		r, err := ParseRuleJSON([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if (r.Params == nil) != wantNil {
			t.Errorf("%s: Params = %#v", in, r.Params)
		}
	}
}

// TestCloneRule checks a clone's parameter block is independent of the
// original's.
func TestCloneRule(t *testing.T) {
	withTestRuleTypes(t)
	plain := Rule{Name: "a", Type: RuleMinAge, MinAge: Duration(time.Hour), OnError: FailClosed}
	if c, err := CloneRule(plain); err != nil || !reflect.DeepEqual(c, plain) {
		t.Errorf("rule without a block = %+v, %v", c, err)
	}
	orig := Rule{Name: "b", Type: "test-block", OnError: FailClosed, Params: &testParams{Allow: []string{"MIT"}}}
	c, err := CloneRule(orig)
	if err != nil || !reflect.DeepEqual(c, orig) {
		t.Fatalf("clone = %+v, %v", c, err)
	}
	orig.Params.(*testParams).Allow[0] = "GPL"
	if got := c.Params.(*testParams).Allow[0]; got != "MIT" {
		t.Errorf("the clone shares the block: %q", got)
	}
	if _, err := CloneRule(Rule{Name: "c", Params: &struct{}{}}); err == nil {
		t.Error("unregistered parameters cloned")
	}
}
