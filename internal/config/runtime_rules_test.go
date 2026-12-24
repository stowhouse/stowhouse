package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMergeRuntimeRule(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	tests := []struct {
		name string
		rule Rule
		want []string // field paths, nil for valid
	}{
		{"min-age", Rule{Name: "week", Type: RuleMinAge, MinAge: Duration(7 * 24 * time.Hour)}, nil},
		{"osv fail open dry run", Rule{Name: "osv2", Type: RuleOSVMalicious, OnError: FailOpen, DryRun: true}, nil},
		{"file name", Rule{Name: "osv", Type: RuleOSVMalicious}, []string{"name"}},
		{"reserved name", Rule{Name: RuleCargoChecksum, Type: RuleOSVMalicious}, []string{"name"}},
		{"bad name", Rule{Name: "Bad Name", Type: RuleOSVMalicious}, []string{"name"}},
		{"no type", Rule{Name: "x"}, []string{"type"}},
		{"unknown type", Rule{Name: "x", Type: "vibes"}, []string{"type"}},
		{"min-age without age", Rule{Name: "x", Type: RuleMinAge}, []string{"min_age"}},
		{"osv with age", Rule{Name: "x", Type: RuleOSVMalicious, MinAge: Duration(time.Hour)}, []string{"min_age"}},
		{"bad on_error", Rule{Name: "x", Type: RuleOSVMalicious, OnError: "maybe"}, []string{"on_error"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(cfg.Policy.Rules)
			eff, err := cfg.MergeRuntimeRule(tt.rule)
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("field paths = %v, want %v (%v)", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
			if len(cfg.Policy.Rules) != before {
				t.Error("the file configuration was modified")
			}
			if err == nil && eff.OnError == "" {
				t.Errorf("effective rule %+v has no on_error default", eff)
			}
		})
	}
	if eff, err := cfg.MergeRuntimeRule(Rule{Name: "x", Type: RuleOSVMalicious}); err != nil || eff.OnError != FailClosed {
		t.Errorf("default on_error = %+v, %v; want %s", eff, err, FailClosed)
	}
}

// TestWithRuntimeRules checks a runtime repository may name a runtime rule
// only through the effective configuration, which leaves the file's alone.
func TestWithRuntimeRules(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	week, err := cfg.MergeRuntimeRule(Rule{Name: "week", Type: RuleMinAge, MinAge: Duration(7 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	repo := Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: up("https://r.example.com"), Policy: []string{"min-age", "week"}}
	if _, err := cfg.MergeRuntimeRepository(repo); !slices.Equal(fieldPaths(err), []string{"policy[1]"}) {
		t.Errorf("file configuration: %v, want an error on policy[1]", err)
	}
	eff := cfg.WithRuntimeRules([]Rule{week})
	if _, err := eff.MergeRuntimeRepository(repo); err != nil {
		t.Errorf("effective configuration: %v", err)
	}
	if len(cfg.Policy.Rules) != 2 || len(eff.Policy.Rules) != 3 {
		t.Errorf("rules: file %d, effective %d; want 2 and 3", len(cfg.Policy.Rules), len(eff.Policy.Rules))
	}
	if r, ok := eff.Rule("week"); !ok || !reflect.DeepEqual(r, week) {
		t.Errorf("effective Rule(week) = %+v, %v", r, ok)
	}
	// A second effective configuration does not see the first's rules.
	other := cfg.WithRuntimeRules(nil)
	if _, ok := other.Rule("week"); ok {
		t.Error("effective configurations share their rules")
	}
}

func TestRuleJSONRoundTrip(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	for _, in := range []Rule{
		{Name: "week", Type: RuleMinAge, MinAge: Duration(7 * 24 * time.Hour)},
		{Name: "osv2", Type: RuleOSVMalicious, OnError: FailOpen, DryRun: true},
	} {
		eff, err := cfg.MergeRuntimeRule(in)
		if err != nil {
			t.Fatal(err)
		}
		b, err := MarshalRuleJSON(eff)
		if err != nil {
			t.Fatal(err)
		}
		if eff.MinAge == 0 && strings.Contains(string(b), "min_age") {
			t.Errorf("%s: zero min_age kept: %s", in.Name, b)
		}
		back, err := ParseRuleJSON(b)
		if err != nil {
			t.Fatalf("%s: %v\n%s", in.Name, err, b)
		}
		if !reflect.DeepEqual(back, eff) {
			t.Errorf("%s: round trip\n got %+v\nwant %+v\njson %s", in.Name, back, eff, b)
		}
	}
	b, _ := MarshalRuleJSON(Rule{Name: "week", Type: RuleMinAge, MinAge: Duration(72 * time.Hour), OnError: FailClosed})
	if want := `{"dry_run":false,"min_age":"72h0m0s","name":"week","on_error":"fail-closed","type":"min-age"}`; string(b) != want {
		t.Errorf("JSON = %s, want %s", b, want)
	}
}

func TestParseRuleJSON(t *testing.T) {
	r, err := ParseRuleJSON([]byte(`{"name": "week", "type": "min-age", "min_age": "7d"}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "week" || r.MinAge.Std() != 7*24*time.Hour || r.OnError != "" {
		t.Errorf("decoded = %+v", r)
	}
	for _, bad := range []string{
		``,
		`[]`,
		`"week"`,
		`name: week`,
		`{"name": "a", "nope": 1}`,
		`{"name": "a", "name": "b"}`,
		`{"min_age": "soon"}`,
		`{"dry_run": "yes please"}`,
	} {
		if _, err := ParseRuleJSON([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseRuleJSON(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

// TestMarshalRulesYAML checks the export pastes into a file: the file's
// policy block replaced by the exported one parses and validates, with the
// exported rules.
func TestMarshalRulesYAML(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	var rs []Rule
	for _, in := range []Rule{
		{Name: "week", Type: RuleMinAge, MinAge: Duration(7 * 24 * time.Hour)},
		{Name: "osv2", Type: RuleOSVMalicious, DryRun: true},
	} {
		eff, err := cfg.MergeRuntimeRule(in)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, eff)
	}
	out, err := MarshalRulesYAML(rs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "policy:\n  rules:\n    - name: week\n") || strings.Contains(string(out), "null") {
		t.Fatalf("export:\n%s", out)
	}
	file := minimal + string(out)
	got := mustParse(t, file)
	if !reflect.DeepEqual(got.Policy.Rules, rs) {
		t.Errorf("rules after export and parse:\n got %+v\nwant %+v", got.Policy.Rules, rs)
	}
	if empty, err := MarshalRulesYAML(nil); err != nil || string(empty) != "policy:\n  rules: []\n" {
		t.Errorf("empty export = %q, %v", empty, err)
	}
}

// fileRuleBase is a file whose hosted generic repository names the min-age
// rule, and with rules of a file-only type and of a type with a parameter
// block.
const fileRuleBase = minimal + `  - {name: files, format: generic, type: hosted, policy: [age]}
policy:
  rules:
    - {name: age, type: min-age, min_age: 3d}
    - {name: plugin, type: wasm, wasm: {module: /p.wasm, sha256: ` + wasmHash + `}}
    - {name: dc, type: dependency-confusion, dependency_confusion: {internal_names: ["acme-*"]}}
`

func TestMergeFileRule(t *testing.T) {
	cfg := mustParse(t, fileRuleBase)
	tests := []struct {
		name string
		rule Rule
		want []string // field paths, nil for valid
	}{
		{"longer age", Rule{Name: "age", Type: RuleMinAge, MinAge: Duration(7 * 24 * time.Hour), DryRun: true}, nil},
		{"file-only type", Rule{Name: "plugin", Type: RuleWASM, Params: &WASMParams{Module: "/q.wasm", SHA256: wasmHash}}, nil},
		{"parameter block", Rule{Name: "dc", Type: RuleDependencyConfusion, Params: &DependencyConfusion{InternalNames: []string{"corp-*"}}}, nil},
		{"not a file rule", Rule{Name: "other", Type: RuleOSVMalicious}, []string{"name"}},
		{"min-age without age", Rule{Name: "age", Type: RuleMinAge}, []string{"min_age"}},
		{"bad on_error", Rule{Name: "age", Type: RuleMinAge, MinAge: Duration(time.Hour), OnError: "maybe"}, []string{"on_error"}},
		{"bad block", Rule{Name: "plugin", Type: RuleWASM, Params: &WASMParams{Module: "p.wasm", SHA256: wasmHash}}, []string{"wasm.module"}},
		// The file's repository naming the rule is checked against the
		// edit: OSV has no data for generic repositories.
		{"breaks a file repository", Rule{Name: "age", Type: RuleOSVMalicious}, []string{"repositories[1].policy[0]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eff, err := cfg.MergeFileRule(tt.rule)
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("field paths = %v, want %v (%v)", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
			if err == nil && eff.OnError != FailClosed {
				t.Errorf("effective rule %+v lacks the on_error default", eff)
			}
		})
	}
	if r, _ := cfg.Rule("age"); r.MinAge.Std() != 72*time.Hour || r.DryRun {
		t.Errorf("the file configuration was modified: %+v", r)
	}
}
