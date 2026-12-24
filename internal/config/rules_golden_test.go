package config

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// TestRulesGolden pins how the built-in rule types parse, validate and
// encode: the validation messages of good and bad rules (file and runtime),
// their JSON and YAML encodings and the errors of malformed JSON. It was
// recorded before rule types moved to a registry (ADR 0024), so a change
// in testdata/rules.golden is a change in behaviour. It runs with only
// those two types registered, so that a rule type added later (whose
// name then appears in the messages that list the types) does not
// rewrite the record of theirs.
func TestRulesGolden(t *testing.T) {
	withOnlyRuleTypes(t, RuleOSVMalicious, RuleMinAge)
	var out strings.Builder
	cfg := mustParse(t, runtimeBase)
	rules := []Rule{
		{Name: "week", Type: RuleMinAge, MinAge: Duration(7 * 24 * time.Hour)},
		{Name: "osv2", Type: RuleOSVMalicious, OnError: FailOpen, DryRun: true},
		{Name: "osv", Type: RuleOSVMalicious},
		{Name: RuleCargoChecksum, Type: RuleOSVMalicious},
		{Name: "Bad Name", Type: RuleOSVMalicious},
		{Name: "x"},
		{Name: "x", Type: "vibes"},
		{Name: "x", Type: RuleMinAge},
		{Name: "x", Type: RuleMinAge, MinAge: Duration(-time.Hour)},
		{Name: "x", Type: RuleOSVMalicious, MinAge: Duration(time.Hour)},
		{Name: "x", Type: RuleOSVMalicious, OnError: "maybe"},
		{Name: "", Type: "", OnError: "maybe", MinAge: Duration(time.Hour)},
	}
	for _, r := range rules {
		eff, err := cfg.MergeRuntimeRule(r)
		fmt.Fprintf(&out, "merge %s\n", fmtRule(r))
		if err != nil {
			for _, e := range unjoin(err) {
				fmt.Fprintf(&out, "   error: %v\n", e)
			}
			continue
		}
		b, err := MarshalRuleJSON(eff)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "   json: %s\n", b)
		y, err := MarshalRulesYAML([]Rule{eff})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "   yaml:\n%s", y)
	}
	for _, in := range []string{
		`{"name": "week", "type": "min-age", "min_age": "7d"}`,
		`{"name": "a", "nope": 1}`,
		`{"name": "a", "name": "b"}`,
		`{"min_age": "soon"}`,
		`{"dry_run": "yes please"}`,
		`[]`,
		`{"name": "a", "type": "osv-malicious", "on_error": "fail-open", "dry_run": true}`,
	} {
		r, err := ParseRuleJSON([]byte(in))
		fmt.Fprintf(&out, "parse %s\n   rule: %s\n   error: %v\n", in, fmtRule(r), err)
	}
	file := minimal + `
policy:
  rules:
    - {name: a, type: min-age}
    - {name: a, type: osv-malicious, min_age: 1h}
    - {name: b}
    - {name: c, type: what, on_error: no}
`
	if _, err := Parse(strings.NewReader(file)); err != nil {
		for _, e := range unjoin(err) {
			fmt.Fprintf(&out, "file error: %v\n", e)
		}
	}
	for _, rules := range []string{
		"    - name: a\n      type: min-age\n      min_age: 1h\n      surprise: 1\n",
		"    - name: a\n      type: min-age\n      min_age: [1h]\n      dry_run: maybe\n",
		"    - [a, b]\n",
		"    - &base {name: a, type: min-age, min_age: 1h}\n    - <<: *base\n      name: b\n",
		"    - &base {name: a, type: min-age, min_age: 1h, oops: 2}\n    - <<: *base\n      name: b\n",
		"    - name: a\n      type: min-age\n      min_age: 1h\n      name: b\n",
	} {
		cfg, err := Parse(strings.NewReader(minimal + "\npolicy:\n  rules:\n" + rules))
		fmt.Fprintf(&out, "file:\n%s", rules)
		if err != nil {
			fmt.Fprintf(&out, "   error: %v\n", err)
			continue
		}
		for _, r := range cfg.Policy.Rules {
			fmt.Fprintf(&out, "   rule: %s\n", fmtRule(r))
		}
	}
	goldenFile(t, "rules.golden", out.String())
}

// withOnlyRuleTypes leaves only the named rule types registered for the
// test and restores the registry afterwards.
func withOnlyRuleTypes(t testing.TB, names ...string) {
	t.Helper()
	ruleTypes.mu.Lock()
	saved := slices.Clone(ruleTypes.list)
	ruleTypes.list = slices.DeleteFunc(slices.Clone(saved), func(rt RuleType) bool { return !slices.Contains(names, rt.Name) })
	ruleTypes.mu.Unlock()
	t.Cleanup(func() {
		ruleTypes.mu.Lock()
		ruleTypes.list = saved
		ruleTypes.mu.Unlock()
	})
}

// fmtRule prints the fields of a rule the golden file was recorded with.
func fmtRule(r Rule) string {
	return fmt.Sprintf("{Name:%s Type:%s MinAge:%s OnError:%s DryRun:%v}", r.Name, r.Type, r.MinAge, r.OnError, r.DryRun)
}

// goldenFile compares got with testdata/name, or rewrites it with -update.
func goldenFile(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("%s differs:\n--- got\n%s\n--- want\n%s", path, got, want)
	}
}
