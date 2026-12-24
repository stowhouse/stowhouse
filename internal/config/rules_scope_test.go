package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// scopedConfig is a configuration with a proxy, a hosted repository and a
// hosted generic one, each naming the rules given, which are YAML.
func scopedConfig(rules, proxy, hosted, generic string) string {
	return minimal + `
  - {name: npm-int, format: npm, type: hosted, policy: [` + hosted + `]}
  - {name: npm-pub, format: npm, type: proxy, upstream: {url: "https://r.example.com"}, policy: [` + proxy + `]}
  - {name: files, format: generic, type: hosted, policy: [` + generic + `]}
policy:
  rules:
` + rules
}

func TestRuleScopeValidation(t *testing.T) {
	const lic = `type: licence, licence: {deny: [GPL-3.0-only]}`
	for _, tc := range []struct {
		name, rule string
		// proxy, hosted and generic are what the repositories' policy names.
		proxy, hosted, generic string
		path, msg              string // "" for valid
	}{
		{"neither", lic, "r", "r", "r", "", ""},
		{"null is left out", lic + `, stages: null, packages: null`, "r", "r", "", "", ""},
		{"promote", lic + `, stages: [promote]`, "", "r", "r", "", ""},
		{"all three", lic + `, stages: [promote, publish, download]`, "r", "r", "r", "", ""},
		{"packages", lic + `, packages: ["acme-*", "@acme/**"]`, "r", "r", "r", "", ""},
		{"empty stages", lic + `, stages: []`, "", "r", "", "policy.rules[0].stages", "would never apply"},
		{"empty packages", lic + `, packages: []`, "", "r", "", "policy.rules[0].packages", "would never apply"},
		{"unknown stage", lic + `, stages: [artifact]`, "", "r", "", "policy.rules[0].stages[0]", `must be one of download, publish, promote, got "artifact"`},
		{"stage twice", lic + `, stages: [promote, promote]`, "", "r", "", "policy.rules[0].stages[1]", "is also stages[0]"},
		{"package twice", lic + `, packages: [a, a]`, "", "r", "", "policy.rules[0].packages[1]", "is also packages[0]"},
		{"empty pattern", lic + `, packages: [""]`, "", "r", "", "policy.rules[0].packages[0]", ""},
		{"min-age never judges a publish", `type: min-age, min_age: 7d, stages: [publish]`, "", "r", "", "policy.rules[0].stages[0]", "is never judged at publish, only at download and promote"},
		{"nor does osv-vulnerability", `type: osv-vulnerability, osv_vulnerability: {max_severity: high}, stages: [publish]`, "", "", "", "policy.rules[0].stages[0]", "never judged at publish"},
		{"min-age at a download", `type: min-age, min_age: 7d, stages: [download], packages: [left-pad]`, "r", "r", "", "", ""},
		{"malicious stages", `type: osv-malicious, stages: [download]`, "r", "", "", "policy.rules[0].stages", "not for type osv-malicious"},
		{"malicious packages", `type: osv-malicious, packages: [a]`, "r", "", "", "policy.rules[0].packages", "not for type osv-malicious"},
		{"confusion stages", `type: dependency-confusion, dependency_confusion: {internal_names: [a]}, stages: [download]`, "r", "", "", "policy.rules[0].stages", "not for type dependency-confusion"},
		{"confusion packages", `type: dependency-confusion, dependency_confusion: {internal_names: [a]}, packages: [a]`, "r", "", "", "policy.rules[0].packages", "not for type dependency-confusion"},
		{"promotion rule on a proxy", lic + `, stages: [publish, promote]`, "r", "", "", "repositories[2].policy[0]", "judged only at publish and promote, which never happens in a npm proxy repository"},
		{"download rule on files", lic + `, stages: [download]`, "", "", "r", "repositories[3].policy[0]", "served without a policy evaluation"},
		{"version in a pattern", lic + `, packages: ["acme@1.0"]`, "r", "", "", "repositories[2].policy[0]", "can never match a npm package"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(scopedConfig("    - {name: r, "+tc.rule+"}\n", tc.proxy, tc.hosted, tc.generic)))
			if tc.path == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if got := fieldPaths(err); !slices.Contains(got, tc.path) || !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("error at %v: %v\nwant one at %s with %q", got, err, tc.path, tc.msg)
			}
		})
	}
}

// TestRuleScopeRuntime: a runtime rule is held to the same, and one that
// leaves a repository nothing to judge may not join its policy.
func TestRuleScopeRuntime(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	week := Duration(7 * 24 * time.Hour)
	in := Rule{Name: "week", Type: RuleMinAge, MinAge: week, Stages: []string{RuleStagePromote}, Packages: []string{"acme-*"}}
	eff, err := cfg.MergeRuntimeRule(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MarshalRuleJSON(eff)
	if err != nil || !strings.Contains(string(b), `"packages":["acme-*"]`) || !strings.Contains(string(b), `"stages":["promote"]`) {
		t.Fatalf("JSON = %s, %v", b, err)
	}
	if back, err := ParseRuleJSON(b); err != nil || !reflect.DeepEqual(back, eff) {
		t.Errorf("round trip = %+v, %v, want %+v", back, err, eff)
	}
	if p, err := RuleParamsJSON(eff); err != nil || string(p) != `{"min_age":"168h0m0s","packages":["acme-*"],"stages":["promote"]}` {
		t.Errorf("parameters = %s, %v", p, err)
	}
	c, err := CloneRule(eff)
	if err != nil {
		t.Fatal(err)
	}
	eff.Stages[0], eff.Packages[0] = "x", "x"
	if c.Stages[0] != RuleStagePromote || c.Packages[0] != "acme-*" {
		t.Errorf("a clone shares its scope: %+v", c)
	}
	for field, r := range map[string]Rule{
		"stages":   {Name: "x", Type: RuleMinAge, MinAge: week, Stages: []string{}},
		"packages": {Name: "x", Type: RuleMinAge, MinAge: week, Packages: []string{}},
	} {
		if _, err := cfg.MergeRuntimeRule(r); !slices.Equal(fieldPaths(err), []string{field}) {
			t.Errorf("empty %s: %v", field, err)
		}
	}
	withRule := cfg.WithRuntimeRules([]Rule{c})
	proxy := Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: up("https://r.example.com"), Policy: []string{"week"}}
	if _, err := withRule.MergeRuntimeRepository(proxy); !slices.Equal(fieldPaths(err), []string{"policy[0]"}) {
		t.Errorf("a promotion rule on a runtime proxy: %v", err)
	}
}

func TestRuleJudgesAt(t *testing.T) {
	for _, tc := range []struct {
		rule Rule
		want []string
	}{
		{Rule{Type: RuleLicence}, RuleStages},
		{Rule{Type: RuleMinAge}, []string{RuleStageDownload, RuleStagePromote}},
		{Rule{Type: RuleLicence, Stages: []string{RuleStagePublish}}, []string{RuleStagePublish}},
		{Rule{Type: RuleMinAge, Stages: []string{RuleStagePromote}}, []string{RuleStagePromote}},
	} {
		var got []string
		for _, s := range RuleStages {
			if tc.rule.JudgesAt(s) {
				got = append(got, s)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%+v is judged at %v, want %v", tc.rule, got, tc.want)
		}
	}
}
