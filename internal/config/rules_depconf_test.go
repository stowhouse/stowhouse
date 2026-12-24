package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// depconfBase has a proxy and a hosted repository per format the rule
// cases attach to, and no rules: each case adds its own.
const depconfBase = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm-proxy, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: npm-hosted, format: npm, type: hosted}
  - {name: pypi-proxy, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}}
  - {name: cargo, format: cargo, type: proxy}
`

func TestDependencyConfusionParse(t *testing.T) {
	cfg := mustParse(t, depconfBase+`
policy:
  rules:
    - name: dc
      type: dependency-confusion
      dependency_confusion:
        internal_names: ["@acme/*", acme-tool]
        hosted_claims: true
        similar_to_internal: deny
        allow_similar: [acme-tools]
`)
	r, _ := cfg.Rule("dc")
	want := &DependencyConfusion{InternalNames: []string{"@acme/*", "acme-tool"}, HostedClaims: true, SimilarToInternal: SimilarDeny, AllowSimilar: []string{"acme-tools"}}
	if !reflect.DeepEqual(r.Params, want) {
		t.Fatalf("params = %#v, want %#v", r.Params, want)
	}
	if got := want.Similar(); got != SimilarDeny {
		t.Errorf("Similar() = %q", got)
	}
	if got := (&DependencyConfusion{}).Similar(); got != SimilarHold {
		t.Errorf("default Similar() = %q, want %q", got, SimilarHold)
	}
	// The block round-trips through the runtime rules' JSON.
	b, err := MarshalRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRuleJSON(b)
	if err != nil || !reflect.DeepEqual(back.Params, want) {
		t.Fatalf("JSON round trip = %#v, %v (from %s)", back.Params, err, b)
	}
	params, err := RuleParamsJSON(r)
	if err != nil || !strings.Contains(string(params), `"hosted_claims":true`) {
		t.Errorf("RuleParamsJSON = %s, %v", params, err)
	}
}

func TestDependencyConfusionValidate(t *testing.T) {
	for _, tt := range []struct {
		name, block string
		want        []string
	}{
		{"claims only", "{hosted_claims: true}", nil},
		{"patterns only", "{internal_names: ['@acme/*']}", nil},
		{"similar with literal name", "{internal_names: [acme-tool], similar_to_internal: hold}", nil},
		{"similar off", "{internal_names: ['@acme/*'], similar_to_internal: off}", nil},
		{"no block", "", []string{".dependency_confusion"}},
		{"null block", "null", []string{".dependency_confusion"}},
		{"nothing to protect", "{similar_to_internal: off}", []string{".dependency_confusion"}},
		{"bad patterns", "{internal_names: ['', '/x', 'a**', '[', ok, ok], allow_similar: ['a//b', x, x]}", []string{
			".dependency_confusion.internal_names[0]", ".dependency_confusion.internal_names[1]", ".dependency_confusion.internal_names[2]",
			".dependency_confusion.internal_names[3]", ".dependency_confusion.internal_names[5]",
			".dependency_confusion.allow_similar[0]", ".dependency_confusion.allow_similar[2]",
		}},
		{"bad similar", "{hosted_claims: true, similar_to_internal: maybe}", []string{".dependency_confusion.similar_to_internal"}},
		{"similar with nothing to compare", "{internal_names: ['@acme/*'], similar_to_internal: deny}", []string{".dependency_confusion.similar_to_internal"}},
		{"allow_similar while off", "{hosted_claims: true, similar_to_internal: off, allow_similar: [x]}", []string{".dependency_confusion.allow_similar"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rule := "    - name: dc\n      type: dependency-confusion\n"
			if tt.block != "" {
				rule += "      dependency_confusion: " + tt.block + "\n"
			}
			_, err := Parse(strings.NewReader(depconfBase + "policy:\n  rules:\n" + rule))
			var want []string
			for _, w := range tt.want {
				want = append(want, "policy.rules[0]"+w)
			}
			if got := fieldPaths(err); !slices.Equal(got, want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, want, err)
			}
		})
	}
	// The block belongs to its own type only.
	_, err := Parse(strings.NewReader(depconfBase + "policy:\n  rules:\n    - {name: a, type: osv-malicious, dependency_confusion: {hosted_claims: true}}\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"policy.rules[0].dependency_confusion"}) {
		t.Errorf("block on another type: %q (%v)", got, err)
	}
}

func TestDependencyConfusionRepository(t *testing.T) {
	const rules = `
policy:
  rules:
    - {name: claims, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - {name: raw, type: dependency-confusion, dependency_confusion: {internal_names: [Acme_Tool, 'acme.*', acme-ok, '[A-Z]x'], allow_similar: [Acme-Ok]}}
`
	for _, tt := range []struct {
		name, repo string
		want       []string
	}{
		{"proxy", "{name: x, format: npm, type: proxy, upstream: {url: 'https://r.example'}, policy: [claims, raw]}", nil},
		{"hosted", "{name: x, format: npm, type: hosted, policy: [claims]}", []string{".policy[0]"}},
		{"pypi not normalized", "{name: x, format: pypi, type: proxy, upstream: {url: 'https://r.example'}, policy: [claims, raw]}",
			[]string{".policy[1]", ".policy[1]", ".policy[1]", ".policy[1]"}},
		{"cargo not normalized", "{name: x, format: cargo, type: proxy, policy: [raw]}", []string{".policy[0]", ".policy[0]", ".policy[0]"}},
		{"go keeps case", "{name: x, format: go, type: proxy, policy: [raw]}", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(depconfBase + "  - " + tt.repo + "\n" + rules))
			var want []string
			for _, w := range tt.want {
				want = append(want, "repositories[4]"+w)
			}
			if got := fieldPaths(err); !slices.Equal(got, want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, want, err)
			}
		})
	}
	// A rule without its block (already a rule error) adds no repository
	// errors beyond the type check.
	var msgs []string
	checkDependencyConfusionRepository(Rule{Type: RuleDependencyConfusion}, Repository{Type: TypeProxy, Format: FormatPyPI},
		func(m string) { msgs = append(msgs, m) })
	if msgs != nil {
		t.Errorf("no block: %q", msgs)
	}
}

func TestIsLiteralName(t *testing.T) {
	for p, want := range map[string]bool{"acme-tool": true, "@acme/tool": true, "acme-*": false, "a?c": false, "[ab]c": false, `a\*`: false} {
		if got := IsLiteralName(p); got != want {
			t.Errorf("IsLiteralName(%q) = %v", p, got)
		}
	}
}
