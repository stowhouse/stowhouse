package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPackageListParse(t *testing.T) {
	cfg := mustParse(t, depconfBase+`
policy:
  rules:
    - name: pl
      type: package-list
      package_list:
        allow:
          - {ecosystem: npm, packages: ["@acme/**"]}
        deny:
          - {ecosystem: npm, packages: [event-stream], versions: ["=3.3.6", ">=4.0.0, <4.0.1"], reason: compromised}
          - {ecosystem: maven, packages: ["org.apache.logging.log4j:*"], versions: ["<2.17.1"]}
`)
	r, _ := cfg.Rule("pl")
	want := &PackageList{
		Allow: []PackageListEntry{{Ecosystem: "npm", Packages: []string{"@acme/**"}}},
		Deny: []PackageListEntry{
			{Ecosystem: "npm", Packages: []string{"event-stream"}, Versions: []string{"=3.3.6", ">=4.0.0, <4.0.1"}, Reason: "compromised"},
			{Ecosystem: "maven", Packages: []string{"org.apache.logging.log4j:*"}, Versions: []string{"<2.17.1"}},
		},
	}
	if !reflect.DeepEqual(r.Params, want) {
		t.Fatalf("params = %#v, want %#v", r.Params, want)
	}
	// The block round-trips through the runtime rules' JSON, and a runtime
	// rule may have the type.
	b, err := MarshalRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRuleJSON(b)
	if err != nil || !reflect.DeepEqual(back.Params, want) {
		t.Fatalf("JSON round trip = %#v, %v (from %s)", back.Params, err, b)
	}
	back.Name = "runtime"
	if _, err := cfg.MergeRuntimeRule(back); err != nil {
		t.Errorf("runtime rule: %v", err)
	}
}

func TestPackageListValidate(t *testing.T) {
	const deny0 = ".package_list.deny[0]"
	for _, tt := range []struct {
		name, block string
		want        []string
	}{
		{"every ecosystem", `{deny: [
			{ecosystem: npm, packages: [a, "@a/b", "*", "**", "*/x", "**/x"], versions: ["<1.0.0"]},
			{ecosystem: pypi, packages: [acme-lib, "acme-*"], versions: ["<1.0"]},
			{ecosystem: go, packages: [github.com/Acme/lib/**], versions: ["<v1.0.0"]},
			{ecosystem: cargo, packages: [acme-lib], versions: ["<1.0.0"]},
			{ecosystem: maven, packages: ["org.acme.*:*"], versions: ["<1.0"]},
			{ecosystem: oci, packages: [library/alpine]},
			{ecosystem: apt, packages: [telnetd]},
			{ecosystem: rpm, packages: [telnet-server]}]}`, nil},
		{"no block", "", []string{".package_list"}},
		{"null block", "null", []string{".package_list"}},
		{"empty block", "{}", []string{".package_list"}},
		{"empty lists", "{allow: [], deny: []}", []string{".package_list"}},
		{"empty entry", "{allow: [{}]}", []string{".package_list.allow[0].ecosystem", ".package_list.allow[0].packages"}},
		{"unknown ecosystem", "{deny: [{ecosystem: PyPI, packages: [x]}]}", []string{deny0 + ".ecosystem"}},
		{"generic is not judged on reads", "{deny: [{ecosystem: generic, packages: [x]}]}", []string{deny0 + ".ecosystem"}},
		{"bad patterns", "{deny: [{ecosystem: npm, packages: ['', '/x', 'a**', '[', ok, ok]}]}", []string{
			deny0 + ".packages[0]", deny0 + ".packages[1]", deny0 + ".packages[2]", deny0 + ".packages[3]", deny0 + ".packages[5]"}},
		{"oci has no version order", "{deny: [{ecosystem: oci, packages: [x], versions: ['<2.0.0']}]}", []string{deny0 + ".versions"}},
		{"apt has no version order", "{deny: [{ecosystem: apt, packages: [x], versions: ['<2']}]}", []string{deny0 + ".versions"}},
		{"rpm has no version order", "{allow: [{ecosystem: rpm, packages: [x], versions: ['=2']}]}", []string{".package_list.allow[0].versions"}},
		{"bad ranges", "{deny: [{ecosystem: npm, packages: [x], versions: ['1.0.0', '<1', '>2.0.0, <1.0.0', '<1.0.0']}]}", []string{
			deny0 + ".versions[0]", deny0 + ".versions[1]", deny0 + ".versions[2]"}},
		{"NUL in reason", `{deny: [{ecosystem: npm, packages: [x], reason: "a\0b"}]}`, []string{deny0 + ".reason"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rule := "    - name: pl\n      type: package-list\n"
			if tt.block != "" {
				rule += "      package_list: " + strings.ReplaceAll(tt.block, "\t", " ") + "\n"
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
	if _, err := Parse(strings.NewReader(depconfBase + "policy:\n  rules:\n    - {name: pl, type: package-list, package_list: {deny: [{ecosystem: npm, package: x}]}}\n")); err == nil {
		t.Error("unknown field in an entry accepted")
	}
}

// A pattern that could never match a package is refused, so that a deny
// entry with a spelling mistake is an error rather than no protection.
func TestPackageListUnmatchablePatterns(t *testing.T) {
	for eco, pats := range map[string][]string{
		FormatNPM:      {"@acme", "acme/tool", "@acme/a/b", "event-stream@3.3.6"},
		FormatPyPI:     {"Acme-Lib", "acme_lib", "acme.lib", "acme--lib", "acme/lib", "requests==2.0"},
		FormatCargo:    {"Serde", "serde_json", "a/b"},
		FormatGo:       {"github.com/!acme/lib", "github.com/acme/lib@v1.0.0"},
		FormatMaven:    {"log4j-core", "org/apache:log4j", "a:b:1.0", ":x", "x:", "*"},
		FormatOCI:      {"Alpine", "alpine:3.19", "localhost:5000/alpine", "alpine@sha256:00"},
		FormatApt:      {"libc6:amd64", "pool/x"},
		FormatRPM:      {"1:bash", "a/b"},
		FormatHelm:     {"bitnami/redis", "redis:1.0.0"},
		FormatConda:    {"conda-forge/numpy", "conda-forge::numpy", "NumPy", "numpy=1.26"},
		FormatRubyGems: {"acme/rack", "rack:3.0.0"},
	} {
		for _, pat := range pats {
			var paths []string
			validatePackageList(Rule{Type: RulePackageList, Params: &PackageList{Deny: []PackageListEntry{{Ecosystem: eco, Packages: []string{pat}}}}},
				func(p, _ string) { paths = append(paths, p) })
			if !slices.Equal(paths, []string{"package_list.deny[0].packages[0]"}) {
				t.Errorf("%s %q: problems at %q", eco, pat, paths)
			}
		}
	}
}

func TestPackageListRepository(t *testing.T) {
	const rules = `
policy:
  rules:
    - {name: ban, type: package-list, package_list: {deny: [{ecosystem: npm, packages: [x]}]}}
    - {name: only, type: package-list, package_list: {allow: [{ecosystem: npm, packages: ["@acme/*"]}], deny: [{ecosystem: pypi, packages: [x]}]}}
`
	for _, tt := range []struct {
		name, repo string
		want       []string
	}{
		{"proxy", "{name: x, format: npm, type: proxy, upstream: {url: 'https://r.example'}, policy: [ban, only]}", nil},
		{"hosted", "{name: x, format: npm, type: hosted, policy: [ban, only]}", nil},
		{"deny list shared by another format", "{name: x, format: cargo, type: proxy, policy: [ban]}", nil},
		{"allow list without the format", "{name: x, format: pypi, type: hosted, policy: [ban, only]}", []string{".policy[1]"}},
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
}
