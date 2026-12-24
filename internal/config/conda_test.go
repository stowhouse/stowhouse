package config

import (
	"strings"
	"testing"
)

const condaBase = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true, vulnerabilities: true}
auth: {anonymous_read: true}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: cve, type: osv-vulnerability, osv_vulnerability: {max_severity: high}}
    - {name: age, type: min-age, min_age: 72h}
    - {name: lic, type: licence, licence: {allow: [BSD-3-Clause]}}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: conda, packages: ["web*"], versions: ["<2.0.0, >=1!0"], reason: old}]}
repositories:
`

// TestCondaRepositories: a channel is a proxy, a hosted repository or a
// group. A rule that asks OSV, which has no conda ecosystem, is refused
// with the reason instead of passing everything in silence.
func TestCondaRepositories(t *testing.T) {
	_, err := Parse(strings.NewReader(strings.Replace(condaBase, "<2.0.0, >=1!0", "<2.0.0", 1) + `
  - {name: up, format: conda, type: proxy, upstream: {url: "https://conda.anaconda.org/conda-forge", exclude: ["old-*"]}, policy: [age, lic, dc, lists]}
  - {name: int, format: conda, type: hosted, policy: [age, lic, lists]}
  - {name: all, format: conda, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp-*"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	for policy, want := range map[string]string{
		"mal":   `rule "mal" checks OSV, which has no data for conda repositories`,
		"cve":   `rule "cve" checks OSV, which has no data for conda repositories`,
		"lists": "no version is both",
	} {
		_, err := Parse(strings.NewReader(condaBase + `  - {name: up, format: conda, type: proxy, upstream: {url: "https://conda.example/c"}, policy: [` + policy + "]}\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("policy %s: %v, want %q", policy, err, want)
		}
	}
	_, err = Parse(strings.NewReader(strings.Replace(condaBase, "<2.0.0, >=1!0", "=2.0.0-py310_0", 1) + "  - {name: int, format: conda, type: hosted}\n"))
	if err == nil || !strings.Contains(err.Error(), "names a build") {
		t.Errorf("a range with a build: %v", err)
	}
}
