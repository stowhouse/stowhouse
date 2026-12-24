package config

import (
	"strings"
	"testing"
)

const helmBase = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true}
auth: {anonymous_read: true}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 72h}
    - {name: vuln, type: vulnerability, vulnerability: {max_severity: high}}
    - {name: lic, type: licence, licence: {allow: [Apache-2.0]}}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: helm, packages: ["web*"], versions: ["<2.0.0"], reason: old}]}
repositories:
`

// TestHelmRepositories: a chart repository is a proxy, a hosted
// repository or a group, and takes the rules that can judge a chart. The
// ones that cannot are refused with the reason, instead of passing
// everything in silence.
func TestHelmRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(helmBase + `
  - {name: up, format: helm, type: proxy, upstream: {url: "https://charts.example", artifact_hosts: [github.com], exclude: ["old-*"]}, policy: [age, lic, dc, lists]}
  - {name: int, format: helm, type: hosted, policy: [age, lic, lists]}
  - {name: all, format: helm, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp-*"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Repositories[0].Upstream.ArtifactHosts; len(got) != 1 || got[0] != "github.com" {
		t.Errorf("artifact_hosts = %q", got)
	}
	for policy, want := range map[string]string{
		"mal":  `rule "mal" checks OSV, which has no data for helm repositories`,
		"vuln": `rule "vuln" judges SBOMs, and a Helm chart holds no packages`,
	} {
		_, err := Parse(strings.NewReader(helmBase + `  - {name: up, format: helm, type: proxy, upstream: {url: "https://charts.example"}, policy: [` + policy + "]}\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("policy %s: %v, want %q", policy, err, want)
		}
	}
}

func TestHelmVersionScheme(t *testing.T) {
	if VersionScheme(FormatHelm) != VersionScheme(FormatNPM) {
		t.Error("helm versions are not compared as SemVer")
	}
}
