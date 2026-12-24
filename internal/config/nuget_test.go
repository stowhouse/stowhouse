package config

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/version"
)

const nugetBase = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true}
scan: {enabled: true, scanners: [{name: trivy, driver: trivy, path: /opt/trivy}]}
auth: {anonymous_read: true}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 72h}
    - {name: vuln, type: vulnerability, vulnerability: {max_severity: high}}
    - {name: lic, type: licence, licence: {allow: [Apache-2.0]}}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true, internal_names: ["corp.*"]}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: nuget, packages: ["evil.*"], versions: ["<2.0"], reason: old}]}
repositories:
`

// TestNuGetRepositories: a nuget repository is a proxy, of nuget.org unless
// it names another feed, a hosted repository or a group, and takes every
// rule.
func TestNuGetRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(nugetBase + `
  - {name: up, format: nuget, type: proxy, upstream: {exclude: ["old.*"]}, policy: [mal, age, vuln, lic, dc, lists]}
  - {name: feed, format: nuget, type: proxy, upstream: {url: "https://nuget.example/v3/index.json", artifact_hosts: [cdn.example]}}
  - {name: int, format: nuget, type: hosted, policy: [age, vuln, lic, lists]}
  - {name: all, format: nuget, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp.*"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Repositories[0].Upstream.URL; got != DefaultNuGetURL {
		t.Errorf("the default upstream is %q", got)
	}
	if got := c.Repositories[1].Upstream.URL; got != "https://nuget.example/v3/index.json" {
		t.Errorf("upstream.url = %q", got)
	}
	if VersionScheme(FormatNuGet) != version.SchemeNuGet {
		t.Error("versions are not compared in NuGet's order")
	}
}

// TestNuGetPatterns: a pattern that could never match an id, which is
// compared in lowercase, is refused wherever one is written.
func TestNuGetPatterns(t *testing.T) {
	for name, repo := range map[string]string{
		"exclude":   `{name: up, format: nuget, type: proxy, upstream: {exclude: ["Acme.*"]}}`,
		"exclusive": "{name: int, format: nuget, type: hosted}\n  - {name: all, format: nuget, type: group, group: {members: [int], exclusive: [\"Acme.*\"]}}",
	} {
		if _, err := Parse(strings.NewReader(nugetBase + "  - " + repo + "\n")); err == nil || !strings.Contains(err.Error(), "lowercase") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, pattern := range []string{"Evil.*", "acme/lib"} {
		src := strings.Replace(nugetBase, `"evil.*"`, `"`+pattern+`"`, 1) + "  - {name: int, format: nuget, type: hosted}\n"
		if _, err := Parse(strings.NewReader(src)); err == nil || !strings.Contains(err.Error(), "never match") {
			t.Errorf("package_list %q: %v", pattern, err)
		}
	}
}
