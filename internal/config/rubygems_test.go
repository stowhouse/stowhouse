package config

import (
	"strings"
	"testing"
)

const rubygemsBase = `version: 1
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
    - {name: lic, type: licence, licence: {allow: [MIT]}}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: rubygems, packages: ["RedCloth"], versions: ["<4.0.0.rc1"], reason: old}]}
repositories:
`

// TestRubyGemsRepositories: gems are a proxy, by default of rubygems.org, a
// hosted repository or a group, and OSV's rules apply to them.
func TestRubyGemsRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(rubygemsBase + `
  - {name: up, format: rubygems, type: proxy, policy: [mal, cve, age, lic, dc, lists]}
  - {name: int, format: rubygems, type: hosted, policy: [mal, cve, lists]}
  - {name: all, format: rubygems, type: group, group: {members: [int, up], writable_member: int, exclusive: ["acme-*"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Repositories[0].Upstream.URL; got != "https://rubygems.org" {
		t.Errorf("default upstream %q", got)
	}
	if got := strings.Join(c.OSV.Ecosystems, " "); got != "RubyGems" {
		t.Errorf("OSV ecosystems %q", got)
	}
	_, err = Parse(strings.NewReader(strings.Replace(rubygemsBase, "<4.0.0.rc1", "=1.16.0-java", 1) + "  - {name: int, format: rubygems, type: hosted}\n"))
	if err == nil || !strings.Contains(err.Error(), "names a platform") {
		t.Errorf("a range with a platform: %v", err)
	}
}
