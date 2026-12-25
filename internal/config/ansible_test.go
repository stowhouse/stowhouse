package config

import (
	"slices"
	"strings"
	"testing"
)

const ansibleBase = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true, vulnerabilities: true}
auth: {anonymous_read: true}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 72h}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - {name: lic, type: licence, licence: {allow: [MIT]}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: ansible, packages: ["corp.*"], versions: ["<2.0.0"], reason: old}]}
repositories:
`

func TestAnsibleRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(ansibleBase + `
  - {name: up, format: ansible, type: proxy, policy: [age, dc, lic, lists]}
  - {name: other, format: ansible, type: proxy, upstream: {url: "https://hub.example/api/automation-hub/"}}
  - {name: int, format: ansible, type: hosted, policy: [age, lic, lists]}
  - {name: all, format: ansible, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp.*"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if up := c.Repositories[0].Upstream; up.URL != DefaultAnsibleURL || !slices.Equal(up.ArtifactHosts, DefaultAnsibleArtifactHosts) {
		t.Errorf("the defaults of Galaxy: %+v", up)
	}
	if other := c.Repositories[1].Upstream; len(other.ArtifactHosts) != 0 {
		t.Errorf("another server's proxy may fetch from %q", other.ArtifactHosts)
	}
	if got := VersionScheme(FormatAnsible); got != VersionScheme(FormatNPM) {
		t.Errorf("version scheme %v, want semantic versions", got)
	}
	const hosted = "  - {name: a, format: ansible, type: hosted}\n"
	for repo, want := range map[string]string{
		hosted + "  - {name: g, format: ansible, type: group, group: {members: [a], exclusive: [\"Corp.*\"]}}\n":                     "in lowercase",
		hosted + "  - {name: g, format: ansible, type: group, group: {members: [a], exclusive: [corp]}}\n":                           `names are "namespace.collection"`,
		hosted + "  - {name: g, format: ansible, type: group, group: {members: [a], exclusive: [corp/tools]}}\n":                     "can never match",
		hosted + "  - {name: n, format: npm, type: hosted}\n  - {name: g, format: ansible, type: group, group: {members: [a, n]}}\n": "must be ansible repositories",
		"  - {name: a, format: ansible, type: proxy, policy: [mal]}\n":                                                               "OSV, which has no data for ansible repositories",
		"  - {name: a, format: ansible, type: hosted, quota: {namespaces: {corp: 1000}}}\n":                                          "ansible names have no namespace",
		"  - {name: a, format: ansible, type: hosted, upstream: {url: \"https://galaxy.ansible.com\"}}\n":                            "set only when type is proxy",
	} {
		if _, err := Parse(strings.NewReader(ansibleBase + repo)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", strings.TrimSpace(repo), err, want)
		}
	}
	bad := strings.Replace(ansibleBase, `"corp.*"`, "corp", 1) + "  - {name: a, format: ansible, type: hosted, policy: [lists]}\n"
	if _, err := Parse(strings.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "can never match a") {
		t.Errorf("a pattern that matches no collection: %v", err)
	}
}
