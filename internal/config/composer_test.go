package config

import (
	"slices"
	"strings"
	"testing"
)

const composerBase = `version: 1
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
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: composer, packages: ["corp/*"], versions: ["<2.0.0"], reason: old}]}
repositories:
`

func TestComposerRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(composerBase + `
  - {name: up, format: composer, type: proxy, policy: [mal, cve, age, dc, lists]}
  - {name: other, format: composer, type: proxy, upstream: {url: "https://php.example"}}
  - {name: int, format: composer, type: hosted, policy: [age, lists]}
  - {name: all, format: composer, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp/**"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	up := c.Repositories[0].Upstream
	if up.URL != DefaultPackagistURL || !slices.Equal(up.ArtifactHosts, DefaultPackagistArtifactHosts) || up.MaxArtifactBytes != DefaultComposerMaxArtifactBytes {
		t.Errorf("the defaults of Packagist: %+v", up)
	}
	if other := c.Repositories[1].Upstream; len(other.ArtifactHosts) != 0 {
		t.Errorf("another repository may fetch from %q", other.ArtifactHosts)
	}
	const hosted = "  - {name: a, format: composer, type: hosted}\n"
	for repo, want := range map[string]string{
		hosted + "  - {name: g, format: composer, type: group, group: {members: [a], exclusive: [\"Corp/**\"]}}\n":                    "in lowercase",
		hosted + "  - {name: g, format: composer, type: group, group: {members: [a], exclusive: [corp]}}\n":                           `names are "vendor/package"`,
		hosted + "  - {name: n, format: npm, type: hosted}\n  - {name: g, format: composer, type: group, group: {members: [a, n]}}\n": "must be composer repositories",
		"  - {name: a, format: composer, type: hosted, quota: {namespaces: {corp: 1000}}}\n":                                          "not supported on composer repositories",
	} {
		if _, err := Parse(strings.NewReader(composerBase + repo)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", repo, err, want)
		}
	}
	bad := strings.Replace(composerBase, `"corp/*"`, "corp", 1) + "  - {name: a, format: composer, type: hosted, policy: [lists]}\n"
	if _, err := Parse(strings.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "can never match a composer package") {
		t.Errorf("a pattern without a vendor: %v", err)
	}
}
