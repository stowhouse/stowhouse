package config

import (
	"strings"
	"testing"
)

const conanBase = `version: 1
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
    - {name: lic, type: licence, licence: {deny: [GPL-3.0-only]}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: conan, packages: ["zlib", "corp/*/lib"], versions: ["<1.3"], reason: old}]}
repositories:
`

func TestConanRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(conanBase + `
  - {name: up, format: conan, type: proxy, policy: [age, dc, lic, lists]}
  - {name: other, format: conan, type: proxy, upstream: {url: "https://conan.example/artifactory/api/conan/c", include: ["corp/**"]}}
  - {name: int, format: conan, type: hosted, policy: [age, lists]}
  - {name: all, format: conan, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp-*", "corp/**"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if up := c.Repositories[0].Upstream; up.URL != DefaultConanCenterURL || up.MaxArtifactBytes != DefaultConanMaxArtifactBytes {
		t.Errorf("the defaults of ConanCenter: %+v", up)
	}
	const hosted = "  - {name: a, format: conan, type: hosted}\n"
	for repo, want := range map[string]string{
		hosted + "  - {name: g, format: conan, type: group, group: {members: [a], exclusive: [corp/lib]}}\n": `"user/channel/name"`,
		"  - {name: a, format: conan, type: proxy, upstream: {exclude: [\"zlib/1.3.1/x/y\"]}}\n":             `"user/channel/name"`,
		// The OSV schema has a name for ConanCenter, and osv.dev no records.
		"  - {name: a, format: conan, type: proxy, policy: [mal]}\n":                      "no data for conan repositories",
		"  - {name: a, format: conan, type: hosted, quota: {namespaces: {corp: 1000}}}\n": "not supported on conan repositories",
	} {
		if _, err := Parse(strings.NewReader(conanBase + repo)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", repo, err, want)
		}
	}
	for old, bad := range map[string][2]string{
		`"zlib"`:   {`"zlib#abc"`, "can never match a conan package"},
		`"<1.3"`:   {`"<1.3#f52e03ae"`, "names a recipe revision"},
		`["zlib"`:  {`["zlib@corp/x"`, "the name alone"},
		`corp/*/l`: {`corp:x/*/l`, "can never match a conan package"},
	} {
		src := strings.Replace(conanBase, old, bad[0], 1) + "  - {name: a, format: conan, type: hosted, policy: [lists]}\n"
		if _, err := Parse(strings.NewReader(src)); err == nil || !strings.Contains(err.Error(), bad[1]) {
			t.Errorf("%s: %v, want %q", bad[0], err, bad[1])
		}
	}
}
