package config

import (
	"strings"
	"testing"
)

const terraformBase = `version: 1
file_definitions_enabled: true
server: {terraform_repository: all}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true, vulnerabilities: true}
auth: {anonymous_read: true, download_links: {key_file: /etc/stowhouse/links}}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: cve, type: osv-vulnerability, osv_vulnerability: {max_severity: high}}
    - {name: age, type: min-age, min_age: 72h}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: terraform, packages: ["corp/*"], versions: ["<2.0.0"], reason: old}]}
repositories:
`

func TestTerraformRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(terraformBase + `
  - {name: up, format: terraform, type: proxy, upstream: {url: "https://registry.terraform.io", artifact_hosts: [releases.hashicorp.com]}, policy: [age, dc, lists]}
  - {name: other, format: terraform, type: proxy, upstream: {url: "https://stow.example/repository/tf"}, terraform: {hostname: "registry.example:8443"}}
  - {name: int, format: terraform, type: hosted, terraform: {signing_key_env: TF_KEY}, policy: [age, lists]}
  - {name: all, format: terraform, type: group, group: {members: [int, up], writable_member: int, exclusive: ["corp/**"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"registry.terraform.io", "registry.example:8443"} {
		if got := c.Repositories[i].TerraformHostname(); got != want {
			t.Errorf("%s: host name %q, want %q", c.Repositories[i].Name, got, want)
		}
	}
	proxy := func(rest string) string {
		return `  - {name: up, format: terraform, type: proxy, upstream: {url: "https://registry.example"}, ` + rest + "}\n"
	}
	for repo, want := range map[string]string{
		proxy("policy: [mal]"): `rule "mal" checks OSV, which has no data for terraform repositories`,
		proxy("policy: [cve]"): `rule "cve" checks OSV, which has no data for terraform repositories`,
		proxy(`terraform: {hostname: "https://registry.example"}`):                                                                                         "as source addresses spell it",
		proxy(`terraform: {hostname: "registry.example:443"}`):                                                                                             "as source addresses spell it",
		proxy(`terraform: {signing_key_env: K}`):                                                                                                           "set only when type is hosted",
		"  - {name: int, format: terraform, type: hosted, terraform: {hostname: a.example}}\n":                                                             "set only when type is proxy",
		"  - {name: int, format: terraform, type: hosted, terraform: {signing_key_env: \"a-b\"}}\n":                                                        "is not an environment variable name",
		"  - {name: int, format: npm, type: hosted, terraform: {signing_key_env: K}}\n":                                                                    "set only when format is terraform",
		"  - {name: a, format: terraform, type: hosted}\n  - {name: g, format: terraform, type: group, group: {members: [a], exclusive: [\"Corp/**\"]}}\n": "a pattern with capitals matches nothing",
		"  - {name: a, format: terraform, type: hosted}\n  - {name: g, format: terraform, type: group, group: {members: [a], exclusive: [corp]}}\n":        `write "corp/**" for a namespace`,
	} {
		if _, err := Parse(strings.NewReader(terraformBase + repo)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", repo, err, want)
		}
	}
	for from, to := range map[string]string{`"corp/*"`: `"registry.example:8443/corp/x"`, "corp/*": "Corp/x", `["corp/*"]`: "[corp]"} {
		_, err := Parse(strings.NewReader(strings.Replace(terraformBase, from, to, 1) + proxy("policy: [lists]")))
		if err == nil || !strings.Contains(err.Error(), "can never match a terraform package") {
			t.Errorf("package-list with %s: %v", to, err)
		}
	}
	bad := strings.NewReplacer("terraform_repository: all", "terraform_repository: \"a/b\"", "/etc/stowhouse/links", "links").Replace(terraformBase)
	if _, err := Parse(strings.NewReader(bad + proxy("policy: []"))); err == nil ||
		!strings.Contains(err.Error(), "server.terraform_repository") || !strings.Contains(err.Error(), "auth.download_links.key_file") {
		t.Errorf("bad server settings: %v", err)
	}
	if _, err := c.MergeRuntimeRepository(Repository{Name: "rt", Format: FormatTerraform, Type: TypeHosted, Terraform: &TerraformSettings{SigningKeyEnv: "HOME"}}); err == nil ||
		!strings.Contains(err.Error(), "cannot read the server's environment") {
		t.Errorf("a runtime repository naming a variable: %v", err)
	}
}
