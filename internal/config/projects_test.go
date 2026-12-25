package config

import (
	"strings"
	"testing"
)

// TestProjectsConfig: the projects block is off by default, needs roles on
// repositories, and its limits name what exists.
func TestProjectsConfig(t *testing.T) {
	const head = quotaHead + "repositories:\n  - {name: n, format: npm, type: hosted}\n"
	base := head + "policy:\n  rules:\n    - name: age\n      type: min-age\n      min_age: 1h\n      on_error: fail-open\n"
	c, err := Parse(strings.NewReader(head))
	if err != nil {
		t.Fatal(err)
	}
	if c.Projects.Enabled || len(c.Projects.Repositories.Formats) != 0 {
		t.Errorf("default = %+v", c.Projects)
	}
	r := c.Projects.Repositories
	if got := r.AllowedTypes(); len(got) != 2 || got[0] != TypeHosted || got[1] != TypeGroup {
		t.Errorf("default types = %v", got)
	}
	if !r.AllowsFormat(FormatNPM) || r.AllowsUpstream("https://registry.npmjs.org") || r.AllowsUpstream("") {
		t.Error("default limits: every format, no upstream")
	}
	for name, tt := range map[string]struct{ yaml, want string }{
		"without roles":    {"projects: {enabled: true}\n", "projects.enabled: needs auth.repository_roles.enabled"},
		"unknown format":   {"projects: {repositories: {formats: [npm, zip]}}\n", `projects.repositories.formats[1]: unknown format "zip"`},
		"format twice":     {"projects: {repositories: {formats: [npm, npm]}}\n", "listed twice"},
		"unknown type":     {"projects: {repositories: {types: [virtual]}}\n", "projects.repositories.types[0]: must be hosted, group or proxy"},
		"proxy alone":      {"projects: {repositories: {types: [proxy]}}\n", "projects.repositories.upstreams: required"},
		"relative":         {"projects: {repositories: {upstreams: [registry.npmjs.org]}}\n", "must be an absolute http or https URL"},
		"file URL":         {"projects: {repositories: {upstreams: ['file:///etc']}}\n", "must be an absolute http or https URL"},
		"user info":        {"projects: {repositories: {upstreams: ['https://u:p@example.com']}}\n", "no user info, query or fragment"},
		"query":            {"projects: {repositories: {upstreams: ['https://example.com/?a=b']}}\n", "no user info, query or fragment"},
		"unknown rule":     {"projects: {repositories: {required_policy: [nope]}}\n", `"nope" is no rule of policy.rules`},
		"rule twice":       {"projects: {repositories: {required_policy: [age, age]}}\n", "listed twice"},
		"unknown key":      {"projects: {repositories: {blob_store: x}}\n", "blob_store"},
		"unknown top key":  {"projects: {keys: [a]}\n", "keys"},
		"upstream twice":   {"projects: {repositories: {upstreams: ['https://a.example', 'https://a.example']}}\n", "listed twice"},
		"not a URL at all": {"projects: {repositories: {upstreams: ['http://']}}\n", "must be an absolute http or https URL"},
	} {
		_, err := Parse(strings.NewReader(base + tt.yaml))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
	ok := base + "projects:\n  repositories:\n    formats: [npm]\n    types: [hosted, proxy]\n" +
		"    upstreams: ['https://registry.npmjs.org/']\n    required_policy: [age]\n"
	c, err = Parse(strings.NewReader(ok))
	if err != nil {
		t.Fatal(err)
	}
	r = c.Projects.Repositories
	for u, want := range map[string]bool{
		"https://registry.npmjs.org":           true,
		"https://registry.npmjs.org/":          true,
		"https://registry.npmjs.org/sub":       false,
		"https://registry.npmjs.org.evil.test": false,
		"http://registry.npmjs.org":            false,
		"https://REGISTRY.npmjs.org":           false,
	} {
		if r.AllowsUpstream(u) != want {
			t.Errorf("AllowsUpstream(%q) = %v", u, !want)
		}
	}
	if r.AllowsFormat(FormatPyPI) || !r.AllowsFormat(FormatNPM) {
		t.Error("formats")
	}
}
