package config

import (
	"strings"
	"testing"
)

func TestProfiles(t *testing.T) {
	const base = `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage: {blob: {type: fs, fs: {path: /b}}, metadata: {type: postgres, postgres: {dsn_env: DSN}}}
repositories:
  - {name: npm, format: npm, type: hosted}
  - {name: py, format: pypi, type: hosted}
`
	for _, tc := range []struct{ name, yaml, want string }{
		{"valid", "profiles: [{name: agents, repositories: {npm: npm, pypi: py}}, {name: js, repositories: {npm: npm}}]", ""},
		{"twice", "profiles: [{name: a, repositories: {npm: npm}}, {name: a, repositories: {npm: npm}}]", "profiles[1].name"},
		{"a bad name", "profiles: [{name: ../a, repositories: {npm: npm}}]", "profiles[0].name"},
		{"empty", "profiles: [{name: a}]", "profiles[0].repositories"},
		{"an unknown format", "profiles: [{name: a, repositories: {deno: npm}}]", "deno"},
		{"another format", "profiles: [{name: a, repositories: {npm: py}}]", "pypi"},
		{"a repository that is not there", "profiles: [{name: a, repositories: {npm: nope}}]", "nope"},
		{"one that may come at runtime", "runtime_repositories: {enabled: true}\nprofiles: [{name: a, repositories: {npm: nope}}]", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(base + tc.yaml + "\n"))
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%v, want %q", err, tc.want)
			}
		})
	}
}
