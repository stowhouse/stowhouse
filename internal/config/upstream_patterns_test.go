package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestUpstreamPatternsConfig loads upstream.include and upstream.exclude
// from the file: none by default, valid patterns kept, and a pattern that
// is malformed, repeated or can match no name of the format refused at its
// path.
func TestUpstreamPatternsConfig(t *testing.T) {
	load := func(format, patterns string) (*Config, error) {
		return Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: p, format: ` + format + `, type: proxy, upstream: {url: "https://up.example"` + patterns + `}}
`))
	}
	c, err := load("npm", "")
	if err != nil {
		t.Fatal(err)
	}
	if u := c.Repositories[0].Upstream; u.Include != nil || u.Exclude != nil {
		t.Errorf("default patterns = %q, %q, want none", u.Include, u.Exclude)
	}
	c, err = load("npm", `, include: ["@acme/*", lodash], exclude: ["@Acme/**"]`)
	if err != nil {
		t.Fatal(err)
	}
	if u := c.Repositories[0].Upstream; !slices.Equal(u.Include, []string{"@acme/*", "lodash"}) || !slices.Equal(u.Exclude, []string{"@Acme/**"}) {
		t.Errorf("patterns = %q, %q", u.Include, u.Exclude)
	}

	for _, tc := range []struct {
		format, pattern string
		ok              bool
	}{
		{"npm", `""`, false}, {"npm", `/x`, false}, {"npm", `"["`, false}, {"npm", `"a b"`, false}, {"npm", `"@acme/a**"`, false},
		{"pypi", `"acme-*"`, true}, {"pypi", `"Acme-*"`, false}, {"pypi", `"acme_*"`, false}, {"pypi", "acme.x", false},
		{"cargo", `"acme-*"`, true}, {"cargo", `"acme_*"`, false}, {"cargo", "Acme", false},
		{"oci", `"acme/**"`, true}, {"oci", `"Acme/**"`, false},
		{"maven", `"com.Acme:*"`, true}, {"go", `"github.com/Acme/*"`, true},
	} {
		for _, field := range []string{"include", "exclude"} {
			_, err := load(tc.format, ", "+field+": ["+tc.pattern+"]")
			if tc.ok && err != nil || !tc.ok && (err == nil || !strings.Contains(err.Error(), "repositories[0].upstream."+field+"[0]")) {
				t.Errorf("%s %s [%s]: %v, want ok = %v", tc.format, field, tc.pattern, err, tc.ok)
			}
		}
	}
	if _, err := load("npm", `, exclude: [a, b, a]`); err == nil || !strings.Contains(err.Error(), "upstream.exclude[2]") {
		t.Errorf("repeated pattern: %v", err)
	}
	// Only a proxy has an upstream to limit.
	if _, err := Parse(strings.NewReader(strings.Replace(hostedSample, "{name: h, format: npm, type: hosted}",
		"{name: h, format: npm, type: hosted, upstream: {exclude: [a]}}", 1))); err == nil {
		t.Error("exclude on a hosted repository accepted")
	}
}

// TestUpstreamPatternsRuntime: a runtime repository keeps its patterns
// through the effective form, encoded and decoded, and an empty list is
// none.
func TestUpstreamPatternsRuntime(t *testing.T) {
	c, err := Parse(strings.NewReader(minimal))
	if err != nil {
		t.Fatal(err)
	}
	up := DefaultUpstream()
	up.URL, up.Include, up.Exclude = "https://up.example", []string{}, []string{"@acme/*"}
	spec := Repository{Name: "rt", Format: FormatNPM, Type: TypeProxy, Upstream: up}
	eff, err := c.MergeRuntimeRepository(spec)
	if err != nil {
		t.Fatal(err)
	}
	if eff.Upstream.Include != nil || !slices.Equal(eff.Upstream.Exclude, []string{"@acme/*"}) {
		t.Errorf("effective patterns = %#v, %q", eff.Upstream.Include, eff.Upstream.Exclude)
	}
	b, err := MarshalRepositoryJSON(eff)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"exclude"`) || strings.Contains(string(b), `"include"`) {
		t.Errorf("encoded = %s", b)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil || !reflect.DeepEqual(back.Upstream, eff.Upstream) {
		t.Errorf("decoded = %+v, %v", back.Upstream, err)
	}
	clone := eff.Clone()
	clone.Upstream.Exclude[0] = "x"
	if eff.Upstream.Exclude[0] != "@acme/*" {
		t.Error("Clone aliases the patterns")
	}
	spec.Upstream.Exclude = []string{"/bad"}
	if _, err := c.MergeRuntimeRepository(spec); err == nil || !strings.Contains(err.Error(), "upstream.exclude[0]") {
		t.Errorf("bad pattern: %v", err)
	}
	// A configured rule can never have the audit name of these refusals.
	if checkName(RuleUpstreamPatterns) == "" {
		t.Errorf("%q is a valid rule name", RuleUpstreamPatterns)
	}
}
