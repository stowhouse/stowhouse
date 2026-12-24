package provenance

import (
	"encoding/json"
	"testing"
)

func TestParseBuildFacts(t *testing.T) {
	for name, tc := range map[string]struct {
		typ       string
		predicate string
		want      buildFacts
	}{
		"v1 workflow": {PredicateSLSAProvenanceV1,
			`{"buildDefinition":{"externalParameters":{"workflow":{"repository":"https://github.com/acme/app","path":".github/workflows/release.yml"}},"resolvedDependencies":[{"uri":"git+https://github.com/other/x"}]},"runDetails":{"builder":{"id":"b1"}}}`,
			buildFacts{source: "https://github.com/acme/app", builder: "b1", workflow: ".github/workflows/release.yml"}},
		"v1 dependency": {PredicateSLSAProvenanceV1,
			`{"buildDefinition":{"resolvedDependencies":[{"uri":"git+https://github.com/acme/app@refs/heads/main"}]}}`,
			buildFacts{source: "git+https://github.com/acme/app@refs/heads/main"}},
		"v1 empty":   {PredicateSLSAProvenanceV1, `{}`, buildFacts{}},
		"v1 garbage": {PredicateSLSAProvenanceV1, `[1]`, buildFacts{}},
		"v0.2 config source": {PredicateSLSAProvenanceV02,
			`{"builder":{"id":"b2"},"invocation":{"configSource":{"uri":"git+https://github.com/acme/app@refs/tags/v1"}},"materials":[{"uri":"m"}]}`,
			buildFacts{source: "git+https://github.com/acme/app@refs/tags/v1", builder: "b2"}},
		"v0.2 material": {PredicateSLSAProvenanceV02, `{"materials":[{"uri":"git+https://github.com/acme/app"}]}`, buildFacts{source: "git+https://github.com/acme/app"}},
		"v0.2 garbage":  {PredicateSLSAProvenanceV02, `"x"`, buildFacts{}},
		"npm publish":   {PredicateNPMPublish, `{"name":"x","version":"1"}`, buildFacts{}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := parseBuildFacts(tc.typ, json.RawMessage(tc.predicate)); got != tc.want {
				t.Errorf("parseBuildFacts = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSameRepo(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://github.com/acme/app", "https://github.com/acme/app", true},
		{"git+https://github.com/acme/app@refs/heads/main", "https://github.com/acme/app", true},
		{"git+https://github.com/Acme/App.git#main", "https://github.com/acme/app/", true},
		{"https://user@gitlab.example/acme/app", "https://user@gitlab.example/acme/app", true},
		{"https://github.com/acme/app-fork", "https://github.com/acme/app", false},
		{"https://github.com/acme", "https://github.com/acme/app", false},
		{"", "", false},
		{"git+", "", false},
		{"acme/app@v1", "acme/app@v1", true},
	} {
		if got := sameRepo(tc.a, tc.b); got != tc.want {
			t.Errorf("sameRepo(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// FuzzParseBuildFacts feeds arbitrary predicates, the attacker-controlled
// part of an attestation, to the reader and the repository comparison:
// neither may panic, and a normalized repository is a fixed point.
func FuzzParseBuildFacts(f *testing.F) {
	f.Add(PredicateSLSAProvenanceV1, []byte(`{"buildDefinition":{"externalParameters":{"workflow":{"repository":"https://github.com/a/b"}}},"runDetails":{"builder":{"id":"x"}}}`))
	f.Add(PredicateSLSAProvenanceV02, []byte(`{"builder":{"id":"b"},"invocation":{"configSource":{"uri":"git+https://h/a/b@r#f"}}}`))
	f.Add("other", []byte(`null`))
	f.Fuzz(func(t *testing.T, typ string, predicate []byte) {
		facts := parseBuildFacts(typ, predicate)
		for _, s := range []string{facts.source, facts.builder} {
			n := normalizeRepo(s)
			if sameRepo(s, s) != (n != "") {
				t.Fatalf("sameRepo(%q, itself) disagrees with its normal form %q", s, n)
			}
		}
	})
}
