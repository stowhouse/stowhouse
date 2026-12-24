package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func licenceFile(block string) string {
	return minimal + `
policy:
  rules:
    - name: licences
      type: licence
` + block
}

func TestLicenceRuleParses(t *testing.T) {
	cfg := mustParse(t, licenceFile(`      licence:
        allow: [MIT, Apache-2.0, "GPL-2.0-only WITH Classpath-exception-2.0", LicenseRef-acme]
        deny: [AGPL-3.0-only]
        on_unknown: deny
        exceptions:
          - packages: ["@acme/*", left-pad]
            licences: [WTFPL]
            reason: legal approved
          - packages: [internal-*]
`))
	r := cfg.Policy.Rules[0]
	want := &LicenceParams{
		Allow:     []string{"MIT", "Apache-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", "LicenseRef-acme"},
		Deny:      []string{"AGPL-3.0-only"},
		OnUnknown: OnUnknownDeny,
		Exceptions: []LicenceException{
			{Packages: []string{"@acme/*", "left-pad"}, Licences: []string{"WTFPL"}, Reason: "legal approved"},
			{Packages: []string{"internal-*"}},
		},
	}
	if !reflect.DeepEqual(r.Params, want) {
		t.Fatalf("Params = %#v", r.Params)
	}
	if got := want.EffectiveOnUnknown(); got != OnUnknownDeny {
		t.Errorf("EffectiveOnUnknown = %q", got)
	}
	if got := (&LicenceParams{}).EffectiveOnUnknown(); got != OnUnknownWarn {
		t.Errorf("default on_unknown = %q, want warn", got)
	}

	// The block survives the runtime rules' JSON, and hashes canonically.
	b, err := MarshalRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRuleJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Params, want) {
		t.Errorf("JSON round trip: %#v", back.Params)
	}
	params, err := RuleParamsJSON(r)
	if err != nil || !strings.HasPrefix(string(params), `{"licence":{"allow":["MIT",`) {
		t.Errorf("RuleParamsJSON = %s, %v", params, err)
	}
	if _, err := cfg.MergeRuntimeRule(Rule{Name: "deny-only", Type: RuleLicence, Params: &LicenceParams{Deny: []string{"GPL-3.0-only"}}}); err != nil {
		t.Errorf("runtime licence rule: %v", err)
	}
}

func TestLicenceRuleValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block string
		want  []string
	}{
		{"no block", "", []string{"policy.rules[0].licence: required for type licence"}},
		{"empty block", "      licence: {}\n", []string{"policy.rules[0].licence: needs allow, deny or on_unknown: deny"}},
		{"bad on_unknown", "      licence: {deny: [MIT], on_unknown: maybe}\n",
			[]string{`policy.rules[0].licence.on_unknown: must be allow, warn or deny, got "maybe"`}},
		{"on_unknown deny alone is enough", "      licence: {on_unknown: deny}\n", nil},
		{"warn alone is not", "      licence: {on_unknown: warn}\n", []string{"needs allow, deny or on_unknown: deny"}},
		{"sources", "      licence: {deny: [MIT], sources: [sbom, pom], sbom_components: true}\n", nil},
		{"bad sources", "      licence: {deny: [MIT], sources: [pom, jar, pom]}\n", []string{
			`policy.rules[0].licence.sources[1]: must be one of pom, sbom, got "jar"`,
			`policy.rules[0].licence.sources[2]: "pom" is also sources[0]`,
		}},
		{"components without the source", "      licence: {deny: [MIT], sources: [pom], sbom_components: true}\n",
			[]string{"policy.rules[0].licence.sbom_components: needs sbom in licence.sources"}},
		{"sources alone are no rule", "      licence: {sources: [pom]}\n", []string{"needs allow, deny or on_unknown: deny"}},
		{"bad allow entry", "      licence: {allow: [MIT, Nope-1.0, \"MIT OR ISC\"]}\n", []string{
			`policy.rules[0].licence.allow[1]: not a valid SPDX licence expression: "Nope-1.0" is not an SPDX License List`,
			`policy.rules[0].licence.allow[2]: not a valid SPDX licence expression: "MIT OR ISC" is a compound expression`,
		}},
		{"duplicate spellings", "      licence: {deny: [GPL-2.0, gpl-2.0-only]}\n",
			[]string{`policy.rules[0].licence.deny[1]: "gpl-2.0-only" is the same licence as [0]`}},
		{"allowed and denied", "      licence: {allow: [MIT, GPL-3.0+], deny: [ISC, GPL-3.0-or-later, Bad]}\n", []string{
			`policy.rules[0].licence.deny[1]: "GPL-3.0-or-later" denies allow[1] "GPL-3.0+"; a licence is either allowed or denied`,
			`policy.rules[0].licence.deny[2]: not a valid SPDX licence expression`,
		}},
		{"deny covers the GNU version", "      licence: {allow: [GPL-3.0-only], deny: [GPL-3.0-or-later]}\n",
			[]string{`policy.rules[0].licence.deny[0]: "GPL-3.0-or-later" denies allow[0] "GPL-3.0-only"`}},
		{"deny duplicates across GNU forms", "      licence: {deny: [GPL-3.0-only, GPL-3.0+]}\n",
			[]string{`policy.rules[0].licence.deny[1]: "GPL-3.0+" is the same licence as [0]`}},
		{"allow keeps GNU forms apart", "      licence: {allow: [GPL-3.0-only, GPL-3.0-or-later]}\n", nil},
		{"WITH allow beside a bare deny", "      licence: {allow: [\"GPL-2.0-only WITH Classpath-exception-2.0\"], deny: [GPL-2.0-only]}\n", nil},
		{"deprecated with-ID duplicates its replacement", "      licence: {deny: [GPL-2.0-with-classpath-exception, \"GPL-2.0-only WITH Classpath-exception-2.0\"]}\n",
			[]string{`policy.rules[0].licence.deny[1]: "GPL-2.0-only WITH Classpath-exception-2.0" is the same licence as [0]`}},
		{"exception without packages", "      licence:\n        deny: [MIT]\n        exceptions: [{licences: [MIT]}]\n",
			[]string{"policy.rules[0].licence.exceptions[0].packages: required: at least one package name pattern"}},
		{"bad exception", "      licence:\n        deny: [MIT]\n        exceptions: [{packages: [\"a b\", \"/x\", ok, ok], licences: [nope]}]\n", []string{
			`policy.rules[0].licence.exceptions[0].packages[0]: "a b" must be non-empty with no whitespace`,
			`policy.rules[0].licence.exceptions[0].packages[1]: "/x" has an empty segment`,
			`policy.rules[0].licence.exceptions[0].packages[3]: "ok" is also packages[2]`,
			`policy.rules[0].licence.exceptions[0].licences[0]: not a valid SPDX licence expression`,
		}},
		{"unknown field", "      licence: {deny: [MIT], unknown: deny}\n", []string{"field unknown not found in type config.LicenceParams"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(licenceFile(tc.block)))
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatalf("Parse: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Parse accepted the rule")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q\nlacks %q", err, w)
				}
			}
		})
	}
}

func TestLicenceBlockOnOtherType(t *testing.T) {
	_, err := Parse(strings.NewReader(minimal + `
policy:
  rules:
    - name: week
      type: min-age
      min_age: 7d
      licence: {deny: [MIT]}
`))
	if err == nil || !strings.Contains(err.Error(), "policy.rules[0].licence: set only for type licence") {
		t.Errorf("err = %v", err)
	}
	if _, err := ParseRuleParams(RuleLicence, []byte(`{"deny": ["MIT"], "on_unknown": "deny"}`)); err != nil {
		t.Errorf("ParseRuleParams: %v", err)
	}
	if _, err := ParseRuleParams(RuleLicence, []byte(`{"deny": "MIT"}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("ParseRuleParams wrong type: %v", err)
	}
}

// TestLicenceSourcesRoundTrip: the sources survive the runtime rules'
// JSON, and a rule without them is stored and hashed as before them.
func TestLicenceSourcesRoundTrip(t *testing.T) {
	r := Rule{Name: "l", Type: RuleLicence, Params: &LicenceParams{Deny: []string{"MIT"}, Sources: []string{LicenceSourcePOM, LicenceSourceSBOM}, SBOMComponents: true}}
	b, err := MarshalRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := ParseRuleJSON(b); err != nil || !reflect.DeepEqual(back.Params, r.Params) {
		t.Errorf("round trip = %#v, %v", back.Params, err)
	}
	if b, err = RuleParamsJSON(Rule{Type: RuleLicence, Params: &LicenceParams{Deny: []string{"MIT"}}}); err != nil || string(b) != `{"licence":{"deny":["MIT"]}}` {
		t.Errorf("without sources = %s, %v", b, err)
	}
}
