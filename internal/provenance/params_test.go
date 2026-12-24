package provenance_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

func TestDefaultPredicateTypes(t *testing.T) {
	want := []string{provenance.PredicateSLSAProvenanceV1, provenance.PredicateSLSAProvenanceV02, provenance.PredicateNPMPublish, provenance.PredicatePyPIPublish}
	if got := provenance.DefaultPredicateTypes(); !slices.Equal(got, want) {
		t.Errorf("DefaultPredicateTypes() = %v", got)
	}
}

// The blocks parse strictly from the file, with every field.
func TestParseParams(t *testing.T) {
	r := releaseRule(t, `  predicate_types: ["`+provenance.PredicateSLSAProvenanceV1+`"]
  source_repositories: ["https://github.com/acme/app"]
  builder_ids: ["`+githubBuilder+`"]
  require: present
  refusal_ttl: 30s
  signing_grace: 10m
`)
	p, ok := r.Params.(*provenance.Params)
	if !ok {
		t.Fatalf("params = %T", r.Params)
	}
	want := &provenance.Params{
		Identities:         []provenance.Identity{{Issuer: release.Issuer, Subject: release.Subject}},
		Require:            provenance.RequirePresent,
		PredicateTypes:     []string{provenance.PredicateSLSAProvenanceV1},
		SourceRepositories: []string{"https://github.com/acme/app"},
		BuilderIDs:         []string{githubBuilder},
		RefusalTTL:         config.Duration(30 * time.Second),
		SigningGrace:       config.Duration(10 * time.Minute),
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("params = %+v", p)
	}
	s := rule(t, `name: s
type: signature
signature:
  identities: [{issuer_regex: "https://.*", subject_regex: ".*@acme.example"}]
  require: verified`)
	if sp, ok := s.Params.(*provenance.SignatureParams); !ok || sp.Identities[0].IssuerRegex != "https://.*" || sp.Require != provenance.RequireVerified {
		t.Errorf("signature params = %+v", s.Params)
	}
}

// Runtime rules carry the block as JSON with the file's field names, and
// it round-trips; any parameter change changes the hashed parameters.
func TestParamsJSON(t *testing.T) {
	r := releaseRule(t, "  builder_ids: [b]\n  refusal_ttl: 1m\n")
	b, err := config.MarshalRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"provenance":{"builder_ids":["b"],"identities":[{"issuer":"`) {
		t.Errorf("JSON = %s", b)
	}
	back, err := config.ParseRuleJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Params, r.Params) {
		t.Errorf("round trip = %+v, want %+v", back.Params, r.Params)
	}
	p1, _ := config.RuleParamsJSON(r)
	p2, _ := config.RuleParamsJSON(releaseRule(t, "  builder_ids: [c]\n"))
	if string(p1) == string(p2) {
		t.Errorf("parameters hash the same: %s", p1)
	}
	if _, err := config.ParseRuleParams(provenance.RuleSignature, []byte(`{"identities":[{"issuer":"i","subject":"s"}],"nope":1}`)); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("unknown field: err = %v", err)
	}
}

func TestValidateParams(t *testing.T) {
	const id = `{issuer: i, subject: s}`
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"provenance without block": {"name: p\ntype: provenance", "policy.rules[0].provenance: required for type provenance: identities or keys"},
		"signature without block":  {"name: s\ntype: signature", "policy.rules[0].signature: required for type signature: identities, keys, notation, pgp or npm_registry"},
		"no signer":                {"name: p\ntype: provenance\nprovenance: {require: verified}", "policy.rules[0].provenance: needs identities or keys"},
		"signature no signer":      {"name: s\ntype: signature\nsignature: {require: present}", "policy.rules[0].signature: needs identities, keys, notation, pgp or npm_registry"},
		"identity without subject": {"name: p\ntype: provenance\nprovenance: {identities: [{issuer: i}]}", "policy.rules[0].provenance.identities[0]: invalid sigstore policy: identity needs an subject"},
		"identity both subjects":   {"name: s\ntype: signature\nsignature: {identities: [{issuer: i, subject: s, subject_regex: s}]}", "policy.rules[0].signature.identities[0]"},
		"bad regex":                {"name: p\ntype: provenance\nprovenance: {identities: [{issuer: i, subject_regex: '('}]}", "subject regex"},
		"bad key":                  {"name: s\ntype: signature\nsignature: {keys: [nope]}", "policy.rules[0].signature.keys[0]: invalid sigstore policy: key is not a PEM PUBLIC KEY block"},
		"bad require":              {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], require: maybe}", `policy.rules[0].provenance.require: must be verified or present, got "maybe"`},
		"empty predicate":          {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], predicate_types: ['']}", "policy.rules[0].provenance.predicate_types[0]: must not be empty"},
		"repeated source":          {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], source_repositories: [a, a]}", `policy.rules[0].provenance.source_repositories[1]: "a" is also [0]`},
		"repeated builder":         {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], builder_ids: [b, b]}", "policy.rules[0].provenance.builder_ids[1]"},
		"block on the wrong type":  {"name: p\ntype: min-age\nmin_age: 7d\nprovenance: {identities: [" + id + "]}", "policy.rules[0].provenance: set only for type provenance"},
		"negative refusal ttl":     {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], refusal_ttl: -1s}", "policy.rules[0].provenance.refusal_ttl: must not be negative"},
		"long refusal ttl":         {"name: s\ntype: signature\nsignature: {identities: [" + id + "], refusal_ttl: 6m}", "policy.rules[0].signature.refusal_ttl: must be at most 5m0s, got 6m0s"},
		"negative signing grace":   {"name: s\ntype: signature\nsignature: {identities: [" + id + "], signing_grace: -1s}", "policy.rules[0].signature.signing_grace: must not be negative"},
		"long signing grace":       {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], signing_grace: 61m}", "policy.rules[0].provenance.signing_grace: must be at most 1h0m0s, got 1h1m0s"},
		"pgp without keys":         {"name: s\ntype: signature\nsignature: {pgp: {missing: allow}}", "policy.rules[0].signature.pgp.trusted_keys: required"},
		"pgp bad key":              {"name: s\ntype: signature\nsignature: {pgp: {trusted_keys: [{groups: ['*'], keys: [nope]}]}}", "policy.rules[0].signature.pgp.trusted_keys[0].keys[0]"},
		"pgp entry without groups": {"name: s\ntype: signature\nsignature: {pgp: {trusted_keys: [{keys: [nope]}]}}", "policy.rules[0].signature.pgp.trusted_keys[0].groups: required"},
		"pgp bad group":            {"name: s\ntype: signature\nsignature: {pgp: {trusted_keys: [{groups: ['com.acme*'], keys: [nope]}]}}", `trusted_keys[0].groups[0]: "com.acme*" is not a groupId`},
		"pgp repeated group":       {"name: s\ntype: signature\nsignature: {pgp: {trusted_keys: [{groups: [a], keys: [x]}, {groups: [a], keys: [x]}]}}", "trusted_keys[1].groups[0]"},
		"pgp bad missing":          {"name: s\ntype: signature\nsignature: {pgp: {missing: maybe}}", `policy.rules[0].signature.pgp.missing: must be refuse or allow, got "maybe"`},
		"npm without keys":         {"name: s\ntype: signature\nsignature: {npm_registry: {missing: allow}}", "policy.rules[0].signature.npm_registry: needs keys"},
		"npm keys and fetch":       {"name: s\ntype: signature\nsignature: {npm_registry: {fetch_keys: true, keys: [{key: x}]}}", "npm_registry.fetch_keys: cannot be combined with keys"},
		"npm bad key":              {"name: s\ntype: signature\nsignature: {npm_registry: {keys: [{key: AAAA}]}}", "npm_registry.keys[0]: key is not a DER public key"},
		"npm on provenance":        {"name: p\ntype: provenance\nprovenance: {npm_registry: {fetch_keys: true}}", "field npm_registry not found"},
		"unknown field":            {"name: p\ntype: provenance\nprovenance: {identities: [" + id + "], nope: 1}", "field nope not found"},
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.ReplaceAll(tc.body, "\n", "\n      ")
			_, err := config.Parse(strings.NewReader(minimalConfig + "policy:\n  rules:\n    - " + body + "\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
