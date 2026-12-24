package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Runtime federation rules are FederationRule values that admins create
// through the API and that live in the metadata store rather than in the
// file (ADR 0023). They use the file's schema and the file's validation,
// with two differences: they may not take the name of a rule in the file
// (the file wins), and they may not name files on the server's disk
// (jwks_file, ca_file, bearer_token_file), which are a deployment's
// business, not an admin account's. Their issuer is reached by discovery
// or through jwks_url.

// MergeRuntimeFederationRule validates r as a runtime federation rule of c,
// the file configuration, beside others, the other runtime rules (none
// named r.Name): it fills r's defaults as Parse does for a rule in the
// file, then validates the file's rules, others and r together with the
// code that validates the file, so that every rule for one issuer names
// the same key source. It returns r with defaults applied.
//
// The error joins one *FieldError per problem of r (each wrapping
// ErrInvalid), with paths relative to the rule ("audience",
// "claims.repository"); problems of the file's rules or of others are not
// r's and are left out. c must have passed Validate and is not modified.
func (c *Config) MergeRuntimeFederationRule(others []FederationRule, r FederationRule) (FederationRule, error) {
	rules := []FederationRule{r}
	defaultFederation(rules)
	r = rules[0]
	var errs []error
	for _, fr := range c.Auth.Federation {
		if fr.Name == r.Name {
			errs = append(errs, &FieldError{Path: "name", Msg: fmt.Sprintf("%q is a federation rule in the configuration file; choose another name", r.Name)})
		}
	}
	for _, f := range []struct{ field, path string }{
		{"jwks_file", r.JWKSFile}, {"ca_file", r.CAFile}, {"bearer_token_file", r.BearerTokenFile},
	} {
		if f.path != "" {
			errs = append(errs, &FieldError{Path: f.field, Msg: "runtime rules read nothing from the server's disk; " +
				"declare a rule that needs a file in the configuration file (auth.federation)"})
		}
	}
	all := append(append(slices.Clip(c.Auth.Federation), others...), r)
	merged := *c
	merged.Auth.Federation = all
	v := &validator{}
	v.federation(&merged)
	prefix := fmt.Sprintf("auth.federation[%d]", len(all)-1)
	for _, e := range v.errs {
		var fe *FieldError
		if !errors.As(e, &fe) || (fe.Path != prefix && !strings.HasPrefix(fe.Path, prefix+".")) {
			continue
		}
		// Two runtime rules of one name are the store's to refuse; an
		// index in a message names a rule the caller cannot see by index.
		msg := fe.Msg
		if i := strings.Index(msg, " as auth.federation["); i >= 0 {
			msg = msg[:i] + " as the other rules for that issuer"
		}
		if strings.HasPrefix(msg, fmt.Sprintf("%q is already used by auth.federation[", r.Name)) {
			continue
		}
		errs = append(errs, &FieldError{Path: strings.TrimPrefix(strings.TrimPrefix(fe.Path, prefix), "."), Msg: msg})
	}
	return r, errors.Join(errs...)
}

// MarshalFederationRuleJSON encodes r as a JSON object with the same field
// names and value syntax as the YAML file (max_token_lifetime as a string
// such as "1h0m0s", a claim with one pattern as a string), the form
// runtime federation rules are stored and served in.
// ParseFederationRuleJSON reverses it.
func MarshalFederationRuleJSON(r FederationRule) ([]byte, error) {
	var n yaml.Node
	var v any
	err := n.Encode(r)
	if err == nil {
		err = n.Decode(&v)
	}
	var b []byte
	if err == nil {
		b, err = json.Marshal(v)
	}
	if err != nil {
		return nil, fmt.Errorf("config: encode federation rule %q: %w", r.Name, err)
	}
	return b, nil
}

// ParseFederationRuleJSON decodes one federation rule from a JSON object
// with the file's field names, as strictly as ParseRuleJSON: unknown
// fields, duplicate keys and values of the wrong type are errors. The
// result has not been validated; see MergeRuntimeFederationRule. An error
// wraps ErrInvalid.
func ParseFederationRuleJSON(b []byte) (FederationRule, error) {
	if !json.Valid(b) || !bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{")) {
		return FederationRule{}, fmt.Errorf("%w: federation rule is not a JSON object", ErrInvalid)
	}
	var r FederationRule
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return FederationRule{}, fmt.Errorf("%w: federation rule: %w", ErrInvalid, err)
	}
	return r, nil
}

// MarshalFederationYAML encodes rs as a YAML document holding one auth:
// mapping with one federation: list, which can be pasted into a
// configuration file (merged into its auth: block when it has one).
func MarshalFederationYAML(rs []FederationRule) ([]byte, error) {
	var seq yaml.Node
	err := seq.Encode(rs)
	doc := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "auth"},
		{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "federation"}, &seq,
		}},
	}}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err == nil {
		err = enc.Encode(doc)
	}
	if err == nil {
		err = enc.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("config: encode federation rules: %w", err)
	}
	return buf.Bytes(), nil
}
