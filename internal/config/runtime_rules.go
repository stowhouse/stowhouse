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

// Runtime rules are config.Rule values that admins create through the API
// and that live in the metadata store rather than in the file. As runtime
// repositories do, they use the file's schema and the file's validation.
// The file wins: a runtime rule may not take the name of a rule in the
// file, and the file's repositories name only the file's rules (the file
// validates on its own at startup). Runtime repositories are validated
// against the effective configuration, WithRuntimeRules, and so may name
// rules of both kinds.

// MergeRuntimeRule validates r as a runtime rule of c, the file
// configuration: it fills r's defaults as Parse does for a rule in the
// file, then validates c with r appended to its rules, with the same code
// that validates the file. It returns r with defaults applied (its
// effective configuration). r may not take the name of a rule in c.
//
// The error joins one *FieldError per problem (each wrapping ErrInvalid),
// with paths relative to the rule ("min_age", "on_error"). c must have
// passed Validate and is not modified. c holds no runtime rules: other
// runtime rules' names are the store's to keep unique.
func (c *Config) MergeRuntimeRule(r Rule) (Rule, error) {
	if r.OnError == "" {
		r.OnError = FailClosed
	}
	if _, ok := c.Rule(r.Name); ok {
		return r, &FieldError{Path: "name", Msg: fmt.Sprintf("%q is a rule in the configuration file; choose another name", r.Name)}
	}
	if t, ok := LookupRuleType(r.Type); ok && t.FileOnly != "" {
		return r, &FieldError{Path: "type", Msg: t.FileOnly}
	}
	merged := *c
	merged.Policy.Rules = append(slices.Clip(c.Policy.Rules), r)
	prefix := fmt.Sprintf("policy.rules[%d]", len(c.Policy.Rules))
	return r, ruleRelative(merged.validate(&validator{runtimeRule: prefix}), prefix)
}

// MergeFileRule validates r as an edit of the configuration file's rule of
// its name, for a change an admin proposes to the file: it fills r's
// defaults as Parse does, then validates c with r in place of that rule,
// with the same code that validates the file, so the file's repositories
// naming the rule are checked against r too. It returns r with defaults
// applied. Unlike MergeRuntimeRule it accepts the types only the file may
// use. Nothing is changed: c is not modified, and the edit takes effect
// only when the file is.
//
// The error is shaped as MergeRuntimeRule's: paths inside the rule are
// relative to it, other paths (a repository naming it) are the file's.
func (c *Config) MergeFileRule(r Rule) (Rule, error) {
	if r.OnError == "" {
		r.OnError = FailClosed
	}
	i := slices.IndexFunc(c.Policy.Rules, func(x Rule) bool { return x.Name == r.Name })
	if i < 0 {
		return r, &FieldError{Path: "name", Msg: fmt.Sprintf("%q is not a rule in the configuration file", r.Name)}
	}
	merged := *c
	merged.Policy.Rules = slices.Clone(c.Policy.Rules)
	merged.Policy.Rules[i] = r
	prefix := fmt.Sprintf("policy.rules[%d]", i)
	return r, ruleRelative(merged.validate(&validator{}), prefix)
}

// ruleRelative makes the paths of err's field errors under prefix (the
// rule's path, "policy.rules[n]") relative to the rule.
func ruleRelative(err error, prefix string) error {
	if err == nil {
		return nil
	}
	var errs []error
	for _, e := range unjoin(err) {
		var fe *FieldError
		if errors.As(e, &fe) && (fe.Path == prefix || strings.HasPrefix(fe.Path, prefix+".")) {
			e = &FieldError{Path: strings.TrimPrefix(strings.TrimPrefix(fe.Path, prefix), "."), Msg: fe.Msg}
		}
		errs = append(errs, e)
	}
	return errors.Join(errs...)
}

// WithRuntimeRules returns the effective configuration: a copy of c with
// rules appended to its policy rules, against which MergeRuntimeRepository
// validates a runtime repository that names runtime rules. c is not
// modified and shares everything else with the copy, which must be treated
// as read-only too. Each rule must have passed c.MergeRuntimeRule, and
// their names must be unique.
func (c *Config) WithRuntimeRules(rules []Rule) *Config {
	eff := *c
	eff.Policy.Rules = append(slices.Clip(c.Policy.Rules), rules...)
	return &eff
}

// ruleNode encodes r as a YAML mapping with the file's field names.
func ruleNode(r Rule) (*yaml.Node, error) {
	var n yaml.Node
	if err := n.Encode(r); err != nil {
		return nil, fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	return &n, nil
}

// MarshalRuleJSON encodes r as a JSON object with the same field names and
// value syntax as the YAML file (min_age as a string such as "72h0m0s",
// left out when zero), the form runtime rules are stored and served in.
// ParseRuleJSON reverses it.
func MarshalRuleJSON(r Rule) ([]byte, error) {
	n, err := ruleNode(r)
	if err != nil {
		return nil, err
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	return b, nil
}

// ParseRuleJSON decodes one rule from a JSON object with the file's field
// names, as strictly as ParseRepositoryJSON decodes a repository: unknown
// fields, duplicate keys and values of the wrong type are errors. The
// result has not been validated; see MergeRuntimeRule. An error wraps
// ErrInvalid.
func ParseRuleJSON(b []byte) (Rule, error) {
	if !json.Valid(b) || !bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{")) {
		return Rule{}, fmt.Errorf("%w: rule is not a JSON object", ErrInvalid)
	}
	var r Rule
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return Rule{}, fmt.Errorf("%w: rule: %w", ErrInvalid, err)
	}
	return r, nil
}

// MarshalRulesYAML encodes rs as a YAML document holding one policy:
// mapping with one rules: list, which can be pasted into a configuration
// file (merged into its policy: block when it has one).
func MarshalRulesYAML(rs []Rule) ([]byte, error) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, r := range rs {
		n, err := ruleNode(r)
		if err != nil {
			return nil, err
		}
		seq.Content = append(seq.Content, n)
	}
	doc := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "policy"},
		{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"}, seq,
		}},
	}}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("config: encode rules: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("config: encode rules: %w", err)
	}
	return buf.Bytes(), nil
}
