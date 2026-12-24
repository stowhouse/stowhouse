package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

// Rule types are registered rather than listed in a switch (ADR 0024), so
// that a new rule type is a new file: its parameter block, its validation
// and its RegisterRuleType call, plus the matching policy.RegisterRule for
// its implementation. The file's schema and the runtime rules API share
// them: a parameter block parses, validates, encodes and hashes the same
// way wherever the rule comes from.

// RuleType describes one policy rule type to the configuration.
type RuleType struct {
	// Name is the rule's type: value. Required and unique.
	Name string
	// Block is the key of the type's parameter sub-block in a rule (for
	// example "licence:"), or "" for a type whose parameters are fields of
	// Rule itself (min-age's min_age) or that has none. A block key is
	// unique among rule types and may not be one of Rule's own fields.
	Block string
	// NewParams returns a pointer to a new, zero parameter struct for
	// Block, whose yaml tags are the block's field names. Required when
	// Block is set. The block is decoded as strictly as the rest of the
	// file: unknown fields, duplicate keys and values of the wrong type are
	// errors. Rule.Params holds the decoded pointer.
	NewParams func() any
	// FileOnly, when set, says why rules of this type may be defined only
	// in the configuration file; MergeRuntimeRule refuses a runtime rule
	// of the type with it as the message.
	FileOnly string
	// Stages are the rule stages (RuleStages) rules of the type are judged
	// at, as policy.RuleType.Stages says to the engine; empty means every
	// one. A rule may not name another in Rule.Stages.
	Stages []string
	// Unscoped, when set, says why a rule of this type takes neither
	// Rule.Stages nor Rule.Packages.
	Unscoped string
	// Validate reports problems of r, a rule of this type, by calling add
	// with a path relative to the rule ("min_age", "licence.allow[0]")
	// and a message. It runs after the checks every rule gets (name, type,
	// on_error, and min_age or a parameter block on the wrong type). Nil
	// checks nothing more.
	Validate func(r Rule, add func(path, msg string))
	// CheckRepository reports why repo, a repository whose policy names r
	// (a rule of this type), cannot apply it, by calling add with a
	// message; validation reports each at the repository's policy entry.
	// Nil accepts every repository.
	CheckRepository func(r Rule, repo Repository, add func(msg string))
}

// ruleTypes is the registry, in registration order: error messages and the
// UI list types in that order.
var ruleTypes struct {
	mu   sync.RWMutex
	list []RuleType
}

// ruleBaseFields are Rule's own field names, which no block may take.
var ruleBaseFields = []string{"name", "type", "min_age", "on_error", "dry_run", "stages", "packages"}

// RegisterRuleType adds a rule type. It is meant to be called from an init
// function and panics on a registration that could never work: an empty or
// duplicate name, a block without NewParams, or a block key already taken.
func RegisterRuleType(t RuleType) {
	ruleTypes.mu.Lock()
	defer ruleTypes.mu.Unlock()
	switch {
	case t.Name == "":
		panic("config: RegisterRuleType: empty name")
	case t.Block != "" && t.NewParams == nil:
		panic(fmt.Sprintf("config: RegisterRuleType(%q): block %q without NewParams", t.Name, t.Block))
	case t.Block != "" && slices.Contains(ruleBaseFields, t.Block):
		panic(fmt.Sprintf("config: RegisterRuleType(%q): block %q is a rule field", t.Name, t.Block))
	}
	for _, o := range ruleTypes.list {
		if o.Name == t.Name {
			panic(fmt.Sprintf("config: RegisterRuleType(%q): already registered", t.Name))
		}
		if t.Block != "" && o.Block == t.Block {
			panic(fmt.Sprintf("config: RegisterRuleType(%q): block %q already used by %q", t.Name, t.Block, o.Name))
		}
	}
	ruleTypes.list = append(ruleTypes.list, t)
}

// RuleTypes returns the registered rule types' names in registration order.
func RuleTypes() []string {
	ruleTypes.mu.RLock()
	defer ruleTypes.mu.RUnlock()
	names := make([]string, len(ruleTypes.list))
	for i, t := range ruleTypes.list {
		names[i] = t.Name
	}
	return names
}

// RuntimeRuleTypes returns, in registration order, the registered rule
// types a runtime rule may have: those without FileOnly.
func RuntimeRuleTypes() []string {
	ruleTypes.mu.RLock()
	defer ruleTypes.mu.RUnlock()
	var names []string
	for _, t := range ruleTypes.list {
		if t.FileOnly == "" {
			names = append(names, t.Name)
		}
	}
	return names
}

// LookupRuleType returns the registered rule type called name.
func LookupRuleType(name string) (RuleType, bool) {
	ruleTypes.mu.RLock()
	defer ruleTypes.mu.RUnlock()
	for _, t := range ruleTypes.list {
		if t.Name == name {
			return t, true
		}
	}
	return RuleType{}, false
}

// ruleTypeByBlock returns the rule type whose parameter block is key.
func ruleTypeByBlock(key string) (RuleType, bool) {
	ruleTypes.mu.RLock()
	defer ruleTypes.mu.RUnlock()
	for _, t := range ruleTypes.list {
		if t.Block != "" && t.Block == key {
			return t, true
		}
	}
	return RuleType{}, false
}

// ruleTypeOfParams returns the rule type whose NewParams makes values of
// p's type.
func ruleTypeOfParams(p any) (RuleType, bool) {
	pt := reflect.TypeOf(p)
	ruleTypes.mu.RLock()
	defer ruleTypes.mu.RUnlock()
	for _, t := range ruleTypes.list {
		if t.NewParams != nil && reflect.TypeOf(t.NewParams()) == pt {
			return t, true
		}
	}
	return RuleType{}, false
}

func init() {
	RegisterRuleType(RuleType{Name: RuleOSVMalicious, Stages: notAtPublish,
		Unscoped: "a known malicious version is refused for every package and wherever the rule is judged; an approval lets one version past it"})
	RegisterRuleType(RuleType{Name: RuleMinAge, Stages: notAtPublish, Validate: func(r Rule, add func(path, msg string)) {
		if r.MinAge <= 0 {
			add("min_age", "must be positive for type "+RuleMinAge)
		}
	}})
}

// orList joins names as "a or b" for two and "one of a, b, c" otherwise.
func orList(names []string) string {
	if len(names) == 2 {
		return names[0] + " or " + names[1]
	}
	return "one of " + strings.Join(names, ", ")
}

// rule validates one rule at path (policy.rules[i]): its type, the fields
// that belong to other types and the type's own validation.
func (v *validator) rule(path string, r Rule) {
	t, ok := LookupRuleType(r.Type)
	types := RuleTypes()
	if path == v.runtimeRule {
		types = RuntimeRuleTypes()
	}
	switch {
	case r.Type == "":
		v.add(path+".type", "required; one of %s", strings.Join(types, ", "))
		return
	case !ok:
		v.add(path+".type", "must be %s, got %q", orList(types), r.Type)
		return
	}
	if r.MinAge != 0 && r.Type != RuleMinAge {
		v.add(path+".min_age", "set only for type %s", RuleMinAge)
	}
	if r.Params != nil {
		switch pt, ok := ruleTypeOfParams(r.Params); {
		case !ok:
			v.add(path+".type", "parameters of %T belong to no rule type", r.Params)
		case pt.Name != r.Type:
			v.add(path+"."+pt.Block, "set only for type %s", pt.Name)
		}
	}
	v.ruleScope(path, r, t)
	if t.Validate != nil {
		t.Validate(r, func(p, msg string) { v.add(path+"."+p, "%s", msg) })
	}
}

// ruleFields has Rule's fields without its YAML methods, so encoding and
// decoding it does not recurse.
type ruleFields Rule

// UnmarshalYAML implements yaml.Unmarshaler: Rule's own fields decode as
// usual, and a key that is a registered rule type's Block decodes into a
// new parameter struct of that type, held in Params. Unknown fields,
// duplicate keys and wrong types are errors, as for the rest of the file
// (a custom unmarshaler does not inherit the outer decoder's KnownFields,
// so the fields are checked here).
func (r *Rule) UnmarshalYAML(n *yaml.Node) error {
	// Rule here has Rule's fields and no methods; its name keeps the
	// messages of yaml.v3 and the field checker about config.Rule.
	type Rule ruleFields
	out := (*Rule)(r)
	if n.Kind != yaml.MappingNode {
		return n.Decode(out)
	}
	base := *n
	base.Content = nil
	var (
		params   any
		blockKey *yaml.Node
		errs     []string
	)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, val := n.Content[i], n.Content[i+1]
		t, ok := ruleTypeByBlock(k.Value)
		if !ok || k.Kind != yaml.ScalarNode {
			base.Content = append(base.Content, k, val)
			continue
		}
		if blockKey != nil {
			if blockKey.Value == k.Value {
				errs = append(errs, fmt.Sprintf("line %d: mapping key %q already defined at line %d", k.Line, k.Value, blockKey.Line))
			} else {
				errs = append(errs, fmt.Sprintf("line %d: a rule has one parameter block, not both %s and %s", k.Line, blockKey.Value, k.Value))
			}
			continue
		}
		blockKey = k
		if isNullNode(val) {
			// "block:" or "block: null" is no block, as an omitted key
			// is; the type's validation decides whether one is required.
			continue
		}
		p := t.NewParams()
		if err := newFieldChecker().check(val, reflect.TypeOf(p)); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if err := val.Decode(p); err != nil {
			var te *yaml.TypeError
			if !asTypeError(err, &te) {
				return err
			}
			errs = append(errs, te.Errors...)
			continue
		}
		params = p
	}
	if err := newFieldChecker().check(&base, reflect.TypeFor[Rule]()); err != nil {
		errs = append(errs, err.Error())
	}
	var fields Rule
	if err := base.Decode(&fields); err != nil {
		var te *yaml.TypeError
		if !asTypeError(err, &te) {
			return err
		}
		errs = append(errs, te.Errors...)
	}
	if len(errs) > 0 {
		return &yaml.TypeError{Errors: errs}
	}
	fields.Params = params
	*out = fields
	return nil
}

func asTypeError(err error, te **yaml.TypeError) bool {
	t, ok := err.(*yaml.TypeError) //nolint:errorlint // yaml.v3 returns it unwrapped.
	*te = t
	return ok
}

// MarshalYAML implements yaml.Marshaler: Rule's own fields, then Params
// under its type's Block key.
func (r Rule) MarshalYAML() (any, error) {
	var n yaml.Node
	if err := n.Encode(ruleFields(r)); err != nil {
		return nil, err
	}
	if r.Params == nil {
		return &n, nil
	}
	t, ok := ruleTypeOfParams(r.Params)
	if !ok {
		return nil, fmt.Errorf("parameters of %T belong to no rule type", r.Params)
	}
	var b yaml.Node
	if err := b.Encode(r.Params); err != nil {
		return nil, err
	}
	n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t.Block}, &b)
	return &n, nil
}

// RuleParamsJSON returns the canonical JSON of r's type-specific
// parameters: an object with the file's field names and sorted keys
// holding min_age, stages and packages when set and the parameter block
// under its key, "{}" when there are none. policy.RuleSetHash hashes it, so any parameter
// change misses the decision cache.
func RuleParamsJSON(r Rule) ([]byte, error) {
	b, err := MarshalRuleJSON(r)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	for _, k := range ruleBaseFields {
		switch k {
		case "min_age", "stages", "packages":
		default:
			delete(m, k)
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	return out, nil
}

// ParseRuleParams decodes the parameter block of rule type typ from a JSON
// object, as strictly as ParseRuleJSON decodes a rule, for a form that
// edits the block on its own. Empty input (only whitespace) is no block:
// nil, nil. A type without a block accepts only that. An error wraps
// ErrInvalid.
func ParseRuleParams(typ string, b []byte) (any, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	t, ok := LookupRuleType(typ)
	if !ok || t.Block == "" {
		return nil, fmt.Errorf("%w: rule type %q takes no parameter block", ErrInvalid, typ)
	}
	if !json.Valid(b) || !bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{")) {
		return nil, fmt.Errorf("%w: %s parameters are not a JSON object", ErrInvalid, t.Block)
	}
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, t.Block, err)
	}
	p := t.NewParams()
	if err := newFieldChecker().check(n.Content[0], reflect.TypeOf(p)); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, t.Block, err)
	}
	if err := n.Content[0].Decode(p); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, t.Block, err)
	}
	return p, nil
}

// MarshalRuleParamsJSON encodes r's parameter block as an indented JSON
// object with the file's field names, the form ParseRuleParams reads, or
// returns "" when r has none.
func MarshalRuleParamsJSON(r Rule) (string, error) {
	if r.Params == nil {
		return "", nil
	}
	t, ok := ruleTypeOfParams(r.Params)
	if !ok {
		return "", fmt.Errorf("config: parameters of %T belong to no rule type", r.Params)
	}
	b, err := MarshalRuleJSON(r)
	if err != nil {
		return "", err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return "", fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, m[t.Block], "", "  "); err != nil {
		return "", fmt.Errorf("config: encode rule %q: %w", r.Name, err)
	}
	return out.String(), nil
}

// isNullNode reports whether n (through aliases) is a YAML null.
func isNullNode(n *yaml.Node) bool {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

// CloneRule returns a copy of r with its own parameter block: the block is
// encoded and decoded again, so changing r.Params afterwards does not
// change the copy, and so are Stages and Packages. policy.New
// clones every rule, so an engine's rule set hash and its rules' behaviour
// come from one snapshot. On error r is returned with the error.
func CloneRule(r Rule) (Rule, error) {
	if r.Params == nil {
		r.Stages, r.Packages = slices.Clone(r.Stages), slices.Clone(r.Packages)
		return r, nil
	}
	b, err := MarshalRuleJSON(r)
	if err != nil {
		return r, err
	}
	c, err := ParseRuleJSON(b)
	if err != nil {
		return r, fmt.Errorf("config: copy rule %q: %w", r.Name, err)
	}
	return c, nil
}
