package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file parses the filters of RFC 7644, section 3.4.2.2, and the
// attribute paths of a PATCH (section 3.5.2), which share their grammar.
// What is parsed here comes from the network; the parser is bounded in
// input length and in nesting, allocates in proportion to its input, and
// never recurses deeper than maxFilterDepth.

const (
	// maxFilterLength bounds a filter or a path, in bytes.
	maxFilterLength = 4096
	// maxFilterDepth bounds how deep parentheses, "not" and value paths
	// nest.
	maxFilterDepth = 32
)

// errFilter is wrapped by every error of ParseFilter and ParsePath.
var errFilter = errors.New("invalid filter")

func filterErrorf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errFilter, fmt.Sprintf(format, args...))
}

// AttrPath names an attribute: an optional schema URN, the attribute and
// an optional sub-attribute. Names are kept as written; they compare
// without case (RFC 7643, section 2.1).
type AttrPath struct {
	URI  string
	Name string
	Sub  string
}

// Is reports whether p names the attribute name, with the sub-attribute
// sub ("" for none), whatever the case of its letters.
func (p AttrPath) Is(name, sub string) bool {
	return strings.EqualFold(p.Name, name) && strings.EqualFold(p.Sub, sub)
}

func (p AttrPath) String() string {
	s := p.Name
	if p.URI != "" {
		s = p.URI + ":" + s
	}
	if p.Sub != "" {
		s += "." + p.Sub
	}
	return s
}

// Filter is a parsed filter: one of *Compare, *Present, *Logical, *Not and
// *ValuePath.
type Filter interface {
	// String writes the filter back in a form ParseFilter reads as the
	// same filter.
	String() string
}

// Compare is "path op value". Value is a string, a json.Number, a bool or
// nil (null).
type Compare struct {
	Path  AttrPath
	Op    string // Lower case: eq, ne, co, sw, ew, gt, ge, lt, le.
	Value any
}

// Present is "path pr".
type Present struct{ Path AttrPath }

// Logical is "left and right" or "left or right".
type Logical struct {
	Op          string // "and" or "or".
	Left, Right Filter
}

// Not is "not (x)".
type Not struct{ X Filter }

// ValuePath is "path[filter]": the values of a multi-valued attribute that
// match. Its filter's paths are relative to one value.
type ValuePath struct {
	Path   AttrPath
	Filter Filter
}

func (c *Compare) String() string {
	b, err := json.Marshal(c.Value)
	if err != nil {
		b = []byte("null")
	}
	return c.Path.String() + " " + c.Op + " " + string(b)
}
func (p *Present) String() string { return p.Path.String() + " pr" }
func (l *Logical) String() string {
	return "(" + l.Left.String() + " " + l.Op + " " + l.Right.String() + ")"
}
func (n *Not) String() string       { return "not (" + n.X.String() + ")" }
func (v *ValuePath) String() string { return v.Path.String() + "[" + v.Filter.String() + "]" }

// Path is the target of a PATCH operation: an attribute, optionally the
// values of it that match a filter, optionally a sub-attribute of those.
type Path struct {
	Attr AttrPath
	// Filter is the filter in brackets, nil without one.
	Filter Filter
	// Sub is the sub-attribute after the brackets, "" without one. Without
	// brackets a sub-attribute is Attr.Sub.
	Sub string
}

// ParseFilter parses a filter.
func ParseFilter(s string) (Filter, error) {
	p, err := newParser(s)
	if err != nil {
		return nil, err
	}
	f, err := p.or(0, false)
	if err != nil {
		return nil, err
	}
	if p.skip(); p.pos < len(p.s) {
		return nil, filterErrorf("unexpected %q at offset %d", p.rest(), p.pos)
	}
	return f, nil
}

// ParsePath parses the path of a PATCH operation.
func ParsePath(s string) (Path, error) {
	p, err := newParser(s)
	if err != nil {
		return Path{}, err
	}
	p.skip()
	attr, err := p.attrPath()
	if err != nil {
		return Path{}, err
	}
	out := Path{Attr: attr}
	if p.peek() == '[' {
		if attr.Sub != "" {
			return Path{}, filterErrorf("a value filter follows the attribute, not a sub-attribute, at offset %d", p.pos)
		}
		p.pos++
		if out.Filter, err = p.or(1, true); err != nil {
			return Path{}, err
		}
		if p.skip(); p.peek() != ']' {
			return Path{}, filterErrorf("expected \"]\" at offset %d", p.pos)
		}
		p.pos++
		if p.peek() == '.' {
			p.pos++
			if out.Sub, err = p.name(); err != nil {
				return Path{}, err
			}
		}
	}
	if p.skip(); p.pos < len(p.s) {
		return Path{}, filterErrorf("unexpected %q at offset %d", p.rest(), p.pos)
	}
	return out, nil
}

type parser struct {
	s   string
	pos int
}

func newParser(s string) (*parser, error) {
	switch {
	case len(s) > maxFilterLength:
		return nil, filterErrorf("longer than %d bytes", maxFilterLength)
	case !utf8.ValidString(s) || strings.ContainsRune(s, 0):
		return nil, filterErrorf("not valid UTF-8 text")
	case strings.TrimSpace(s) == "":
		return nil, filterErrorf("empty")
	}
	return &parser{s: s}, nil
}

// rest is what is left, shortened for a message.
func (p *parser) rest() string {
	r := p.s[p.pos:]
	if len(r) > 20 {
		r = r[:20]
		for !utf8.ValidString(r) {
			r = r[:len(r)-1]
		}
		r += "..."
	}
	return r
}

func (p *parser) skip() {
	for p.pos < len(p.s) && p.s[p.pos] == ' ' {
		p.pos++
	}
}

func (p *parser) peek() byte {
	if p.pos < len(p.s) {
		return p.s[p.pos]
	}
	return 0
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// word reads letters at the position without consuming them.
func (p *parser) word() string {
	end := p.pos
	for end < len(p.s) && isAlpha(p.s[end]) {
		end++
	}
	return p.s[p.pos:end]
}

// keyword consumes the word kw, in any case, if it is next and a whole
// word.
func (p *parser) keyword(kw string) bool {
	if w := p.word(); strings.EqualFold(w, kw) {
		p.pos += len(w)
		return true
	}
	return false
}

// or parses a sequence joined by "or", which binds less than "and". inValue
// is whether the filter is inside brackets, where another value path may
// not start.
func (p *parser) or(depth int, inValue bool) (Filter, error) {
	left, err := p.and(depth, inValue)
	if err != nil {
		return nil, err
	}
	for {
		save := p.pos
		if p.skip(); !p.keyword("or") || p.pos == save {
			p.pos = save
			return left, nil
		}
		right, err := p.and(depth, inValue)
		if err != nil {
			return nil, err
		}
		left = &Logical{Op: "or", Left: left, Right: right}
	}
}

func (p *parser) and(depth int, inValue bool) (Filter, error) {
	left, err := p.unary(depth, inValue)
	if err != nil {
		return nil, err
	}
	for {
		save := p.pos
		if p.skip(); !p.keyword("and") || p.pos == save {
			p.pos = save
			return left, nil
		}
		right, err := p.unary(depth, inValue)
		if err != nil {
			return nil, err
		}
		left = &Logical{Op: "and", Left: left, Right: right}
	}
}

func (p *parser) unary(depth int, inValue bool) (Filter, error) {
	if depth > maxFilterDepth {
		return nil, filterErrorf("nested deeper than %d", maxFilterDepth)
	}
	p.skip()
	negate := false
	if save := p.pos; p.keyword("not") {
		// "not" only before a parenthesis; an attribute may start with it.
		if p.skip(); p.peek() == '(' {
			negate = true
		} else {
			p.pos = save
		}
	}
	if p.peek() == '(' {
		p.pos++
		f, err := p.or(depth+1, inValue)
		if err != nil {
			return nil, err
		}
		if p.skip(); p.peek() != ')' {
			return nil, filterErrorf("expected \")\" at offset %d", p.pos)
		}
		p.pos++
		if negate {
			f = &Not{X: f}
		}
		return f, nil
	}
	attr, err := p.attrPath()
	if err != nil {
		return nil, err
	}
	if p.peek() == '[' {
		if inValue || attr.Sub != "" {
			return nil, filterErrorf("a value filter is not allowed at offset %d", p.pos)
		}
		p.pos++
		f, err := p.or(depth+1, true)
		if err != nil {
			return nil, err
		}
		if p.skip(); p.peek() != ']' {
			return nil, filterErrorf("expected \"]\" at offset %d", p.pos)
		}
		p.pos++
		return &ValuePath{Path: attr, Filter: f}, nil
	}
	if p.peek() != ' ' {
		return nil, filterErrorf("expected an operator after %q at offset %d", attr.String(), p.pos)
	}
	p.skip()
	op := strings.ToLower(p.word())
	p.pos += len(op)
	switch op {
	case "pr":
		return &Present{Path: attr}, nil
	case "eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le":
	default:
		return nil, filterErrorf("unknown operator at offset %d", p.pos-len(op))
	}
	if p.peek() != ' ' {
		return nil, filterErrorf("expected a value at offset %d", p.pos)
	}
	p.skip()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	return &Compare{Path: attr, Op: op, Value: v}, nil
}

// name reads an attribute name: a letter, then letters, digits, "-", "_"
// and, for the attribute "$ref", a leading "$".
func (p *parser) name() (string, error) {
	start := p.pos
	if p.peek() == '$' {
		p.pos++
	}
	if !isAlpha(p.peek()) {
		return "", filterErrorf("expected an attribute name at offset %d", start)
	}
	for p.pos < len(p.s) {
		if c := p.s[p.pos]; !isAlpha(c) && !isDigit(c) && c != '-' && c != '_' {
			break
		}
		p.pos++
	}
	return p.s[start:p.pos], nil
}

// attrPath reads [URI ":"] name ["." sub]. A URN is recognised by its
// "urn:" start and ends at its last colon.
func (p *parser) attrPath() (AttrPath, error) {
	var out AttrPath
	if len(p.s)-p.pos >= 4 && strings.EqualFold(p.s[p.pos:p.pos+4], "urn:") {
		end := p.pos
		for end < len(p.s) {
			c := p.s[end]
			if !isAlpha(c) && !isDigit(c) && c != ':' && c != '.' && c != '-' && c != '_' {
				break
			}
			end++
		}
		last := strings.LastIndexByte(p.s[p.pos:end], ':')
		out.URI = p.s[p.pos : p.pos+last]
		p.pos += last + 1
		if !strings.Contains(out.URI, ":") {
			return AttrPath{}, filterErrorf("the schema %q names no attribute", out.URI)
		}
	}
	var err error
	if out.Name, err = p.name(); err != nil {
		return AttrPath{}, err
	}
	if p.peek() == '.' {
		p.pos++
		if out.Sub, err = p.name(); err != nil {
			return AttrPath{}, err
		}
	}
	return out, nil
}

// value reads a JSON string, number, true, false or null.
func (p *parser) value() (any, error) {
	start := p.pos
	if p.peek() == '"' {
		for p.pos++; p.pos < len(p.s); p.pos++ {
			switch p.s[p.pos] {
			case '\\':
				p.pos++
			case '"':
				p.pos++
				var s string
				if err := json.Unmarshal([]byte(p.s[start:p.pos]), &s); err != nil {
					return nil, filterErrorf("the string at offset %d is not a JSON string", start)
				}
				return s, nil
			}
		}
		return nil, filterErrorf("the string at offset %d does not end", start)
	}
	for p.pos < len(p.s) {
		if c := p.s[p.pos]; c == ' ' || c == ')' || c == ']' {
			break
		}
		p.pos++
	}
	switch tok := p.s[start:p.pos]; {
	case strings.EqualFold(tok, "true"):
		return true, nil
	case strings.EqualFold(tok, "false"):
		return false, nil
	case strings.EqualFold(tok, "null"):
		return nil, nil //nolint:nilnil // null is a value.
	default:
		if _, err := strconv.ParseFloat(tok, 64); err != nil || !json.Valid([]byte(tok)) {
			return nil, filterErrorf("%q at offset %d is not a string in double quotes, a number, true, false or null", shorten(tok), start)
		}
		return json.Number(tok), nil
	}
}

func shorten(s string) string {
	if len(s) > 20 {
		s = s[:20]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "..."
	}
	return s
}

// equalities returns the comparisons of f when f is one "path eq value" or
// several joined by "and", with a value path written out as the attribute
// and sub-attribute it compares ("members[value eq x]" is "members.value eq
// x"). ok is false for any other filter.
func equalities(f Filter) (out []*Compare, ok bool) {
	switch n := f.(type) {
	case *Compare:
		return []*Compare{n}, n.Op == "eq"
	case *Logical:
		l, lok := equalities(n.Left)
		r, rok := equalities(n.Right)
		return append(l, r...), n.Op == "and" && lok && rok
	case *ValuePath:
		c, isCompare := n.Filter.(*Compare)
		if !isCompare || c.Op != "eq" || c.Path.Sub != "" || n.Path.Sub != "" {
			return nil, false
		}
		return []*Compare{{Path: AttrPath{URI: n.Path.URI, Name: n.Path.Name, Sub: c.Path.Name}, Op: "eq", Value: c.Value}}, true
	}
	return nil, false
}

// matches reports whether the value v, an object of a multi-valued
// attribute or a plain value, matches f, a filter from brackets: its paths
// are sub-attributes of v, and "value" is v itself when v is no object.
// Strings compare without case, as the attributes this server stores do.
func matches(f Filter, v any) bool {
	sub := func(p AttrPath) (any, bool) {
		obj, isObj := v.(map[string]any)
		if !isObj {
			if strings.EqualFold(p.Name, "value") {
				return v, true
			}
			return nil, false
		}
		for k, x := range obj {
			if strings.EqualFold(k, p.Name) {
				return x, true
			}
		}
		return nil, false
	}
	switch n := f.(type) {
	case *Logical:
		if n.Op == "and" {
			return matches(n.Left, v) && matches(n.Right, v)
		}
		return matches(n.Left, v) || matches(n.Right, v)
	case *Not:
		return !matches(n.X, v)
	case *Present:
		x, ok := sub(n.Path)
		return ok && x != nil && x != ""
	case *Compare:
		x, ok := sub(n.Path)
		if !ok {
			// An attribute the value lacks equals nothing, null included.
			return n.Op == "ne"
		}
		return compare(n.Op, x, n.Value)
	}
	return false
}

// compare applies op to a stored value and a filter's. Only strings have
// an order and parts; a boolean given as the string "true" or "false"
// equals the boolean, as some clients write it.
func compare(op string, have, want any) bool {
	hs, hok := have.(string)
	ws, wok := want.(string)
	if hb, isBool := have.(bool); isBool && wok {
		hs, hok = strconv.FormatBool(hb), true
	}
	if hok && wok {
		hs, ws = strings.ToLower(hs), strings.ToLower(ws)
		switch op {
		case "eq":
			return hs == ws
		case "ne":
			return hs != ws
		case "co":
			return strings.Contains(hs, ws)
		case "sw":
			return strings.HasPrefix(hs, ws)
		case "ew":
			return strings.HasSuffix(hs, ws)
		case "gt":
			return hs > ws
		case "ge":
			return hs >= ws
		case "lt":
			return hs < ws
		case "le":
			return hs <= ws
		}
		return false
	}
	switch op {
	case "eq":
		return have == want
	case "ne":
		return have != want
	}
	return false
}
