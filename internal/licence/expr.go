// Package licence parses SPDX licence expressions and judges them against
// allow and deny lists, for the licence policy rule (ADR 0031).
//
// The expression syntax is the SPDX specification's (version 2.3 annex D,
// unchanged in 3.0): licence identifiers from the SPDX License List,
// optionally followed by "+" (this version or later), LicenseRef-
// references (optionally qualified by a DocumentRef-), the WITH operator
// naming a licence exception from the list or an AdditionRef-, the AND and
// OR operators, and parentheses. WITH binds tighter than AND, and AND
// tighter than OR. Identifiers match case-insensitively; operators are
// case-sensitive and must be upper case, as the specification says.
//
// The identifier lists are embedded (ids.go), generated from a pinned SPDX
// License List release (ListVersion).
package licence

import (
	"errors"
	"fmt"
	"strings"
)

// Limits on an expression, so that parsing stays cheap whatever metadata
// says. Real expressions are a few dozen bytes.
const (
	// MaxExpressionLen bounds an expression's length in bytes.
	MaxExpressionLen = 4096
	// MaxDepth bounds parenthesis nesting.
	MaxDepth = 32
)

// ErrSyntax is wrapped by every Parse error.
var ErrSyntax = errors.New("not a valid SPDX licence expression")

// Op is an expression node's kind.
type Op int

// Node kinds.
const (
	// OpLicence is a single licence, possibly with an exception.
	OpLicence Op = iota
	// OpAnd needs every one of its arguments.
	OpAnd
	// OpOr needs any one of its arguments.
	OpOr
)

// Licence is one licence in an expression: an identifier from the list
// (in the list's spelling) or a reference, with its "+" and WITH parts.
type Licence struct {
	// ID is the licence identifier as the SPDX list spells it ("MIT",
	// "GPL-2.0-only"), or a reference: "LicenseRef-<id>" or
	// "DocumentRef-<id>:LicenseRef-<id>", with the prefixes in their
	// canonical spelling and the rest as written.
	ID string
	// Plus is the "+" suffix: this version or any later one. Never set
	// for a reference.
	Plus bool
	// Exception is the WITH part: an exception identifier as the list
	// spells it, an AdditionRef- reference, or "" for none.
	Exception string
}

// IsRef reports whether l is a LicenseRef- (user-defined) licence.
func (l Licence) IsRef() bool { return strings.Contains(l.ID, "LicenseRef-") }

// String writes l in expression syntax.
func (l Licence) String() string {
	s := l.ID
	if l.Plus {
		s += "+"
	}
	if l.Exception != "" {
		s += " WITH " + l.Exception
	}
	return s
}

// Expr is a parsed licence expression.
type Expr struct {
	Op Op
	// Licence is set for OpLicence.
	Licence Licence
	// Args are an OpAnd or OpOr node's two or more operands. Nested
	// operators of the same kind are flattened: "A AND (B AND C)" is one
	// OpAnd with three arguments.
	Args []Expr
}

// String writes e in expression syntax, with identifiers in the list's
// spelling and parentheses only where precedence needs them (an OR inside
// an AND).
func (e Expr) String() string {
	if e.Op == OpLicence {
		return e.Licence.String()
	}
	op := " AND "
	if e.Op == OpOr {
		op = " OR "
	}
	parts := make([]string, len(e.Args))
	for i, a := range e.Args {
		parts[i] = a.String()
		if e.Op == OpAnd && a.Op == OpOr {
			parts[i] = "(" + parts[i] + ")"
		}
	}
	return strings.Join(parts, op)
}

// Licences returns every licence e names, in order.
func (e Expr) Licences() []Licence {
	if e.Op == OpLicence {
		return []Licence{e.Licence}
	}
	var out []Licence
	for _, a := range e.Args {
		out = append(out, a.Licences()...)
	}
	return out
}

// Parse parses an SPDX licence expression. An error wraps ErrSyntax and
// says what is wrong and where.
func Parse(s string) (Expr, error) {
	if len(s) > MaxExpressionLen {
		return Expr{}, fmt.Errorf("%w: longer than %d bytes", ErrSyntax, MaxExpressionLen)
	}
	toks, err := tokenize(s)
	if err != nil {
		return Expr{}, err
	}
	if len(toks) == 0 {
		return Expr{}, fmt.Errorf("%w: empty", ErrSyntax)
	}
	p := &parser{toks: toks}
	e, err := p.or(0)
	if err != nil {
		return Expr{}, err
	}
	if t := p.peek(); t.kind != tokEnd {
		return Expr{}, p.errorf(t, "unexpected %s", t)
	}
	return e, nil
}

// ParseLicence parses a single licence: an identifier with an optional
// "+", or a LicenseRef-, optionally followed by WITH and an exception. It
// is the form of an allow or deny list entry.
func ParseLicence(s string) (Licence, error) {
	e, err := Parse(s)
	if err != nil {
		return Licence{}, err
	}
	if e.Op != OpLicence {
		return Licence{}, fmt.Errorf("%w: %q is a compound expression; give one licence, optionally WITH an exception", ErrSyntax, s)
	}
	return e.Licence, nil
}

type tokKind int

const (
	tokEnd tokKind = iota
	tokOpen
	tokClose
	tokAnd
	tokOr
	tokWith
	tokWord
)

type token struct {
	kind tokKind
	text string
	pos  int // byte offset in the expression
}

func (t token) String() string {
	switch t.kind {
	case tokEnd:
		return "end of expression"
	case tokOpen, tokClose:
		return fmt.Sprintf("%q", t.text)
	case tokAnd, tokOr, tokWith:
		return "operator " + t.text
	}
	return fmt.Sprintf("%q", t.text)
}

// isWordByte reports whether c may appear in an identifier or reference:
// letters, digits, '.', '-', '+' (the "or later" suffix) and ':' (after a
// DocumentRef-).
func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '.' || c == '-' || c == '+' || c == ':'
}

func tokenize(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')':
			k := tokOpen
			if c == ')' {
				k = tokClose
			}
			toks = append(toks, token{kind: k, text: string(c), pos: i})
			i++
		case isWordByte(c):
			j := i
			for j < len(s) && isWordByte(s[j]) {
				j++
			}
			w := s[i:j]
			k := tokWord
			switch w {
			case "AND":
				k = tokAnd
			case "OR":
				k = tokOr
			case "WITH":
				k = tokWith
			}
			toks = append(toks, token{kind: k, text: w, pos: i})
			i = j
		default:
			return nil, fmt.Errorf("%w: unexpected character %q at offset %d", ErrSyntax, rune(c), i)
		}
	}
	return toks, nil
}

type parser struct {
	toks []token
	i    int
}

func (p *parser) peek() token {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return token{kind: tokEnd, pos: -1}
}

func (p *parser) next() token {
	t := p.peek()
	if p.i < len(p.toks) {
		p.i++
	}
	return t
}

func (p *parser) errorf(t token, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if t.pos >= 0 {
		msg += fmt.Sprintf(" at offset %d", t.pos)
	}
	return fmt.Errorf("%w: %s", ErrSyntax, msg)
}

// or parses: and ("OR" and)*.
func (p *parser) or(depth int) (Expr, error) {
	return p.binary(depth, tokOr, OpOr, p.and)
}

// and parses: primary ("AND" primary)*.
func (p *parser) and(depth int) (Expr, error) {
	return p.binary(depth, tokAnd, OpAnd, p.primary)
}

func (p *parser) binary(depth int, tok tokKind, op Op, operand func(int) (Expr, error)) (Expr, error) {
	first, err := operand(depth)
	if err != nil {
		return Expr{}, err
	}
	if p.peek().kind != tok {
		return first, nil
	}
	n := Expr{Op: op}
	n.add(first)
	for p.peek().kind == tok {
		p.next()
		e, err := operand(depth)
		if err != nil {
			return Expr{}, err
		}
		n.add(e)
	}
	return n, nil
}

// add appends a to e's arguments, flattening an operand of e's own kind.
func (e *Expr) add(a Expr) {
	if a.Op == e.Op {
		e.Args = append(e.Args, a.Args...)
		return
	}
	e.Args = append(e.Args, a)
}

// primary parses: "(" or ")" | licence ["WITH" exception].
func (p *parser) primary(depth int) (Expr, error) {
	t := p.next()
	switch t.kind {
	case tokOpen:
		if depth >= MaxDepth {
			return Expr{}, p.errorf(t, "parentheses nested deeper than %d", MaxDepth)
		}
		e, err := p.or(depth + 1)
		if err != nil {
			return Expr{}, err
		}
		if c := p.next(); c.kind != tokClose {
			return Expr{}, p.errorf(c, "expected \")\", got %s", c)
		}
		return e, nil
	case tokWord:
	default:
		return Expr{}, p.errorf(t, "expected a licence identifier, got %s", t)
	}
	l, err := licenceWord(t)
	if err != nil {
		return Expr{}, p.errorf(t, "%v", err)
	}
	if p.peek().kind == tokWith {
		p.next()
		x := p.next()
		if x.kind != tokWord {
			return Expr{}, p.errorf(x, "expected a licence exception identifier after WITH, got %s", x)
		}
		l.Exception, err = exceptionWord(x.text)
		if err != nil {
			return Expr{}, p.errorf(x, "%v", err)
		}
	}
	return Expr{Op: OpLicence, Licence: l}, nil
}

// licenceWord resolves a licence identifier or LicenseRef- token.
func licenceWord(t token) (Licence, error) {
	w := t.text
	if ref, ok, err := reference(w, "LicenseRef-"); ok || err != nil {
		return Licence{ID: ref}, err
	}
	if strings.Contains(w, ":") {
		return Licence{}, fmt.Errorf("%q: only a DocumentRef- may be followed by \":\"", w)
	}
	base, plus := strings.CutSuffix(w, "+")
	if strings.Contains(base, "+") || base == "" {
		return Licence{}, fmt.Errorf("%q: \"+\" may only end a licence identifier", w)
	}
	id, ok := LookupLicence(base)
	if !ok {
		if lw := strings.ToUpper(w); lw == "AND" || lw == "OR" || lw == "WITH" {
			return Licence{}, fmt.Errorf("%q: operators are upper case (AND, OR, WITH)", w)
		}
		return Licence{}, fmt.Errorf("%q is not an SPDX License List %s identifier", w, ListVersion)
	}
	return Licence{ID: id, Plus: plus}, nil
}

// exceptionWord resolves a licence exception identifier or AdditionRef-.
func exceptionWord(w string) (string, error) {
	if ref, ok, err := reference(w, "AdditionRef-"); ok || err != nil {
		return ref, err
	}
	if id, ok := LookupException(w); ok {
		return id, nil
	}
	if _, ok := LookupLicence(strings.TrimSuffix(w, "+")); ok {
		return "", fmt.Errorf("%q is a licence, not a licence exception", w)
	}
	return "", fmt.Errorf("%q is not an SPDX License List %s exception identifier", w, ListVersion)
}

// reference parses w as ["DocumentRef-" idstring ":"] kind idstring, kind
// being "LicenseRef-" or "AdditionRef-", with the prefixes matched
// case-insensitively. ok reports that w is meant as a reference (it has the
// kind prefix); err that it is a malformed one.
func reference(w, kind string) (ref string, ok bool, err error) {
	doc, rest, qualified := strings.Cut(w, ":")
	if !qualified {
		doc, rest = "", w
	}
	if !hasPrefixFold(rest, kind) {
		if qualified && hasPrefixFold(doc, "DocumentRef-") {
			return "", true, fmt.Errorf("%q: a DocumentRef- here must be followed by a %s", w, kind)
		}
		return "", false, nil
	}
	id := rest[len(kind):]
	if !idstring(id) {
		return "", true, fmt.Errorf("%q: a %s needs an id of letters, digits, '.' and '-'", w, kind)
	}
	ref = kind + id
	if qualified {
		docID, okDoc := strings.CutPrefix(strings.ToLower(doc), "documentref-")
		if !okDoc || !idstring(docID) {
			return "", true, fmt.Errorf("%q: only a DocumentRef-<id> may qualify a %s", w, kind)
		}
		ref = "DocumentRef-" + doc[len("DocumentRef-"):] + ":" + ref
	}
	return ref, true, nil
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// idstring reports whether s is an SPDX idstring: one or more letters,
// digits, '.' or '-'.
func idstring(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c == '+' || c == ':' || !isWordByte(c) {
			return false
		}
	}
	return true
}
