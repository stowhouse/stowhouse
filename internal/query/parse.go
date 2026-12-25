// Package query is the query language over stored artifacts and build
// records (ADR 0145): its text, the service that answers a query for one
// caller, and the HTTP endpoint.
//
// A query is parsed into the tree of package meta, which holds the fields
// there are and what each can be compared with. Nothing of the text reaches
// a database statement but as a value to compare with.
package query

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// MaxTextBytes is the longest condition taken.
const MaxTextBytes = 4096

// ErrSyntax is wrapped by the error for a condition that cannot be read.
var ErrSyntax = errors.New("query: syntax")

// SyntaxError is a condition that cannot be read: where, and why.
type SyntaxError struct {
	// Offset is the byte the trouble starts at.
	Offset int
	Msg    string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("at byte %d: %s", e.Offset, e.Msg) }

// Unwrap returns ErrSyntax.
func (e *SyntaxError) Unwrap() error { return ErrSyntax }

type tokenKind uint8

const (
	tokEnd tokenKind = iota
	// tokWord is a run of letters, digits and the punctuation names and
	// versions have: a field, a keyword, or a value written without
	// quotes.
	tokWord
	tokString
	tokOp
	tokOpen
	tokClose
	tokComma
)

type token struct {
	kind tokenKind
	text string
	at   int
}

// wordByte reports whether c can be in a word.
func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-/@:+*?%", c) >= 0 || c >= utf8.RuneSelf
}

// lex splits s into tokens.
func lex(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			out = append(out, token{tokOpen, "(", i})
			i++
		case c == ')':
			out = append(out, token{tokClose, ")", i})
			i++
		case c == ',':
			out = append(out, token{tokComma, ",", i})
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(s) && s[j] != c; j++ {
				// A backslash keeps the quote or backslash after it; before
				// anything else it stands for itself, as a pattern needs.
				if s[j] == '\\' && j+1 < len(s) && (s[j+1] == c || s[j+1] == '\\') {
					j++
				}
				b.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, &SyntaxError{i, "the text in quotes does not end"}
			}
			out = append(out, token{tokString, b.String(), i})
			i = j + 1
		case c == '=' || c == '~':
			out = append(out, token{tokOp, string(c), i})
			i++
		case c == '!' || c == '<' || c == '>':
			op := string(c)
			if i+1 < len(s) && (s[i+1] == '=' || c == '!' && s[i+1] == '~') {
				op += string(s[i+1])
			}
			if op == "!" {
				return nil, &SyntaxError{i, `"!" is followed by "=" or "~"; write "not" before a condition`}
			}
			out = append(out, token{tokOp, op, i})
			i += len(op)
		case wordByte(c):
			j := i
			for j < len(s) && wordByte(s[j]) {
				j++
			}
			out = append(out, token{tokWord, s[i:j], i})
			i = j
		default:
			return nil, &SyntaxError{i, fmt.Sprintf("unexpected character %q; put text in quotes", c)}
		}
	}
	return append(out, token{tokEnd, "", len(s)}), nil
}

type parser struct {
	entity string
	toks   []token
	at     int
	nodes  int
	now    time.Time
}

// Parse reads a condition on the records of entity: comparisons joined by
// "and", "or" and "not", with parentheses. now is the time "older than" and
// "newer than" count from. The empty text is no condition, nil. The error
// wraps ErrSyntax, or meta.ErrInvalid for a condition that reads well and
// asks what cannot be asked.
//
//	repository = "libs" and size > 10mb and published older than 30d
//	properties.team in (core, web) and not build(name exists)
//	dependency(package = "left-pad" and version ~ "1.*")
func Parse(entity, text string, now time.Time) (*meta.QueryExpr, error) {
	if len(text) > MaxTextBytes {
		return nil, &SyntaxError{MaxTextBytes, fmt.Sprintf("a condition has at most %d bytes", MaxTextBytes)}
	}
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return nil, &SyntaxError{0, "a condition is UTF-8 text without NUL"}
	}
	if len(meta.QueryFields(entity)) == 0 {
		return nil, fmt.Errorf("%w: query: unknown entity %.40q", meta.ErrInvalid, entity)
	}
	toks, err := lex(text)
	if err != nil {
		return nil, err
	}
	if len(toks) == 1 {
		return nil, nil
	}
	p := &parser{entity: entity, toks: toks, now: now}
	e, err := p.or(entity, 1)
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tokEnd {
		return nil, &SyntaxError{t.at, fmt.Sprintf(`unexpected %q; join conditions with "and" or "or"`, t.text)}
	}
	if err := (meta.Query{Entity: entity, Where: &e}).Validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

func (p *parser) peek() token { return p.toks[p.at] }

func (p *parser) next() token {
	t := p.toks[p.at]
	if t.kind != tokEnd {
		p.at++
	}
	return t
}

// keyword reports whether the next token is the word kw, and takes it.
func (p *parser) keyword(kw string) bool {
	if t := p.peek(); t.kind == tokWord && strings.EqualFold(t.text, kw) {
		p.at++
		return true
	}
	return false
}

// maxNesting bounds the parser's own recursion: "not", "(" and a relation
// each nest once. Query.Validate then holds the tree to MaxQueryDepth.
const maxNesting = 4 * meta.MaxQueryDepth

// node counts a node, so that a text of many short conditions is refused
// before a tree of them is built.
func (p *parser) node(at, depth int) error {
	if p.nodes++; p.nodes > meta.MaxQueryNodes {
		return &SyntaxError{at, fmt.Sprintf("more than %d conditions", meta.MaxQueryNodes)}
	}
	if depth > maxNesting {
		return &SyntaxError{at, fmt.Sprintf("nested more than %d deep", meta.MaxQueryDepth)}
	}
	return nil
}

func (p *parser) or(scope string, depth int) (meta.QueryExpr, error) {
	return p.chain(scope, depth, "or", meta.QueryOr, p.and)
}

func (p *parser) and(scope string, depth int) (meta.QueryExpr, error) {
	return p.chain(scope, depth, "and", meta.QueryAnd, p.unary)
}

// chain reads operands joined by the keyword kw. They are one node,
// however many: "a and b and c" nests no deeper than "a and b".
func (p *parser) chain(scope string, depth int, kw string, kind meta.QueryKind, operand func(string, int) (meta.QueryExpr, error)) (meta.QueryExpr, error) {
	at := p.peek().at
	first, err := operand(scope, depth)
	if err != nil {
		return first, err
	}
	args := []meta.QueryExpr{first}
	for p.keyword(kw) {
		e, err := operand(scope, depth)
		if err != nil {
			return e, err
		}
		args = append(args, e)
	}
	if len(args) == 1 {
		return first, nil
	}
	return meta.QueryExpr{Kind: kind, Args: args}, p.node(at, depth)
}

func (p *parser) unary(scope string, depth int) (meta.QueryExpr, error) {
	t := p.peek()
	if err := p.node(t.at, depth); err != nil {
		return meta.QueryExpr{}, err
	}
	switch {
	case p.keyword("not"):
		e, err := p.unary(scope, depth+1)
		return meta.QueryExpr{Kind: meta.QueryNot, Args: []meta.QueryExpr{e}}, err
	case t.kind == tokOpen:
		p.next()
		// The parentheses are no node of their own, but they nest.
		p.nodes--
		e, err := p.or(scope, depth+1)
		if err != nil {
			return e, err
		}
		return e, p.close(t)
	case t.kind != tokWord:
		return meta.QueryExpr{}, &SyntaxError{t.at, "a condition starts with a field, \"not\" or \"(\""}
	}
	p.next()
	if open := p.peek(); open.kind == tokOpen {
		inner, ok := meta.QueryRelation(scope, t.text)
		if !ok || scope != p.entity {
			return meta.QueryExpr{}, &SyntaxError{t.at, fmt.Sprintf("%s have no relation %q; they have %s", p.entity, clip(t.text), list(meta.QueryRelations(p.entity)))}
		}
		p.next()
		e, err := p.or(inner, depth+1)
		if err != nil {
			return e, err
		}
		return meta.QueryExpr{Kind: meta.QueryScope, Scope: t.text, Args: []meta.QueryExpr{e}}, p.close(open)
	}
	return p.compare(scope, t)
}

func (p *parser) close(open token) error {
	if t := p.next(); t.kind != tokClose {
		return &SyntaxError{t.at, fmt.Sprintf(`the "(" at byte %d is not closed`, open.at)}
	}
	return nil
}

func clip(s string) string {
	if len(s) > 40 {
		return strings.ToValidUTF8(s[:40], "") + "..."
	}
	return s
}

func list(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func fieldNames(scope string) string {
	var names []string
	for _, f := range meta.QueryFields(scope) {
		if f.Keyed {
			names = append(names, f.Name+".<key>")
		} else {
			names = append(names, f.Name)
		}
	}
	return list(names)
}

// compare reads what follows the field named by t.
func (p *parser) compare(scope string, t token) (meta.QueryExpr, error) {
	name, key, _ := strings.Cut(t.text, ".")
	f, ok := meta.QueryFieldOf(scope, name)
	if !ok {
		return meta.QueryExpr{}, &SyntaxError{t.at, fmt.Sprintf("unknown field %q; the fields here are %s", clip(name), fieldNames(scope))}
	}
	e := meta.QueryExpr{Kind: meta.QueryCompare, Field: name, Key: key}
	op := p.next()
	negate := false
	if op.kind == tokWord && strings.EqualFold(op.text, "not") && p.peek().kind == tokWord && strings.EqualFold(p.peek().text, "in") {
		negate, op = true, p.next()
	}
	value := func() (meta.QueryValue, error) {
		v := p.next()
		if v.kind != tokWord && v.kind != tokString {
			return meta.QueryValue{}, &SyntaxError{v.at, fmt.Sprintf("%s is compared with a value here", t.text)}
		}
		out, err := parseValue(f, v)
		if err != nil {
			return out, &SyntaxError{v.at, err.Error()}
		}
		return out, nil
	}
	switch {
	case op.kind == tokOp:
		e.Op = meta.QueryOp(op.text)
		v, err := value()
		e.Values = []meta.QueryValue{v}
		return e, err
	case op.kind == tokWord && strings.EqualFold(op.text, "exists"):
		e.Op = meta.QueryExists
		return e, nil
	case op.kind == tokWord && strings.EqualFold(op.text, "in"):
		e.Op = meta.QueryIn
		if open := p.next(); open.kind != tokOpen {
			return e, &SyntaxError{open.at, `"in" is followed by values in parentheses: in (a, b)`}
		}
		for {
			v, err := value()
			if err != nil {
				return e, err
			}
			if e.Values = append(e.Values, v); len(e.Values) > meta.MaxQueryValues {
				return e, &SyntaxError{op.at, fmt.Sprintf(`"in" takes at most %d values`, meta.MaxQueryValues)}
			}
			sep := p.next()
			if sep.kind == tokClose {
				break
			}
			if sep.kind != tokComma {
				return e, &SyntaxError{sep.at, `the values of "in" are divided by "," and end with ")"`}
			}
		}
		if negate {
			return meta.QueryExpr{Kind: meta.QueryNot, Args: []meta.QueryExpr{e}}, nil
		}
		return e, nil
	case op.kind == tokWord && (strings.EqualFold(op.text, "older") || strings.EqualFold(op.text, "newer")):
		if !p.keyword("than") {
			return e, &SyntaxError{p.peek().at, fmt.Sprintf(`write "%s than" and an age: %s than 30d`, strings.ToLower(op.text), strings.ToLower(op.text))}
		}
		if f.Type != meta.QueryTime {
			return e, &SyntaxError{op.at, fmt.Sprintf("%s is not a time", f.Name)}
		}
		v := p.next()
		age, err := parseAge(v.text)
		if v.kind != tokWord || err != nil {
			return e, &SyntaxError{v.at, `an age is a number and a unit, m, h, d or w: 90m, 12h, 30d, 2w`}
		}
		e.Op = meta.QueryLt
		if strings.EqualFold(op.text, "newer") {
			e.Op = meta.QueryGt
		}
		e.Values = []meta.QueryValue{{Time: p.now.Add(-age)}}
		return e, nil
	}
	return e, &SyntaxError{op.at, fmt.Sprintf(`after %s comes =, !=, <, <=, >, >=, ~, !~, "in (...)", "exists", "older than" or "newer than"`, t.text)}
}

// maxAge keeps "older than" within the years a store holds.
const maxAge = 200 * 365 * 24 * time.Hour

// parseAge reads "30d".
func parseAge(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, errors.New("not an age")
	}
	unit, ok := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[s[len(s)-1]|0x20]
	n, err := strconv.ParseUint(s[:len(s)-1], 10, 32)
	if !ok || err != nil || time.Duration(n) > maxAge/unit {
		return 0, errors.New("not an age")
	}
	return time.Duration(n) * unit, nil
}

// sizeUnits are the units of a number of bytes, and durationUnits those of
// a number of seconds.
var (
	sizeUnits     = []unit{{"kb", 1 << 10}, {"mb", 1 << 20}, {"gb", 1 << 30}, {"tb", 1 << 40}, {"b", 1}}
	durationUnits = []unit{{"s", 1}, {"m", 60}, {"h", 3600}, {"d", 86400}}
)

type unit struct {
	suffix string
	factor int64
}

// parseValue reads the value v as one of field f.
func parseValue(f meta.QueryField, v token) (meta.QueryValue, error) {
	switch f.Type {
	case meta.QueryText:
		if v.text == "" {
			return meta.QueryValue{}, fmt.Errorf(`%s cannot be compared with the empty text; "%s exists" asks whether it has a value`, f.Name, f.Name)
		}
		return meta.QueryValue{Text: v.text}, nil
	case meta.QueryDigest:
		return meta.QueryValue{Text: strings.TrimPrefix(strings.ToLower(v.text), "sha256:")}, nil
	case meta.QueryTime:
		for _, layout := range []string{time.RFC3339Nano, time.DateOnly} {
			if at, err := time.Parse(layout, v.text); err == nil {
				return meta.QueryValue{Time: at.UTC()}, nil
			}
		}
		return meta.QueryValue{}, fmt.Errorf(`%s is compared with a time, "2026-01-31" or "2026-01-31T12:00:00Z", or by age: %s older than 30d`, f.Name, f.Name)
	}
	text, factor := strings.ToLower(v.text), int64(1)
	units := sizeUnits
	if f.Name == "duration" {
		units = durationUnits
	}
	for _, u := range units {
		if rest, ok := strings.CutSuffix(text, u.suffix); ok && rest != "" && f.Name != "downloads" {
			text, factor = rest, u.factor
			break
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || v.kind != tokWord || n < 0 || n > (1<<62)/factor {
		return meta.QueryValue{}, fmt.Errorf("%s is compared with a whole number; a size may end in kb, mb or gb, and a duration in s, m or h", f.Name)
	}
	return meta.QueryValue{Int: n * factor}, nil
}

// Format writes e, a condition on the records of entity, as text that Parse
// reads back to the same tree. Times are written in full.
func Format(entity string, e *meta.QueryExpr) string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	write(&b, entity, *e, 0)
	return b.String()
}

// Precedences of the connectives, for where parentheses are needed.
const (
	precOr = iota + 1
	precAnd
	precNot
)

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func write(b *strings.Builder, scope string, e meta.QueryExpr, outer int) {
	join := func(prec int, sep string) {
		if outer > prec {
			b.WriteByte('(')
		}
		for i, a := range e.Args {
			if i > 0 {
				b.WriteString(sep)
			}
			// One more than its own: an operand that is the same connective
			// was written in parentheses, and is a node of its own.
			write(b, scope, a, prec+1)
		}
		if outer > prec {
			b.WriteByte(')')
		}
	}
	switch e.Kind {
	case meta.QueryOr:
		join(precOr, " or ")
	case meta.QueryAnd:
		join(precAnd, " and ")
	case meta.QueryNot:
		b.WriteString("not ")
		if len(e.Args) == 1 {
			write(b, scope, e.Args[0], precNot)
		}
	case meta.QueryScope:
		inner, _ := meta.QueryRelation(scope, e.Scope)
		b.WriteString(e.Scope + "(")
		if len(e.Args) == 1 {
			write(b, inner, e.Args[0], 0)
		}
		b.WriteByte(')')
	case meta.QueryCompare:
		f, _ := meta.QueryFieldOf(scope, e.Field)
		b.WriteString(e.Field)
		if e.Key != "" {
			b.WriteString("." + e.Key)
		}
		value := func(v meta.QueryValue) string {
			switch f.Type {
			case meta.QueryInt:
				return strconv.FormatInt(v.Int, 10)
			case meta.QueryTime:
				return quote(v.Time.UTC().Format(time.RFC3339Nano))
			}
			return quote(v.Text)
		}
		switch e.Op {
		case meta.QueryExists:
			b.WriteString(" exists")
		case meta.QueryIn:
			vs := make([]string, len(e.Values))
			for i, v := range e.Values {
				vs[i] = value(v)
			}
			b.WriteString(" in (" + strings.Join(vs, ", ") + ")")
		default:
			b.WriteString(" " + string(e.Op))
			if len(e.Values) == 1 {
				b.WriteString(" " + value(e.Values[0]))
			}
		}
	}
}
