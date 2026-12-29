// Package toml walks the keys of a TOML document written by someone else: a
// crate's Cargo.toml, a lockfile. It is a reader just strong enough for
// that: it follows tables, array tables, dotted and quoted keys, inline
// tables and every string form, so that a key is never mistaken for one of
// another table or for the content of a string, and it fails on what it
// cannot follow rather than guess. Values other than strings are passed on
// without being interpreted, and a key given twice is not noticed: that is
// the caller's to refuse.
package toml

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxDepth bounds the nesting of arrays and inline tables, and the parts
// of a dotted key.
const MaxDepth = 32

// ErrSyntax is wrapped by the error for a document the reader does not
// follow.
var ErrSyntax = errors.New("not TOML this reader follows")

// Visitor is told what Walk finds, in the order of the document. An error
// it returns ends the walk.
type Visitor struct {
	// Key is called with every key's full path and its value: the
	// string, or the raw text of another scalar (isString false). An
	// element of an array has the array's path with "[]" after it; arrays
	// and inline tables are walked, not passed themselves. Required.
	Key func(path []string, v string, isString bool) error
	// Table is called for each table header, array being whether it is an
	// array table's ([[path]]), which starts a new element. May be nil.
	Table func(path []string, array bool) error
}

// Walk reads doc and calls v for its keys and tables. An error of v is
// returned with the line it is about.
func Walk(doc string, v Visitor) error {
	p := &parser{s: doc, visit: v}
	return p.document()
}

type parser struct {
	s     string
	i     int
	visit Visitor
}

// record passes a value to the visitor.
func (p *parser) record(path []string, v string, isString bool) error {
	return p.told(p.visit.Key(path, v, isString))
}

// told is an error of the visitor, as Walk returns it.
func (p *parser) told(err error) error {
	if err == nil {
		return nil
	}
	return p.errorf("%w", err)
}

func (p *parser) errorf(format string, args ...any) error {
	line := 1 + strings.Count(p.s[:min(p.i, len(p.s))], "\n")
	return fmt.Errorf("%w: line %d: %w", ErrSyntax, line, fmt.Errorf(format, args...))
}

func (p *parser) eof() bool { return p.i >= len(p.s) }

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

// space skips spaces and tabs.
func (p *parser) space() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// blank skips white space, newlines and comments.
func (p *parser) blank() {
	for !p.eof() {
		switch p.s[p.i] {
		case ' ', '\t', '\r', '\n':
			p.i++
		case '#':
			p.comment()
		default:
			return
		}
	}
}

func (p *parser) comment() {
	for !p.eof() && p.s[p.i] != '\n' {
		p.i++
	}
}

// endOfLine requires the rest of the line to be blank or a comment.
func (p *parser) endOfLine() error {
	p.space()
	if p.peek() == '#' {
		p.comment()
	}
	switch {
	case p.eof():
		return nil
	case p.s[p.i] == '\n':
		p.i++
		return nil
	case strings.HasPrefix(p.s[p.i:], "\r\n"):
		p.i += 2
		return nil
	}
	return p.errorf("unexpected %q after a value", p.s[p.i])
}

func (p *parser) document() error {
	var table []string
	for {
		p.blank()
		if p.eof() {
			return nil
		}
		if p.peek() == '[' {
			p.i++
			array := p.peek() == '['
			if array {
				p.i++
			}
			p.space()
			path, err := p.key()
			if err != nil {
				return err
			}
			p.space()
			closing := "]"
			if array {
				closing = "]]"
			}
			if !strings.HasPrefix(p.s[p.i:], closing) {
				return p.errorf("table header not closed by %q", closing)
			}
			p.i += len(closing)
			table = path
			header := p.i
			if err := p.endOfLine(); err != nil {
				return err
			}
			if p.visit.Table != nil {
				if err := p.visit.Table(path, array); err != nil {
					// The line of the header, not the one after it.
					p.i = header
					return p.told(err)
				}
			}
			continue
		}
		if err := p.keyValue(table, 0); err != nil {
			return err
		}
		if err := p.endOfLine(); err != nil {
			return err
		}
	}
}

// keyValue reads "key = value" below prefix.
func (p *parser) keyValue(prefix []string, depth int) error {
	k, err := p.key()
	if err != nil {
		return err
	}
	p.space()
	if p.peek() != '=' {
		return p.errorf("expected \"=\" after a key")
	}
	p.i++
	p.space()
	return p.value(append(slices.Clone(prefix), k...), depth)
}

// key reads a dotted key of bare and quoted parts.
func (p *parser) key() ([]string, error) {
	var parts []string
	for {
		p.space()
		var part string
		switch c := p.peek(); {
		case c == '"' || c == '\'':
			s, err := p.str()
			if err != nil {
				return nil, err
			}
			part = s
		case isBareKey(c):
			start := p.i
			for !p.eof() && isBareKey(p.s[p.i]) {
				p.i++
			}
			part = p.s[start:p.i]
		default:
			return nil, p.errorf("expected a key")
		}
		parts = append(parts, part)
		p.space()
		if p.peek() != '.' {
			return parts, nil
		}
		if len(parts) == MaxDepth {
			return nil, p.errorf("a key of more than %d parts", MaxDepth)
		}
		p.i++
	}
}

func isBareKey(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// value reads the value of the key at path.
func (p *parser) value(path []string, depth int) error {
	if depth > MaxDepth {
		return p.errorf("arrays and inline tables nested deeper than %d", MaxDepth)
	}
	switch c := p.peek(); c {
	case '"', '\'':
		s, err := p.str()
		if err != nil {
			return err
		}
		return p.record(path, s, true)
	case '[':
		p.i++
		for {
			p.blank()
			if p.peek() == ']' {
				p.i++
				return nil
			}
			// Array elements are not keys of their own; walking them
			// keeps a string with "]" or "#" in it from ending the array.
			if err := p.value(append(slices.Clone(path), "[]"), depth+1); err != nil {
				return err
			}
			p.blank()
			switch p.peek() {
			case ',':
				p.i++
			case ']':
			default:
				return p.errorf("expected \",\" or \"]\" in an array")
			}
		}
	case '{':
		p.i++
		p.space()
		if p.peek() == '}' {
			p.i++
			return nil
		}
		for {
			p.space()
			if err := p.keyValue(path, depth+1); err != nil {
				return err
			}
			p.space()
			switch p.peek() {
			case ',':
				p.i++
			case '}':
				p.i++
				return nil
			default:
				return p.errorf("expected \",\" or \"}\" in an inline table")
			}
		}
	}
	start := p.i
	for !p.eof() && !strings.ContainsRune(" \t\r\n,]}#", rune(p.s[p.i])) {
		p.i++
	}
	if p.i == start {
		return p.errorf("expected a value")
	}
	return p.record(path, p.s[start:p.i], false)
}

// str reads a basic, literal, multi-line basic or multi-line literal
// string and returns its value.
func (p *parser) str() (string, error) {
	switch {
	case strings.HasPrefix(p.s[p.i:], `"""`):
		p.i += 3
		return p.basic(true)
	case strings.HasPrefix(p.s[p.i:], `'''`):
		p.i += 3
		rest := p.s[p.i:]
		end := strings.Index(rest, `'''`)
		if end < 0 {
			return "", p.errorf("multi-line literal string not closed")
		}
		// Up to two quotes may end the content just before the closing
		// delimiter.
		extra := 0
		for extra < 2 && end+3+extra < len(rest) && rest[end+3+extra] == '\'' {
			extra++
		}
		v := rest[:end+extra]
		if s, ok := strings.CutPrefix(v, "\r\n"); ok {
			v = s
		} else {
			v = strings.TrimPrefix(v, "\n")
		}
		p.i += end + extra + 3
		return v, nil
	case p.peek() == '\'':
		p.i++
		end := strings.IndexAny(p.s[p.i:], "'\n")
		if end < 0 || p.s[p.i+end] != '\'' {
			return "", p.errorf("literal string not closed on its line")
		}
		v := p.s[p.i : p.i+end]
		p.i += end + 1
		return v, nil
	}
	p.i++
	return p.basic(false)
}

// basic reads a basic string's content after its opening quote(s).
func (p *parser) basic(multi bool) (string, error) {
	var b strings.Builder
	if multi && strings.HasPrefix(p.s[p.i:], "\n") {
		p.i++
	} else if multi && strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
	}
	for !p.eof() {
		c := p.s[p.i]
		switch {
		case multi && strings.HasPrefix(p.s[p.i:], `"""`):
			// Up to two quotes may end the content.
			n := 3
			for n < 5 && p.i+n < len(p.s) && p.s[p.i+n] == '"' {
				n++
			}
			b.WriteString(strings.Repeat(`"`, n-3))
			p.i += n
			return b.String(), nil
		case !multi && c == '"':
			p.i++
			return b.String(), nil
		case !multi && c == '\n':
			return "", p.errorf("basic string not closed on its line")
		case c == '\\':
			if err := p.escape(&b, multi); err != nil {
				return "", err
			}
		default:
			b.WriteByte(c)
			p.i++
		}
	}
	return "", p.errorf("string not closed")
}

// escape reads one escape sequence at p.i (a backslash) into b.
func (p *parser) escape(b *strings.Builder, multi bool) error {
	p.i++
	if p.eof() {
		return p.errorf("string not closed")
	}
	c := p.s[p.i]
	p.i++
	switch c {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case 'e':
		b.WriteByte(0x1b)
	case '"', '\\':
		b.WriteByte(c)
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.i+n > len(p.s) {
			return p.errorf("short \\%c escape", c)
		}
		// 21 bits hold every Unicode scalar value, so the conversion to
		// rune cannot overflow.
		v, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 21)
		r := rune(v) //nolint:gosec // v < 1<<21 (bit size above).
		if err != nil || !utf8.ValidRune(r) {
			return p.errorf("invalid \\%c escape %q", c, p.s[p.i:p.i+n])
		}
		b.WriteRune(r)
		p.i += n
	case ' ', '\t', '\r', '\n':
		// A line-ending backslash in a multi-line string trims the
		// white space and newlines that follow.
		p.i--
		rest := p.s[p.i:]
		trimmed := strings.TrimLeft(rest, " \t")
		if !multi || !strings.HasPrefix(trimmed, "\n") && !strings.HasPrefix(trimmed, "\r\n") {
			return p.errorf("invalid escape \\%q", c)
		}
		p.i += len(rest) - len(strings.TrimLeft(rest, " \t\r\n"))
	default:
		return p.errorf("invalid escape \\%c", c)
	}
	return nil
}
