package hex

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// The terms of a metadata.config, an Erlang term file as file:consult
// reads it: tuples, lists, binaries, strings, atoms and numbers, each
// top-level term ended by a '.'. No code is evaluated: there is none in the
// syntax read here.

type (
	// tuple is {a, b, ...}.
	tuple []any
	// atom is an atom: true, false, nil.
	atom string
)

const (
	// maxTermDepth bounds the nesting of a term, and maxTermNodes the terms
	// of a file.
	maxTermDepth = 32
	maxTermNodes = 200_000
)

type termParser struct {
	s     string
	i     int
	nodes int
}

func (p *termParser) fail(what string) error {
	return malformed("metadata.config: %s at byte %d", what, p.i)
}

// skip passes white space and % comments.
func (p *termParser) skip() {
	for p.i < len(p.s) {
		switch c := p.s[p.i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			p.i++
		case c == '%':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

func (p *termParser) eat(tok string) bool {
	p.skip()
	if strings.HasPrefix(p.s[p.i:], tok) {
		p.i += len(tok)
		return true
	}
	return false
}

// consult reads every term of the file.
func consult(s string) ([]any, error) {
	p := &termParser{s: s}
	var out []any
	for {
		p.skip()
		if p.i == len(p.s) {
			return out, nil
		}
		t, err := p.term(0)
		if err != nil {
			return nil, err
		}
		if !p.eat(".") {
			return nil, p.fail("a term does not end in '.'")
		}
		out = append(out, t)
	}
}

func (p *termParser) term(depth int) (any, error) {
	if depth > maxTermDepth {
		return nil, p.fail("nested too deeply")
	}
	if p.nodes++; p.nodes > maxTermNodes {
		return nil, p.fail("too many terms")
	}
	p.skip()
	if p.i == len(p.s) {
		return nil, p.fail("it ends in a term")
	}
	switch c := p.s[p.i]; {
	case c == '{':
		p.i++
		l, err := p.sequence("}", depth)
		return tuple(l), err
	case c == '[':
		p.i++
		l, err := p.sequence("]", depth)
		if l == nil {
			l = []any{}
		}
		return l, err
	case strings.HasPrefix(p.s[p.i:], "<<"):
		p.i += 2
		return p.binary()
	case c == '"':
		runes, err := p.quoted('"')
		return string(runes), err
	case c == '\'':
		runes, err := p.quoted('\'')
		return atom(runes), err
	case c >= 'a' && c <= 'z':
		start := p.i
		for p.i < len(p.s) && isAtomChar(p.s[p.i]) {
			p.i++
		}
		return atom(p.s[start:p.i]), nil
	case c == '-' || c == '+' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, p.fail("a character that starts no term")
}

func isAtomChar(c byte) bool {
	return c == '_' || c == '@' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// sequence reads terms separated by ',' up to the closing token.
func (p *termParser) sequence(end string, depth int) ([]any, error) {
	var out []any
	if p.eat(end) {
		return out, nil
	}
	for {
		t, err := p.term(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		switch {
		case p.eat(","):
		case p.eat(end):
			return out, nil
		default:
			return nil, p.fail("',' or '" + end + "' expected")
		}
	}
}

func (p *termParser) number() (any, error) {
	start := p.i
	if p.s[p.i] == '-' || p.s[p.i] == '+' {
		p.i++
	}
	float := false
	for p.i < len(p.s) {
		c := p.s[p.i]
		// A '.' is of the number only before a digit: otherwise it ends
		// the term.
		if c == '.' && p.i+1 < len(p.s) && p.s[p.i+1] >= '0' && p.s[p.i+1] <= '9' {
			float = true
		} else if (c < '0' || c > '9') && (!float || (c != 'e' && c != 'E' && c != '-' && c != '+')) {
			break
		}
		p.i++
	}
	text := p.s[start:p.i]
	if float {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return nil, p.fail("not a number")
		}
		return f, nil
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return nil, p.fail("not a number")
	}
	return n, nil
}

// quoted reads a string or a quoted atom, the opening quote at p.i, and
// returns its characters.
func (p *termParser) quoted(q byte) ([]rune, error) {
	p.i++
	var out []rune
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == q:
			p.i++
			return out, nil
		case c != '\\':
			r, n := utf8.DecodeRuneInString(p.s[p.i:])
			if r == utf8.RuneError && n == 1 {
				return nil, p.fail("not UTF-8")
			}
			out = append(out, r)
			p.i += n
			continue
		}
		p.i++
		if p.i == len(p.s) {
			break
		}
		e := p.s[p.i]
		p.i++
		switch e {
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'e':
			out = append(out, 27)
		case 's':
			out = append(out, ' ')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'v':
			out = append(out, '\v')
		case 'd':
			out = append(out, 127)
		case 'x':
			r, ok := p.hexEscape()
			if !ok {
				return nil, p.fail("a \\x escape that is none")
			}
			out = append(out, r)
		default:
			if e >= '0' && e <= '7' {
				n := rune(e - '0')
				for k := 0; k < 2 && p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '7'; k++ {
					n = n*8 + rune(p.s[p.i]-'0')
					p.i++
				}
				out = append(out, n)
				continue
			}
			// \" \\ \' and any other character stand for themselves.
			p.i--
			r, n := utf8.DecodeRuneInString(p.s[p.i:])
			out = append(out, r)
			p.i += n
		}
	}
	return nil, p.fail("a string does not end")
}

func (p *termParser) hexEscape() (rune, bool) {
	digits := ""
	if p.i < len(p.s) && p.s[p.i] == '{' {
		end := strings.IndexByte(p.s[p.i:], '}')
		if end < 0 || end > 9 {
			return 0, false
		}
		digits = p.s[p.i+1 : p.i+end]
		p.i += end + 1
	} else {
		if p.i+2 > len(p.s) {
			return 0, false
		}
		digits = p.s[p.i : p.i+2]
		p.i += 2
	}
	n, err := strconv.ParseUint(digits, 16, 32)
	if err != nil || n > utf8.MaxRune {
		return 0, false
	}
	return rune(n), true
}

// binary reads <<...>> after its opening: strings and bytes separated by
// ','. It is returned as a string.
func (p *termParser) binary() (any, error) {
	var out []byte
	if p.eat(">>") {
		return "", nil
	}
	for {
		p.skip()
		if p.i == len(p.s) {
			return nil, p.fail("a binary does not end")
		}
		switch c := p.s[p.i]; {
		case c == '"':
			runes, err := p.quoted('"')
			if err != nil {
				return nil, err
			}
			utf := p.typeSpec()
			for _, r := range runes {
				// Without /utf8 a character is one byte; hex writes
				// /utf8 for any that is not.
				if utf || r > 255 {
					out = utf8.AppendRune(out, r)
				} else {
					out = append(out, byte(r))
				}
			}
		case c >= '0' && c <= '9':
			n, err := p.number()
			v, ok := n.(int64)
			if err != nil || !ok || v > 255 {
				return nil, p.fail("a byte of a binary that is none")
			}
			p.typeSpec()
			out = append(out, byte(v))
		default:
			return nil, p.fail("a binary with something other than strings and bytes")
		}
		switch {
		case p.eat(","):
		case p.eat(">>"):
			if !utf8.Valid(out) {
				return strings.ToValidUTF8(string(out), "\uFFFD"), nil
			}
			return string(out), nil
		default:
			return nil, p.fail("',' or '>>' expected")
		}
	}
}

// typeSpec passes the "/utf8" after a segment and reports whether it says
// UTF-8.
func (p *termParser) typeSpec() bool {
	if !p.eat("/") {
		return false
	}
	start := p.i
	for p.i < len(p.s) && (isAtomChar(p.s[p.i]) || p.s[p.i] == '-' || p.s[p.i] == ':') {
		p.i++
	}
	return strings.Contains(p.s[start:p.i], "utf8")
}

// proplist reads a list of {key, value} tuples with string keys. A later
// value of a key replaces an earlier one.
func proplist(t any) (map[string]any, bool) {
	l, ok := t.([]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]any, len(l))
	for _, e := range l {
		kv, ok := e.(tuple)
		if !ok || len(kv) != 2 {
			return nil, false
		}
		k, ok := kv[0].(string)
		if !ok {
			return nil, false
		}
		out[k] = kv[1]
	}
	return out, true
}

func termString(t any) string {
	s, _ := t.(string)
	return s
}

func termStrings(t any) []string {
	l, _ := t.([]any)
	var out []string
	for _, e := range l {
		if s, ok := e.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}
