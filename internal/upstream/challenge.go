package upstream

import "strings"

// maxChallengeLen bounds one WWW-Authenticate field value the parser
// reads. Real challenges are a few hundred bytes; a longer one is ignored
// rather than parsed, so a hostile upstream cannot make each 401 expensive.
const maxChallengeLen = 8 << 10

// challenge is one authentication challenge of a WWW-Authenticate field
// (RFC 9110 section 11.6.1).
type challenge struct {
	// scheme is the auth-scheme in lower case ("bearer", "basic").
	scheme string
	// params are the auth-params, with names in lower case and quoted
	// values unquoted. A challenge carrying a token68 has none.
	params map[string]string
}

// parseChallenges parses the WWW-Authenticate field values vs. Each value
// is a comma-separated list of challenges. Parsing a value stops at the
// first malformed challenge, keeping the ones before it, and a value longer
// than maxChallengeLen is skipped: a challenge stowhouse cannot read is one
// it does not answer.
func parseChallenges(vs []string) []challenge {
	var out []challenge
	for _, v := range vs {
		if len(v) > maxChallengeLen {
			continue
		}
		out = append(out, parseChallengeList(v)...)
	}
	return out
}

func parseChallengeList(s string) []challenge {
	var out []challenge
	l := &lexer{s: s}
	for {
		l.skipListSep()
		if l.atEnd() {
			return out
		}
		scheme := l.token()
		if scheme == "" {
			return out
		}
		ch := challenge{scheme: strings.ToLower(scheme), params: map[string]string{}}
		// auth-params or a token68 follow the scheme after at least one
		// space; anything else ends this challenge.
		if l.skipSpace() && !l.atEnd() && l.peek() != ',' && !l.params(&ch) {
			return out
		}
		l.skipSpace()
		if !l.atEnd() && l.peek() != ',' {
			return out
		}
		out = append(out, ch)
	}
}

// lexer walks one field value.
type lexer struct {
	s string
	i int
}

func (l *lexer) atEnd() bool { return l.i >= len(l.s) }

func (l *lexer) peek() byte { return l.s[l.i] }

// skipSpace skips optional whitespace (SP and HTAB) and reports whether
// there was any.
func (l *lexer) skipSpace() bool {
	start := l.i
	for !l.atEnd() && (l.peek() == ' ' || l.peek() == '\t') {
		l.i++
	}
	return l.i > start
}

// skipListSep skips whitespace and the empty list elements RFC 9110
// section 5.6.1 tells a recipient to accept.
func (l *lexer) skipListSep() {
	for !l.atEnd() && (l.peek() == ' ' || l.peek() == '\t' || l.peek() == ',') {
		l.i++
	}
}

// token reads a token (1*tchar), returning "" if there is none.
func (l *lexer) token() string {
	start := l.i
	for !l.atEnd() && isTchar(l.peek()) {
		l.i++
	}
	return l.s[start:l.i]
}

// token68 reads a token68 and reports whether there was one.
func (l *lexer) token68() bool {
	start := l.i
	for !l.atEnd() && isToken68Char(l.peek()) {
		l.i++
	}
	if l.i == start {
		return false
	}
	for !l.atEnd() && l.peek() == '=' {
		l.i++
	}
	return true
}

// quoted reads a quoted-string starting at '"' and returns its unescaped
// content.
func (l *lexer) quoted() (string, bool) {
	l.i++ // the opening quote
	var b strings.Builder
	for !l.atEnd() {
		c := l.peek()
		l.i++
		switch {
		case c == '"':
			return b.String(), true
		case c == '\\':
			if l.atEnd() || !isQuotedChar(l.peek()) {
				return "", false
			}
			b.WriteByte(l.peek())
			l.i++
		case !isQuotedChar(c):
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return "", false
}

// params reads the token68 or the auth-params of ch, stopping before the
// comma that starts the next challenge. It reports whether they were well
// formed; a repeated parameter name is not (RFC 9110 section 11.2).
func (l *lexer) params(ch *challenge) bool {
	start := l.i
	if l.token68() {
		end := l.i
		l.skipSpace()
		if l.atEnd() || l.peek() == ',' {
			l.i = end
			return true
		}
	}
	l.i = start
	for {
		name := l.token()
		if name == "" {
			return false
		}
		l.skipSpace()
		if l.atEnd() || l.peek() != '=' {
			return false
		}
		l.i++
		l.skipSpace()
		var val string
		if !l.atEnd() && l.peek() == '"' {
			v, ok := l.quoted()
			if !ok {
				return false
			}
			val = v
		} else if val = l.token(); val == "" {
			return false
		}
		key := strings.ToLower(name)
		if _, dup := ch.params[key]; dup {
			return false
		}
		ch.params[key] = val

		l.skipSpace()
		if l.atEnd() || l.peek() != ',' {
			return true
		}
		// A comma: another parameter of this challenge follows, or the
		// next challenge, whose scheme is not followed by '='.
		comma := l.i
		l.skipListSep()
		next := l.token()
		l.skipSpace()
		if next == "" || l.atEnd() || l.peek() != '=' {
			l.i = comma
			return true
		}
		l.i = comma
		l.skipListSep()
	}
}

// isTchar reports whether c may appear in a token (RFC 9110 section 5.6.2).
func isTchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// isToken68Char reports whether c may appear in a token68 before its
// trailing '=' padding (RFC 9110 section 11.2).
func isToken68Char(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~+/", c) >= 0
}

// isQuotedChar reports whether c may appear in a quoted-string, plain or
// escaped: HTAB, SP, visible ASCII and obs-text.
func isQuotedChar(c byte) bool {
	return c == '\t' || c >= 0x20 && c != 0x7f
}
