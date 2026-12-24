package conan

import (
	"slices"
	"strings"
)

// recipeInfo is what a conanfile.py says of the package.
type recipeInfo struct {
	licences    []string
	description string
	topics      []string
}

// maxTokens bounds what is read of a conanfile.py.
const maxTokens = 200_000

// readRecipe reads the attributes of the recipe class that are written as
// literals: license = "MIT", or a tuple or list of strings. Python is not
// run, so that a value the recipe computes is unknown, and so is one it
// assigns more than once.
func readRecipe(src string) recipeInfo {
	attrs := map[string][]string{}
	toks := tokens(src)
	for i := 0; i+2 < len(toks); i++ {
		t := toks[i]
		if !t.starts || t.indent == 0 || t.str || toks[i+1].text != "=" || toks[i+1].str {
			continue
		}
		switch t.text {
		case "license", "description", "topics":
			if t.class {
				if _, twice := attrs[t.text]; twice {
					attrs[t.text] = nil
					continue
				}
				attrs[t.text] = literal(toks[i+2:])
			}
		}
	}
	info := recipeInfo{licences: attrs["license"], topics: attrs["topics"]}
	if d := attrs["description"]; len(d) == 1 {
		info.description = strings.Join(strings.Fields(d[0]), " ")
	}
	return info
}

// literal returns the strings of the literal that toks start with, nil if
// it is anything but one string, or strings in brackets, to the end of its
// line.
func literal(toks []token) []string {
	var out []string
	depth, glue := 0, false
	for _, t := range toks {
		switch {
		case t.starts && depth == 0:
			return clean(out)
		case t.str:
			if glue { // Python joins strings that follow each other.
				out[len(out)-1] += t.text
			} else {
				out = append(out, t.text)
			}
			glue = true
		case t.text == "(" || t.text == "[":
			if depth++; depth > 1 || len(out) > 0 {
				return nil
			}
		case t.text == ")" || t.text == "]":
			if depth--; depth < 0 {
				return nil
			}
		case t.text == ",":
			glue = false
		default:
			return nil
		}
	}
	return clean(out)
}

func clean(list []string) []string {
	for i := range list {
		list[i] = strings.TrimSpace(list[i])
	}
	return slices.DeleteFunc(list, func(s string) bool { return s == "" })
}

// token is a piece of Python source.
type token struct {
	text string
	// str is set for the content of a string literal.
	str bool
	// starts is set for the first of a statement's line, whose indentation
	// is indent, and class if that line is directly in the body of a class.
	starts, class bool
	indent        int
}

// tokens splits src as far as readRecipe needs: strings, words and single
// signs. Strings with a prefix that changes them ("f") are given as words.
func tokens(src string) []token {
	var out []token
	var body bodies
	depth := 0
	for lineStart := true; len(src) > 0 && len(out) < maxTokens; {
		indent := 0
		if lineStart && depth == 0 {
			rest := strings.TrimLeft(src, " \t")
			indent = len(src) - len(rest)
			src = rest
		}
		c := byte(0)
		if len(src) > 0 {
			c = src[0]
		}
		switch {
		case c == 0:
			if len(src) > 0 {
				src = src[1:]
			}
			continue
		case c == '\n':
			src, lineStart = src[1:], lineStart || depth == 0
			continue
		case c == ' ' || c == '\t' || c == '\r':
			src = src[1:]
			continue
		case c == '\\' && len(src) > 1 && (src[1] == '\n' || src[1] == '\r'):
			src = strings.TrimPrefix(strings.TrimPrefix(src[1:], "\r"), "\n")
			continue
		case c == '#':
			end := strings.IndexByte(src, '\n')
			if end < 0 {
				end = len(src)
			}
			src = src[end:]
			continue
		}
		t := token{}
		if lineStart && depth == 0 {
			t.starts, t.indent, lineStart = true, indent, false
		}
		n := wordLen(src)
		switch {
		case c == '"' || c == '\'':
			t.text, src, t.str = quoted(src, false)
		case n > 0 && n < len(src) && n <= 2 && (src[n] == '"' || src[n] == '\''):
			prefix := strings.ToLower(src[:n])
			t.text, src, t.str = quoted(src[n:], strings.Contains(prefix, "r"))
			if prefix != "r" && prefix != "u" {
				t.text, t.str = "?", false
			}
		case n > 0:
			t.text, src = src[:n], src[n:]
		default:
			t.text, src = src[:1], src[1:]
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth = max(0, depth-1)
			}
		}
		if t.starts {
			t.class = body.line(t)
		}
		out = append(out, t)
	}
	return out
}

// bodies are the indentations of the blocks a line is in, and whether each
// is of a class.
type bodies []struct {
	indent int
	class  bool
}

// line takes the first token of a line and reports whether the line is
// directly in the body of a class.
func (b *bodies) line(t token) bool {
	for len(*b) > 0 && (*b)[len(*b)-1].indent >= t.indent {
		*b = (*b)[:len(*b)-1]
	}
	in := len(*b) > 0 && (*b)[len(*b)-1].class
	switch t.text {
	case "class", "def", "if", "elif", "else", "for", "while", "with", "try", "except", "finally", "async", "match":
		if !t.str {
			*b = append(*b, struct {
				indent int
				class  bool
			}{t.indent, t.text == "class"})
		}
	}
	return in
}

func wordLen(s string) int {
	return len(s) - len(strings.TrimLeftFunc(s, func(r rune) bool {
		return r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= 0x80
	}))
}

// quoted returns the content of the string literal s starts with, and what
// follows it. ok is false for one with an escape other than of a quote, a
// backslash or a line's end, and for one that does not end; text is then
// "?".
func quoted(s string, raw bool) (text, rest string, ok bool) {
	q := s[:1]
	if strings.HasPrefix(s, strings.Repeat(q, 3)) {
		q = s[:3]
	}
	var b strings.Builder
	ok = true
	for i := len(q); i < len(s); i++ {
		switch {
		case strings.HasPrefix(s[i:], q):
			if !ok {
				return "?", s[i+len(q):], false
			}
			return b.String(), s[i+len(q):], true
		case s[i] == '\n' && len(q) == 1:
			return "?", s[i:], false
		case s[i] == '\\' && i+1 < len(s):
			i++
			switch {
			case raw:
				b.WriteString(s[i-1 : i+1])
			case s[i] == '\\' || s[i] == '\'' || s[i] == '"':
				b.WriteByte(s[i])
			case s[i] == '\n':
			case s[i] == 'n' || s[i] == 't':
				b.WriteByte(' ')
			default:
				ok = false
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return "?", "", false
}
