package ldap

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// maxDN bounds a distinguished name, in bytes.
const maxDN = 4096

// NormalizeDN returns the one way this package writes a distinguished name
// (RFC 4514), so that two spellings of a name compare equal: ASCII letters in
// lower case, no space around the separators, the parts of a multi-valued
// RDN sorted and only what needs it escaped.
//
// Directories compare the attributes DNs are made of without regard to case.
// Only ASCII is folded: a letter such as the Kelvin sign, which lower-cases
// to k, must not make one name of two.
func NormalizeDN(s string) (string, error) {
	switch {
	case strings.TrimSpace(s) == "":
		return "", errors.New("is empty")
	case len(s) > maxDN:
		return "", errors.New("is too long for a distinguished name")
	case !utf8.ValidString(s):
		return "", errors.New("is not valid UTF-8")
	}
	var out strings.Builder
	var rdn []string
	for i := 0; ; {
		eq := strings.IndexByte(s[i:], '=')
		if eq < 0 {
			return "", errors.New("is not a distinguished name such as cn=admins,ou=groups,dc=example,dc=com")
		}
		attr := strings.Trim(s[i:i+eq], " ")
		if !ValidAttribute(attr) {
			return "", errors.New("has an invalid attribute name")
		}
		value, n, err := dnValue(s[i+eq+1:])
		if err != nil {
			return "", err
		}
		rdn = append(rdn, lowerASCII(attr)+"="+value)
		i += eq + 1 + n
		if i < len(s) && s[i] == '+' {
			i++
			continue
		}
		slices.Sort(rdn)
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		out.WriteString(strings.Join(rdn, "+"))
		if i == len(s) {
			return out.String(), nil
		}
		rdn = rdn[:0]
		i++ // the comma
	}
}

// dnValue reads an attribute value up to an unescaped comma or plus sign, and
// returns it folded and escaped, and how much of s it took.
func dnValue(s string) (string, int, error) {
	s0 := len(s)
	s = strings.TrimLeft(s, " ")
	at := s0 - len(s)
	if strings.HasPrefix(s, "#") {
		end := strings.IndexAny(s, ",+")
		if end < 0 {
			end = len(s)
		}
		digits := strings.TrimRight(s[1:end], " ")
		if b, err := hex.DecodeString(digits); err != nil || len(b) == 0 {
			return "", 0, errors.New("has a # that is not followed by hexadecimal digits")
		}
		return "#" + lowerASCII(digits), at + end, nil
	}
	var v []byte
	keep := 0 // up to where a trailing space was escaped
	i := 0
loop:
	for ; i < len(s); i++ {
		switch c := s[i]; c {
		case ',', '+':
			break loop
		case '\\':
			if i+1 == len(s) {
				return "", 0, errors.New(`ends with a \`)
			}
			if b, ok := unhex(s[i+1:]); ok {
				v = append(v, b)
				i += 2
			} else if strings.IndexByte(` "#+,;<=>\`, s[i+1]) >= 0 {
				v = append(v, s[i+1])
				i++
			} else {
				return "", 0, errors.New(`has a \ before a character that is not escaped`)
			}
			keep = len(v)
		case '"', ';', '<', '>', 0:
			return "", 0, errors.New("has a character that must be escaped")
		default:
			v = append(v, c)
		}
	}
	for len(v) > keep && v[len(v)-1] == ' ' {
		v = v[:len(v)-1]
	}
	if len(v) == 0 {
		return "", 0, errors.New("has an empty value")
	}
	if !utf8.Valid(v) {
		return "", 0, errors.New("is not valid UTF-8")
	}
	return escapeDN(lowerASCII(string(v))), at + i, nil
}

// escapeDN escapes a value for a DN.
func escapeDN(v string) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for i := range len(v) {
		c := v[i]
		switch {
		case c < ' ' || c == 0x7f:
			b.Write([]byte{'\\', digits[c>>4], digits[c&15]})
			continue
		case strings.IndexByte(`"+,;<>\`, c) >= 0,
			c == '#' && i == 0,
			c == ' ' && (i == 0 || i == len(v)-1):
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
