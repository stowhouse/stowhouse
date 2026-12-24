package ldap

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Tags of a search request's filter (RFC 4511 4.5.1).
const (
	tagAnd        = 0xa0
	tagOr         = 0xa1
	tagNot        = 0xa2
	tagEqual      = 0xa3
	tagSubstrings = 0xa4
	tagGreater    = 0xa5
	tagLess       = 0xa6
	tagPresent    = 0x87
	tagApprox     = 0xa8
	tagExtensible = 0xa9
)

// maxFilterDepth bounds the nesting of a filter, and maxFilter its length.
const (
	maxFilterDepth = 16
	maxFilter      = 4096
)

// Placeholders of the filters.
const (
	PlaceholderUsername = "username"
	PlaceholderDN       = "dn"
)

// Filter is a search filter (RFC 4515) in whose values {username} and {dn}
// stand for something known only at a sign-in. The placeholders are taken
// apart from the filter when it is parsed and their values are put into the
// encoded request as they are, never into the text of a filter: whatever a
// value contains, it is compared and cannot change what the filter means.
type Filter struct {
	root         node
	placeholders []string
}

// node is a filter: a set of filters, or a comparison.
type node struct {
	tag  byte
	kids []node
	attr string // tagPresent and the comparisons; may be empty in tagExtensible
	rule string // tagExtensible
	dn   bool   // tagExtensible: the ":dn" flag
	// value is the comparison's, in parts that are joined.
	value []part
	// subs are a tagSubstrings' parts between the asterisks; an empty first
	// or last one is absent.
	subs []string
}

// part is text, or the name of a placeholder.
type part struct{ text, placeholder string }

// ParseFilter parses a filter that may use the placeholders allowed. The
// outer parentheses may be missing, as most tools let them be.
func ParseFilter(s string, allowed ...string) (Filter, error) {
	if len(s) > maxFilter {
		return Filter{}, fmt.Errorf("is longer than %d bytes", maxFilter)
	}
	if s = strings.TrimSpace(s); !strings.HasPrefix(s, "(") {
		s = "(" + s + ")"
	}
	p := filterParser{rest: s, allowed: allowed}
	root, err := p.filter(0)
	if err != nil {
		return Filter{}, err
	}
	if p.rest != "" {
		return Filter{}, errors.New("has text after the closing parenthesis")
	}
	return Filter{root: root, placeholders: p.used}, nil
}

// Uses reports whether the placeholder is in the filter.
func (f Filter) Uses(placeholder string) bool { return slices.Contains(f.placeholders, placeholder) }

type filterParser struct {
	rest    string
	allowed []string
	used    []string
}

func (p *filterParser) take(c byte) bool {
	if p.rest == "" || p.rest[0] != c {
		return false
	}
	p.rest = p.rest[1:]
	return true
}

func (p *filterParser) filter(depth int) (node, error) {
	if depth > maxFilterDepth {
		return node{}, fmt.Errorf("is nested deeper than %d", maxFilterDepth)
	}
	if !p.take('(') {
		return node{}, errors.New("needs an opening parenthesis before each part")
	}
	var n node
	var err error
	switch {
	case p.take('&'):
		n, err = p.set(tagAnd, depth)
	case p.take('|'):
		n, err = p.set(tagOr, depth)
	case p.take('!'):
		var kid node
		kid, err = p.filter(depth + 1)
		n = node{tag: tagNot, kids: []node{kid}}
	default:
		n, err = p.item()
	}
	if err != nil {
		return node{}, err
	}
	if !p.take(')') {
		return node{}, errors.New("lacks a closing parenthesis")
	}
	return n, nil
}

func (p *filterParser) set(tag byte, depth int) (node, error) {
	n := node{tag: tag}
	for strings.HasPrefix(p.rest, "(") {
		kid, err := p.filter(depth + 1)
		if err != nil {
			return node{}, err
		}
		n.kids = append(n.kids, kid)
	}
	if len(n.kids) == 0 {
		return node{}, errors.New("has an empty & or |")
	}
	return n, nil
}

// item parses a comparison up to the parenthesis that closes it, which a
// value has to escape.
func (p *filterParser) item() (node, error) {
	end := strings.IndexAny(p.rest, "()")
	if end < 0 {
		return node{}, errors.New("lacks a closing parenthesis")
	}
	text := p.rest[:end]
	p.rest = p.rest[end:]
	left, raw, ok := strings.Cut(text, "=")
	if !ok {
		return node{}, errors.New("has a comparison without =")
	}
	n := node{tag: tagEqual, attr: left}
	if left != "" {
		switch left[len(left)-1] {
		case '>':
			n.tag, n.attr = tagGreater, left[:len(left)-1]
		case '<':
			n.tag, n.attr = tagLess, left[:len(left)-1]
		case '~':
			n.tag, n.attr = tagApprox, left[:len(left)-1]
		case ':':
			if err := n.extensible(left[:len(left)-1]); err != nil {
				return node{}, err
			}
		}
	}
	if (n.tag != tagExtensible || n.attr != "") && !validAttribute(n.attr) {
		return node{}, errors.New("has a comparison without a valid attribute name")
	}
	if n.tag == tagEqual && strings.Contains(raw, "*") {
		return p.asterisks(n.attr, raw)
	}
	var err error
	n.value, err = p.value(raw)
	return n, err
}

// extensible parses what is before the := of an extensible match:
// attr[:dn][:rule] or [:dn]:rule.
func (n *node) extensible(left string) error {
	n.tag = tagExtensible
	fields := strings.Split(left, ":")
	n.attr, fields = fields[0], fields[1:]
	if len(fields) > 0 && strings.EqualFold(fields[0], "dn") {
		n.dn, fields = true, fields[1:]
	}
	if len(fields) > 0 {
		n.rule, fields = fields[0], fields[1:]
		if !validAttribute(n.rule) {
			return errors.New("has an invalid matching rule")
		}
	}
	if len(fields) > 0 || n.attr == "" && n.rule == "" {
		return errors.New("has an invalid extensible match")
	}
	return nil
}

// asterisks parses a value with asterisks: a presence test or substrings.
func (p *filterParser) asterisks(attr, raw string) (node, error) {
	if raw == "*" {
		return node{tag: tagPresent, attr: attr}, nil
	}
	n := node{tag: tagSubstrings, attr: attr}
	pieces := strings.Split(raw, "*")
	for i, s := range pieces {
		v, err := p.value(s)
		if err != nil {
			return node{}, err
		}
		if len(v) > 1 || len(v) == 1 && v[0].placeholder != "" {
			return node{}, errors.New("has a placeholder beside *: it must be compared whole")
		}
		if len(v) == 0 && i > 0 && i < len(pieces)-1 {
			return node{}, errors.New("has ** in a value")
		}
		text := ""
		if len(v) == 1 {
			text = v[0].text
		}
		n.subs = append(n.subs, text)
	}
	return n, nil
}

// value splits raw into text, unescaped, and placeholders.
func (p *filterParser) value(raw string) ([]part, error) {
	var out []part
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			out = append(out, part{text: text.String()})
			text.Reset()
		}
	}
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			c, ok := unhex(raw[i+1:])
			if !ok {
				return nil, errors.New(`has a \ that is not followed by two hexadecimal digits`)
			}
			text.WriteByte(c)
			i += 2
		case 0:
			return nil, errors.New("has a NUL character")
		case '{':
			name, _, ok := strings.Cut(raw[i+1:], "}")
			if !ok || !slices.Contains(p.allowed, name) {
				return nil, fmt.Errorf(`has an unknown placeholder; it may use {%s}, and a brace is written \7b`, strings.Join(p.allowed, "}, {"))
			}
			flush()
			out = append(out, part{placeholder: name})
			p.used = append(p.used, name)
			i += len(name) + 1
		default:
			text.WriteByte(raw[i])
		}
	}
	flush()
	return out, nil
}

// unhex returns the byte the first two characters of s spell.
func unhex(s string) (byte, bool) {
	if len(s) < 2 {
		return 0, false
	}
	hi, ok1 := hexDigit(s[0])
	lo, ok2 := hexDigit(s[1])
	return hi<<4 | lo, ok1 && ok2
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// validAttribute reports whether s is a name or OID, with options.
func validAttribute(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !letter && (i == 0 || c != '-' && c != '.' && c != ';') {
			return false
		}
	}
	return true
}

// ValidAttribute reports whether s names one attribute, without options.
func ValidAttribute(s string) bool { return validAttribute(s) && !strings.Contains(s, ";") }

// encode returns the filter as a search request has it, with vars for the
// placeholders.
func (f Filter) encode(vars map[string]string) []byte { return f.root.encode(vars) }

func (n node) encode(vars map[string]string) []byte {
	value := func() []byte {
		var b []byte
		for _, p := range n.value {
			if p.placeholder != "" {
				b = append(b, vars[p.placeholder]...)
			} else {
				b = append(b, p.text...)
			}
		}
		return b
	}
	switch n.tag {
	case tagAnd, tagOr, tagNot:
		kids := make([][]byte, len(n.kids))
		for i, k := range n.kids {
			kids[i] = k.encode(vars)
		}
		return tlv(n.tag, kids...)
	case tagPresent:
		return tlvString(tagPresent, n.attr)
	case tagSubstrings:
		var subs []byte
		for i, s := range n.subs {
			switch {
			case s == "":
			case i == 0:
				subs = append(subs, tlvString(0x80, s)...)
			case i == len(n.subs)-1:
				subs = append(subs, tlvString(0x82, s)...)
			default:
				subs = append(subs, tlvString(0x81, s)...)
			}
		}
		return tlv(tagSubstrings, tlvString(tagOctetString, n.attr), tlv(tagSequence, subs))
	case tagExtensible:
		var b []byte
		if n.rule != "" {
			b = append(b, tlvString(0x81, n.rule)...)
		}
		if n.attr != "" {
			b = append(b, tlvString(0x82, n.attr)...)
		}
		b = append(b, tlv(0x83, value())...)
		if n.dn {
			b = append(b, tlvBool(0x84, true)...)
		}
		return tlv(tagExtensible, b)
	}
	return tlv(n.tag, tlvString(tagOctetString, n.attr), tlv(tagOctetString, value()))
}
