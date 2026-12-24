package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds of what a result says. A result is read by a model: it should be
// short, and what others wrote in it cannot be made long or hidden.
const (
	// maxText bounds a text of a result, in bytes, and maxConfigText one of
	// a client's configuration, which stowhouse itself writes.
	maxText       = 500
	maxConfigText = 8 << 10
	// maxResultBytes bounds a result.
	maxResultBytes = 256 << 10
)

// cut returns the first n bytes of s, less a character that does not fit,
// and marks that there was more.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// clean removes from s what a person would not see and a model would read:
// control characters other than line breaks and tabs, and Unicode's format
// characters, private ones and tags, which can hide text or reorder it.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\u2028' || r == '\u2029':
			return '\n'
		case r == utf8.RuneError, unicode.IsControl(r), unicode.In(r, unicode.Cf, unicode.Co, unicode.Variation_Selector):
			return -1
		}
		return r
	}, s)
}

// tidy returns v, a value encoding/json marshals, with every text in it
// cleaned and cut to limit bytes.
func tidy(v any, limit int) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return walk(out, limit), nil
}

func walk(v any, limit int) any {
	switch x := v.(type) {
	case string:
		return cut(clean(x), limit)
	case []any:
		for i := range x {
			x[i] = walk(x[i], limit)
		}
	case map[string]any:
		// The keys are this package's own, but for the counts of outcomes.
		for k := range x {
			x[k] = walk(x[k], limit)
		}
	}
	return v
}
