package cran

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// errMalformed is wrapped by the errors of an index or DESCRIPTION that is
// not Debian control format as R writes it.
var errMalformed = errors.New("cran: malformed")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errMalformed, fmt.Sprintf(format, args...))
}

const (
	// maxFieldBytes bounds one field with its continuation lines, and
	// maxStanzaFields the fields of a stanza.
	maxFieldBytes   = 256 << 10
	maxStanzaFields = 128
)

// field is one field of a stanza: its value has its continuation lines,
// each after a newline, without the leading blanks.
type field struct{ key, value string }

type stanza []field

func (s stanza) get(key string) string {
	for _, f := range s {
		if f.key == key {
			return f.value
		}
	}
	return ""
}

func validKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '/' && c != '@' && c != '.' {
			return false
		}
	}
	return true
}

// parseDCF reads stanzas of "Key: value" lines separated by empty lines,
// and calls each with every complete one. At most maxStanzas are read.
func parseDCF(b []byte, maxStanzas int, each func(stanza)) error {
	var cur stanza
	n := 0
	flush := func() error {
		if len(cur) == 0 {
			return nil
		}
		if n++; n > maxStanzas {
			return malformed("more than %d entries", maxStanzas)
		}
		each(cur)
		cur = nil
		return nil
	}
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		line = bytes.TrimRight(line, "\r")
		switch {
		case len(bytes.TrimSpace(line)) == 0:
			if err := flush(); err != nil {
				return err
			}
		case line[0] == ' ' || line[0] == '\t':
			if len(cur) == 0 {
				return malformed("a continuation line follows no field")
			}
			last := &cur[len(cur)-1]
			if len(last.value)+len(line) > maxFieldBytes {
				return malformed("field %s is larger than %d bytes", last.key, maxFieldBytes)
			}
			last.value += "\n" + clean(string(bytes.TrimSpace(line)))
		default:
			k, v, ok := bytes.Cut(line, []byte(":"))
			if !ok || !validKey(string(k)) {
				return malformed("the line %.80q is no field", line)
			}
			if len(v) > maxFieldBytes || len(cur) == maxStanzaFields {
				return malformed("an entry is too large")
			}
			cur = append(cur, field{key: string(k), value: clean(string(bytes.TrimSpace(v)))})
		}
	}
	return flush()
}

// clean replaces the control characters of a value, which no field has, so
// that what is written again stays one line.
func clean(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\uFFFD' }) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// writeStanza writes s with an empty line after it. A continuation line is
// indented as R's write.dcf indents it.
func writeStanza(w *bytes.Buffer, s stanza) {
	for _, f := range s {
		w.WriteString(f.key)
		w.WriteString(": ")
		w.WriteString(strings.ReplaceAll(f.value, "\n", "\n        "))
		w.WriteByte('\n')
	}
	w.WriteByte('\n')
}
