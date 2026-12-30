package apt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// maxLineBytes bounds one line of a Release or Packages file. Real lines
// (a long Depends, a Release file list entry) are a few KiB.
const maxLineBytes = 1 << 20

// maxKnownFields bounds the field names paragraphs remembers from one
// paragraph to the next. Debian's indexes have some tens.
const maxKnownFields = 1024

// errMalformed is wrapped by errors for an upstream document stowhouse
// cannot use: a Release or Packages file that does not parse, or a
// Release whose file list is inconsistent.
var errMalformed = errors.New("apt: malformed upstream document")

// paragraphs reads the deb822 paragraphs (Debian control-file stanzas) of
// r, calling fn with each one's fields: lowercased field name to value.
// A value's continuation lines are joined to it with "\n", each without
// its leading space or tab. Only the fields keep returns true for (by
// lowercased name) are kept, so a Packages file's long descriptions cost
// nothing. Blank lines (whitespace only) separate paragraphs; lines
// starting with '#' are comments. A field line without ':', a
// continuation with no field before it, a field given twice in one
// paragraph or a line over maxLineBytes wraps errMalformed. fn returning
// an error stops the read with it.
func paragraphs(r io.Reader, keep func(string) bool, fn func(map[string]string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	// A document has thousands of paragraphs with the same few field names,
	// so what is known of a name is kept between them.
	type field struct {
		name string // lowercase
		kept bool
		at   int // the paragraph that last had it
	}
	names := map[string]*field{}
	paragraph, inField := 1, false
	fields := map[string]string{}
	var cur string // the field being read, "" when skipped
	var value []byte
	end := func() {
		if cur != "" {
			fields[cur], cur = string(value), ""
		}
	}
	flush := func() error {
		if !inField {
			return nil
		}
		end()
		err := fn(fields)
		fields, inField = map[string]string{}, false
		paragraph++
		if len(names) > maxKnownFields {
			clear(names)
		}
		return err
	}
	var lower []byte
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimRight(sc.Bytes(), "\r")
		switch {
		case len(bytes.TrimSpace(b)) == 0:
			if err := flush(); err != nil {
				return err
			}
		case b[0] == '#':
		case b[0] == ' ' || b[0] == '\t':
			if !inField {
				return fmt.Errorf("%w: line %d: continuation line outside a field", errMalformed, line)
			}
			if cur != "" {
				if len(value) > 0 {
					value = append(value, '\n')
				}
				value = append(value, bytes.TrimSpace(b)...)
			}
		default:
			name, rest, ok := bytes.Cut(b, []byte{':'})
			if !ok || len(name) == 0 {
				return fmt.Errorf("%w: line %d: not a field", errMalformed, line)
			}
			lower = appendLower(lower[:0], name)
			f := names[string(lower)]
			if f == nil {
				key := string(lower)
				f = &field{name: key, kept: keep(key)}
				names[key] = f
			}
			if f.at == paragraph {
				return fmt.Errorf("%w: line %d: field %q given twice", errMalformed, line, name)
			}
			end()
			f.at, inField = paragraph, true
			if f.kept {
				cur, value = f.name, append(value[:0], bytes.TrimSpace(rest)...)
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("%w: line %d longer than %d bytes", errMalformed, line+1, maxLineBytes)
		}
		return err
	}
	return flush()
}

// appendLower appends name to dst as strings.ToLower has it.
func appendLower(dst, name []byte) []byte {
	for _, c := range name {
		switch {
		case c >= utf8.RuneSelf:
			return append(dst[:0], bytes.ToLower(name)...)
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}
