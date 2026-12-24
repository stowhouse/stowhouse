package apt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxLineBytes bounds one line of a Release or Packages file. Real lines
// (a long Depends, a Release file list entry) are a few KiB.
const maxLineBytes = 1 << 20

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
	fields := map[string]string{}
	seen := map[string]bool{}
	var cur string // the field continuation lines extend, "" when skipped
	inField := false
	flush := func() error {
		if len(seen) == 0 {
			return nil
		}
		err := fn(fields)
		fields, seen, cur, inField = map[string]string{}, map[string]bool{}, "", false
		return err
	}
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
				v := string(bytes.TrimSpace(b))
				if fields[cur] == "" {
					fields[cur] = v
				} else {
					fields[cur] += "\n" + v
				}
			}
		default:
			name, value, ok := bytes.Cut(b, []byte{':'})
			if !ok || len(name) == 0 {
				return fmt.Errorf("%w: line %d: not a field", errMalformed, line)
			}
			key := strings.ToLower(string(name))
			if seen[key] {
				return fmt.Errorf("%w: line %d: field %q given twice", errMalformed, line, name)
			}
			seen[key], inField, cur = true, true, ""
			if keep(key) {
				cur = key
				fields[key] = string(bytes.TrimSpace(value))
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
