package cargo

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// maxLineBytes bounds one index line, the memory a scan holds per line.
// The largest crates.io lines (web-sys, windows: thousands of features)
// are around 55 KiB; a file with a longer line is refused as malformed.
const maxLineBytes = 2 << 20

// errMalformed is wrapped by errors for an upstream document that is not
// what the protocol says it is.
var errMalformed = errors.New("cargo: malformed upstream document")

// entry is one usable line of an index file: one version of the crate.
type entry struct {
	// line is the line's number in the upstream file, counting from 0,
	// blank lines included.
	line int
	// size is the bytes the line takes in a rewritten file, its newline
	// included.
	size int
	// name is the line's crate name, as published (its case may differ
	// from the lowercase request path).
	name string
	// vers is the version, valid SemVer.
	vers string
	// cksum is the SHA-256 of the version's .crate file.
	cksum blob.Digest
	// published is the line's pubtime, or zero when it has none or one
	// that does not parse, which the min-age rule turns into its
	// on_error outcome.
	published time.Time
}

// index is what a scan learns from an index file.
type index struct {
	// entries are the usable lines, in file order, with unique versions.
	entries []entry
	// skipped counts the lines left out: not a JSON object, a repeated
	// key, or without a valid name, vers or cksum. Cargo skips lines it
	// cannot parse, so leaving them out changes nothing for it, and a
	// line policy cannot judge is never served.
	skipped int
}

// find returns the entry for version vers, or nil.
func (x *index) find(vers string) *entry {
	for i := range x.entries {
		if x.entries[i].vers == vers {
			return &x.entries[i]
		}
	}
	return nil
}

// eachLine calls fn with every non-blank line of r and its number,
// counting from 0 with blank lines included; a trailing "\r" is not part
// of a line. A line longer than maxLineBytes is an error wrapping
// errMalformed; an error reading r is returned as is.
func eachLine(r io.Reader, fn func(n int, line []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	for n := 0; sc.Scan(); n++ {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if err := fn(n, line); err != nil {
			return err
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		return fmt.Errorf("%w: an index line is longer than %d bytes", errMalformed, maxLineBytes)
	}
	return sc.Err()
}

// scanIndex reads the index file of crate (the lowercase requested name)
// and returns its usable entries. Every line that names a crate must name
// this one, compared ASCII case-insensitively (crate names are), and no
// version may appear twice; either is an error wrapping errMalformed,
// because an upstream answering with another crate's versions, or with two
// checksums for one version, must not reach policy or a client.
func scanIndex(r io.Reader, crate string) (*index, error) {
	x := &index{}
	seen := map[string]bool{}
	err := eachLine(r, func(n int, line []byte) error {
		f, ok := namedLine(line)
		if !ok {
			x.skipped++
			return nil
		}
		if !validName(f.name) || !strings.EqualFold(f.name, crate) {
			return fmt.Errorf("%w: index of %s has a line for crate %q", errMalformed, crate, f.name)
		}
		sum, ok := parseCksum(f.cksum)
		if !ok || !validVersion(f.vers) {
			x.skipped++
			return nil
		}
		if seen[f.vers] {
			return fmt.Errorf("%w: index of %s lists version %s twice", errMalformed, crate, f.vers)
		}
		seen[f.vers] = true
		e := entry{line: n, size: len(line) + 1, name: f.name, vers: f.vers, cksum: sum}
		if t, err := time.Parse(time.RFC3339, f.pubtime); err == nil {
			e.published = t
		}
		x.entries = append(x.entries, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return x, nil
}

// namedLine parses an index line that has a name and a vers.
func namedLine(line []byte) (lineFields, bool) {
	f, err := parseLine(line)
	return f, err == nil && f.name != "" && f.vers != ""
}

// parseCksum parses a cksum member: 64 hex digits.
func parseCksum(s string) (blob.Digest, bool) {
	d, err := blob.ParseHex(s)
	return d, err == nil
}

// lineFields are the members of an index line stowhouse reads; cargo reads
// more (deps, features, yanked, links, v, features2, rust_version), which
// are passed through untouched.
type lineFields struct {
	name, vers, cksum, pubtime string
}

// parseLine reads the members of one index line that stowhouse needs. The
// line must be exactly one JSON object. Keys match exactly, as cargo's
// parser (serde) matches them, not case-insensitively as encoding/json
// does, so stowhouse cannot read a version from a "VERS" key cargo
// ignores; and a repeated key is an error, as it is for cargo, which then
// skips the line. A member of another type than string, such as a null
// pubtime, reads as "".
func parseLine(line []byte) (lineFields, error) {
	var f lineFields
	// The decoder reads line itself, not a copy: it is a bytes.Buffer. It
	// takes what encoding/json does; of the repeated keys, only those read
	// here matter.
	dec := jsontext.NewDecoder(bytes.NewBuffer(line), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '{' {
		return f, errors.New("cargo: index line is not a JSON object")
	}
	var seen [4]bool
	for dec.PeekKind() != '}' {
		t, err := dec.ReadToken()
		if err != nil {
			return f, err
		}
		var dst *string
		var i int
		switch key := t.String(); key {
		case "name":
			dst, i = &f.name, 0
		case "vers":
			dst, i = &f.vers, 1
		case "cksum":
			dst, i = &f.cksum, 2
		case "pubtime":
			dst, i = &f.pubtime, 3
		}
		if dst == nil {
			if err := dec.SkipValue(); err != nil {
				return f, err
			}
			continue
		}
		if seen[i] {
			return f, fmt.Errorf("cargo: index line repeats key %q", t.String())
		}
		seen[i] = true
		if dec.PeekKind() != '"' {
			if err := dec.SkipValue(); err != nil {
				return f, err
			}
			continue
		}
		if t, err = dec.ReadToken(); err != nil {
			return f, err
		}
		*dst = t.String()
	}
	if _, err := dec.ReadToken(); err != nil {
		return f, errors.New("cargo: index line is not a JSON object")
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return f, errors.New("cargo: index line has data after its object")
	}
	return f, nil
}

// renderIndex writes the lines of r whose numbers keep holds, each
// followed by a newline, in file order. r must be the same bytes the keep
// set was built from (the cached document, read again by digest).
func renderIndex(w io.Writer, r io.Reader, keep map[int]bool) error {
	bw := bufio.NewWriterSize(w, 32<<10)
	err := eachLine(r, func(n int, line []byte) error {
		if !keep[n] {
			return nil
		}
		if _, err := bw.Write(line); err != nil {
			return err
		}
		return bw.WriteByte('\n')
	})
	if err != nil {
		return err
	}
	return bw.Flush()
}
