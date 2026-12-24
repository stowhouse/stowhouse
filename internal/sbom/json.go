package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Bounds on what a document may hold beyond its size and component count
// (meta.MaxSBOMDocumentBytes, meta.MaxSBOMComponents). They keep a hostile
// document from costing more than its bytes: deep nesting would otherwise
// recurse, and a long string or array the parser keeps would be held in
// memory per component.
const (
	// maxDepth is the deepest JSON nesting accepted anywhere in a
	// document, including the parts this package skips.
	maxDepth = 64
	// maxString is the longest string kept from a document (a name,
	// version, purl or licence).
	maxString = 4096
	// maxListed bounds the entries of an array whose entries are kept
	// (tools, creators, licences, external references) per object.
	maxListed = 1024
)

// walker reads one JSON value at a time from a decoder, refusing duplicate
// object keys, nesting beyond maxDepth, and over-long or NUL-bearing kept
// strings. It never holds more than the value being read: what the caller
// does not want is skipped token by token.
type walker struct {
	dec   *json.Decoder
	depth int
}

// newWalker returns a walker over r, which must fail on bytes that are not
// valid UTF-8 (a utf8Reader: encoding/json would otherwise replace them
// with U+FFFD).
func newWalker(r io.Reader) *walker {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return &walker{dec: dec}
}

// token reads the next token. A document that ends early is
// io.ErrUnexpectedEOF.
func (w *walker) token() (json.Token, error) {
	t, err := w.dec.Token()
	if errors.Is(err, io.EOF) {
		return nil, io.ErrUnexpectedEOF
	}
	return t, err
}

// enter records one more level of nesting.
func (w *walker) enter() error {
	if w.depth++; w.depth > maxDepth {
		return fmt.Errorf("nested deeper than %d levels", maxDepth)
	}
	return nil
}

// delimited reads the opening delimiter open ('{' or '['), or reports that
// the value is something else.
func (w *walker) delimited(open json.Delim, what string) error {
	t, err := w.token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != open {
		return fmt.Errorf("want %s, got %s", what, describe(t))
	}
	return w.enter()
}

// object reads an object, calling field for each key; field must read
// the key's value (or skip it). A key seen twice is an error: a document
// whose two "components" arrays parsers disagree on is refused rather than
// read either way.
func (w *walker) object(field func(key string) error) error {
	if err := w.delimited('{', "an object"); err != nil {
		return err
	}
	return w.objectBody(field)
}

// objectOrArray reads an object as object does, with field, or an array
// of at most maxListed entries as array does, with elem.
func (w *walker) objectOrArray(field func(key string) error, elem func() error) error {
	t, err := w.token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return fmt.Errorf("want an object or an array, got %s", describe(t))
	}
	if err := w.enter(); err != nil {
		return err
	}
	if d == '{' {
		return w.objectBody(field)
	}
	return w.arrayBody(maxListed, elem)
}

// objectBody reads the keys and values of an object whose '{' has been
// read, and its '}'.
func (w *walker) objectBody(field func(key string) error) error {
	seen := map[string]bool{}
	for w.dec.More() {
		t, err := w.token()
		if err != nil {
			return err
		}
		key, _ := t.(string) // The decoder only yields string keys.
		if seen[key] {
			return fmt.Errorf("key %q appears twice", key)
		}
		seen[key] = true
		if err := field(key); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return w.close()
}

// array reads an array, calling elem for each element, which must read it.
// At most limit elements are accepted.
func (w *walker) array(limit int, elem func() error) error {
	if err := w.delimited('[', "an array"); err != nil {
		return err
	}
	return w.arrayBody(limit, elem)
}

// arrayBody reads the elements of an array whose '[' has been read, and
// its ']'.
func (w *walker) arrayBody(limit int, elem func() error) error {
	for i := 0; w.dec.More(); i++ {
		if i == limit {
			return fmt.Errorf("more than %d entries", limit)
		}
		if err := elem(); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
	}
	return w.close()
}

// close reads the closing delimiter of the current object or array.
func (w *walker) close() error {
	if _, err := w.token(); err != nil {
		return err
	}
	w.depth--
	return nil
}

// str reads a string (see checkString).
func (w *walker) str() (string, error) {
	t, err := w.token()
	if err != nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", fmt.Errorf("want a string, got %s", describe(t))
	}
	return s, checkString(s)
}

// optStr reads a string, or null as "".
func (w *walker) optStr() (string, error) {
	t, err := w.token()
	if err != nil || t == nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", fmt.Errorf("want a string or null, got %s", describe(t))
	}
	return s, checkString(s)
}

// checkString refuses a kept string longer than maxString or holding NUL,
// which no stored text may.
func checkString(s string) error {
	switch {
	case len(s) > maxString:
		return fmt.Errorf("string of %d bytes, want at most %d", len(s), maxString)
	case strings.IndexByte(s, 0) >= 0:
		return errors.New("string contains NUL")
	}
	return nil
}

// strs reads an array of at most maxListed strings.
func (w *walker) strs() ([]string, error) {
	var out []string
	err := w.array(maxListed, func() error {
		s, err := w.str()
		out = append(out, s)
		return err
	})
	return out, err
}

// skip reads and discards one value of any kind, within maxDepth.
func (w *walker) skip() error {
	t, err := w.token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if err := w.enter(); err != nil {
		return err
	}
	for w.dec.More() {
		if d == '{' {
			if _, err := w.token(); err != nil { // The key.
				return err
			}
		}
		if err := w.skip(); err != nil {
			return err
		}
	}
	return w.close()
}

// end checks that nothing but white space follows the document.
func (w *walker) end() error {
	if _, err := w.dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the document")
	}
	return nil
}

// describe names a token's kind for an error.
func describe(t json.Token) string {
	switch v := t.(type) {
	case json.Delim:
		if v == '{' {
			return "an object"
		}
		return "an array"
	case string:
		return "a string"
	case json.Number:
		return "a number"
	case bool:
		return "a boolean"
	}
	return "null"
}

// errNotUTF8 is the error of a document that is not valid UTF-8.
var errNotUTF8 = errors.New("document is not valid UTF-8")

// utf8Reader passes r through, failing once it has read bytes that are not
// valid UTF-8, so a document that is not text is refused rather than
// repaired.
type utf8Reader struct {
	r io.Reader
	// tail holds the bytes of an encoding the last read left incomplete,
	// checked with the next read.
	tail []byte
}

func (u *utf8Reader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	u.tail = append(u.tail, p[:n]...)
	b := u.tail
	// Hold back the trailing bytes of an encoding the next read may
	// complete: at most utf8.UTFMax-1 of them.
	keep := 0
	for i := len(b) - 1; i >= 0 && i >= len(b)-(utf8.UTFMax-1); i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				keep = len(b) - i
			}
			break
		}
	}
	if err != nil {
		keep = 0
	}
	if !utf8.Valid(b[:len(b)-keep]) {
		return 0, errNotUTF8
	}
	u.tail = append(u.tail[:0], b[len(b)-keep:]...)
	return n, err
}
