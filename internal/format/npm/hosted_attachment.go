package npm

import (
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

// npm publishes a tarball inline, base64 in the PUT body's
// "_attachments.<file>.data" string. encoding/json/jsontext reads a string
// token whole, and its buffer grows by doubling, so decoding the body as
// is would hold about five times the tarball at once. attachmentFilter
// sits between the body and the decoder instead: it lexes just enough of
// the JSON to know where each data string is, hands that string's
// contents to a dataSink as they arrive, and passes everything else
// through unchanged, the data string as "". The decoder still checks the
// whole document; the filter refuses what it alone sees (a data string's
// escapes, control characters and invalid UTF-8), so a document is
// accepted only if both accept it. A data string may hold UTF-8 text: a
// provenance bundle's JSON does (a Rekor checkpoint's signed note has an
// em dash); a tarball's base64 decoder refuses anything but base64. Memory is then bounded by the decoder's buffer for the rest of the
// document (maxMetadataBytes), whatever the tarball's size.

// dataSink receives the contents of each "_attachments.<file>.data"
// string, unescaped (base64 text for a tarball, the bundle JSON for a
// provenance attachment), as attachmentFilter reads it.
type dataSink interface {
	// begin is called at the start of the data string of attachment
	// name (its "_attachments" key; "" when longer than maxKeyBytes) and
	// returns where its contents go.
	begin(name string) (io.Writer, error)
	// end is called at its closing quote.
	end() error
	// abort is called, instead of end, when the body stops inside a data
	// string (an error reading it or a malformed one).
	abort(err error)
}

// maxKeyBytes bounds the raw bytes of an object key the filter reads to
// compare with "_attachments" and "data" and to name an attachment: a
// longer key is not compared, and names no attachment. An attachment key
// ("<name>-<version>.tgz" or ".sigstore") is at most maxNameLength +
// maxVersionLength + 10 bytes before escaping.
const maxKeyBytes = 1024

// Lexer states of attachmentFilter.
const (
	lexBetween   = iota // outside strings
	lexKey              // in an object key
	lexKeyEsc           // after a backslash in an object key
	lexString           // in another string value
	lexStringEsc        // after a backslash in it
	lexData             // in a data string
	lexDataEsc          // after a backslash in it
	lexDataHex          // in the four hex digits of a \u escape in it
)

// frame is one open object or array.
type frame struct {
	object bool
	// expectKey is set in an object where the next string is a key.
	expectKey bool
	// key is the decoded key of the member being read ("" if unknown or
	// too long).
	key string
}

// attachmentFilter is the io.Reader described above, over r.
type attachmentFilter struct {
	r     io.Reader
	sink  dataSink
	state int
	stack []frame
	// raw is the key being read, escapes and all; long is set once it
	// passed maxKeyBytes.
	raw  []byte
	long bool
	// w receives the current data string; hex and nhex hold a \u escape,
	// and rune the bytes of a multi-byte UTF-8 character read so far.
	w    io.Writer
	hex  rune
	nhex int
	rune []byte
	data []byte
	err  error
}

func newAttachmentFilter(r io.Reader, sink dataSink) *attachmentFilter {
	return &attachmentFilter{r: r, sink: sink}
}

// inData reports whether a data string is open.
func (f *attachmentFilter) inData() bool {
	return f.state == lexData || f.state == lexDataEsc || f.state == lexDataHex
}

// close aborts a data string left open when the parse stops early.
func (f *attachmentFilter) close(err error) {
	if f.inData() {
		f.sink.abort(err)
		f.state = lexBetween
	}
}

// Read reads from r into p and removes the data strings' contents in
// place, so it returns at most what it read. It reads on while a read
// leaves nothing to return, as inside a data string.
func (f *attachmentFilter) Read(p []byte) (int, error) {
	for f.err == nil {
		n, rerr := f.r.Read(p)
		k := 0
		for i := range n {
			keep, err := f.step(p[i])
			if err != nil {
				f.err = err
				return 0, err
			}
			if keep {
				p[k] = p[i]
				k++
			}
		}
		if err := f.flush(); err != nil {
			f.err = err
			return 0, err
		}
		if k > 0 || rerr != nil || len(p) == 0 {
			return k, rerr
		}
	}
	return 0, f.err
}

// flush hands the data read so far to the sink.
func (f *attachmentFilter) flush() error {
	if len(f.data) == 0 {
		return nil
	}
	_, err := f.w.Write(f.data)
	f.data = f.data[:0]
	return err
}

// dataPath reports whether a string value starting now is the data of an
// attachment: the value of member "data" of an object that is a member of
// the object that is member "_attachments" of the document.
func (f *attachmentFilter) dataPath() bool {
	s := f.stack
	return len(s) == 3 && s[0].object && s[1].object && s[2].object &&
		s[0].key == "_attachments" && s[2].key == "data"
}

// step lexes one byte and reports whether it passes to the decoder.
func (f *attachmentFilter) step(c byte) (bool, error) {
	switch f.state {
	case lexKey:
		switch c {
		case '"':
			f.endKey()
			return true, nil
		case '\\':
			f.state = lexKeyEsc
		}
		f.addKey(c)
	case lexKeyEsc:
		f.state = lexKey
		f.addKey(c)
	case lexString:
		switch c {
		case '"':
			f.state = lexBetween
		case '\\':
			f.state = lexStringEsc
		}
	case lexStringEsc:
		f.state = lexString
	case lexData:
		return f.dataByte(c)
	case lexDataEsc:
		return false, f.dataEscape(c)
	case lexDataHex:
		return false, f.dataHex(c)
	default:
		f.between(c)
		if c == '"' && f.state == lexString && f.dataPath() {
			w, err := f.sink.begin(f.stack[1].key)
			if err != nil {
				return false, err
			}
			f.w, f.state = w, lexData
		}
	}
	return true, nil
}

// between lexes a byte outside strings.
func (f *attachmentFilter) between(c byte) {
	var top *frame
	if len(f.stack) > 0 {
		top = &f.stack[len(f.stack)-1]
	}
	switch c {
	case '{':
		f.stack = append(f.stack, frame{object: true, expectKey: true})
	case '[':
		f.stack = append(f.stack, frame{})
	case '}', ']':
		if top != nil {
			f.stack = f.stack[:len(f.stack)-1]
		}
	case ',':
		if top != nil && top.object {
			top.expectKey, top.key = true, ""
		}
	case ':':
		if top != nil {
			top.expectKey = false
		}
	case '"':
		if top != nil && top.object && top.expectKey {
			f.state, f.raw, f.long = lexKey, append(f.raw[:0], '"'), false
			return
		}
		f.state = lexString
	}
}

func (f *attachmentFilter) addKey(c byte) {
	if len(f.raw) >= maxKeyBytes {
		f.long = true
		return
	}
	f.raw = append(f.raw, c)
}

// endKey decodes the key just read (its closing quote not yet added) into
// the top frame, as the decoder will.
func (f *attachmentFilter) endKey() {
	f.state = lexBetween
	top := &f.stack[len(f.stack)-1]
	top.key = ""
	if f.long || len(f.raw)+1 > maxKeyBytes {
		return
	}
	var key string
	if json.Unmarshal(append(f.raw, '"'), &key) == nil {
		top.key = key
	}
}

// dataByte lexes a byte of a data string, which the decoder sees only as
// "" and so cannot check, as JSON requires: no control characters, valid
// UTF-8, and escapes, decoded here.
func (f *attachmentFilter) dataByte(c byte) (bool, error) {
	switch {
	case len(f.rune) > 0 || c >= utf8.RuneSelf:
		return false, f.dataUTF8(c)
	case c == '"':
		if err := f.flush(); err != nil {
			return false, err
		}
		f.state = lexBetween
		return true, f.sink.end()
	case c == '\\':
		f.state = lexDataEsc
	case c < 0x20:
		return false, fmt.Errorf("%w: _attachments data has a control character", errBadBody)
	default:
		f.data = append(f.data, c)
	}
	return false, nil
}

// dataUTF8 collects a byte of a multi-byte UTF-8 character in a data
// string and passes the character on once it is whole and valid.
func (f *attachmentFilter) dataUTF8(c byte) error {
	f.rune = append(f.rune, c)
	if !utf8.FullRune(f.rune) {
		return nil
	}
	r, n := utf8.DecodeRune(f.rune)
	if (r == utf8.RuneError && n == 1) || n != len(f.rune) {
		return fmt.Errorf("%w: _attachments data is not valid UTF-8", errBadBody)
	}
	f.data = append(f.data, f.rune...)
	f.rune = f.rune[:0]
	return nil
}

func (f *attachmentFilter) dataEscape(c byte) error {
	f.state = lexData
	switch c {
	case '"', '\\', '/':
		f.data = append(f.data, c)
	case 'n':
		f.data = append(f.data, '\n')
	case 'r':
		f.data = append(f.data, '\r')
	case 't':
		f.data = append(f.data, '\t')
	case 'b':
		f.data = append(f.data, '\b')
	case 'f':
		f.data = append(f.data, '\f')
	case 'u':
		f.state, f.hex, f.nhex = lexDataHex, 0, 0
	default:
		return fmt.Errorf("%w: _attachments data has an invalid escape", errBadBody)
	}
	return nil
}

func (f *attachmentFilter) dataHex(c byte) error {
	var d rune
	switch {
	case c >= '0' && c <= '9':
		d = rune(c - '0')
	case c >= 'a' && c <= 'f':
		d = rune(c-'a') + 10
	case c >= 'A' && c <= 'F':
		d = rune(c-'A') + 10
	default:
		return fmt.Errorf("%w: _attachments data has an invalid escape", errBadBody)
	}
	f.hex, f.nhex = f.hex<<4|d, f.nhex+1
	if f.nhex < 4 {
		return nil
	}
	f.state = lexData
	if utf16.IsSurrogate(f.hex) {
		// A pair would decode to one character, a lone one to U+FFFD;
		// neither is in base64 or a bundle, so both are refused.
		return fmt.Errorf("%w: _attachments data has an escaped surrogate", errBadBody)
	}
	f.data = utf8.AppendRune(f.data, f.hex)
	return nil
}
