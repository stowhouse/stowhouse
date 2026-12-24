package sbom

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// maxTag is the longest XML tag accepted, from its "<" to its ">":
// encoding/xml reads a start tag whole and allocates each of its
// attributes, so a tag of many megabytes of attributes would cost several
// times its bytes in memory. No SBOM field read here is longer than
// maxString.
const maxTag = 64 << 10

// xwalker reads an XML document one element at a time from an
// encoding/xml decoder, which resolves no entity beyond the five XML
// defines, reads no DTD and fetches nothing. It refuses what the decoder
// would let through: a DOCTYPE or any other directive, an encoding other
// than UTF-8, an attribute given twice, nesting beyond maxDepth, a tag
// longer than maxTag and kept text longer than maxString. What the
// caller does not want is skipped token by token.
type xwalker struct {
	dec   *xml.Decoder
	depth int
}

// parseXML makes a parser of a whole XML document from one that reads its
// root element.
func parseXML(parse func(*xwalker, xml.StartElement) (*Document, error)) func(io.Reader) (*Document, error) {
	return func(r io.Reader) (*Document, error) {
		// The decoder is strict, has no entity map and no charset reader
		// (so only UTF-8 is read): its defaults, which are kept.
		x := &xwalker{dec: xml.NewDecoder(&tagGuard{r: r})}
		root, err := x.root()
		if err != nil {
			return nil, err
		}
		d, err := parse(x, root)
		if err != nil {
			return nil, err
		}
		return d, x.end()
	}
}

// token reads the next token that is not a comment or a processing
// instruction. A document that ends early is io.ErrUnexpectedEOF.
func (x *xwalker) token() (xml.Token, error) {
	for {
		t, err := x.dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.Directive:
			return nil, errors.New("a DOCTYPE or other directive is not accepted")
		case xml.StartElement:
			if x.depth++; x.depth > maxDepth {
				return nil, fmt.Errorf("nested deeper than %d levels", maxDepth)
			}
			if err := checkAttrs(t); err != nil {
				return nil, err
			}
		case xml.EndElement:
			x.depth--
		}
		return t, nil
	}
}

// checkAttrs refuses an element that gives an attribute twice, which XML
// forbids and encoding/xml accepts.
func checkAttrs(el xml.StartElement) error {
	if len(el.Attr) < 2 {
		return nil
	}
	seen := make(map[xml.Name]bool, len(el.Attr))
	for _, a := range el.Attr {
		if seen[a.Name] {
			return fmt.Errorf("<%s>: attribute %q appears twice", el.Name.Local, a.Name.Local)
		}
		seen[a.Name] = true
	}
	return nil
}

// root reads up to the document's root element.
func (x *xwalker) root() (xml.StartElement, error) {
	for {
		t, err := x.token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			return t, nil
		case xml.CharData:
			if !blank(t) {
				return xml.StartElement{}, errors.New("text before the root element")
			}
		}
	}
}

// blank reports whether b is only white space.
func blank(b []byte) bool {
	return strings.TrimFunc(string(b), unicode.IsSpace) == ""
}

// children calls elem for each child element of the element whose start
// tag was read last, up to and including that element's end tag. elem
// must read its element whole (with children, text or skip). Text between
// the children is not read.
func (x *xwalker) children(elem func(xml.StartElement) error) error {
	for {
		t, err := x.token()
		if err != nil {
			return err
		}
		switch t := t.(type) {
		case xml.StartElement:
			if err := elem(t); err != nil {
				return fmt.Errorf("%s: %w", t.Name.Local, err)
			}
		case xml.EndElement:
			return nil
		}
	}
}

// skip reads and discards the rest of the element whose start tag was
// read last.
func (x *xwalker) skip() error {
	for open := 1; open > 0; {
		t, err := x.token()
		if err != nil {
			return err
		}
		switch t.(type) {
		case xml.StartElement:
			open++
		case xml.EndElement:
			open--
		}
	}
	return nil
}

// text reads the rest of the element whose start tag was read last as
// text: at most maxString bytes, no NUL, no child element.
func (x *xwalker) text() (string, error) {
	var b strings.Builder
	for {
		t, err := x.token()
		if err != nil {
			return "", err
		}
		switch t := t.(type) {
		case xml.CharData:
			if b.Len()+len(t) > maxString {
				return "", fmt.Errorf("text of more than %d bytes", maxString)
			}
			b.Write(t)
		case xml.StartElement:
			return "", fmt.Errorf("want text, got <%s>", t.Name.Local)
		case xml.EndElement:
			return b.String(), checkString(b.String())
		}
	}
}

// end checks that nothing but comments, processing instructions and white
// space follows the root element.
func (x *xwalker) end() error {
	for {
		t, err := x.dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := t.(type) {
		case xml.Comment, xml.ProcInst:
		case xml.CharData:
			if !blank(t) {
				return errors.New("data after the document")
			}
		default:
			return errors.New("data after the document")
		}
	}
}

// attr returns el's attribute local in namespace space, or "". The value
// is checked as a kept string is.
func attr(el xml.StartElement, space, local string) (string, error) {
	for _, a := range el.Attr {
		if a.Name.Space == space && a.Name.Local == local {
			return a.Value, checkString(a.Value)
		}
	}
	return "", nil
}

// once records the fields of an element that may be given once.
type once map[string]bool

// add records name, or reports that it was given before.
func (o once) add(name string) error {
	if o[name] {
		return errors.New("appears twice")
	}
	o[name] = true
	return nil
}

// errLongTag is the error of a tag longer than maxTag.
var errLongTag = fmt.Errorf("a tag of more than %d bytes", maxTag)

// tagGuard passes r through to an XML decoder, failing once a tag (an
// element's start or end tag, attributes included) runs past maxTag
// bytes. It follows the decoder's own lexing of what a tag is: comments,
// CDATA sections and processing instructions are not tags, and a ">"
// inside a quoted attribute value does not end one. A directive, which
// the walker refuses, is read as far as its first ">".
type tagGuard struct {
	r     io.Reader
	state int
	// n is the length of the tag being read; quote the quote character of
	// the attribute value being read; tail the last two bytes read (in a
	// comment, of the comment's text).
	n     int
	quote byte
	tail  [2]byte
}

// The states of tagGuard.
const (
	xText    = iota // Outside markup.
	xOpen           // After "<".
	xTag            // In a tag, outside an attribute value.
	xQuoted         // In a quoted attribute value.
	xBang           // After "<!".
	xDash           // After "<!-".
	xComment        // In a comment, up to "-->".
	xCDATA          // In "<![", up to "]]>".
	xPI             // In "<?", up to "?>".
	xDecl           // In another "<!", up to ">".
)

func (g *tagGuard) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	for _, b := range p[:n] {
		switch g.state {
		case xText:
			if b == '<' {
				g.state, g.n = xOpen, 1
			}
		case xOpen:
			switch b {
			case '!':
				g.state = xBang
			case '?':
				g.state = xPI
			case '>':
				g.state = xText
			default:
				g.state, g.n = xTag, 2
			}
		case xTag:
			switch b {
			case '>':
				g.state = xText
			case '"', '\'':
				g.state, g.quote = xQuoted, b
			}
			if g.n++; g.n > maxTag {
				return 0, errLongTag
			}
		case xQuoted:
			if b == g.quote {
				g.state = xTag
			}
			if g.n++; g.n > maxTag {
				return 0, errLongTag
			}
		case xBang:
			switch b {
			case '-':
				g.state = xDash
			case '[':
				g.state = xCDATA
			case '>':
				g.state = xText
			default:
				g.state = xDecl
			}
		case xDash:
			if b != '-' {
				g.state = xDecl
				break
			}
			// The dashes that open a comment do not also close it.
			g.state, g.tail = xComment, [2]byte{}
			continue
		case xComment:
			if b == '>' && g.tail == [2]byte{'-', '-'} {
				g.state = xText
			}
		case xCDATA:
			if b == '>' && g.tail == [2]byte{']', ']'} {
				g.state = xText
			}
		case xPI:
			if b == '>' && g.tail[1] == '?' {
				g.state = xText
			}
		case xDecl:
			if b == '>' {
				g.state = xText
			}
		}
		g.tail = [2]byte{g.tail[1], b}
	}
	return n, err
}
