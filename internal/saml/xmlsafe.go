package saml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// Bounds of a document that is parsed at all. A response is some eight
// elements deep and has an element for each group.
const (
	maxDepth = 32
	maxAttrs = 64
	// maxMetadataElements bounds a metadata document.
	maxMetadataElements = 20000
	// MaxResponseElements bounds a response. The signature library gives up
	// on a signed element of a thousand elements, so a larger answer could
	// never verify; refusing it here says why. Some 900 groups fit.
	MaxResponseElements = 940
)

// parse reads an XML document from strangers into a tree, or refuses it.
// Before the tree is built the tokens are read once and the document is
// refused if it has
//
//   - a document type declaration, and with it every entity of its own:
//     nothing is ever expanded or fetched (XXE, entity expansion);
//   - a processing instruction other than the XML declaration at the start,
//     or a declared encoding other than UTF-8;
//   - a comment, unless comments is set: a comment inside a value is how one
//     parser reads less of it than another signed;
//   - an element with one attribute twice, with more than maxAttrs, nested
//     deeper than maxDepth, or more than elements of them;
//   - anything but white space outside the one root element.
func parse(data []byte, comments bool, elements int) (*etree.Element, error) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("not UTF-8 text")
	}
	if err := scan(data, comments, elements); err != nil {
		return nil, err
	}
	doc := etree.NewDocument()
	doc.ReadSettings = etree.ReadSettings{MaxDepth: maxDepth, CharsetReader: func(charset string, _ io.Reader) (io.Reader, error) {
		return nil, fmt.Errorf("encoding %q is not UTF-8", charset)
	}}
	if err := doc.ReadFromBytes(data); err != nil {
		return nil, fmt.Errorf("not well-formed XML: %w", err)
	}
	root := doc.Root()
	if root == nil {
		return nil, errors.New("no root element")
	}
	return root, nil
}

// scan makes the checks of parse.
func scan(data []byte, comments bool, maxElements int) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.CharsetReader = func(charset string, _ io.Reader) (io.Reader, error) {
		return nil, fmt.Errorf("encoding %q is not UTF-8", charset)
	}
	depth, elements, first, closed := 0, 0, true, false
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("not well-formed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errors.New("it has a document type declaration or another directive")
		case xml.ProcInst:
			if !first || t.Target != "xml" {
				return errors.New("it has a processing instruction")
			}
		case xml.Comment:
			if !comments {
				return errors.New("it has a comment")
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return errors.New("it has text outside the root element")
			}
		case xml.StartElement:
			if closed {
				return errors.New("it has more than one root element")
			}
			if depth++; depth > maxDepth {
				return fmt.Errorf("it is nested deeper than %d elements", maxDepth)
			}
			if elements++; elements > maxElements {
				return fmt.Errorf("it has more than %d elements (if it lists that many groups, have the identity provider send fewer)", maxElements)
			}
			if len(t.Attr) > maxAttrs {
				return fmt.Errorf("an element has more than %d attributes", maxAttrs)
			}
			for i, a := range t.Attr {
				for _, b := range t.Attr[:i] {
					if a.Name == b.Name {
						return fmt.Errorf("an element has the attribute %s twice", a.Name.Local)
					}
				}
			}
		case xml.EndElement:
			if depth--; depth == 0 {
				closed = true
			}
		}
		first = false
	}
	if !closed {
		return errors.New("no root element")
	}
	return nil
}

// is reports whether el is the element tag of the namespace ns. The prefix
// says nothing: only the namespace it stands for counts.
func is(el *etree.Element, ns, tag string) bool {
	return el != nil && el.Tag == tag && el.NamespaceURI() == ns
}

// children returns the child elements of el that are tag of ns.
func children(el *etree.Element, ns, tag string) []*etree.Element {
	var out []*etree.Element
	for c := range el.ChildElementsSeq() {
		if is(c, ns, tag) {
			out = append(out, c)
		}
	}
	return out
}

// one returns the only child element of el that is tag of ns.
func one(el *etree.Element, ns, tag string) (*etree.Element, error) {
	switch c := children(el, ns, tag); len(c) {
	case 1:
		return c[0], nil
	case 0:
		return nil, fmt.Errorf("%s has no %s", el.Tag, tag)
	default:
		return nil, fmt.Errorf("%s has %d %s elements", el.Tag, len(c), tag)
	}
}

// attr returns the attribute key of el that has no namespace prefix.
func attr(el *etree.Element, key string) (string, bool) {
	for _, a := range el.Attr {
		if a.Space == "" && a.Key == key {
			return a.Value, true
		}
	}
	return "", false
}

// text returns the whole character data of el, which must have no child
// element: a value is never cut short at something inside it.
func text(el *etree.Element) (string, error) {
	var b strings.Builder
	for _, c := range el.Child {
		switch c := c.(type) {
		case *etree.CharData:
			b.WriteString(c.Data)
		default:
			return "", fmt.Errorf("%s has something other than text in it", el.Tag)
		}
	}
	return b.String(), nil
}

// walk calls fn for el and every element below it, until fn returns an
// error.
func walk(el *etree.Element, fn func(*etree.Element) error) error {
	if err := fn(el); err != nil {
		return err
	}
	for c := range el.ChildElementsSeq() {
		if err := walk(c, fn); err != nil {
			return err
		}
	}
	return nil
}

// printable returns s cut to 64 printable ASCII characters, for quoting
// what a stranger sent in a log line.
func printable(s string) string {
	b := make([]byte, 0, min(len(s), 64))
	for i := 0; i < len(s) && len(b) < 64; i++ {
		if s[i] > ' ' && s[i] <= '~' {
			b = append(b, s[i])
		}
	}
	return string(b)
}
