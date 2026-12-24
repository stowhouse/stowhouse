package sbom

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// maxLine is the longest line of a tag-value document outside a
// <text>...</text> block, which may run over many lines and is skipped
// byte by byte. No tag read here has a value longer than maxString.
const maxLine = 64 << 10

// Markers of a tag-value text block.
const (
	textOpen  = "<text>"
	textClose = "</text>"
)

// tagValue reads an SPDX 2 tag-value document line by line.
type tagValue struct {
	br   *bufio.Reader
	line int
	d    *Document
	// version and id are the document's SPDXVersion and SPDXID; seen the
	// document's tags that may be given once.
	version, id string
	seen        once
	// pkg is the package being read, from its PackageName to the next
	// one, with its licences, its purpose and how many external references it has;
	// nil before the first.
	pkg                 *meta.SBOMComponent
	declared, concluded string
	purpose             string
	refs                int
	pkgSeen             once
}

// parseSPDXTagValue reads an SPDX 2.2 or 2.3 tag-value document, as
// parseSPDX reads the JSON: SPDXVersion, SPDXID "SPDXRef-DOCUMENT",
// DocumentName, the first "Creator: Tool: ", and every package (from its
// PackageName) with its PackageVersion, declared (else concluded) licence
// and first purl ExternalRef. Every line must be blank, a "#" comment or
// "Tag: value"; a value may be a <text>...</text> block, which only tags
// that are not read may spread over several lines.
func parseSPDXTagValue(r io.Reader) (*Document, error) {
	p := &tagValue{br: bufio.NewReaderSize(r, maxLine), d: &Document{}, seen: once{}}
	for {
		tag, value, err := p.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err == nil {
			err = p.field(tag, value)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", p.line, err)
		}
	}
	if err := p.flush(); err != nil {
		return nil, err
	}
	var ok bool
	if p.d.SpecVersion, ok = spdxVersions[p.version]; !ok {
		return nil, fmt.Errorf("%w: SPDXVersion %q, want SPDX-2.2 or SPDX-2.3", ErrUnsupported, p.version)
	}
	if p.id != spdxDocumentID {
		return nil, fmt.Errorf("SPDXID is %q, want %q", p.id, spdxDocumentID)
	}
	return p.d, nil
}

// errLongLine is the error of a line longer than maxLine that is not in
// a text block.
var errLongLine = fmt.Errorf("a line of more than %d bytes outside a <text> block", maxLine)

// readLine reads one line without its line ending; io.EOF after the last.
// The line is valid until the next read. Of a line longer than maxLine it
// returns the first maxLine bytes and that it is cut; the rest is unread.
func (p *tagValue) readLine() (line []byte, cut bool, err error) {
	line, err = p.br.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		p.line++
		return line, true, nil
	case errors.Is(err, io.EOF) && len(line) > 0:
		// The last line, without a line ending.
	case err != nil:
		return nil, false, err
	}
	p.line++
	return bytes.TrimRight(line, "\r\n"), false, nil
}

// next reads the next "Tag: value" line, skipping blank lines, comments
// and the text blocks of tags that are not read. The value is without
// surrounding white space and, when it is a text block on one line,
// without its markers.
func (p *tagValue) next() (tag, value string, err error) {
	for {
		line, cut, err := p.readLine()
		if err != nil {
			return "", "", err
		}
		line = bytes.TrimLeft(line, " \t")
		if !cut {
			line = bytes.TrimSpace(line)
		}
		if !cut && (len(line) == 0 || line[0] == '#') {
			continue
		}
		t, v, ok := bytes.Cut(line, []byte(":"))
		if cut && (!ok || !isTag(t)) {
			return "", "", errLongLine
		}
		if !ok || !isTag(t) {
			return "", "", errors.New("want a blank line, a # comment or Tag: value")
		}
		v = bytes.TrimLeft(v, " \t")
		if !cut {
			v = bytes.TrimSpace(v)
		}
		kept := tagValueKept[string(t)]
		rest, block := bytes.CutPrefix(v, []byte(textOpen))
		if cut && (kept || !block) {
			return "", "", errLongLine
		}
		if block {
			body, after, closed := bytes.Cut(rest, []byte(textClose))
			if closed && cut {
				// A block closed where the line was cut: nothing was
				// kept of it, and its line must end as any other.
				if len(bytes.TrimSpace(after)) > 0 {
					return "", "", errors.New("text after </text>")
				}
				p.line--
				if err := p.skipText(len(textClose)); err != nil {
					return "", "", err
				}
				continue
			}
			switch {
			case closed && len(bytes.TrimSpace(after)) > 0:
				return "", "", errors.New("text after </text>")
			case closed:
				v = body
			case kept:
				return "", "", fmt.Errorf("%s: a value over several lines is not read", t)
			default:
				// The line may end, where it was cut, part of the way
				// through the marker that closes the block.
				matched := 0
				for n := len(textClose) - 1; n > 0 && cut; n-- {
					if bytes.HasSuffix(rest, []byte(textClose[:n])) {
						matched = n
						break
					}
				}
				if cut {
					p.line-- // The block goes on in this line.
				}
				if err := p.skipText(matched); err != nil {
					return "", "", err
				}
				continue
			}
		}
		if !kept {
			continue
		}
		return string(t), string(v), checkString(string(v))
	}
}

// isTag reports whether t is a tag: ASCII letters and digits.
func isTag(t []byte) bool {
	for _, c := range t {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return len(t) > 0
}

// skipText reads up to the </text> that ends a text block begun on the
// line read last, of which the first matched bytes have been read; only
// white space may follow it on its line.
func (p *tagValue) skipText(matched int) error {
	for matched < len(textClose) {
		c, err := p.br.ReadByte()
		switch {
		case errors.Is(err, io.EOF):
			return errors.New("a <text> block is not closed")
		case err != nil:
			return err
		case c == textClose[matched]:
			matched++
		case c == textClose[0]:
			matched = 1
		default:
			matched = 0
		}
		if c == '\n' {
			p.line++
		}
	}
	rest, cut, err := p.readLine()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return err
	case cut || len(bytes.TrimSpace(rest)) > 0:
		return errors.New("text after </text>")
	}
	return nil
}

// tagValueKept are the tags read; the value of any other is skipped.
var tagValueKept = map[string]bool{
	"SPDXVersion": true, "SPDXID": true, "DocumentName": true, "Creator": true, "PackageName": true, "FileName": true,
	"PackageVersion": true, "PackageLicenseDeclared": true, "PackageLicenseConcluded": true, "ExternalRef": true,
	"PrimaryPackagePurpose": true,
}

// field records one tag.
func (p *tagValue) field(tag, value string) error {
	var err error
	switch tag {
	case "SPDXVersion":
		p.version, err = value, p.seen.add(tag)
	case "DocumentName":
		p.d.Name, err = value, p.seen.add(tag)
	case "SPDXID":
		// Packages, files and snippets have one too: the document's is
		// the one before any of them.
		if !p.seen["element"] {
			p.id, err = value, p.seen.add(tag)
		}
	case "Creator":
		if tool, ok := strings.CutPrefix(value, "Tool:"); ok && p.d.Tool == "" {
			p.d.Tool = strings.TrimSpace(tool)
		}
	case "FileName":
		p.seen["element"] = true
	case "PackageName":
		p.seen["element"] = true
		if err = p.flush(); err == nil {
			p.pkg, p.pkgSeen = &meta.SBOMComponent{Name: value}, once{}
			p.declared, p.concluded, p.purpose, p.refs = "", "", "", 0
		}
	default:
		err = p.packageField(tag, value)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	return nil
}

// packageField records one tag of the package being read.
func (p *tagValue) packageField(tag, value string) error {
	if p.pkg == nil {
		return errors.New("before any PackageName")
	}
	switch tag {
	case "ExternalRef":
		if p.refs++; p.refs > maxListed {
			return fmt.Errorf("more than %d entries", maxListed)
		}
		// "<category> <type> <locator>".
		f := strings.Fields(value)
		if len(f) != 3 {
			return errors.New("want a category, a type and a locator")
		}
		if f[1] == "purl" && p.pkg.PURL == "" {
			p.pkg.PURL = f[2]
		}
		return nil
	case "PackageVersion":
		p.pkg.Version = value
	case "PackageLicenseDeclared":
		p.declared = value
	case "PackageLicenseConcluded":
		p.concluded = value
	case "PrimaryPackagePurpose":
		p.purpose = value
	}
	return p.pkgSeen.add(tag)
}

// flush adds the package being read, if any, to the document.
func (p *tagValue) flush() error {
	if p.pkg == nil {
		return nil
	}
	c := *p.pkg
	p.pkg = nil
	for _, l := range []string{p.declared, p.concluded} {
		if spdxLicence(l) {
			c.Licences = []string{l}
			break
		}
	}
	return p.d.addComponent(c, p.purpose)
}
