package maven

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/licence"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// The licence a version's POM declares, for the licence rule (ADR 0090).

const (
	// maxLicencePOMBytes bounds a POM read for its licence. The largest on
	// Maven Central are a few hundred KiB.
	maxLicencePOMBytes = 1 << 20
	// maxPOMDepth bounds the nesting of a POM's elements. Maven's own go
	// about ten deep; plugin configuration may go further.
	maxPOMDepth = 100
	// maxPOMLicences and maxPOMText bound the <license> elements of a POM
	// and the text kept of one name, URL or coordinate, in bytes.
	maxPOMLicences = 16
	maxPOMText     = 512
	// maxPOMParents is how many parents up a licence is looked for.
	maxPOMParents = 10
	// maxCachedPOMs bounds a pomCache.
	maxCachedPOMs = 2048
)

// pomLicence is a <license> element, its text trimmed.
type pomLicence struct{ name, url string }

// pomKey names a POM: the coordinates of a version, or of a timestamped
// build of a SNAPSHOT version.
type pomKey struct{ group, artifact, version string }

func (k pomKey) String() string { return k.group + ":" + k.artifact + ":" + k.version }

// pom is what a POM says that bears on its licence.
type pom struct {
	licences []pomLicence
	// parent is the <parent>, whose fields may be empty or not be plain
	// coordinates; nil for a POM without one.
	parent *pomKey
}

// parsePOM reads the licences and the parent of the POM in r. It is
// strict, so that what it reads is what Maven would: one <project> with
// each element at most once, no DOCTYPE (so no entity is ever declared;
// the names HTML defines are known, as POMs in the wild use them), no
// other encoding than UTF-8, US-ASCII and ISO-8859-1, and within the
// bounds above. Anything else is an error wrapping errMalformed; an error
// of r is returned as it is.
func parsePOM(r io.Reader) (*pom, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxLicencePOMBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLicencePOMBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", errMalformed, maxLicencePOMBytes)
	}
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff"))))
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = pomCharset
	x := &pomReader{dec: dec}
	p, err := x.project()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformed, err)
	}
	return p, nil
}

// pomCharset decodes the encodings that map to Unicode byte for byte.
func pomCharset(charset string, in io.Reader) (io.Reader, error) {
	switch strings.ToLower(charset) {
	case "us-ascii", "ascii", "iso-8859-1", "latin1":
	default:
		return nil, fmt.Errorf("encoding %q is not supported", charset)
	}
	b, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return bytes.NewReader(out), nil
}

// pomReader reads a POM one element at a time.
type pomReader struct {
	dec   *xml.Decoder
	depth int
	// space is the namespace of <project>. Elements in another are not the
	// POM's.
	space string
}

// token is the next start tag, end tag or text; io.EOF at the end.
func (x *pomReader) token() (xml.Token, error) {
	for {
		t, err := x.dec.Token()
		if err != nil {
			return nil, err
		}
		switch t.(type) {
		case xml.StartElement:
			if x.depth++; x.depth > maxPOMDepth {
				return nil, fmt.Errorf("nested deeper than %d levels", maxPOMDepth)
			}
		case xml.EndElement:
			x.depth--
		case xml.CharData:
		case xml.Directive:
			return nil, errors.New("a DOCTYPE or other directive is not accepted")
		default:
			continue
		}
		return t, nil
	}
}

func (x *pomReader) project() (*pom, error) {
	p := &pom{}
	read := false
	for {
		t, err := x.token()
		if errors.Is(err, io.EOF) {
			if !read {
				return nil, errors.New("no <project> element")
			}
			return p, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, errors.New("text outside <project>")
			}
		case xml.StartElement:
			if read || t.Name.Local != "project" {
				return nil, fmt.Errorf("the root element is <%s>, want one <project>", t.Name.Local)
			}
			read, x.space = true, t.Name.Space
			if err := x.children(func(name string) (bool, error) {
				var err error
				switch name {
				case "licenses":
					p.licences, err = x.licences()
				case "parent":
					p.parent, err = x.parent()
				default:
					return false, nil
				}
				return true, err
			}); err != nil {
				return nil, err
			}
		}
	}
}

// children calls field with the name of each child element, in the POM's
// namespace, of the element whose start tag was read last, up to its end
// tag. field reads the child, or reports false to have it skipped. One it
// reads may be given once.
func (x *pomReader) children(field func(name string) (bool, error)) error {
	var seen []string
	for {
		t, err := x.token()
		if err != nil {
			return unexpectedEOF(err)
		}
		switch t := t.(type) {
		case xml.EndElement:
			return nil
		case xml.StartElement:
			if t.Name.Space != x.space {
				if err := x.skip(); err != nil {
					return err
				}
				continue
			}
			read, err := field(t.Name.Local)
			switch {
			case err != nil:
				return err
			case !read:
				if err := x.skip(); err != nil {
					return err
				}
				continue
			case slices.Contains(seen, t.Name.Local):
				return fmt.Errorf("<%s> is given twice", t.Name.Local)
			}
			seen = append(seen, t.Name.Local)
		}
	}
}

func (x *pomReader) skip() error {
	for end := x.depth - 1; x.depth > end; {
		if _, err := x.token(); err != nil {
			return unexpectedEOF(err)
		}
	}
	return nil
}

// text reads the text of the element whose start tag was read last,
// trimmed.
func (x *pomReader) text() (string, error) {
	var b strings.Builder
	for {
		t, err := x.token()
		if err != nil {
			return "", unexpectedEOF(err)
		}
		switch t := t.(type) {
		case xml.CharData:
			// White space around the text does not count.
			if b.Len() == 0 {
				t = bytes.TrimLeft(t, " \t\r\n")
			}
			if b.Len()+len(bytes.TrimRight(t, " \t\r\n")) > maxPOMText {
				return "", fmt.Errorf("text of more than %d bytes", maxPOMText)
			}
			if b.Len() <= maxPOMText {
				b.Write(t[:min(len(t), maxPOMText+1)])
			}
		case xml.StartElement:
			return "", fmt.Errorf("want text, got <%s>", t.Name.Local)
		case xml.EndElement:
			return strings.TrimSpace(b.String()), nil
		}
	}
}

func (x *pomReader) licences() ([]pomLicence, error) {
	var out []pomLicence
	for {
		t, err := x.token()
		if err != nil {
			return nil, unexpectedEOF(err)
		}
		switch t := t.(type) {
		case xml.EndElement:
			return out, nil
		case xml.StartElement:
			if t.Name.Space != x.space || t.Name.Local != "license" {
				if err := x.skip(); err != nil {
					return nil, err
				}
				continue
			}
			if len(out) == maxPOMLicences {
				return nil, fmt.Errorf("more than %d licences", maxPOMLicences)
			}
			var l pomLicence
			if err := x.children(func(name string) (bool, error) {
				var err error
				switch name {
				case "name":
					l.name, err = x.text()
				case "url":
					l.url, err = x.text()
				default:
					return false, nil
				}
				return true, err
			}); err != nil {
				return nil, err
			}
			out = append(out, l)
		}
	}
}

func (x *pomReader) parent() (*pomKey, error) {
	k := &pomKey{}
	return k, x.children(func(name string) (bool, error) {
		var err error
		switch name {
		case "groupId":
			k.group, err = x.text()
		case "artifactId":
			k.artifact, err = x.text()
		case "version":
			k.version, err = x.text()
		default:
			return false, nil
		}
		return true, err
	})
}

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// pomCache keeps parsed POMs by the digest of their bytes, so an entry
// never goes stale. Its zero value is ready to use.
type pomCache struct {
	mu sync.Mutex
	m  map[blob.Digest]parsedPOM
}

// parsedPOM is what parsePOM made of a POM: p, or in bad why it is not one.
type parsedPOM struct {
	p   *pom
	bad string
}

// read returns the POM with digest d, from the cache or parsed from open.
// err is a failure to read it; one that is not a POM is parsedPOM.bad.
func (c *pomCache) read(d blob.Digest, open func() (io.ReadCloser, error)) (parsedPOM, error) {
	if c != nil {
		c.mu.Lock()
		got, ok := c.m[d]
		c.mu.Unlock()
		if ok {
			return got, nil
		}
	}
	rc, err := open()
	if err != nil {
		return parsedPOM{}, err
	}
	defer rc.Close()
	p, err := parsePOM(rc)
	got := parsedPOM{p: p}
	if errors.Is(err, errMalformed) {
		got.bad = err.Error()
	} else if err != nil {
		return parsedPOM{}, fmt.Errorf("maven: reading a POM: %w", err)
	}
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.m == nil || len(c.m) >= maxCachedPOMs {
			c.m = map[blob.Digest]parsedPOM{}
		}
		c.m[d] = got
	}
	return got, nil
}

// foundPOM is a pomSource's answer.
type foundPOM struct {
	parsedPOM
	// missing says why there is no such POM; empty when there is.
	missing string
	// moving says that another POM, or one at all, may be found later.
	moving bool
}

// pomSource finds the POM of k in the repository being judged. parent is
// false for the POM of the version judged itself.
type pomSource func(ctx context.Context, k pomKey, parent bool) (foundPOM, error)

// declaredLicence returns the licence of version k as its POM declares it:
// the <licenses> of its own, or when it has no <license>, those of the
// nearest parent that has one, as Maven inherits them. What cannot be
// followed without guessing, a parent whose coordinates are incomplete, a
// range or a property, or that the repository does not have, leaves the
// licence unknown.
func declaredLicence(ctx context.Context, k pomKey, find pomSource) (policy.LicenceDeclaration, error) {
	d := policy.LicenceDeclaration{}
	seen := []pomKey{}
	for {
		parent := len(seen) > 0
		got, err := find(ctx, k, parent)
		if err != nil {
			return policy.LicenceDeclaration{}, fmt.Errorf("POM of %s: %w", k, err)
		}
		d.Temporary = d.Temporary || got.moving
		switch {
		case got.missing != "" && parent:
			d.Unknown = fmt.Sprintf("its POM declares none, and its parent %s %s", k, got.missing)
			return d, nil
		case got.missing != "":
			d.Unknown, d.Pending = "its POM "+got.missing, true
			return d, nil
		case got.bad != "" && parent:
			d.Unreadable = []string{fmt.Sprintf("its POM declares none, and the POM of its parent %s cannot be read: %s", k, got.bad)}
			return d, nil
		case got.bad != "":
			d.Unreadable = []string{fmt.Sprintf("its POM cannot be read: %s", got.bad)}
			return d, nil
		case len(got.p.licences) > 0:
			d.From = "in its POM"
			if parent {
				d.From = "inherited from its parent " + k.String()
			}
			d.Choice = len(got.p.licences) > 1
			for _, l := range got.p.licences {
				addPOMLicence(&d, l)
			}
			return d, nil
		case got.p.parent == nil:
			d.Unknown = "neither its POM nor a parent declares one"
			if !parent {
				d.Unknown = "its POM declares none and has no parent"
			}
			return d, nil
		}
		seen = append(seen, k)
		k = *got.p.parent
		switch {
		case !plainParent(k):
			d.Unknown = fmt.Sprintf("its POM declares none, and the parent %q is not a plain groupId, artifactId and version", clipText(k.String()))
			return d, nil
		case slices.Contains(seen, k):
			d.Unknown = fmt.Sprintf("its POM declares none, and its parents form a cycle at %s", k)
			return d, nil
		case len(seen) > maxPOMParents:
			d.Unknown = fmt.Sprintf("neither its POM nor any of %d parents declares one; no more are read", maxPOMParents)
			return d, nil
		}
	}
}

// addPOMLicence adds l to d. A property is not resolved: its value may
// come from anywhere in a build.
func addPOMLicence(d *policy.LicenceDeclaration, l pomLicence) {
	if strings.Contains(l.name+l.url, "${") {
		d.Unreadable = append(d.Unreadable, fmt.Sprintf("%q uses a property, which is not resolved", clipText(l.name+" "+l.url)))
		return
	}
	id, err := licence.FromNameURL(l.name, l.url)
	if err != nil {
		d.Unreadable = append(d.Unreadable, clipText(err.Error()))
		return
	}
	d.Licences = append(d.Licences, id)
}

// clipText shortens declared text for a reason.
func clipText(s string) string {
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "..."
	}
	return s
}

// plainParent reports whether k names one version literally: no range, no
// property, no LATEST or RELEASE, and nothing left out.
func plainParent(k pomKey) bool {
	for _, s := range strings.Split(k.group, ".") {
		if !validGroupSegment(s) {
			return false
		}
	}
	return validArtifactID(k.artifact) && validVersion(k.version) && k.version != "LATEST" && k.version != "RELEASE"
}

// pomSignatures are the suffixes of the signatures of a POM.
var pomSignatures = []string{".asc", ".sig", ".sigstore", ".sigstore.json"}

// isPOMFile reports whether file is the POM of version v (of the build v
// spells) of artifact, or a signature of it. Any other name that goes on
// after ".pom", such as "<artifact>-<v>.pom.jar", is a file like the rest.
func isPOMFile(file, artifact, v string) bool {
	rest, ok := strings.CutPrefix(file, artifact+"-"+v+".pom")
	return ok && (rest == "" || slices.Contains(pomSignatures, rest))
}
