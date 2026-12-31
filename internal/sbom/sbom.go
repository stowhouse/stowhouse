// Package sbom ingests software bills of materials (ADR 0036) that
// builders attach to what they publish: SPDX 2.2 and 2.3 as JSON,
// tag-value or RDF/XML, SPDX 3.0 as JSON-LD, and CycloneDX 1.2 to 1.7 as
// JSON or XML. stowhouse does not generate SBOMs; it keeps the ones it is
// given, as blobs, and indexes their components (name, version, package
// URL, licences) in the metadata store for scanners, licence rules and the
// API.
//
// A document is untrusted input. The parsers read it as a stream (JSON
// tokens, XML tokens or lines), keeping only the fields above, within a
// size bound (meta.MaxSBOMDocumentBytes), a component bound
// (meta.MaxSBOMComponents), a nesting bound and per-string and per-list
// bounds. They are strict: a document must carry its format's marker and
// a supported version, must be valid UTF-8, may not repeat an object key
// (or an XML attribute, or a field that has one value) and may not be
// followed by more data. Nothing a document names is fetched: no JSON-LD
// context, no XML DTD or entity, no RDF resource. Anything else is
// refused whole, never repaired.
package sbom

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// Errors from Parse, each wrapped with the detail.
var (
	// ErrInvalid is a document that is not a well-formed SBOM of the
	// format asked for.
	ErrInvalid = errors.New("sbom: invalid document")
	// ErrTooLarge is a document larger than meta.MaxSBOMDocumentBytes or
	// listing more than meta.MaxSBOMComponents components. It wraps
	// ErrInvalid.
	ErrTooLarge = fmt.Errorf("%w: too large", ErrInvalid)
	// ErrUnsupported is a format, media type or predicate type this
	// package does not read.
	ErrUnsupported = errors.New("sbom: unsupported format")
)

// Media types of SBOM documents: the Content-Type of an upload and the
// artifactType of an OCI referrer. MediaTypeSPDX is SPDX 2 JSON and SPDX 3
// JSON-LD, which share it; the document says which it is. SPDX has no
// media type of its own for RDF/XML, so MediaTypeSPDXRDF is RDF/XML's.
const (
	MediaTypeSPDX         = "application/spdx+json"
	MediaTypeSPDXTagValue = "text/spdx"
	MediaTypeSPDXRDF      = "application/rdf+xml"
	MediaTypeCycloneDX    = "application/vnd.cyclonedx+json"
	MediaTypeCycloneDXXML = "application/vnd.cyclonedx+xml"
)

// In-toto predicate types of SBOM attestations (a prefix: a version may
// follow, as in "https://cyclonedx.org/bom/v1.6"). A predicate is JSON.
const (
	PredicateSPDX      = "https://spdx.dev/Document"
	PredicateCycloneDX = "https://cyclonedx.org/bom"
)

// Kind is what a document is before it is read: its format
// (meta.SBOMFormatSPDX or meta.SBOMFormatCycloneDX) and how it is
// serialised (a meta.SBOMEncoding* value; the zero value is JSON).
type Kind struct {
	Format   string
	Encoding string
}

// String names k for an error: "spdx", "spdx tag-value".
func (k Kind) String() string {
	if k.Encoding == meta.SBOMEncodingJSON {
		return k.Format
	}
	return k.Format + " " + k.Encoding
}

// kinds are the kinds read, each with its media type and parser.
var kinds = []struct {
	Kind
	mediaType string
	parse     func(io.Reader) (*Document, error)
}{
	{Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingJSON}, MediaTypeSPDX, parseJSON(parseSPDX)},
	{Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingTagValue}, MediaTypeSPDXTagValue, parseSPDXTagValue},
	{Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingRDFXML}, MediaTypeSPDXRDF, parseXML(parseSPDXRDF)},
	{Kind{meta.SBOMFormatCycloneDX, meta.SBOMEncodingJSON}, MediaTypeCycloneDX, parseJSON(parseCycloneDX)},
	{Kind{meta.SBOMFormatCycloneDX, meta.SBOMEncodingXML}, MediaTypeCycloneDXXML, parseXML(parseCycloneDXXML)},
}

// MediaTypes are the media types read, for an error that lists them.
func MediaTypes() []string {
	out := make([]string, len(kinds))
	for i, k := range kinds {
		out[i] = k.mediaType
	}
	return out
}

// Document is what stowhouse keeps from an SBOM besides its bytes.
type Document struct {
	// Format is meta.SBOMFormatSPDX or meta.SBOMFormatCycloneDX,
	// SpecVersion the format version the document declares ("2.3"), and
	// Encoding how it is serialised (a meta.SBOMEncoding* value).
	Format      string
	SpecVersion string
	Encoding    string
	// Name is the document's name, and Tool the first tool that wrote it
	// ("syft 1.18.0"); either may be "".
	Name string
	Tool string
	// Components are the packages it lists, in document order.
	Components []meta.SBOMComponent
	// noPackage are the indexes of the components the document says are no
	// packages (isNoPackage). They are not indexed as such: who needs them
	// reads the document again.
	noPackage map[int]bool
}

// KindForMediaType returns the kind of a document with media type mt
// (parameters, such as CycloneDX's version, are ignored), or false.
func KindForMediaType(mt string) (Kind, bool) {
	t, _, err := mime.ParseMediaType(mt)
	if err != nil {
		return Kind{}, false
	}
	for _, k := range kinds {
		if k.mediaType == t {
			return k.Kind, true
		}
	}
	return Kind{}, false
}

// MediaType returns the media type of a document of format serialised as
// encoding, or "".
func MediaType(format, encoding string) string {
	for _, k := range kinds {
		if k.Kind == (Kind{format, encoding}) {
			return k.mediaType
		}
	}
	return ""
}

// FormatForPredicateType returns the format of an in-toto predicate of
// type pt: PredicateSPDX or PredicateCycloneDX, alone or followed by
// "/<version>". Anything else is false.
func FormatForPredicateType(pt string) (string, bool) {
	for prefix, format := range map[string]string{PredicateSPDX: meta.SBOMFormatSPDX, PredicateCycloneDX: meta.SBOMFormatCycloneDX} {
		if rest, ok := strings.CutPrefix(pt, prefix); ok && (rest == "" || strings.HasPrefix(rest, "/v")) {
			return format, true
		}
	}
	return "", false
}

// Parse reads one JSON document of format from r: ParseKind for the
// format's JSON encoding.
func Parse(format string, r io.Reader) (*Document, error) {
	return ParseKind(Kind{Format: format}, r)
}

// The size and component bounds, as variables so that tests of what happens
// at a bound need not build a document of the real size for every kind.
var (
	maxDocumentBytes int64 = meta.MaxSBOMDocumentBytes
	maxComponents          = meta.MaxSBOMComponents
)

// ParseKind reads one document of kind k from r (see the package
// documentation for what is refused). Errors wrap ErrInvalid (or
// ErrTooLarge), ErrUnsupported for an unknown kind or a version of it that
// is not read, or the reader's own error.
func ParseKind(k Kind, r io.Reader) (*Document, error) {
	var parse func(io.Reader) (*Document, error)
	for _, known := range kinds {
		if known.Kind == k {
			parse = known.parse
		}
	}
	if parse == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnsupported, k.String())
	}
	lr := &limitReader{r: r, n: maxDocumentBytes}
	d, err := parse(&utf8Reader{r: lr})
	switch {
	case lr.over:
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, maxDocumentBytes)
	case lr.err != nil:
		return nil, lr.err
	case errors.Is(err, ErrInvalid):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, k, err)
	}
	d.Format, d.Encoding = k.Format, k.Encoding
	return d, nil
}

// parseJSON makes a parser of a whole JSON document from one that reads
// its value.
func parseJSON(parse func(*walker) (*Document, error)) func(io.Reader) (*Document, error) {
	return func(r io.Reader) (*Document, error) {
		w := newWalker(r)
		d, err := parse(w)
		if err != nil {
			return nil, err
		}
		return d, w.end()
	}
}

// purposeSeparators removes what CycloneDX ("operating-system") and SPDX
// ("OPERATING_SYSTEM") put between the words of a purpose.
var purposeSeparators = strings.NewReplacer("-", "", "_", "")

// isNoPackage reports whether purpose, a CycloneDX component type or an SPDX
// package purpose, is that of a container image, an operating system or a
// file or directory.
func isNoPackage(purpose string) bool {
	switch purposeSeparators.Replace(strings.ToLower(purpose)) {
	case "container", "operatingsystem", componentTypeFile:
		return true
	}
	return false
}

// addComponent appends c, whose type or purpose in the document is purpose,
// to d, refusing one beyond meta.MaxSBOMComponents.
func (d *Document) addComponent(c meta.SBOMComponent, purpose string) error {
	if len(d.Components) == maxComponents {
		return fmt.Errorf("%w: more than %d components", ErrTooLarge, maxComponents)
	}
	if c.Name == "" {
		return errors.New("component has no name")
	}
	if isNoPackage(purpose) {
		if d.noPackage == nil {
			d.noPackage = map[int]bool{}
		}
		d.noPackage[len(d.Components)] = true
	}
	d.Components = append(d.Components, c)
	return nil
}

// limitReader reads at most n bytes of r, then fails, recording that the
// input was longer. The reader's own errors are recorded too, so Parse can
// tell them from a malformed document.
type limitReader struct {
	r    io.Reader
	n    int64
	over bool
	err  error
}

// errOverLimit is what limitReader returns once the input passes its
// bound; Parse reports ErrTooLarge instead.
var errOverLimit = errors.New("over the size limit")

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n < 0 {
		return 0, errOverLimit
	}
	if int64(len(p)) > l.n+1 {
		p = p[:l.n+1]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n < 0 {
		l.over = true
		return 0, errOverLimit
	}
	if err != nil && !errors.Is(err, io.EOF) {
		l.err = err
	}
	return n, err
}
