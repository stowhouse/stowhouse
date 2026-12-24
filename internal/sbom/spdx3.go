package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// spdx3Versions prefixes the SPDX 3 specification versions read: 3.0.0 and
// 3.0.1, whose JSON-LD differs in nothing read here.
const spdx3Versions = "3.0."

// spdx3Context is the JSON-LD context of an SPDX 3 document of the
// specification version in the %s. It is compared, never fetched.
const spdx3Context = "https://spdx.org/rdf/%s/spdx-context.jsonld"

// maxSPDX3Licences bounds the licence elements and the licence
// relationships kept while an SPDX 3 document is read, until its packages
// are known.
var maxSPDX3Licences = 4 * meta.MaxSBOMComponents

// Licence relationships of SPDX 3.
const (
	spdx3Declared  = "hasDeclaredLicense"
	spdx3Concluded = "hasConcludedLicense"
)

// spdx3Packages are the element types read as components:
// software_Package and its subclasses.
var spdx3Packages = map[string]bool{"software_Package": true, "ai_AIPackage": true, "dataset_DatasetPackage": true}

// spdx3 reads an SPDX 3 JSON-LD document in the form the specification
// serialises it: one "@context" naming the SPDX context of its version,
// and a flat "@graph" of elements with the compact keys of that context
// ("type", "spdxId", "software_packageVersion"). This is not a JSON-LD
// processor: no context is fetched or applied, so a document with another
// context, or with several, is refused rather than read wrongly.
//
// In SPDX 3 a package's licence is not a field of the package but a
// relationship (hasDeclaredLicense, hasConcludedLicense) from it to a
// licence element, anywhere in the graph. The licence elements
// (simplelicensing_LicenseExpression) and those relationships are kept
// until the graph has been read and joined then. A licence given another
// way (a custom licence, a licence set of the expanded model) is not read.
type spdx3 struct {
	d *Document
	// found is whether the document has an SPDX 3 key, and context its
	// "@context".
	found   bool
	context string
	// spec is the specVersion of the CreationInfo elements, and docs how
	// many SpdxDocument elements there are.
	spec string
	docs int
	// packages maps a package's spdxId to its index in d.Components, and
	// expressions a licence element's id to its expression.
	packages    map[string]int
	expressions map[string]string
	links       []spdx3Link
	// inline counts the elements without an id, to name them.
	inline int
}

// spdx3Link is a licence relationship: from a package to a licence.
type spdx3Link struct {
	from, to string
	declared bool
}

// spdx3Element is what is read of one element, whatever its type.
type spdx3Element struct {
	typ, id, name            string
	spec                     string
	version, purl, identPURL string
	purpose                  string
	relationship, from       string
	to                       []string
	expression               string
}

// element reads one element object and records what it is.
func (p *spdx3) element(w *walker) (string, error) {
	if err := w.delimited('{', "an object"); err != nil {
		return "", err
	}
	return p.elementBody(w)
}

// ref reads a reference to an element: its id, or the element itself
// written in place, which is recorded as element does. It returns the id.
func (p *spdx3) ref(w *walker) (string, error) {
	t, err := w.token()
	if err != nil {
		return "", err
	}
	switch v := t.(type) {
	case string:
		return v, checkString(v)
	case json.Delim:
		if v == '{' {
			if err := w.enter(); err != nil {
				return "", err
			}
			return p.elementBody(w)
		}
	}
	return "", fmt.Errorf("want a string or an object, got %s", describe(t))
}

// refs reads an array of references, however long, and returns the ids of
// the first keep of them.
func (p *spdx3) refs(w *walker, keep int) ([]string, error) {
	var out []string
	err := w.array(math.MaxInt, func() error {
		id, err := p.ref(w)
		if len(out) < keep {
			out = append(out, id)
		}
		return err
	})
	return out, err
}

// elementBody reads an element whose "{" has been read and returns its
// id: its spdxId (or "@id"), or a name of its own that no document can
// spell when it has none.
func (p *spdx3) elementBody(w *walker) (string, error) {
	var e spdx3Element
	// "type" and "spdxId" are the context's aliases of "@type" and "@id":
	// an element with both spellings gives the value twice.
	set := func(field *string, what string) error {
		if *field != "" {
			return fmt.Errorf("%s is given twice", what)
		}
		var err error
		*field, err = w.str()
		return err
	}
	err := w.objectBody(func(key string) error {
		var err error
		switch key {
		case "type", "@type":
			err = set(&e.typ, "the type")
		case "spdxId", "@id":
			err = set(&e.id, "the id")
		case "name":
			e.name, err = w.optStr()
		case "specVersion":
			e.spec, err = w.str()
		case "software_packageVersion":
			e.version, err = w.optStr()
		case "software_packageUrl":
			e.purl, err = w.optStr()
		case "software_primaryPurpose":
			e.purpose, err = w.optStr()
		case "externalIdentifier":
			e.identPURL, err = spdx3PURL(w)
		case "relationshipType":
			e.relationship, err = w.str()
		case "from":
			e.from, err = p.ref(w)
		case "to":
			// A relationship may have any number of targets (an SBOM
			// contains its files). Those of a licence relationship are
			// kept: one more than a package may have licences, so that
			// finish refuses a package with too many.
			e.to, err = p.refs(w, meta.MaxSBOMComponentLicences+1)
		case "simplelicensing_licenseExpression":
			e.expression, err = w.str()
		case "creationInfo":
			_, err = p.ref(w)
		case "rootElement", "element":
			// Elements written in place of their ids are read; the ids
			// themselves are not kept.
			_, err = p.refs(w, 0)
		default:
			err = w.skip()
		}
		return err
	})
	if err != nil {
		return "", err
	}
	if e.id == "" {
		p.inline++
		e.id = "\x00" + strconv.Itoa(p.inline) // No kept string holds NUL.
	}
	return e.id, p.record(e)
}

// spdx3PURL reads an element's externalIdentifier list and returns the
// identifier of the first whose externalIdentifierType is packageUrl.
func spdx3PURL(w *walker) (string, error) {
	var purl string
	err := w.array(maxListed, func() error {
		var typ, identifier string
		err := w.object(func(key string) error {
			var err error
			switch key {
			case "externalIdentifierType":
				typ, err = w.str()
			case "identifier":
				identifier, err = w.str()
			default:
				err = w.skip()
			}
			return err
		})
		if typ == "packageUrl" && purl == "" {
			purl = identifier
		}
		return err
	})
	return purl, err
}

// record keeps what the element e says.
func (p *spdx3) record(e spdx3Element) error {
	switch {
	case e.typ == "":
		return errors.New("element has no type")
	case e.typ == "CreationInfo":
		if e.spec == "" {
			return errors.New("CreationInfo has no specVersion")
		}
		if p.spec != "" && p.spec != e.spec {
			return fmt.Errorf("specVersion is both %q and %q", p.spec, e.spec)
		}
		p.spec = e.spec
	case e.typ == "SpdxDocument":
		if p.docs++; p.docs > 1 {
			return errors.New("more than one SpdxDocument element")
		}
		p.d.Name = e.name
	case e.typ == "Tool":
		if p.d.Tool == "" {
			p.d.Tool = e.name
		}
	case spdx3Packages[e.typ]:
		if _, ok := p.packages[e.id]; ok {
			return fmt.Errorf("package %q is described twice", e.id)
		}
		if p.packages == nil {
			p.packages = map[string]int{}
		}
		p.packages[e.id] = len(p.d.Components)
		purl := e.purl
		if purl == "" {
			purl = e.identPURL
		}
		return p.d.addComponent(meta.SBOMComponent{Name: e.name, Version: e.version, PURL: purl}, e.purpose)
	case e.typ == "simplelicensing_LicenseExpression":
		if _, ok := p.expressions[e.id]; ok {
			return fmt.Errorf("licence %q is described twice", e.id)
		}
		if len(p.expressions) == maxSPDX3Licences {
			return fmt.Errorf("%w: more than %d licence elements", ErrTooLarge, maxSPDX3Licences)
		}
		if p.expressions == nil {
			p.expressions = map[string]string{}
		}
		p.expressions[e.id] = e.expression
	case e.typ == "Relationship" && (e.relationship == spdx3Declared || e.relationship == spdx3Concluded):
		if len(p.links)+len(e.to) > maxSPDX3Licences {
			return fmt.Errorf("%w: more than %d licence relationships", ErrTooLarge, maxSPDX3Licences)
		}
		for _, to := range e.to {
			p.links = append(p.links, spdx3Link{from: e.from, to: to, declared: e.relationship == spdx3Declared})
		}
	}
	return nil
}

// finish checks the document's markers and gives each package its
// licences: the declared ones, else the concluded ones, in the order of
// their relationships, without NOASSERTION and NONE.
func (p *spdx3) finish() error {
	switch {
	case p.docs == 0:
		return errors.New("no SpdxDocument element in @graph")
	case p.spec == "":
		return errors.New("no CreationInfo element in @graph")
	case !strings.HasPrefix(p.spec, spdx3Versions):
		return fmt.Errorf("%w: SPDX specVersion %q, want %sx", ErrUnsupported, p.spec, spdx3Versions)
	case p.context != fmt.Sprintf(spdx3Context, p.spec):
		return fmt.Errorf("@context is %q, want %q", p.context, fmt.Sprintf(spdx3Context, p.spec))
	}
	p.d.SpecVersion = p.spec
	declared, concluded := map[int][]string{}, map[int][]string{}
	for _, l := range p.links {
		i, ok := p.packages[l.from]
		if !ok {
			continue
		}
		expr, ok := p.expressions[l.to]
		if !ok {
			// A listed licence may be named by its resource alone.
			expr, _ = strings.CutPrefix(l.to, "https://spdx.org/licenses/")
			if expr == l.to {
				expr = ""
			}
		}
		if !spdxLicence(expr) {
			continue
		}
		into := concluded
		if l.declared {
			into = declared
		}
		if len(into[i]) == meta.MaxSBOMComponentLicences {
			return fmt.Errorf("package %q: more than %d licences", p.d.Components[i].Name, meta.MaxSBOMComponentLicences)
		}
		into[i] = append(into[i], expr)
	}
	for i := range p.d.Components {
		if p.d.Components[i].Licences = declared[i]; len(declared[i]) == 0 {
			p.d.Components[i].Licences = concluded[i]
		}
	}
	return nil
}
