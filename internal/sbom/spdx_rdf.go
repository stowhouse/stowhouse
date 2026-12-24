package sbom

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// XML namespaces of an SPDX 2 RDF/XML document, and the prefixes of the
// resources read from it.
const (
	nsRDF  = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
	nsSPDX = "http://spdx.org/rdf/terms#"
	// spdxListedLicences prefixes the resource of a licence on the SPDX
	// licence list, followed by its identifier.
	spdxListedLicences = "http://spdx.org/licenses/"
	// spdxLicenceRef starts the identifier of a licence the document
	// defines itself, which is the fragment of its resource.
	spdxLicenceRef = "LicenseRef-"
)

// spdxRDF reads an SPDX 2 RDF/XML document.
//
// RDF/XML writes one graph in many ways. This reads the way the SPDX
// tools write it: typed node elements (<spdx:Package>), wherever they are
// nested, with their properties as child elements or attributes. A
// package or document written as an untyped <rdf:Description> with an
// rdf:type is refused, since reading the document without it would store
// an SBOM that silently lacks components. A licence that is only a
// reference to a node defined elsewhere is not followed, and reads as no
// licence.
type spdxRDF struct {
	x *xwalker
	d *Document
	// docs counts SpdxDocument nodes; version and about are the first's
	// specVersion and rdf:about.
	docs           int
	version, about string
	// described are the rdf:about of the packages read, so a package
	// described twice is refused rather than listed twice.
	described map[string]bool
}

// parseSPDXRDF reads an SPDX 2.2 or 2.3 RDF/XML document, as parseSPDX
// reads the JSON: one SpdxDocument node named ...#SPDXRef-DOCUMENT with
// its specVersion, name and first "Tool: " creator, and every Package node
// with its name, versionInfo, declared (else concluded) licence and first
// purl external reference. A package nested in another node (a
// relationship's related element) comes before the node it is nested in.
func parseSPDXRDF(x *xwalker, root xml.StartElement) (*Document, error) {
	if root.Name != (xml.Name{Space: nsRDF, Local: "RDF"}) {
		return nil, fmt.Errorf("root element is <%s> in namespace %q, want <RDF> in %s", root.Name.Local, root.Name.Space, nsRDF)
	}
	p := &spdxRDF{x: x, d: &Document{}, described: map[string]bool{}}
	if err := p.walk(); err != nil {
		return nil, err
	}
	var ok bool
	switch {
	case p.docs == 0:
		return nil, errors.New("no SpdxDocument node")
	case !strings.HasSuffix(p.about, "#"+spdxDocumentID):
		return nil, fmt.Errorf("the SpdxDocument is %q, want a resource ending in #%s", p.about, spdxDocumentID)
	}
	if p.d.SpecVersion, ok = spdxVersions[p.version]; !ok {
		return nil, fmt.Errorf("%w: specVersion %q, want SPDX-2.2 or SPDX-2.3", ErrUnsupported, p.version)
	}
	return p.d, nil
}

// walk reads the rest of the current element for the nodes in it.
func (p *spdxRDF) walk() error {
	return p.x.children(p.node)
}

// node reads one element: an SpdxDocument or Package node, or anything
// else, which is walked for the nodes nested in it.
func (p *spdxRDF) node(el xml.StartElement) error {
	switch el.Name {
	case xml.Name{Space: nsSPDX, Local: "SpdxDocument"}:
		return p.document(el)
	case xml.Name{Space: nsSPDX, Local: "Package"}:
		return p.pkg(el)
	case xml.Name{Space: nsRDF, Local: "Description"}:
		typ, err := attr(el, nsRDF, "type")
		if err != nil {
			return err
		}
		if err := untypedNode(typ); err != nil {
			return err
		}
		return p.x.children(func(el xml.StartElement) error {
			if el.Name != (xml.Name{Space: nsRDF, Local: "type"}) {
				return p.node(el)
			}
			typ, err := attr(el, nsRDF, "resource")
			if err == nil {
				err = untypedNode(typ)
			}
			if err != nil {
				return err
			}
			return p.walk()
		})
	}
	return p.walk()
}

// untypedNode refuses an rdf:Description whose rdf:type is one this
// parser reads only as a typed node element.
func untypedNode(typ string) error {
	if typ == nsSPDX+"Package" || typ == nsSPDX+"SpdxDocument" {
		return fmt.Errorf("an rdf:Description of type %s is not read: write it as a <%s> element",
			typ, strings.TrimPrefix(typ, nsSPDX))
	}
	return nil
}

// property reads a property of the node el that has one text value,
// given as an attribute of el: "" when it is not.
func property(el xml.StartElement, name string) (string, error) {
	return attr(el, nsSPDX, name)
}

// fields calls field with the name of each child element of the current
// node in the SPDX namespace; field reads the element and reports that it
// did. Any other child is walked for the nodes nested in it. A child
// named in single may be given once.
func (p *spdxRDF) fields(seen once, single []string, field func(el xml.StartElement) (bool, error)) error {
	return p.x.children(func(el xml.StartElement) error {
		if el.Name.Space != nsSPDX {
			return p.node(el)
		}
		for _, s := range single {
			if s == el.Name.Local {
				if err := seen.add(s); err != nil {
					return err
				}
			}
		}
		read, err := field(el)
		if err != nil || read {
			return err
		}
		return p.node(el)
	})
}

// document reads the SpdxDocument node. An SpdxDocument element with an
// rdf:about and nothing else refers to the document and is not another.
func (p *spdxRDF) document(el xml.StartElement) error {
	about, err := attr(el, nsRDF, "about")
	if err != nil {
		return err
	}
	version, err := property(el, "specVersion")
	if err != nil {
		return err
	}
	name, err := property(el, "name")
	if err != nil {
		return err
	}
	seen := once{}
	for field, v := range map[string]string{"specVersion": version, "name": name} {
		if v != "" {
			seen[field] = true
		}
	}
	described := len(seen) > 0
	err = p.fields(seen, []string{"specVersion", "name", "creationInfo"}, func(el xml.StartElement) (bool, error) {
		described = true
		var err error
		switch el.Name.Local {
		case "specVersion":
			version, err = p.x.text()
		case "name":
			name, err = p.x.text()
		case "creationInfo":
			err = p.creationInfo()
		default:
			return false, nil
		}
		return true, err
	})
	switch {
	case err != nil || !described:
		return err
	case p.docs > 0:
		return errors.New("more than one SpdxDocument node")
	}
	p.docs, p.about, p.version, p.d.Name = 1, about, version, name
	return nil
}

// creationInfo reads the first "Tool: <name>" creator of the CreationInfo
// node in a creationInfo property.
func (p *spdxRDF) creationInfo() error {
	return p.x.children(func(el xml.StartElement) error {
		if el.Name != (xml.Name{Space: nsSPDX, Local: "CreationInfo"}) {
			return p.node(el)
		}
		return p.fields(once{}, nil, func(el xml.StartElement) (bool, error) {
			if el.Name.Local != "creator" {
				return false, nil
			}
			c, err := p.x.text()
			if tool, ok := strings.CutPrefix(c, "Tool:"); ok && p.d.Tool == "" {
				p.d.Tool = strings.TrimSpace(tool)
			}
			return true, err
		})
	})
}

// pkg reads one Package node into the document. A Package element with an
// rdf:about and nothing else refers to a package described elsewhere and
// adds nothing.
func (p *spdxRDF) pkg(el xml.StartElement) error {
	var c meta.SBOMComponent
	var declared, concluded, purpose string
	about, err := attr(el, nsRDF, "about")
	if err != nil {
		return err
	}
	if c.Name, err = property(el, "name"); err != nil {
		return err
	}
	if c.Version, err = property(el, "versionInfo"); err != nil {
		return err
	}
	seen := once{}
	for name, v := range map[string]string{"name": c.Name, "versionInfo": c.Version} {
		if v != "" {
			seen[name] = true
		}
	}
	refs, described := 0, len(seen) > 0
	err = p.fields(seen, []string{"name", "versionInfo", "licenseDeclared", "licenseConcluded", "primaryPackagePurpose"}, func(el xml.StartElement) (bool, error) {
		described = true
		var err error
		switch el.Name.Local {
		case "name":
			c.Name, err = p.x.text()
		case "versionInfo":
			c.Version, err = p.x.text()
		case "licenseDeclared":
			declared, err = p.licence(el)
		case "licenseConcluded":
			concluded, err = p.licence(el)
		case "externalRef":
			if refs++; refs > maxListed {
				return true, fmt.Errorf("more than %d entries", maxListed)
			}
			var purl string
			if purl, err = p.externalRef(); c.PURL == "" {
				c.PURL = purl
			}
		case "primaryPackagePurpose":
			// A resource such as http://spdx.org/rdf/terms#purpose_container.
			purpose, err = attr(el, nsRDF, "resource")
			purpose = strings.TrimPrefix(purpose, nsSPDX+"purpose_")
			return false, err
		default:
			return false, nil
		}
		return true, err
	})
	switch {
	case err != nil:
		return err
	case !described:
		return nil
	case about != "" && p.described[about]:
		return fmt.Errorf("package %q is described twice", about)
	}
	if about != "" {
		p.described[about] = true
	}
	for _, l := range []string{declared, concluded} {
		if spdxLicence(l) {
			c.Licences = []string{l}
			break
		}
	}
	return p.d.addComponent(c, purpose)
}

// externalRef reads an externalRef property: the locator of the
// ExternalRef node in it when its referenceType is purl, else "".
func (p *spdxRDF) externalRef() (string, error) {
	var typ, locator string
	err := p.x.children(func(el xml.StartElement) error {
		if el.Name != (xml.Name{Space: nsSPDX, Local: "ExternalRef"}) {
			return p.node(el)
		}
		var err error
		if locator, err = property(el, "referenceLocator"); err != nil {
			return err
		}
		seen := once{}
		if locator != "" {
			seen["referenceLocator"] = true
		}
		return p.fields(seen, []string{"referenceType", "referenceLocator"}, func(el xml.StartElement) (bool, error) {
			var err error
			switch el.Name.Local {
			case "referenceType":
				if typ, err = attr(el, nsRDF, "resource"); err == nil {
					err = p.x.skip()
				}
			case "referenceLocator":
				locator, err = p.x.text()
			default:
				return false, nil
			}
			return true, err
		})
	})
	// The type is a resource such as http://spdx.org/rdf/references/purl.
	if i := strings.LastIndexAny(typ, "/#"); typ[i+1:] != "purl" {
		return "", err
	}
	return locator, err
}

// licence reads a property whose value is a licence (licenseDeclared,
// licenseConcluded, a set's member) as an SPDX licence expression: the
// resource it names, or the licence node nested in it. "" is a licence
// this parser does not resolve (see spdxRDF), NOASSERTION or NONE.
func (p *spdxRDF) licence(el xml.StartElement) (string, error) {
	resource, err := attr(el, nsRDF, "resource")
	if err != nil {
		return "", err
	}
	if resource != "" {
		return licenceResource(resource), p.x.skip()
	}
	var expr string
	nodes := 0
	err = p.x.children(func(el xml.StartElement) error {
		if nodes++; nodes > 1 {
			return errors.New("more than one licence")
		}
		var err error
		expr, err = p.licenceNode(el)
		return err
	})
	return expr, err
}

// licenceResource returns the licence a resource names: a listed
// licence's identifier, a LicenseRef, or "".
func licenceResource(resource string) string {
	if id, ok := strings.CutPrefix(resource, spdxListedLicences); ok {
		return id
	}
	if _, id, ok := strings.Cut(resource, "#"); ok && strings.HasPrefix(id, spdxLicenceRef) {
		return id
	}
	return ""
}

// licenceNode reads a licence node as an expression: a licence with its
// licenseId, a conjunctive or disjunctive set of members, an or-later
// operator or a with-exception operator. Any other node, and a set with a
// member that does not resolve, is "".
func (p *spdxRDF) licenceNode(el xml.StartElement) (string, error) {
	if el.Name.Space != nsSPDX {
		return "", p.x.skip()
	}
	about, err := attr(el, nsRDF, "about")
	if err != nil {
		return "", err
	}
	var id, exception string
	var members []string
	seen, resolved := once{}, true
	err = p.x.children(func(el xml.StartElement) error {
		if el.Name.Space != nsSPDX {
			return p.x.skip()
		}
		var err error
		switch el.Name.Local {
		case "licenseId":
			if err = seen.add("licenseId"); err == nil {
				id, err = p.x.text()
			}
		case "member":
			if len(members) == maxListed {
				return fmt.Errorf("more than %d entries", maxListed)
			}
			var m string
			if m, err = p.licence(el); m == "" {
				resolved = false
			}
			members = append(members, m)
		case "licenseException":
			if err = seen.add("licenseException"); err == nil {
				exception, err = p.licenceException(el)
			}
		default:
			err = p.x.skip()
		}
		return err
	})
	if err != nil || !resolved {
		return "", err
	}
	var expr string
	switch el.Name.Local {
	case "ConjunctiveLicenseSet":
		expr = joinLicences(members, " AND ")
	case "DisjunctiveLicenseSet":
		expr = joinLicences(members, " OR ")
	case "OrLaterOperator":
		if len(members) == 1 {
			expr = members[0] + "+"
		}
	case "WithExceptionOperator":
		if len(members) == 1 && exception != "" {
			expr = members[0] + " WITH " + exception
		}
	default:
		if expr = id; expr == "" {
			expr = licenceResource(about)
		}
	}
	return expr, checkString(expr)
}

// joinLicences writes a set's members as one expression, in parentheses
// when there are several.
func joinLicences(members []string, op string) string {
	if len(members) < 2 {
		return strings.Join(members, "")
	}
	return "(" + strings.Join(members, op) + ")"
}

// licenceException reads a licenseException property: the
// licenseExceptionId of the node in it, or the last path segment of the
// listed exception it names.
func (p *spdxRDF) licenceException(el xml.StartElement) (string, error) {
	resource, err := attr(el, nsRDF, "resource")
	if err != nil {
		return "", err
	}
	if resource != "" {
		id, _ := strings.CutPrefix(resource, spdxListedLicences)
		if id == resource {
			id = ""
		}
		return id, p.x.skip()
	}
	var id string
	seen := once{}
	err = p.x.children(func(xml.StartElement) error {
		return p.x.children(func(el xml.StartElement) error {
			if el.Name != (xml.Name{Space: nsSPDX, Local: "licenseExceptionId"}) {
				return p.x.skip()
			}
			if err := seen.add("licenseExceptionId"); err != nil {
				return err
			}
			var err error
			id, err = p.x.text()
			return err
		})
	})
	return id, err
}
