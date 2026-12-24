package sbom

import (
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// cycloneDXNamespace is the XML namespace of a CycloneDX BOM, less the
// specification version that ends it.
const cycloneDXNamespace = "http://cyclonedx.org/schema/bom/"

// cdxXML reads a CycloneDX XML BOM. Only elements in the BOM's own
// namespace are read: an extension's element of the same name is not a
// component.
type cdxXML struct {
	x  *xwalker
	d  *Document
	ns string
}

// parseCycloneDXXML reads a CycloneDX XML BOM, as parseCycloneDX reads the
// JSON: a root <bom> in the namespace of a supported version, the name of
// metadata/component, the first of metadata/tools, and every component
// except files, nested ones included (before the component they are
// nested in).
func parseCycloneDXXML(x *xwalker, root xml.StartElement) (*Document, error) {
	version, ok := strings.CutPrefix(root.Name.Space, cycloneDXNamespace)
	switch {
	case root.Name.Local != "bom" || !ok:
		return nil, fmt.Errorf("root element is <%s> in namespace %q, want <bom> in %s<version>",
			root.Name.Local, root.Name.Space, cycloneDXNamespace)
	case !slices.Contains(cycloneDXVersions, version):
		return nil, fmt.Errorf("%w: CycloneDX version %q, want one of %v", ErrUnsupported, version, cycloneDXVersions)
	}
	p := &cdxXML{x: x, d: &Document{SpecVersion: version}, ns: root.Name.Space}
	err := p.fields(func(name string) (bool, error) {
		switch name {
		case "metadata":
			return true, p.metadata()
		case "components":
			return true, p.components()
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return p.d, nil
}

// fields calls field with the name of each child element in the BOM's
// namespace; field reads the element and reports that it did, or leaves
// it to be skipped. A child that field reads may be given once.
func (p *cdxXML) fields(field func(name string) (bool, error)) error {
	seen := once{}
	return p.x.children(func(el xml.StartElement) error {
		if el.Name.Space != p.ns {
			return p.x.skip()
		}
		if seen[el.Name.Local] {
			return seen.add(el.Name.Local)
		}
		read, err := field(el.Name.Local)
		switch {
		case err != nil:
			return err
		case read:
			return seen.add(el.Name.Local)
		}
		return p.x.skip()
	})
}

// list calls item for each child element named name in the BOM's
// namespace, which item reads, and skips the others.
func (p *cdxXML) list(name string, item func(xml.StartElement) error) error {
	return p.x.children(func(el xml.StartElement) error {
		if el.Name.Space != p.ns || el.Name.Local != name {
			return p.x.skip()
		}
		return item(el)
	})
}

// metadata reads the metadata element's component name and tools.
func (p *cdxXML) metadata() error {
	return p.fields(func(name string) (bool, error) {
		switch name {
		case "component":
			return true, p.fields(func(name string) (bool, error) {
				if name != "name" {
					return false, nil
				}
				var err error
				p.d.Name, err = p.x.text()
				return true, err
			})
		case "tools":
			return true, p.tools()
		}
		return false, nil
	})
}

// tools reads metadata/tools: <tool> elements (1.2 to 1.4, still accepted
// later) or <components> and <services> whose entries are tools (1.5 on).
// The first tool with a name becomes the document's Tool.
func (p *cdxXML) tools() error {
	tool := func(xml.StartElement) error {
		var name, version string
		err := p.fields(func(field string) (bool, error) {
			var err error
			switch field {
			case "name":
				name, err = p.x.text()
			case "version":
				version, err = p.x.text()
			default:
				return false, nil
			}
			return true, err
		})
		if p.d.Tool == "" && name != "" {
			p.d.Tool = joinTool(name, version)
		}
		return err
	}
	return p.x.children(func(el xml.StartElement) error {
		if el.Name.Space != p.ns {
			return p.x.skip()
		}
		switch el.Name.Local {
		case "tool":
			return tool(el)
		case "components":
			return p.list("component", tool)
		case "services":
			return p.list("service", tool)
		}
		return p.x.skip()
	})
}

// components reads a <components> element into the document, depth first.
func (p *cdxXML) components() error {
	return p.list("component", p.component)
}

// component reads one component and the components nested in it, which
// are added first.
func (p *cdxXML) component(el xml.StartElement) error {
	var c meta.SBOMComponent
	typ, err := attr(el, "", "type")
	if err != nil {
		return err
	}
	err = p.fields(func(name string) (bool, error) {
		var err error
		switch name {
		case "name":
			c.Name, err = p.x.text()
		case "version":
			c.Version, err = p.x.text()
		case "purl":
			c.PURL, err = p.x.text()
		case "licenses":
			c.Licences, err = p.licences()
		case "components":
			err = p.components()
		default:
			return false, nil
		}
		return true, err
	})
	switch {
	case err != nil:
		return err
	case typ == componentTypeFile:
		if c.Name == "" {
			return errors.New("component has no name")
		}
		return nil
	}
	return p.d.addComponent(c, typ)
}

// licences reads a component's <licenses>: <license> elements with an
// <id> or a <name>, and <expression> elements.
func (p *cdxXML) licences() ([]string, error) {
	var out []string
	err := p.x.children(func(el xml.StartElement) error {
		if el.Name.Space != p.ns || el.Name.Local != "license" && el.Name.Local != "expression" {
			return p.x.skip()
		}
		if len(out) == meta.MaxSBOMComponentLicences {
			return fmt.Errorf("more than %d entries", meta.MaxSBOMComponentLicences)
		}
		var l string
		var err error
		if el.Name.Local == "expression" {
			l, err = p.x.text()
		} else {
			var id, name string
			err = p.fields(func(field string) (bool, error) {
				var err error
				switch field {
				case "id":
					id, err = p.x.text()
				case "name":
					name, err = p.x.text()
				default:
					return false, nil
				}
				return true, err
			})
			if l = id; l == "" {
				l = name
			}
		}
		switch {
		case err != nil:
			return err
		case l == "":
			return errors.New("licence has no id, name or expression")
		}
		out = append(out, l)
		return nil
	})
	return out, err
}
