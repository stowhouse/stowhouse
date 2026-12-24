package sbom

import (
	"errors"
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// cycloneDXVersions are the CycloneDX specification versions read. Their
// JSON differs, in the parts read here, only in metadata.tools, an array
// of tools up to 1.4 and an object of components and services from 1.5.
var cycloneDXVersions = []string{"1.2", "1.3", "1.4", "1.5", "1.6", "1.7"}

// componentTypeFile is the CycloneDX component type of a file, which is
// not a package: syft lists the files it read packages from this way.
const componentTypeFile = "file"

// parseCycloneDX reads a CycloneDX JSON BOM: bomFormat "CycloneDX", a
// supported specVersion, the name of metadata.component, the first of
// metadata.tools, and every component except files, nested ones included
// (before the component they are nested in).
func parseCycloneDX(w *walker) (*Document, error) {
	d := &Document{}
	var bomFormat string
	err := w.object(func(key string) error {
		var err error
		switch key {
		case "bomFormat":
			bomFormat, err = w.str()
		case "specVersion":
			d.SpecVersion, err = w.str()
		case "metadata":
			err = cdxMetadata(w, d)
		case "components":
			err = cdxComponents(w, d)
		default:
			err = w.skip()
		}
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case bomFormat != "CycloneDX":
		return nil, fmt.Errorf("bomFormat is %q, want \"CycloneDX\"", bomFormat)
	case !slices.Contains(cycloneDXVersions, d.SpecVersion):
		return nil, fmt.Errorf("%w: CycloneDX specVersion %q, want one of %v", ErrUnsupported, d.SpecVersion, cycloneDXVersions)
	}
	return d, nil
}

// cdxMetadata reads the metadata object's component name and tools.
func cdxMetadata(w *walker, d *Document) error {
	return w.object(func(key string) error {
		switch key {
		case "component":
			return w.object(func(key string) error {
				if key != "name" {
					return w.skip()
				}
				var err error
				d.Name, err = w.str()
				return err
			})
		case "tools":
			return cdxTools(w, d)
		}
		return w.skip()
	})
}

// cdxTools reads metadata.tools: an array of tools (1.2 to 1.4, still
// accepted later) or an object whose components and services are tools
// (1.5 on). The first tool with a name becomes d.Tool.
func cdxTools(w *walker, d *Document) error {
	tool := func() error {
		var name, version string
		err := w.object(func(key string) error {
			var err error
			switch key {
			case "name":
				name, err = w.optStr()
			case "version":
				version, err = w.optStr()
			default:
				err = w.skip()
			}
			return err
		})
		if d.Tool == "" && name != "" {
			d.Tool = joinTool(name, version)
		}
		return err
	}
	return w.objectOrArray(func(key string) error {
		if key == "components" || key == "services" {
			return w.array(maxListed, tool)
		}
		return w.skip()
	}, tool)
}

// joinTool names a tool and its version.
func joinTool(name, version string) string {
	if version == "" {
		return name
	}
	return name + " " + version
}

// cdxComponents reads an array of components into d, depth first.
func cdxComponents(w *walker, d *Document) error {
	return w.array(maxComponents+1, func() error { return cdxComponent(w, d) })
}

// cdxComponent reads one component and the components nested in it,
// which are added first.
func cdxComponent(w *walker, d *Document) error {
	var c meta.SBOMComponent
	var typ string
	err := w.object(func(key string) error {
		var err error
		switch key {
		case "name":
			c.Name, err = w.str()
		case "version":
			c.Version, err = w.optStr()
		case "purl":
			c.PURL, err = w.optStr()
		case "type":
			typ, err = w.str()
		case "licenses":
			c.Licences, err = cdxLicences(w)
		case "components":
			err = cdxComponents(w, d)
		default:
			err = w.skip()
		}
		return err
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
	return d.addComponent(c, typ)
}

// cdxLicences reads a component's licenses: an array whose entries are
// {"license": {"id" | "name": ...}} or {"expression": ...}.
func cdxLicences(w *walker) ([]string, error) {
	var out []string
	err := w.array(meta.MaxSBOMComponentLicences, func() error {
		var l string
		err := w.object(func(key string) error {
			switch key {
			case "expression":
				var err error
				l, err = w.str()
				return err
			case "license":
				var id, name string
				err := w.object(func(key string) error {
					var err error
					switch key {
					case "id":
						id, err = w.str()
					case "name":
						name, err = w.str()
					default:
						err = w.skip()
					}
					return err
				})
				l = id
				if l == "" {
					l = name
				}
				return err
			}
			return w.skip()
		})
		if err != nil {
			return err
		}
		if l == "" {
			return errors.New("licence has no id, name or expression")
		}
		out = append(out, l)
		return nil
	})
	return out, err
}
