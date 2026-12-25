package inspect

import (
	"encoding/json"
	"strconv"
)

// Tool is the name the SBOMs stowhouse generates carry as their tool.
const Tool = "stowhouse"

// Properties of a generated SBOM's components and metadata.
const (
	// PropertyPath is the file a component was read from, and
	// PropertyLayer the digest of the image layer that file is in.
	PropertyPath  = "stowhouse:path"
	PropertyLayer = "stowhouse:layer"
	// PropertyExtractor is the version of the inspection that wrote the
	// document (Extractor), and PropertySkipped one thing it left out.
	PropertyExtractor = "stowhouse:extractor"
	PropertySkipped   = "stowhouse:skipped"
)

// Subject is what a generated SBOM describes.
type Subject struct {
	// Name and Version are the package's; for an image the version is the
	// manifest digest.
	Name, Version string
	// Image says the subject is a container image, not a file.
	Image bool
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxLicence struct {
	License struct {
		Name string `json:"name"`
	} `json:"license"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Licenses   []cdxLicence  `json:"licenses,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxDocument struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Version     int    `json:"version"`
	Metadata    struct {
		Tools struct {
			Components []cdxComponent `json:"components"`
		} `json:"tools"`
		Component  cdxComponent  `json:"component"`
		Properties []cdxProperty `json:"properties,omitempty"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

// CycloneDX writes inv as a CycloneDX 1.5 JSON document about s, naming
// stowhouse at toolVersion as its tool. The document has no timestamp and
// no serial number: the same inventory is the same bytes, so inspecting an
// artifact again stores nothing new. The distribution of an image is a
// component of type operating-system. Secrets are not part of it.
func CycloneDX(inv *Inventory, s Subject, toolVersion string) ([]byte, error) {
	var d cdxDocument
	d.BOMFormat, d.SpecVersion, d.Version = "CycloneDX", "1.5", 1
	d.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: Tool, Version: toolVersion}}
	d.Metadata.Component = cdxComponent{Type: "file", Name: s.Name, Version: s.Version}
	if s.Image {
		d.Metadata.Component.Type = "container"
	}
	d.Metadata.Properties = []cdxProperty{{PropertyExtractor, strconv.Itoa(Extractor)}}
	for _, sk := range inv.Skipped {
		d.Metadata.Properties = append(d.Metadata.Properties, cdxProperty{PropertySkipped, sk})
	}
	d.Components = make([]cdxComponent, 0, len(inv.Components)+1)
	if o := inv.OS; o != nil {
		name := o.Name
		if name == "" {
			name = o.ID
		}
		d.Components = append(d.Components, cdxComponent{Type: "operating-system", Name: name, Version: o.VersionID})
	}
	for _, c := range inv.Components {
		out := cdxComponent{Type: "library", Name: c.Name, Version: c.Version, PURL: c.PURL}
		for _, l := range c.Licences {
			var cl cdxLicence
			cl.License.Name = l
			out.Licenses = append(out.Licenses, cl)
		}
		if c.Path != "" {
			out.Properties = append(out.Properties, cdxProperty{PropertyPath, c.Path})
		}
		if c.Layer != "" {
			out.Properties = append(out.Properties, cdxProperty{PropertyLayer, c.Layer})
		}
		d.Components = append(d.Components, out)
	}
	return json.Marshal(d)
}

// Extractor is the version of the inspection: of what it recognises and how
// it writes it down. Raising it inspects everything again.
const Extractor = 1
