package sbom

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// spdxVersions are the SPDX 2 versions read, by their spdxVersion value.
// SPDX 3 is a different model, read by spdx3.
var spdxVersions = map[string]string{"SPDX-2.2": "2.2", "SPDX-2.3": "2.3"}

// spdxDocumentID is the SPDXID every SPDX 2 document has.
const spdxDocumentID = "SPDXRef-DOCUMENT"

// parseSPDX reads an SPDX JSON document, which its media type does not
// tell apart: SPDX 3 JSON-LD when it has an "@context" or an "@graph"
// (see spdx3), else SPDX 2.2 or 2.3: spdxVersion, SPDXID
// "SPDXRef-DOCUMENT", name, the first "Tool: " creator, and every package
// with its name, versionInfo, declared (else concluded) licence and first
// purl external reference. Files, snippets and relationships are not read.
// A document with the keys of both is refused.
func parseSPDX(w *walker) (*Document, error) {
	d := &Document{}
	v3 := &spdx3{d: d}
	var version, id string
	v2 := false
	err := w.object(func(key string) error {
		var err error
		switch key {
		case "spdxVersion":
			v2 = true
			version, err = w.str()
		case "SPDXID":
			v2 = true
			id, err = w.str()
		case "name":
			d.Name, err = w.str()
		case "creationInfo":
			err = spdxCreationInfo(w, d)
		case "packages":
			v2 = true
			err = w.array(maxComponents+1, func() error { return spdxPackage(w, d) })
		case "@context":
			v3.context, err = w.str()
			v3.found = true
		case "@graph":
			v3.found = true
			err = w.array(math.MaxInt, func() error {
				_, err := v3.element(w)
				return err
			})
		default:
			err = w.skip()
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if v3.found {
		if v2 {
			return nil, errors.New("the document has the keys of both SPDX 2 and SPDX 3")
		}
		if err := v3.finish(); err != nil {
			return nil, err
		}
		return d, nil
	}
	var ok bool
	if d.SpecVersion, ok = spdxVersions[version]; !ok {
		return nil, fmt.Errorf("%w: spdxVersion %q, want SPDX-2.2 or SPDX-2.3", ErrUnsupported, version)
	}
	if id != spdxDocumentID {
		return nil, fmt.Errorf("SPDXID is %q, want %q", id, spdxDocumentID)
	}
	return d, nil
}

// spdxCreationInfo reads the first "Tool: <name>" of creationInfo.creators.
func spdxCreationInfo(w *walker, d *Document) error {
	return w.object(func(key string) error {
		if key != "creators" {
			return w.skip()
		}
		creators, err := w.strs()
		for _, c := range creators {
			if tool, ok := strings.CutPrefix(c, "Tool:"); ok && d.Tool == "" {
				d.Tool = strings.TrimSpace(tool)
			}
		}
		return err
	})
}

// spdxPackage reads one package into d.
func spdxPackage(w *walker, d *Document) error {
	var c meta.SBOMComponent
	var declared, concluded, purpose string
	err := w.object(func(key string) error {
		var err error
		switch key {
		case "name":
			c.Name, err = w.str()
		case "versionInfo":
			c.Version, err = w.optStr()
		case "licenseDeclared":
			declared, err = w.optStr()
		case "licenseConcluded":
			concluded, err = w.optStr()
		case "externalRefs":
			c.PURL, err = spdxPURL(w)
		case "primaryPackagePurpose":
			purpose, err = w.optStr()
		default:
			err = w.skip()
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, l := range []string{declared, concluded} {
		if spdxLicence(l) {
			c.Licences = []string{l}
			break
		}
	}
	return d.addComponent(c, purpose)
}

// spdxLicence reports whether l states a licence: not empty, NOASSERTION
// or NONE.
func spdxLicence(l string) bool {
	return l != "" && l != "NOASSERTION" && l != "NONE"
}

// spdxPURL reads a package's externalRefs and returns the locator of the
// first whose referenceType is "purl", or "".
func spdxPURL(w *walker) (string, error) {
	var purl string
	err := w.array(maxListed, func() error {
		var typ, locator string
		err := w.object(func(key string) error {
			var err error
			switch key {
			case "referenceType":
				typ, err = w.str()
			case "referenceLocator":
				locator, err = w.str()
			default:
				err = w.skip()
			}
			return err
		})
		if typ == "purl" && purl == "" {
			purl = locator
		}
		return err
	})
	return purl, err
}
