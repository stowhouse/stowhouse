package sbom

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fuzzParse checks ParseKind's contract on arbitrary input: it never
// panics, it fails only with ErrInvalid or ErrUnsupported, and what it
// accepts is valid UTF-8 and passes the store's validation. The seeds are
// the fixtures of the kind and seeds, which every target gets, so each is
// also tried on the documents of the others.
func fuzzParse(f *testing.F, k Kind, fixtures ...string) {
	for _, fixture := range fixtures {
		f.Add(readFixture(f, fixture))
	}
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"t"}]}},"components":[{"name":"a","components":[{"name":"b","type":"file"}],"licenses":[{"expression":"MIT"}]}]}`))
	f.Add([]byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"a","licenseConcluded":"MIT","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:x/a"}]}]}`))
	f.Add([]byte(`{"a":{"b":[1,2,{"c":null}]},"a":1}`))
	f.Add([]byte(spdx3Doc(`,{"type":"software_Package","spdxId":"u:p","name":"p"},{"type":"Relationship","relationshipType":"hasDeclaredLicense","from":"u:p","to":[{"type":"simplelicensing_LicenseExpression","simplelicensing_licenseExpression":"MIT"}]}`)))
	f.Add([]byte(tvHead + "DocumentComment: <text>a\n</text>\nPackageName: a\nPackageLicenseDeclared: MIT\nExternalRef: PACKAGE-MANAGER purl pkg:a\n"))
	f.Add([]byte(rdfHead + `<spdx:Package rdf:about="http://x#p" spdx:name="p"><spdx:licenseDeclared><spdx:DisjunctiveLicenseSet><spdx:member rdf:resource="http://spdx.org/licenses/MIT"/></spdx:DisjunctiveLicenseSet></spdx:licenseDeclared></spdx:Package><rdf:Description><![CDATA[x]]></rdf:Description></rdf:RDF>`))
	f.Add([]byte(`<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY x "y">]>` + cdxOpen + `<!-- c --><components><component type="library"><name>a&amp;&x;</name><licenses><license><id>MIT</id></license></licenses></component></components></bom>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseKind(k, bytes.NewReader(b))
		if err != nil {
			if d != nil || (!errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUnsupported)) {
				t.Fatalf("ParseKind = %+v, %v", d, err)
			}
			return
		}
		if !utf8.Valid(b) {
			t.Fatal("accepted a document that is not UTF-8")
		}
		if d.Format != k.Format || d.Encoding != k.Encoding {
			t.Fatalf("document = %+v", d)
		}
		// Whatever is accepted, the store accepts.
		row := meta.SBOM{
			Coordinates:    coord.Coordinates{Ecosystem: "npm", Name: "a", Version: "1"},
			ArtifactDigest: blob.Sum(b), Format: d.Format, SpecVersion: d.SpecVersion, Encoding: d.Encoding, Name: d.Name, Tool: d.Tool,
			DocumentDigest: blob.Sum(b), DocumentSize: int64(len(b)), Components: len(d.Components),
			Source: "fuzz", CreatedAt: time.Unix(1, 0), CreatedBy: "fuzz",
		}
		if err := row.Validate(d.Components); err != nil {
			t.Fatalf("the store refuses what ParseKind accepted: %v", err)
		}
	})
}

func FuzzParseCycloneDX(f *testing.F) {
	fuzzParse(f, Kind{Format: meta.SBOMFormatCycloneDX}, "syft-cyclonedx.json")
}

// FuzzParseSPDX covers SPDX 2 JSON and SPDX 3 JSON-LD, which one parser
// tells apart.
func FuzzParseSPDX(f *testing.F) { fuzzParse(f, kindSPDX, "syft-spdx.json", "spdx-3.0.1.json") }

func FuzzParseSPDXTagValue(f *testing.F) { fuzzParse(f, kindTagValue, "syft-spdx.spdx") }

func FuzzParseSPDXRDF(f *testing.F) { fuzzParse(f, kindRDF, "spdx-2.3.rdf.xml") }

func FuzzParseCycloneDXXML(f *testing.F) { fuzzParse(f, kindCDXXML, "syft-cyclonedx.xml") }

// FuzzTagGuard checks that the guard and encoding/xml agree on what a tag
// is: whatever the input, no start tag the decoder returns has more
// attributes than fit in maxTag bytes, which is what bounds the memory a
// tag costs.
func FuzzTagGuard(f *testing.F) {
	for _, fixture := range []string{"spdx-2.3.rdf.xml", "syft-cyclonedx.xml"} {
		f.Add(readFixture(f, fixture))
	}
	f.Add([]byte(`<r><!--> <![ --><a b=">" c='"'/><![CDATA[ <x ]]><?pi <y ?><!DOCTYPE z [<!ENTITY e "<w">]></r>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		// The input, then a flood of attributes in whatever state the
		// input left the two in.
		const attr = `a="" `
		flood := io.MultiReader(bytes.NewReader(b), io.LimitReader(repeatString(attr), 2*maxTag))
		dec := xml.NewDecoder(&tagGuard{r: flood})
		for {
			tok, err := dec.Token()
			if err != nil {
				return
			}
			if el, ok := tok.(xml.StartElement); ok && len(el.Attr) > maxTag/len(`a=""`) {
				t.Fatalf("a start tag with %d attributes passed the guard", len(el.Attr))
			}
		}
	})
}
