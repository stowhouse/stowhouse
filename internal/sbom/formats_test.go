package sbom

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The kinds added beside SPDX 2 JSON and CycloneDX JSON (issue #162).
var (
	kindTagValue = Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingTagValue}
	kindRDF      = Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingRDFXML}
	kindSPDX     = Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingJSON}
	kindCDXXML   = Kind{meta.SBOMFormatCycloneDX, meta.SBOMEncodingXML}
)

// kindFixtures are a fixture of every kind read.
var kindFixtures = map[string]Kind{
	"syft-spdx.json":      kindSPDX,
	"syft-spdx.spdx":      kindTagValue,
	"spdx-2.3.rdf.xml":    kindRDF,
	"spdx-3.0.1.json":     kindSPDX,
	"syft-cyclonedx.json": {meta.SBOMFormatCycloneDX, meta.SBOMEncodingJSON},
	"syft-cyclonedx.xml":  kindCDXXML,
}

func parseKind(t *testing.T, k Kind, doc string) *Document {
	t.Helper()
	d, err := ParseKind(k, strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// syft writes the same packages in every format it has: the tag-value and
// XML fixtures must read as their JSON twins do.
func TestParseSyftOtherEncodings(t *testing.T) {
	for file, twin := range map[string]string{"syft-spdx.spdx": "syft-spdx.json", "syft-cyclonedx.xml": "syft-cyclonedx.json"} {
		k := kindFixtures[file]
		got, err := ParseKind(k, bytes.NewReader(readFixture(t, file)))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		want, err := Parse(k.Format, bytes.NewReader(readFixture(t, twin)))
		if err != nil {
			t.Fatal(err)
		}
		if got.Format != want.Format || got.SpecVersion != want.SpecVersion || got.Name != want.Name || got.Tool != want.Tool || got.Encoding != k.Encoding {
			t.Errorf("%s: document = %+v\nwant %+v", file, got, want)
		}
		// The two SPDX writers order the scanned directory differently.
		if byName(got.Components) != byName(want.Components) || len(got.Components) != len(want.Components) {
			t.Errorf("%s: components = %+v\nwant %+v", file, got.Components, want.Components)
		}
	}
}

// byName renders components sorted, for a comparison that ignores order.
func byName(cs []meta.SBOMComponent) string {
	lines := make([]string, len(cs))
	for i, c := range cs {
		lines[i] = fmt.Sprintf("%q", []any{c.Name, c.Version, c.PURL, c.Licences})
	}
	for i := range lines {
		for j := i + 1; j < len(lines); j++ {
			if lines[j] < lines[i] {
				lines[i], lines[j] = lines[j], lines[i]
			}
		}
	}
	return strings.Join(lines, "\n")
}

func TestParseSPDXRDFFixture(t *testing.T) {
	d, err := ParseKind(kindRDF, bytes.NewReader(readFixture(t, "spdx-2.3.rdf.xml")))
	if err != nil {
		t.Fatal(err)
	}
	want := Document{Format: "spdx", Encoding: "rdf-xml", SpecVersion: "2.3", Name: "/work/acme-app", Tool: "example-rdf-writer-1.0",
		Components: []meta.SBOMComponent{
			// Nested in acme-app's relationship, so read before it.
			{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Licences: []string{"WTFPL"}},
			{Name: "acme-app", Version: "1.0.0", PURL: "pkg:npm/acme-app@1.0.0", Licences: []string{"MIT"}},
			{Name: "@acme/util", Version: "2.0.0", PURL: "pkg:npm/%40acme/util@2.0.0", Licences: []string{"(Apache-2.0 OR (MIT AND LicenseRef-acme))"}},
			{Name: "requests", Version: "2.32.3", PURL: "pkg:pypi/requests@2.32.3", Licences: []string{"GPL-2.0-only+ WITH Classpath-exception-2.0"}},
		}}
	if !reflect.DeepEqual(*d, want) {
		t.Errorf("got %+v\nwant %+v", *d, want)
	}
}

func TestParseSPDX3Fixture(t *testing.T) {
	d, err := ParseKind(kindSPDX, bytes.NewReader(readFixture(t, "spdx-3.0.1.json")))
	if err != nil {
		t.Fatal(err)
	}
	want := Document{Format: "spdx", SpecVersion: "3.0.1", Name: "/work/acme-app", Tool: "example-spdx3-writer 1.0",
		Components: []meta.SBOMComponent{
			// Its licence relationship comes before it in the graph.
			{Name: "@acme/util", Version: "2.0.0", PURL: "pkg:npm/%40acme/util@2.0.0", Licences: []string{"Apache-2.0 OR MIT"}},
			// Its purl is an external identifier; declared wins over concluded.
			{Name: "acme-app", Version: "1.0.0", PURL: "pkg:npm/acme-app@1.0.0", Licences: []string{"MIT"}},
			// Declared NOASSERTION, so the concluded licence, written in place.
			{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Licences: []string{"WTFPL"}},
			{Name: "requests", Version: "2.32.3", PURL: "pkg:pypi/requests@2.32.3"},
		}}
	if !reflect.DeepEqual(*d, want) {
		t.Errorf("got %+v\nwant %+v", *d, want)
	}
}

// Every fixture reads the same one byte at a time, which exercises the
// buffer boundaries of each decoder, of the UTF-8 check and of the tag
// guard.
func TestParseKindsOneByteReads(t *testing.T) {
	for file, k := range kindFixtures {
		b := readFixture(t, file)
		want, err := ParseKind(k, bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		got, err := ParseKind(k, iotest.OneByteReader(bytes.NewReader(b)))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s one byte at a time: %+v, %v", file, got, err)
		}
	}
}

const tvHead = "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\n"

func TestParseTagValue(t *testing.T) {
	d := parseKind(t, kindTagValue, "# A comment: with a colon\r\n"+
		"SPDXVersion: SPDX-2.2\r\n"+
		"DataLicense: CC0-1.0\r\n"+
		"SPDXID: SPDXRef-DOCUMENT\r\n"+
		"DocumentName:   doc  \r\n"+
		"Creator: Person: Jane\r\n"+
		"Creator: Tool: trivy-0.50\r\n"+
		"Creator: Tool: other\r\n"+
		"CreatorComment: <text>one line</text>\r\n"+
		"DocumentComment: <text>several\r\nlines\r\nPackageName: not-a-package\r\n<not a tag>\r\n</text>   \r\n"+
		"\r\n"+
		"PackageName: a\r\n"+
		"SPDXID: SPDXRef-a\r\n"+
		"PackageVersion: 1\r\n"+
		"PackageLicenseDeclared: NOASSERTION\r\n"+
		"PackageLicenseConcluded: <text>MIT</text>\r\n"+
		"ExternalRef: SECURITY cpe23Type cpe:2.3:a:a:a:1\r\n"+
		"ExternalRef: PACKAGE-MANAGER purl pkg:a\r\n"+
		"ExternalRef:\tPACKAGE-MANAGER\tpurl\tpkg:second\r\n"+
		"PackageComment: <text></text>\r\n"+
		"FileName: ./a.c\r\n"+
		"SPDXID: SPDXRef-file\r\n"+
		"LicenseConcluded: GPL-2.0-only\r\n"+
		"PackageName: b\r\n"+
		"PackageLicenseDeclared: NONE\r\n"+
		"PackageName: c\r\n"+
		"PackageLicenseDeclared: Apache-2.0\r\n"+
		"LicenseID: LicenseRef-1\r\n"+
		"ExtractedText: <text>ends the file</text>")
	want := Document{Format: "spdx", Encoding: "tag-value", SpecVersion: "2.2", Name: "doc", Tool: "trivy-0.50", Components: []meta.SBOMComponent{
		{Name: "a", Version: "1", PURL: "pkg:a", Licences: []string{"MIT"}}, {Name: "b"}, {Name: "c", Licences: []string{"Apache-2.0"}},
	}}
	if !reflect.DeepEqual(*d, want) {
		t.Errorf("got %+v\nwant %+v", *d, want)
	}
	// A text block whose first line is longer than a line may be, with
	// the marker that closes it at every offset across the cut.
	for shift := range len(textClose) + 2 {
		open := "DocumentComment: <text>"
		doc := tvHead + open + strings.Repeat("<", maxLine-len(open)-shift) + "</text>\nPackageName: a\nPackageVersion: 1\nPackageVersion: 2\n"
		if _, err := ParseKind(kindTagValue, strings.NewReader(doc)); err == nil || !strings.Contains(err.Error(), "line 6: PackageVersion: appears twice") {
			t.Errorf("shift %d: err = %v", shift, err)
		}
		doc = tvHead + open + strings.Repeat("a", maxLine) + "\n\n</text> x\n"
		if _, err := ParseKind(kindTagValue, strings.NewReader(doc)); err == nil || !strings.Contains(err.Error(), "line 5: text after </text>") {
			t.Errorf("err = %v", err)
		}
	}
	// A text block that ends the document without a line ending.
	if d := parseKind(t, kindTagValue, tvHead+"DocumentComment: <text>a\nb</text>"); d.SpecVersion != "2.3" || len(d.Components) != 0 {
		t.Errorf("got %+v", d)
	}
}

const (
	rdfOpen = `<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#">`
	rdfDoc  = `<spdx:SpdxDocument rdf:about="http://x#SPDXRef-DOCUMENT"><spdx:specVersion>SPDX-2.3</spdx:specVersion></spdx:SpdxDocument>`
	rdfHead = rdfOpen + rdfDoc
	cdxOpen = `<bom xmlns="http://cyclonedx.org/schema/bom/1.6">`
)

func TestParseSPDXRDF(t *testing.T) {
	for name, tt := range map[string]struct {
		doc  string
		want []meta.SBOMComponent
	}{
		"minimal": {rdfHead + `</rdf:RDF>`, nil},
		"declaration, comments and a processing instruction": {`<?xml version="1.0" encoding="utf-8"?><!-- c --><?style x?>` + rdfHead + `</rdf:RDF><!-- after -->` + "\n", nil},
		"a reference to the document is not another":         {rdfOpen + `<spdx:SpdxDocument rdf:about="http://x#SPDXRef-DOCUMENT"/>` + rdfDoc + `<spdx:Relationship><spdx:relatedSpdxElement><spdx:SpdxDocument rdf:about="http://x#SPDXRef-DOCUMENT"></spdx:SpdxDocument></spdx:relatedSpdxElement></spdx:Relationship></rdf:RDF>`, nil},
		"a reference to a package adds nothing": {rdfHead + `<spdx:Package rdf:about="http://x#p"/><spdx:Package rdf:about="http://x#p"><spdx:name>p</spdx:name></spdx:Package><spdx:Package rdf:about="http://x#p"></spdx:Package></rdf:RDF>`,
			[]meta.SBOMComponent{{Name: "p"}}},
		"an untyped node of another type is walked": {rdfHead + `<rdf:Description rdf:about="http://x#r"><rdf:type rdf:resource="http://spdx.org/rdf/terms#Relationship"/><spdx:relatedSpdxElement><spdx:Package><spdx:name>in</spdx:name></spdx:Package></spdx:relatedSpdxElement></rdf:Description></rdf:RDF>`,
			[]meta.SBOMComponent{{Name: "in"}}},
		"licences that do not resolve": {rdfHead +
			`<spdx:Package><spdx:name>a</spdx:name><spdx:licenseDeclared rdf:nodeID="b0"/><spdx:licenseConcluded rdf:resource="http://spdx.org/rdf/terms#none"/></spdx:Package>` +
			`<spdx:Package><spdx:name>b</spdx:name><spdx:licenseDeclared><spdx:ConjunctiveLicenseSet><spdx:member rdf:resource="http://spdx.org/licenses/MIT"/><spdx:member rdf:nodeID="b1"/></spdx:ConjunctiveLicenseSet></spdx:licenseDeclared><spdx:licenseConcluded><spdx:ListedLicense rdf:about="http://spdx.org/licenses/ISC"/></spdx:licenseConcluded></spdx:Package>` +
			`<spdx:Package><spdx:name>c</spdx:name><spdx:licenseDeclared><other:Thing xmlns:other="http://other/"><spdx:licenseId>X</spdx:licenseId></other:Thing></spdx:licenseDeclared></spdx:Package>` +
			`<spdx:Package><spdx:name>d</spdx:name><spdx:licenseDeclared><spdx:ConjunctiveLicenseSet><spdx:member rdf:resource="http://spdx.org/licenses/0BSD"/></spdx:ConjunctiveLicenseSet></spdx:licenseDeclared><spdx:externalRef><spdx:ExternalRef spdx:referenceLocator="pkg:d"><spdx:referenceType rdf:resource="http://spdx.org/rdf/references/purl"/></spdx:ExternalRef></spdx:externalRef></spdx:Package></rdf:RDF>`,
			[]meta.SBOMComponent{{Name: "a"}, {Name: "b", Licences: []string{"ISC"}}, {Name: "c"}, {Name: "d", PURL: "pkg:d", Licences: []string{"0BSD"}}}},
		"an exception by resource": {rdfHead +
			`<spdx:Package><spdx:name>e</spdx:name><spdx:licenseDeclared><spdx:WithExceptionOperator><spdx:member rdf:resource="http://spdx.org/licenses/GPL-2.0-only"/><spdx:licenseException rdf:resource="http://spdx.org/licenses/Classpath-exception-2.0"/></spdx:WithExceptionOperator></spdx:licenseDeclared></spdx:Package>` +
			`<spdx:Package><spdx:name>f</spdx:name><spdx:licenseDeclared><spdx:WithExceptionOperator><spdx:member rdf:resource="http://spdx.org/licenses/GPL-2.0-only"/><spdx:licenseException rdf:resource="http://example.test/exception"/></spdx:WithExceptionOperator></spdx:licenseDeclared></spdx:Package></rdf:RDF>`,
			[]meta.SBOMComponent{{Name: "e", Licences: []string{"GPL-2.0-only WITH Classpath-exception-2.0"}}, {Name: "f"}}},
		"a CDATA section and an escaped entity": {rdfHead + `<spdx:Package><spdx:name><![CDATA[<a> & ]]>b&amp;&#99;</spdx:name></spdx:Package></rdf:RDF>`,
			[]meta.SBOMComponent{{Name: "<a> & b&c"}}},
	} {
		t.Run(name, func(t *testing.T) {
			d := parseKind(t, kindRDF, tt.doc)
			if d.SpecVersion != "2.3" || !reflect.DeepEqual(d.Components, tt.want) {
				t.Errorf("got %+v\nwant %+v", d, tt.want)
			}
		})
	}
}

func TestParseCycloneDXXML(t *testing.T) {
	for name, tt := range map[string]struct {
		doc  string
		want Document
	}{
		"minimal": {`<bom xmlns="http://cyclonedx.org/schema/bom/1.2"/>`, Document{SpecVersion: "1.2"}},
		"a prefixed namespace": {`<c:bom xmlns:c="http://cyclonedx.org/schema/bom/1.7"><c:components><c:component type="library"><c:name>a</c:name></c:component></c:components></c:bom>`,
			Document{SpecVersion: "1.7", Components: []meta.SBOMComponent{{Name: "a"}}}},
		"legacy tools and nesting": {`<?xml version="1.0"?>` + "\n" + `<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
			<metadata><tools><tool><vendor>x</vendor></tool><tool><name>cdxgen</name><version>10</version></tool><tool><name>later</name></tool></tools>
				<component type="application"><name>app</name><version>9</version></component></metadata>
			<components>
				<component type="library"><components><component type="library"><name>child</name><version></version></component></components>
					<name>parent</name><licenses><license><name>Custom</name></license><license><id>MIT</id><url>u</url></license><expression>A OR B</expression></licenses></component>
				<component type="file"><name>f</name><components><component type="library"><name>in-file</name></component></components></component>
				<ext:component xmlns:ext="http://example.test/ext"><ext:name>not-a-component</ext:name></ext:component>
				<component type="library"><name>last</name><ext:name xmlns:ext="http://example.test/ext">other</ext:name><purl>pkg:last</purl></component>
			</components>
			<dependencies><dependency ref="a"><dependency ref="b"/></dependency></dependencies></bom>`,
			Document{SpecVersion: "1.4", Name: "app", Tool: "cdxgen 10", Components: []meta.SBOMComponent{
				{Name: "child"}, {Name: "parent", Licences: []string{"Custom", "MIT", "A OR B"}}, {Name: "in-file"}, {Name: "last", PURL: "pkg:last"},
			}}},
		"tools object": {cdxOpen + `<metadata><tools><services><service><name>svc</name></service></services><components><component type="application"><name>later</name></component></components></tools></metadata></bom>`,
			Document{SpecVersion: "1.6", Tool: "svc"}},
	} {
		t.Run(name, func(t *testing.T) {
			d := parseKind(t, kindCDXXML, tt.doc)
			tt.want.Format, tt.want.Encoding = "cyclonedx", "xml"
			if !reflect.DeepEqual(*d, tt.want) {
				t.Errorf("got %+v\nwant %+v", *d, tt.want)
			}
		})
	}
}

// spdx3Doc wraps elements in an SPDX 3.0.1 document with its markers.
func spdx3Doc(elements string) string {
	return `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1"},{"type":"SpdxDocument","spdxId":"u:doc","name":"doc"}` + elements + `]}`
}

func TestParseSPDX3(t *testing.T) {
	for name, tt := range map[string]struct {
		doc  string
		want []meta.SBOMComponent
	}{
		"minimal": {spdx3Doc(``), nil},
		"keyword spellings, subclasses and null": {spdx3Doc(`,{"@type":"ai_AIPackage","@id":"u:a","name":"model","software_packageVersion":null},{"type":"dataset_DatasetPackage","spdxId":"u:d","name":"data","software_packageUrl":null}`),
			[]meta.SBOMComponent{{Name: "model"}, {Name: "data"}}},
		"elements written in place": {spdx3Doc(`,{"type":"software_Sbom","spdxId":"u:s","rootElement":[{"type":"software_Package","spdxId":"u:p","name":"p","creationInfo":{"type":"CreationInfo","specVersion":"3.0.1"}}],"element":["u:p"]},` +
			`{"type":"Relationship","relationshipType":"hasDeclaredLicense","from":{"type":"software_Package","name":"q"},"to":[{"type":"simplelicensing_LicenseExpression","simplelicensing_licenseExpression":"MIT"},"https://spdx.org/licenses/ISC","https://spdx.org/rdf/3.0.1/terms/Licensing/NoAssertion","u:unknown"]}`),
			[]meta.SBOMComponent{{Name: "p"}, {Name: "q", Licences: []string{"MIT", "ISC"}}}},
		"a relationship with many targets": {spdx3Doc(`,{"type":"software_Package","spdxId":"u:p","name":"p"},{"type":"Relationship","relationshipType":"contains","from":"u:p","to":[` + strings.TrimSuffix(strings.Repeat(`"u:f",`, 5000), ",") + `]}`),
			[]meta.SBOMComponent{{Name: "p"}}},
		"concluded when nothing is declared": {spdx3Doc(`,{"type":"software_Package","spdxId":"u:p","name":"p"},{"type":"simplelicensing_LicenseExpression","spdxId":"u:l","simplelicensing_licenseExpression":"NONE"},{"type":"simplelicensing_LicenseExpression","spdxId":"u:m","simplelicensing_licenseExpression":"0BSD"},` +
			`{"type":"Relationship","relationshipType":"hasDeclaredLicense","from":"u:p","to":["u:l"]},{"type":"Relationship","relationshipType":"hasConcludedLicense","from":"u:p","to":["u:m"]},{"type":"Relationship","relationshipType":"hasConcludedLicense","from":"u:nobody","to":["u:m"]}`),
			[]meta.SBOMComponent{{Name: "p", Licences: []string{"0BSD"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			d := parseKind(t, kindSPDX, tt.doc)
			if d.SpecVersion != "3.0.1" || d.Name != "doc" || d.Encoding != "" || !reflect.DeepEqual(d.Components, tt.want) {
				t.Errorf("got %+v\nwant %+v", d, tt.want)
			}
		})
	}
	// 3.0.0 is read too, with its own context.
	d := parseKind(t, kindSPDX, strings.ReplaceAll(spdx3Doc(``), "3.0.1", "3.0.0"))
	if d.SpecVersion != "3.0.0" {
		t.Errorf("got %+v", d)
	}
}

// What each new parser refuses, and as what.
func TestParseKindsRefused(t *testing.T) {
	setVar(t, &maxComponents, 2000)
	setVar(t, &maxSPDX3Licences, 8000)
	deep := func(open, shut string, n int) string { return strings.Repeat(open, n) + strings.Repeat(shut, n) }
	many := strings.Repeat
	long := strings.Repeat("a", maxString+1)
	for name, tt := range map[string]struct {
		kind Kind
		doc  string
		is   error
		msg  string
	}{
		// Tag-value.
		"tv empty":                   {kindTagValue, ``, ErrUnsupported, "SPDXVersion"},
		"tv spdx 3":                  {kindTagValue, "SPDXVersion: SPDX-3.0\nSPDXID: SPDXRef-DOCUMENT\n", ErrUnsupported, "SPDX-3.0"},
		"tv no SPDXID":               {kindTagValue, "SPDXVersion: SPDX-2.3\n", ErrInvalid, "SPDXID"},
		"tv a package's SPDXID":      {kindTagValue, "SPDXVersion: SPDX-2.3\nPackageName: a\nSPDXID: SPDXRef-DOCUMENT\n", ErrInvalid, "SPDXID"},
		"tv SPDXVersion twice":       {kindTagValue, tvHead + "SPDXVersion: SPDX-2.2\n", ErrInvalid, "line 3: SPDXVersion: appears twice"},
		"tv SPDXID twice":            {kindTagValue, tvHead + "SPDXID: SPDXRef-DOCUMENT\n", ErrInvalid, "appears twice"},
		"tv DocumentName twice":      {kindTagValue, tvHead + "DocumentName: a\nDocumentName: b\n", ErrInvalid, "appears twice"},
		"tv version twice":           {kindTagValue, tvHead + "PackageName: a\nPackageVersion: 1\nPackageVersion: 2\n", ErrInvalid, "line 5: PackageVersion: appears twice"},
		"tv licence twice":           {kindTagValue, tvHead + "PackageName: a\nPackageLicenseDeclared: MIT\nPackageLicenseDeclared: ISC\n", ErrInvalid, "appears twice"},
		"tv field before a package":  {kindTagValue, tvHead + "PackageVersion: 1\n", ErrInvalid, "before any PackageName"},
		"tv nameless package":        {kindTagValue, tvHead + "PackageName:\n", ErrInvalid, "no name"},
		"tv not a tag":               {kindTagValue, tvHead + "just some text\n", ErrInvalid, "line 3: want a blank line"},
		"tv a tag with a space":      {kindTagValue, tvHead + "Package Name: a\n", ErrInvalid, "want a blank line"},
		"tv json":                    {kindTagValue, `{"spdxVersion":"SPDX-2.3"}`, ErrInvalid, "line 1"},
		"tv kept value over lines":   {kindTagValue, tvHead + "PackageName: <text>a\nb</text>\n", ErrInvalid, "over several lines"},
		"tv text after a block":      {kindTagValue, tvHead + "DocumentComment: <text>a</text> b\n", ErrInvalid, "text after </text>"},
		"tv text after a long block": {kindTagValue, tvHead + "DocumentComment: <text>a\n</text> b\n", ErrInvalid, "line 4: text after </text>"},
		"tv unclosed block":          {kindTagValue, tvHead + "DocumentComment: <text>a\nPackageName: a\n", ErrInvalid, "not closed"},
		"tv bad external ref":        {kindTagValue, tvHead + "PackageName: a\nExternalRef: purl pkg:a\n", ErrInvalid, "a category, a type and a locator"},
		"tv too many refs":           {kindTagValue, tvHead + "PackageName: a\n" + many("ExternalRef: SECURITY cpe23Type c\n", maxListed+1), ErrInvalid, "more than 1024 entries"},
		"tv long value":              {kindTagValue, tvHead + "PackageName: " + long + "\n", ErrInvalid, "4097 bytes"},
		"tv long line":               {kindTagValue, tvHead + "Comment: " + many("a", maxLine) + "\n", ErrInvalid, "line 3: a line of more than"},
		"tv NUL":                     {kindTagValue, tvHead + "PackageName: a\x00b\n", ErrInvalid, "NUL"},
		"tv not UTF-8":               {kindTagValue, tvHead + "PackageName: \xff\n", ErrInvalid, "UTF-8"},
		"tv too many packages":       {kindTagValue, tvHead + many("PackageName: a\n", maxComponents+1), ErrTooLarge, "components"},

		// XML, whichever the format.
		"xml empty":                    {kindCDXXML, ``, ErrInvalid, "EOF"},
		"xml not xml":                  {kindCDXXML, `{"bomFormat":"CycloneDX"}`, ErrInvalid, "text before the root element"},
		"xml DOCTYPE":                  {kindCDXXML, `<!DOCTYPE bom>` + cdxOpen + `</bom>`, ErrInvalid, "DOCTYPE"},
		"xml external entity":          {kindCDXXML, `<!DOCTYPE bom [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + cdxOpen + `<metadata><component><name>&x;</name></component></metadata></bom>`, ErrInvalid, "DOCTYPE"},
		"xml entity expansion":         {kindRDF, `<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>` + rdfHead + `</rdf:RDF>`, ErrInvalid, "DOCTYPE"},
		"xml directive inside":         {kindCDXXML, cdxOpen + `<!ELEMENT a (b)></bom>`, ErrInvalid, "DOCTYPE"},
		"xml undefined entity":         {kindCDXXML, cdxOpen + `<metadata><component><name>&x;</name></component></metadata></bom>`, ErrInvalid, "invalid character entity"},
		"xml another encoding":         {kindCDXXML, `<?xml version="1.0" encoding="ISO-8859-1"?>` + cdxOpen + `</bom>`, ErrInvalid, "encoding"},
		"xml not UTF-8":                {kindCDXXML, cdxOpen + "<!-- \xff --></bom>", ErrInvalid, "UTF-8"},
		"xml unclosed":                 {kindCDXXML, cdxOpen + `<components>`, ErrInvalid, "EOF"},
		"xml mismatched":               {kindCDXXML, cdxOpen + `<components></metadata></bom>`, ErrInvalid, "closed by"},
		"xml second root":              {kindCDXXML, cdxOpen + `</bom>` + cdxOpen + `</bom>`, ErrInvalid, "data after the document"},
		"xml text after":               {kindRDF, rdfHead + `</rdf:RDF>x`, ErrInvalid, "data after the document"},
		"xml attribute twice":          {kindCDXXML, cdxOpen + `<components><component type="file" type="library"><name>a</name></component></components></bom>`, ErrInvalid, `attribute "type" appears twice`},
		"xml attribute twice by alias": {kindRDF, `<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:r2="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#"><spdx:SpdxDocument rdf:about="a" r2:about="http://x#SPDXRef-DOCUMENT"/></rdf:RDF>`, ErrInvalid, `attribute "about" appears twice`},
		"xml too deep":                 {kindCDXXML, cdxOpen + deep("<a>", "</a>", maxDepth) + `</bom>`, ErrInvalid, "nested deeper than 64 levels"},
		"xml too deep in a component":  {kindCDXXML, cdxOpen + `<components>` + deep(`<component type="library"><name>a</name><components>`, `</components></component>`, maxDepth/2) + `</components></bom>`, ErrInvalid, "nested deeper"},
		"xml long tag":                 {kindCDXXML, cdxOpen + `<a ` + many(`x="" `, maxTag/5) + `/></bom>`, ErrInvalid, "a tag of more than"},
		"xml long attribute":           {kindRDF, rdfHead + `<spdx:Package rdf:about="` + many("a", maxTag) + `"/></rdf:RDF>`, ErrInvalid, "a tag of more than"},
		"xml long end tag":             {kindCDXXML, cdxOpen + `</bom` + many(" ", maxTag) + `>`, ErrInvalid, "a tag of more than"},
		"xml long text":                {kindCDXXML, cdxOpen + `<components><component type="library"><name>` + long + `</name></component></components></bom>`, ErrInvalid, "more than 4096 bytes"},
		"xml long text in pieces":      {kindCDXXML, cdxOpen + `<components><component type="library"><name>` + many("a<!-- -->", maxString+1) + `</name></component></components></bom>`, ErrInvalid, "more than 4096 bytes"},
		"xml NUL":                      {kindCDXXML, cdxOpen + `<components><component type="library"><name>a&#0;b</name></component></components></bom>`, ErrInvalid, "illegal character"},

		// CycloneDX XML.
		"cdx wrong root":           {kindCDXXML, `<sbom xmlns="http://cyclonedx.org/schema/bom/1.6"/>`, ErrInvalid, "root element is <sbom>"},
		"cdx no namespace":         {kindCDXXML, `<bom/>`, ErrInvalid, "want <bom> in"},
		"cdx rdf":                  {kindCDXXML, rdfHead + `</rdf:RDF>`, ErrInvalid, "root element is <RDF>"},
		"cdx old version":          {kindCDXXML, `<bom xmlns="http://cyclonedx.org/schema/bom/1.1"/>`, ErrUnsupported, `"1.1"`},
		"cdx future version":       {kindCDXXML, `<bom xmlns="http://cyclonedx.org/schema/bom/2.0"/>`, ErrUnsupported, `"2.0"`},
		"cdx components twice":     {kindCDXXML, cdxOpen + `<components/><components/></bom>`, ErrInvalid, "components: appears twice"},
		"cdx metadata twice":       {kindCDXXML, cdxOpen + `<metadata/><metadata/></bom>`, ErrInvalid, "appears twice"},
		"cdx name twice":           {kindCDXXML, cdxOpen + `<components><component type="library"><name>a</name><name>b</name></component></components></bom>`, ErrInvalid, "name: appears twice"},
		"cdx purl twice":           {kindCDXXML, cdxOpen + `<components><component type="library"><name>a</name><purl>a</purl><purl>b</purl></component></components></bom>`, ErrInvalid, "appears twice"},
		"cdx licence id twice":     {kindCDXXML, cdxOpen + `<components><component type="library"><name>a</name><licenses><license><id>MIT</id><id>ISC</id></license></licenses></component></components></bom>`, ErrInvalid, "appears twice"},
		"cdx nameless component":   {kindCDXXML, cdxOpen + `<components><component type="library"/></components></bom>`, ErrInvalid, "no name"},
		"cdx nameless file":        {kindCDXXML, cdxOpen + `<components><component type="file"/></components></bom>`, ErrInvalid, "no name"},
		"cdx element in a name":    {kindCDXXML, cdxOpen + `<components><component type="library"><name>a<b/></name></component></components></bom>`, ErrInvalid, "want text, got <b>"},
		"cdx empty licence":        {kindCDXXML, cdxOpen + `<components><component type="library"><name>a</name><licenses><license><url>u</url></license></licenses></component></components></bom>`, ErrInvalid, "no id, name or expression"},
		"cdx empty expression":     {kindCDXXML, cdxOpen + `<components><component type="library"><name>a</name><licenses><expression/></licenses></component></components></bom>`, ErrInvalid, "no id, name or expression"},
		"cdx too many licences":    {kindCDXXML, cdxOpen + `<components><component type="library"><name>a</name><licenses>` + many(`<expression>MIT</expression>`, meta.MaxSBOMComponentLicences+1) + `</licenses></component></components></bom>`, ErrInvalid, "more than 32 entries"},
		"cdx too many components":  {kindCDXXML, cdxOpen + `<components>` + many(`<component type="library"><name>a</name></component>`, maxComponents+1) + `</components></bom>`, ErrTooLarge, "components"},
		"cdx json as xml is 1.6":   {kindCDXXML, `<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:x="http://cyclonedx.org/schema/bom/1.6"><x:components><x:component type="library"/></x:components></bom>`, ErrInvalid, "no name"},
		"cdx xml sent as json":     {Kind{Format: meta.SBOMFormatCycloneDX}, cdxOpen + `</bom>`, ErrInvalid, "invalid character"},
		"cdx has no tag-value":     {Kind{meta.SBOMFormatCycloneDX, meta.SBOMEncodingTagValue}, `x`, ErrUnsupported, "cyclonedx tag-value"},
		"spdx has no plain xml":    {Kind{meta.SBOMFormatSPDX, meta.SBOMEncodingXML}, `<x/>`, ErrUnsupported, "spdx xml"},
		"an unknown encoding":      {Kind{meta.SBOMFormatSPDX, "yaml"}, `x`, ErrUnsupported, "spdx yaml"},
		"cdx json sent as xml":     {kindCDXXML, string(readFixture(t, "syft-cyclonedx.json")), ErrInvalid, "text before the root element"},
		"cdx xml sent as rdf":      {kindRDF, string(readFixture(t, "syft-cyclonedx.xml")), ErrInvalid, "root element is <bom>"},
		"tag-value sent as rdf":    {kindRDF, string(readFixture(t, "syft-spdx.spdx")), ErrInvalid, "text before the root element"},
		"rdf sent as tag-value":    {kindTagValue, string(readFixture(t, "spdx-2.3.rdf.xml")), ErrInvalid, "line 1"},
		"spdx 3 sent as tag-value": {kindTagValue, string(readFixture(t, "spdx-3.0.1.json")), ErrInvalid, "line 1"},

		// SPDX RDF/XML.
		"rdf wrong root":             {kindRDF, `<RDF xmlns="http://example.test/"/>`, ErrInvalid, "root element is <RDF>"},
		"rdf undeclared prefix":      {kindRDF, `<rdf:RDF/>`, ErrInvalid, "root element is <RDF>"},
		"rdf no document":            {kindRDF, rdfOpen + `<spdx:Package><spdx:name>a</spdx:name></spdx:Package></rdf:RDF>`, ErrInvalid, "no SpdxDocument"},
		"rdf two documents":          {kindRDF, rdfHead + rdfDoc + `</rdf:RDF>`, ErrInvalid, "more than one SpdxDocument"},
		"rdf wrong document id":      {kindRDF, rdfOpen + `<spdx:SpdxDocument rdf:about="http://x#SPDXRef-OTHER"><spdx:specVersion>SPDX-2.3</spdx:specVersion></spdx:SpdxDocument></rdf:RDF>`, ErrInvalid, "SPDXRef-DOCUMENT"},
		"rdf no version":             {kindRDF, rdfOpen + `<spdx:SpdxDocument rdf:about="http://x#SPDXRef-DOCUMENT" spdx:name="d"/></rdf:RDF>`, ErrUnsupported, "specVersion"},
		"rdf old version":            {kindRDF, rdfOpen + `<spdx:SpdxDocument rdf:about="http://x#SPDXRef-DOCUMENT" spdx:specVersion="SPDX-2.1"/></rdf:RDF>`, ErrUnsupported, "SPDX-2.1"},
		"rdf version twice":          {kindRDF, rdfOpen + `<spdx:SpdxDocument rdf:about="http://x#SPDXRef-DOCUMENT" spdx:specVersion="SPDX-2.3"><spdx:specVersion>SPDX-2.2</spdx:specVersion></spdx:SpdxDocument></rdf:RDF>`, ErrInvalid, "specVersion: appears twice"},
		"rdf untyped package":        {kindRDF, rdfHead + `<rdf:Description rdf:about="http://x#p"><rdf:type rdf:resource="http://spdx.org/rdf/terms#Package"/><spdx:name>a</spdx:name></rdf:Description></rdf:RDF>`, ErrInvalid, "is not read: write it as a <Package> element"},
		"rdf untyped by attribute":   {kindRDF, rdfHead + `<rdf:Description rdf:type="http://spdx.org/rdf/terms#Package" spdx:name="a"/></rdf:RDF>`, ErrInvalid, "is not read"},
		"rdf untyped document":       {kindRDF, rdfOpen + `<rdf:Description rdf:about="http://x#SPDXRef-DOCUMENT"><spdx:specVersion>SPDX-2.3</spdx:specVersion><rdf:type rdf:resource="http://spdx.org/rdf/terms#SpdxDocument"/></rdf:Description></rdf:RDF>`, ErrInvalid, "is not read"},
		"rdf nested untyped package": {kindRDF, rdfHead + `<spdx:Relationship><spdx:relatedSpdxElement><rdf:Description><rdf:type rdf:resource="http://spdx.org/rdf/terms#Package"/></rdf:Description></spdx:relatedSpdxElement></spdx:Relationship></rdf:RDF>`, ErrInvalid, "is not read"},
		"rdf package twice":          {kindRDF, rdfHead + many(`<spdx:Package rdf:about="http://x#p"><spdx:name>a</spdx:name></spdx:Package>`, 2) + `</rdf:RDF>`, ErrInvalid, "described twice"},
		"rdf name twice":             {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name><spdx:name>b</spdx:name></spdx:Package></rdf:RDF>`, ErrInvalid, "name: appears twice"},
		"rdf name twice by attr":     {kindRDF, rdfHead + `<spdx:Package spdx:name="a"><spdx:name>b</spdx:name></spdx:Package></rdf:RDF>`, ErrInvalid, "name: appears twice"},
		"rdf licence twice":          {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name>` + many(`<spdx:licenseDeclared rdf:resource="http://spdx.org/licenses/MIT"/>`, 2) + `</spdx:Package></rdf:RDF>`, ErrInvalid, "licenseDeclared: appears twice"},
		"rdf two licence nodes":      {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name><spdx:licenseDeclared>` + many(`<spdx:ListedLicense><spdx:licenseId>MIT</spdx:licenseId></spdx:ListedLicense>`, 2) + `</spdx:licenseDeclared></spdx:Package></rdf:RDF>`, ErrInvalid, "more than one licence"},
		"rdf licence id twice":       {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name><spdx:licenseDeclared><spdx:ListedLicense><spdx:licenseId>MIT</spdx:licenseId><spdx:licenseId>ISC</spdx:licenseId></spdx:ListedLicense></spdx:licenseDeclared></spdx:Package></rdf:RDF>`, ErrInvalid, "appears twice"},
		"rdf nameless package":       {kindRDF, rdfHead + `<spdx:Package><spdx:versionInfo>1</spdx:versionInfo></spdx:Package></rdf:RDF>`, ErrInvalid, "no name"},
		"rdf element in a name":      {kindRDF, rdfHead + `<spdx:Package><spdx:name><spdx:Package/></spdx:name></spdx:Package></rdf:RDF>`, ErrInvalid, "want text, got <Package>"},
		"rdf too many refs":          {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name>` + many(`<spdx:externalRef/>`, maxListed+1) + `</spdx:Package></rdf:RDF>`, ErrInvalid, "more than 1024 entries"},
		"rdf too many members":       {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name><spdx:licenseDeclared><spdx:ConjunctiveLicenseSet>` + many(`<spdx:member rdf:resource="http://spdx.org/licenses/MIT"/>`, maxListed+1) + `</spdx:ConjunctiveLicenseSet></spdx:licenseDeclared></spdx:Package></rdf:RDF>`, ErrInvalid, "more than 1024 entries"},
		"rdf long licence set":       {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name><spdx:licenseDeclared><spdx:ConjunctiveLicenseSet>` + many(`<spdx:member rdf:resource="http://spdx.org/licenses/GPL-2.0-only"/>`, maxListed) + `</spdx:ConjunctiveLicenseSet></spdx:licenseDeclared></spdx:Package></rdf:RDF>`, ErrInvalid, "want at most 4096"},
		"rdf deep licence sets":      {kindRDF, rdfHead + `<spdx:Package><spdx:name>a</spdx:name><spdx:licenseDeclared>` + deep(`<spdx:ConjunctiveLicenseSet><spdx:member>`, `</spdx:member></spdx:ConjunctiveLicenseSet>`, maxDepth/2) + `</spdx:licenseDeclared></spdx:Package></rdf:RDF>`, ErrInvalid, "nested deeper"},
		"rdf too many packages":      {kindRDF, rdfHead + many(`<spdx:Package><spdx:name>a</spdx:name></spdx:Package>`, maxComponents+1) + `</rdf:RDF>`, ErrTooLarge, "components"},

		// SPDX 3 JSON-LD.
		"spdx3 no graph":                       {kindSPDX, `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}`, ErrInvalid, "no SpdxDocument element"},
		"spdx3 one element, no graph":          {kindSPDX, `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","type":"SpdxDocument","spdxId":"u:d"}`, ErrInvalid, "no SpdxDocument element in @graph"},
		"spdx3 no context":                     {kindSPDX, `{"@graph":[{"type":"CreationInfo","specVersion":"3.0.1"},{"type":"SpdxDocument"}]}`, ErrInvalid, `@context is ""`},
		"spdx3 another context":                {kindSPDX, strings.Replace(spdx3Doc(``), "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "https://example.test/context.jsonld", 1), ErrInvalid, "@context is"},
		"spdx3 several contexts":               {kindSPDX, strings.Replace(spdx3Doc(``), `"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"`, `["https://spdx.org/rdf/3.0.1/spdx-context.jsonld",{"name":"@id"}]`, 1), ErrInvalid, "@context: want a string"},
		"spdx3 context of another version":     {kindSPDX, strings.Replace(spdx3Doc(``), `"specVersion":"3.0.1"`, `"specVersion":"3.0.0"`, 1), ErrInvalid, "@context is"},
		"spdx3 future version":                 {kindSPDX, strings.ReplaceAll(spdx3Doc(``), "3.0.1", "3.1.0"), ErrUnsupported, `"3.1.0"`},
		"spdx3 two versions":                   {kindSPDX, spdx3Doc(`,{"type":"CreationInfo","specVersion":"3.0.0"}`), ErrInvalid, "specVersion is both"},
		"spdx3 no creation info":               {kindSPDX, `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"SpdxDocument"}]}`, ErrInvalid, "no CreationInfo"},
		"spdx3 creation info without version":  {kindSPDX, spdx3Doc(`,{"type":"CreationInfo"}`), ErrInvalid, "no specVersion"},
		"spdx3 two documents":                  {kindSPDX, spdx3Doc(`,{"type":"SpdxDocument","spdxId":"u:other"}`), ErrInvalid, "more than one SpdxDocument"},
		"spdx3 mixed with spdx 2":              {kindSPDX, `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",` + spdx3Doc(``)[1:], ErrInvalid, "both SPDX 2 and SPDX 3"},
		"spdx3 graph twice":                    {kindSPDX, strings.TrimSuffix(spdx3Doc(``), "}") + `,"@graph":[]}`, ErrInvalid, `"@graph" appears twice`},
		"spdx3 untyped element":                {kindSPDX, spdx3Doc(`,{"spdxId":"u:x","name":"x"}`), ErrInvalid, "element has no type"},
		"spdx3 type twice":                     {kindSPDX, spdx3Doc(`,{"type":"software_File","@type":"software_Package","name":"x"}`), ErrInvalid, "the type is given twice"},
		"spdx3 id twice":                       {kindSPDX, spdx3Doc(`,{"type":"software_Package","spdxId":"u:a","@id":"u:b","name":"x"}`), ErrInvalid, "the id is given twice"},
		"spdx3 element not an object":          {kindSPDX, spdx3Doc(`,"u:x"`), ErrInvalid, "want an object"},
		"spdx3 nameless package":               {kindSPDX, spdx3Doc(`,{"type":"software_Package","spdxId":"u:p"}`), ErrInvalid, "no name"},
		"spdx3 package twice":                  {kindSPDX, spdx3Doc(many(`,{"type":"software_Package","spdxId":"u:p","name":"p"}`, 2)), ErrInvalid, "described twice"},
		"spdx3 licence twice":                  {kindSPDX, spdx3Doc(many(`,{"type":"simplelicensing_LicenseExpression","spdxId":"u:l","simplelicensing_licenseExpression":"MIT"}`, 2)), ErrInvalid, "described twice"},
		"spdx3 from a number":                  {kindSPDX, spdx3Doc(`,{"type":"Relationship","from":1}`), ErrInvalid, "want a string or an object"},
		"spdx3 from an array":                  {kindSPDX, spdx3Doc(`,{"type":"Relationship","from":["u:p"]}`), ErrInvalid, "want a string or an object"},
		"spdx3 too many licences":              {kindSPDX, spdx3Doc(`,{"type":"software_Package","spdxId":"u:p","name":"p"},{"type":"Relationship","relationshipType":"hasDeclaredLicense","from":"u:p","to":[` + strings.TrimSuffix(many(`"https://spdx.org/licenses/MIT",`, meta.MaxSBOMComponentLicences+1), ",") + `]}`), ErrInvalid, "more than 32 licences"},
		"spdx3 too many licence elements":      {kindSPDX, spdx3Doc(many(`,{"type":"simplelicensing_LicenseExpression","simplelicensing_licenseExpression":"MIT"}`, maxSPDX3Licences+1)), ErrTooLarge, "licence elements"},
		"spdx3 too many licence relationships": {kindSPDX, spdx3Doc(many(`,{"type":"Relationship","relationshipType":"hasConcludedLicense","from":"u:p","to":["u:a","u:b","u:c","u:d"]}`, maxSPDX3Licences/4+1)), ErrTooLarge, "licence relationships"},
		"spdx3 too many packages":              {kindSPDX, spdx3Doc(many(`,{"type":"software_Package","name":"p"}`, maxComponents+1)), ErrTooLarge, "components"},
		"spdx3 elements nested too deep":       {kindSPDX, spdx3Doc(`,` + deep(`{"type":"Relationship","from":`, `}`, maxDepth)[:len(`{"type":"Relationship","from":`)*maxDepth] + `"u:x"` + many("}", maxDepth)), ErrInvalid, "nested deeper"},
		"spdx3 long id":                        {kindSPDX, spdx3Doc(`,{"type":"software_Package","name":"p","spdxId":"` + long + `"}`), ErrInvalid, "4097 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := ParseKind(tt.kind, strings.NewReader(tt.doc))
			if d != nil || !errors.Is(err, tt.is) || !strings.Contains(fmt.Sprint(err), tt.msg) {
				t.Errorf("= %+v, %v; want %v containing %q", d, err, tt.is, tt.msg)
			}
			// A refusal for size is one for the document too.
			if err != nil && !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUnsupported) {
				t.Errorf("err = %v, neither ErrInvalid nor ErrUnsupported", err)
			}
		})
	}
}

// A document just past the size bound is refused in every encoding, and a
// reader's own failure is passed on as it is.
func TestParseKindsSizeAndReaderErrors(t *testing.T) {
	setVar(t, &maxDocumentBytes, 1<<20)
	boom := errors.New("boom")
	for name, tt := range map[string]struct {
		kind       Kind
		head, tail string
	}{
		"tag-value":     {kindTagValue, tvHead + "DocumentComment: <text>", "</text>\n"},
		"rdf":           {kindRDF, rdfHead + "<!--", "--></rdf:RDF>"},
		"cyclonedx xml": {kindCDXXML, cdxOpen + "<metadata><timestamp>", "</timestamp></metadata></bom>"},
		"spdx 3":        {kindSPDX, strings.TrimSuffix(spdx3Doc(``), "}") + `,"x":"`, `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			fill := maxDocumentBytes - int64(len(tt.head)+len(tt.tail))
			doc := func(n int64) io.Reader {
				return io.MultiReader(strings.NewReader(tt.head), io.LimitReader(repeatReader('a'), n), strings.NewReader(tt.tail))
			}
			if d, err := ParseKind(tt.kind, doc(fill)); err != nil || d == nil {
				t.Errorf("a document of the largest size = %v", err)
			}
			if d, err := ParseKind(tt.kind, doc(fill+1)); d != nil || !errors.Is(err, ErrTooLarge) {
				t.Errorf("one byte more = %+v, %v", d, err)
			}
			d, err := ParseKind(tt.kind, io.MultiReader(strings.NewReader(tt.head), iotest.ErrReader(boom)))
			if d != nil || !errors.Is(err, boom) || errors.Is(err, ErrInvalid) {
				t.Errorf("reader error = %+v, %v", d, err)
			}
		})
	}
}

// A start tag is read whole by encoding/xml, which allocates each
// attribute: the guard stops a document that is one tag of megabytes of
// attributes before the decoder has read more than maxTag of it.
func TestXMLAttributeFloodIsBounded(t *testing.T) {
	read := &countingReader{r: io.MultiReader(strings.NewReader(cdxOpen+`<a `), io.LimitReader(repeatString(`x="" `), 16<<20))}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	d, err := ParseKind(kindCDXXML, read)
	runtime.ReadMemStats(&after)
	if d != nil || !errors.Is(err, ErrInvalid) || !strings.Contains(fmt.Sprint(err), "a tag of more than") {
		t.Fatalf("= %+v, %v", d, err)
	}
	// The decoder reads through a 4 KiB buffer; nothing beyond the tag
	// bound and one buffer was asked for, or allocated for.
	if read.n > maxTag+(64<<10) {
		t.Errorf("read %d bytes of a flooded tag, want about %d", read.n, maxTag)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Errorf("allocated %d bytes refusing a flooded tag", grew)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// repeatString reads s over and over, forever.
type repeatString string

func (s repeatString) Read(p []byte) (int, error) {
	n := 0
	for n+len(s) <= len(p) {
		n += copy(p[n:], s)
	}
	if n == 0 {
		n = copy(p, s[:len(p)])
	}
	return n, nil
}

// The guard follows the decoder's lexing: markup that is not a tag does
// not count toward a tag's length, whatever it holds.
func TestTagGuard(t *testing.T) {
	big := strings.Repeat(`a="'>" `, maxTag/4)
	for name, doc := range map[string]string{
		"a long comment":                `<r><!-- ` + big + ` --></r>`,
		"a comment that opens a tag":    `<r><!-- <a ` + big + ` --></r>`,
		"a comment like an empty one":   `<r><!--> <![ ` + big + ` --></r>`,
		"a long CDATA section":          `<r><![CDATA[ <a ` + big + ` ]]></r>`,
		"a long processing instruction": `<r><?pi <a ` + big + ` ?></r>`,
		"long text":                     `<r>` + strings.Repeat("a > b ' \" ", maxTag) + `</r>`,
		"many short tags":               `<r>` + strings.Repeat(`<a b=">" c='"'/>`, maxTag) + `</r>`,
		"a tag at the bound":            `<r ` + strings.Repeat("a", maxTag-len(`<r =""/>`)) + `=""/>`,
	} {
		if _, err := io.Copy(io.Discard, &tagGuard{r: iotest.OneByteReader(strings.NewReader(doc))}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"a tag past the bound":           `<r ` + strings.Repeat("a", maxTag-len(`<r =""/>`)+1) + `=""/>`,
		"attributes":                     `<r ` + big + `/>`,
		"one attribute value":            `<r a="` + strings.Repeat(">", maxTag) + `"/>`,
		"after a comment":                `<!-- "' --><r ` + big + `/>`,
		"after a comment like an empty":  `<!--> <![ --><r ` + big + `/>`,
		"after a CDATA section":          `<r><![CDATA[ "' ]]><a ` + big + `/></r>`,
		"after a processing instruction": `<?xml version="1.0"?><r ` + big + `/>`,
		"after quotes in text":           `<r>"'<a ` + big + `/></r>`,
		"an end tag":                     `<r></r` + strings.Repeat(" ", maxTag) + `>`,
	} {
		if _, err := io.Copy(io.Discard, &tagGuard{r: strings.NewReader(doc)}); !errors.Is(err, errLongTag) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// An upload of each kind is stored as received, under its own media type,
// and its facts are the bytes sent.
func TestUploadOtherEncodings(t *testing.T) {
	e := newUploadEnv(t)
	const path = "/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0"
	for file, tt := range map[string]struct {
		mediaType, version string
		components         int
	}{
		"syft-spdx.spdx":     {MediaTypeSPDXTagValue + "; charset=utf-8", "2.3", 5},
		"spdx-2.3.rdf.xml":   {MediaTypeSPDXRDF, "2.3", 4},
		"spdx-3.0.1.json":    {MediaTypeSPDX + "; version=3.0.1", "3.0.1", 4},
		"syft-cyclonedx.xml": {MediaTypeCycloneDXXML + "; version=1.7", "1.7", 4},
	} {
		t.Run(file, func(t *testing.T) {
			doc := readFixture(t, file)
			k := kindFixtures[file]
			rec, s := e.put(t, path, tokenWrite, tt.mediaType, bytes.NewReader(doc))
			if rec.Code != http.StatusCreated {
				t.Fatalf("upload = %d %s", rec.Code, rec.Body)
			}
			if s.Format != k.Format || s.SpecVersion != tt.version || s.MediaType != MediaType(k.Format, k.Encoding) || s.Components != tt.components ||
				s.DocumentDigest != blob.Sum(doc).String() || s.DocumentSize != int64(len(doc)) {
				t.Errorf("summary = %+v", s)
			}
			rows, err := e.store.ListSBOMsByDigest(t.Context(), blob.Sum([]byte("tarball")))
			if err != nil {
				t.Fatal(err)
			}
			var row meta.SBOM
			for _, r := range rows {
				if r.ID == s.ID {
					row = r
				}
			}
			if row.Encoding != k.Encoding || row.Format != k.Format {
				t.Errorf("stored = %+v", row)
			}
			// Again: the same row.
			if rec, again := e.put(t, path, tokenWrite, tt.mediaType, bytes.NewReader(doc)); rec.Code != http.StatusOK || again.ID != s.ID {
				t.Errorf("repeat = %d %+v", rec.Code, again)
			}
			// The same bytes under another kind's media type are refused.
			for _, other := range MediaTypes() {
				if o, _ := KindForMediaType(other); o == k {
					continue
				}
				if rec, _ := e.put(t, path, tokenWrite, other, bytes.NewReader(doc)); rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnsupportedMediaType {
					t.Errorf("sent as %s = %d %s", other, rec.Code, rec.Body)
				}
			}
		})
	}
	rows, err := e.store.ListSBOMsByDigest(t.Context(), blob.Sum([]byte("tarball")))
	if err != nil || len(rows) != 4 {
		t.Fatalf("stored %d rows, %v", len(rows), err)
	}
	setVar(t, &maxDocumentBytes, 1<<20)
	setVar(t, &maxComponents, 2000)
	for name, tt := range map[string]struct {
		contentType, body string
		status            int
		message           string
	}{
		"plain xml":             {"application/xml", cdxOpen + `</bom>`, http.StatusUnsupportedMediaType, MediaTypeCycloneDXXML},
		"plain text":            {"text/plain", tvHead, http.StatusUnsupportedMediaType, MediaTypeSPDXTagValue},
		"a DOCTYPE":             {MediaTypeCycloneDXXML, `<!DOCTYPE bom [<!ENTITY x SYSTEM "http://127.0.0.1:1/">]>` + cdxOpen + `</bom>`, http.StatusBadRequest, "DOCTYPE"},
		"old cyclonedx xml":     {MediaTypeCycloneDXXML, `<bom xmlns="http://cyclonedx.org/schema/bom/1.0"/>`, http.StatusUnsupportedMediaType, "CycloneDX version"},
		"old rdf":               {MediaTypeSPDXRDF, strings.Replace(rdfHead, "SPDX-2.3", "SPDX-1.2", 1) + `</rdf:RDF>`, http.StatusUnsupportedMediaType, "SPDX-1.2"},
		"spdx 3.1":              {MediaTypeSPDX, strings.ReplaceAll(spdx3Doc(``), "3.0.1", "3.1.0"), http.StatusUnsupportedMediaType, "3.1.0"},
		"tag-value too large":   {MediaTypeSPDXTagValue, tvHead + "Comment: <text>" + strings.Repeat("a", int(maxDocumentBytes)), http.StatusRequestEntityTooLarge, "too large"},
		"xml too many packages": {MediaTypeCycloneDXXML, cdxOpen + `<components>` + strings.Repeat(`<component type="library"><name>a</name></component>`, maxComponents+1) + `</components></bom>`, http.StatusRequestEntityTooLarge, "components"},
	} {
		t.Run(name, func(t *testing.T) {
			rec, _ := e.put(t, path, tokenWrite, tt.contentType, strings.NewReader(tt.body))
			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.message) {
				t.Errorf("= %d %s; want %d containing %q", rec.Code, rec.Body, tt.status, tt.message)
			}
		})
	}
	if rows, _ := e.store.ListSBOMsByDigest(t.Context(), blob.Sum([]byte("tarball"))); len(rows) != 4 {
		t.Errorf("a refused upload stored a row: %d rows", len(rows))
	}
}

// An attestation's predicate is JSON: an SPDX 3 predicate is stored, by
// the SPDX predicate type.
func TestIngestStatementSPDX3(t *testing.T) {
	in, _, _ := newIngester(t)
	d := blob.Sum([]byte("tarball"))
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
	row, created, err := in.IngestStatement(t.Context(), c, d, statement(t, PredicateSPDX+"/v3.0.1", readFixture(t, "spdx-3.0.1.json"), map[string]string{"sha256": d.Hex()}), "ci")
	if err != nil || !created || row.SpecVersion != "3.0.1" || row.Encoding != meta.SBOMEncodingJSON || row.Components != 4 {
		t.Fatalf("= %+v, %v, %v", row, created, err)
	}
}
