package sbom

import (
	"bytes"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The fixtures are syft's output for a directory holding an npm lockfile
// (acme-app with @acme/util and left-pad) and a requirements.txt
// (requests); see testdata/README.
func TestParseSyftFixtures(t *testing.T) {
	want := []meta.SBOMComponent{
		{Name: "@acme/util", Version: "2.0.0", PURL: "pkg:npm/%40acme/util@2.0.0"},
		{Name: "acme-app", Version: "1.0.0", PURL: "pkg:npm/acme-app@1.0.0", Licences: []string{"MIT"}},
		{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Licences: []string{"WTFPL"}},
		{Name: "requests", Version: "2.32.3", PURL: "pkg:pypi/requests@2.32.3"},
	}
	t.Run("cyclonedx", func(t *testing.T) {
		d, err := Parse(meta.SBOMFormatCycloneDX, bytes.NewReader(readFixture(t, "syft-cyclonedx.json")))
		if err != nil {
			t.Fatal(err)
		}
		w := append([]meta.SBOMComponent(nil), want...)
		w[0].Licences = []string{"Apache-2.0 OR MIT"}
		if d.Format != meta.SBOMFormatCycloneDX || d.SpecVersion != "1.7" || d.Name != "/work/acme-app" || d.Tool != "syft [not provided]" {
			t.Errorf("document = %+v", d)
		}
		if !reflect.DeepEqual(d.Components, w) {
			t.Errorf("components = %+v\nwant %+v", d.Components, w)
		}
	})
	t.Run("spdx", func(t *testing.T) {
		d, err := Parse(meta.SBOMFormatSPDX, bytes.NewReader(readFixture(t, "syft-spdx.json")))
		if err != nil {
			t.Fatal(err)
		}
		w := append([]meta.SBOMComponent(nil), want...)
		w[0].Licences = []string{"(Apache-2.0 OR MIT)"}
		w = append(w, meta.SBOMComponent{Name: "/work/acme-app"}) // The directory syft scanned.
		if d.Format != meta.SBOMFormatSPDX || d.SpecVersion != "2.3" || d.Name != "/work/acme-app" || d.Tool != "syft-[not provided]" {
			t.Errorf("document = %+v", d)
		}
		if !reflect.DeepEqual(d.Components, w) {
			t.Errorf("components = %+v\nwant %+v", d.Components, w)
		}
	})
}

// A reader that returns one byte at a time exercises every buffer boundary
// of the decoder and of the UTF-8 check.
func TestParseOneByteReads(t *testing.T) {
	for format, file := range map[string]string{meta.SBOMFormatCycloneDX: "syft-cyclonedx.json", meta.SBOMFormatSPDX: "syft-spdx.json"} {
		b := readFixture(t, file)
		want, err := Parse(format, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(format, iotest.OneByteReader(bytes.NewReader(b)))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s one byte at a time: %+v, %v", format, got, err)
		}
	}
}

func TestParseCycloneDX(t *testing.T) {
	for name, tt := range map[string]struct {
		doc  string
		want Document
	}{
		"minimal": {`{"bomFormat":"CycloneDX","specVersion":"1.2"}`, Document{Format: "cyclonedx", SpecVersion: "1.2"}},
		"legacy tools and nesting": {`{"specVersion":"1.4","bomFormat":"CycloneDX",
			"metadata":{"tools":[{"vendor":"x","name":null},{"name":"cdxgen","version":"10"}],"component":{"type":"application","name":"app"}},
			"components":[{"components":[{"name":"child","version":null,"purl":null}],"name":"parent","licenses":[{"license":{"name":"Custom"}},{"license":{"id":"MIT","url":"u"}}]},
				{"type":"file","name":"f","components":[{"name":"in-file"}]}],
			"dependencies":[{"ref":"a","dependsOn":[1,2.5,true,false,null,{"x":[]}]}]}`,
			Document{Format: "cyclonedx", SpecVersion: "1.4", Name: "app", Tool: "cdxgen 10", Components: []meta.SBOMComponent{
				{Name: "child"}, {Name: "parent", Licences: []string{"Custom", "MIT"}}, {Name: "in-file"},
			}}},
		"tools object": {`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"services":[{"name":"svc"}],"components":[{"name":"later"}],"other":1}}}`,
			Document{Format: "cyclonedx", SpecVersion: "1.6", Tool: "svc"}},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Parse(meta.SBOMFormatCycloneDX, strings.NewReader(tt.doc))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*d, tt.want) {
				t.Errorf("got %+v\nwant %+v", *d, tt.want)
			}
		})
	}
}

func TestParseSPDX(t *testing.T) {
	d, err := Parse(meta.SBOMFormatSPDX, strings.NewReader(`{"spdxVersion":"SPDX-2.2","SPDXID":"SPDXRef-DOCUMENT","name":"doc",
		"creationInfo":{"creators":["Organization: x","Tool: trivy-0.50","Tool: other"],"created":"now"},
		"packages":[
			{"name":"a","versionInfo":"1","licenseDeclared":"NOASSERTION","licenseConcluded":"MIT",
			 "externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe"},{"referenceType":"purl","referenceLocator":"pkg:a"},{"referenceType":"purl","referenceLocator":"pkg:second"}]},
			{"name":"b","versionInfo":null,"licenseDeclared":"NONE","licenseConcluded":null},
			{"name":"c","licenseDeclared":"Apache-2.0"}],
		"files":[{"fileName":"x"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Document{Format: "spdx", SpecVersion: "2.2", Name: "doc", Tool: "trivy-0.50", Components: []meta.SBOMComponent{
		{Name: "a", Version: "1", PURL: "pkg:a", Licences: []string{"MIT"}}, {Name: "b"}, {Name: "c", Licences: []string{"Apache-2.0"}},
	}}
	if !reflect.DeepEqual(*d, want) {
		t.Errorf("got %+v\nwant %+v", *d, want)
	}
}

func TestParseRefused(t *testing.T) {
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6"`
	const spdx = `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"`
	deep := strings.Repeat(`{"a":`, maxDepth) + `1` + strings.Repeat(`}`, maxDepth)
	for name, tt := range map[string]struct {
		format, doc string
		want        error
	}{
		"not json":              {"cyclonedx", `nope`, ErrInvalid},
		"empty":                 {"cyclonedx", ``, ErrInvalid},
		"truncated":             {"cyclonedx", cdx, ErrInvalid},
		"array":                 {"cyclonedx", `[]`, ErrInvalid},
		"trailing data":         {"cyclonedx", cdx + `}{}`, ErrInvalid},
		"no bomFormat":          {"cyclonedx", `{"specVersion":"1.6"}`, ErrInvalid},
		"wrong bomFormat":       {"cyclonedx", `{"bomFormat":"SPDX","specVersion":"1.6"}`, ErrInvalid},
		"old cyclonedx":         {"cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.1"}`, ErrUnsupported},
		"duplicate key":         {"cyclonedx", cdx + `,"components":[],"components":[]}`, ErrInvalid},
		"bomFormat not string":  {"cyclonedx", `{"bomFormat":1}`, ErrInvalid},
		"nameless component":    {"cyclonedx", cdx + `,"components":[{"version":"1"}]}`, ErrInvalid},
		"nameless file":         {"cyclonedx", cdx + `,"components":[{"type":"file"}]}`, ErrInvalid},
		"component not object":  {"cyclonedx", cdx + `,"components":["a"]}`, ErrInvalid},
		"version number":        {"cyclonedx", cdx + `,"components":[{"name":"a","version":1}]}`, ErrInvalid},
		"empty licence":         {"cyclonedx", cdx + `,"components":[{"name":"a","licenses":[{"license":{"url":"u"}}]}]}`, ErrInvalid},
		"licence entry unknown": {"cyclonedx", cdx + `,"components":[{"name":"a","licenses":[{"other":1}]}]}`, ErrInvalid},
		"licence not string":    {"cyclonedx", cdx + `,"components":[{"name":"a","licenses":[{"expression":1}]}]}`, ErrInvalid},
		"licence id not string": {"cyclonedx", cdx + `,"components":[{"name":"a","licenses":[{"license":{"id":1}}]}]}`, ErrInvalid},
		"tools scalar":          {"cyclonedx", cdx + `,"metadata":{"tools":"syft"}}`, ErrInvalid},
		"tools empty":           {"cyclonedx", cdx + `,"metadata":{"tools":`, ErrInvalid},
		"tool name number":      {"cyclonedx", cdx + `,"metadata":{"tools":[{"name":1}]}}`, ErrInvalid},
		"metadata name number":  {"cyclonedx", cdx + `,"metadata":{"component":{"name":1}}}`, ErrInvalid},
		"NUL in a name":         {"cyclonedx", cdx + `,"components":[{"name":"a\u0000"}]}`, ErrInvalid},
		"long string":           {"cyclonedx", cdx + `,"components":[{"name":"` + strings.Repeat("a", maxString+1) + `"}]}`, ErrInvalid},
		"too deep":              {"cyclonedx", cdx + `,"x":` + deep + `}`, ErrInvalid},
		"too deep components":   {"cyclonedx", cdx + `,"components":` + strings.Repeat(`[{"name":"a","components":`, maxDepth/2) + `[]` + strings.Repeat(`}]`, maxDepth/2) + `}`, ErrInvalid},
		"skip truncated":        {"cyclonedx", cdx + `,"x":{"a":[1,`, ErrInvalid},
		"skip truncated key":    {"cyclonedx", cdx + `,"x":{`, ErrInvalid},
		"not utf-8":             {"cyclonedx", cdx + `,"x":"` + "\xff" + `"}`, ErrInvalid},
		"truncated utf-8":       {"cyclonedx", cdx + `,"x":"` + "\xe2\x82", ErrInvalid},
		"spdx 3":                {"spdx", `{"spdxVersion":"SPDX-3.0","SPDXID":"SPDXRef-DOCUMENT"}`, ErrUnsupported},
		"no spdxVersion":        {"spdx", `{"SPDXID":"SPDXRef-DOCUMENT"}`, ErrUnsupported},
		"wrong SPDXID":          {"spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-X"}`, ErrInvalid},
		"spdx as cyclonedx":     {"cyclonedx", spdx + `}`, ErrInvalid},
		"cyclonedx as spdx":     {"spdx", cdx + `}`, ErrUnsupported},
		"nameless package":      {"spdx", spdx + `,"packages":[{"versionInfo":"1"}]}`, ErrInvalid},
		"package not object":    {"spdx", spdx + `,"packages":[1]}`, ErrInvalid},
		"creators not strings":  {"spdx", spdx + `,"creationInfo":{"creators":[1]}}`, ErrInvalid},
		"externalRefs scalar":   {"spdx", spdx + `,"packages":[{"name":"a","externalRefs":"x"}]}`, ErrInvalid},
		"externalRef type num":  {"spdx", spdx + `,"packages":[{"name":"a","externalRefs":[{"referenceType":1}]}]}`, ErrInvalid},
		"externalRef loc num":   {"spdx", spdx + `,"packages":[{"name":"a","externalRefs":[{"referenceLocator":1}]}]}`, ErrInvalid},
		"licence number":        {"spdx", spdx + `,"packages":[{"name":"a","licenseDeclared":1}]}`, ErrInvalid},
		"spdx name number":      {"spdx", spdx + `,"name":1}`, ErrInvalid},
		"unknown format":        {"swid", `{}`, ErrUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Parse(tt.format, strings.NewReader(tt.doc))
			if !errors.Is(err, tt.want) || d != nil {
				t.Errorf("Parse = %+v, %v; want %v", d, err, tt.want)
			}
		})
	}
}

// The bounds at their real values; the other tests lower them.
func TestParseBounds(t *testing.T) {
	t.Run("too many components", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`)
		for i := range meta.MaxSBOMComponents + 1 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"name":"a"}`)
		}
		b.WriteString(`]}`)
		if _, err := Parse(meta.SBOMFormatCycloneDX, strings.NewReader(b.String())); !errors.Is(err, ErrTooLarge) {
			t.Errorf("err = %v, want ErrTooLarge", err)
		}
	})
	t.Run("too large", func(t *testing.T) {
		doc := io.MultiReader(strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","x":"`),
			io.LimitReader(repeatReader('a'), meta.MaxSBOMDocumentBytes), strings.NewReader(`"}`))
		if _, err := Parse(meta.SBOMFormatCycloneDX, doc); !errors.Is(err, ErrTooLarge) {
			t.Errorf("err = %v, want ErrTooLarge", err)
		}
	})
	t.Run("largest", func(t *testing.T) {
		head, tail := `{"bomFormat":"CycloneDX","specVersion":"1.6","x":"`, `"}`
		doc := io.MultiReader(strings.NewReader(head),
			io.LimitReader(repeatReader('a'), int64(meta.MaxSBOMDocumentBytes-len(head)-len(tail))), strings.NewReader(tail))
		if _, err := Parse(meta.SBOMFormatCycloneDX, doc); err != nil {
			t.Errorf("a document of the largest size: %v", err)
		}
	})
	t.Run("too many licences", func(t *testing.T) {
		l := strings.Repeat(`{"expression":"MIT"},`, meta.MaxSBOMComponentLicences)
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","licenses":[` + l + `{"expression":"MIT"}]}]}`
		if _, err := Parse(meta.SBOMFormatCycloneDX, strings.NewReader(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("err = %v, want ErrInvalid", err)
		}
	})
	t.Run("reader error", func(t *testing.T) {
		boom := errors.New("boom")
		r := io.MultiReader(strings.NewReader(`{"bomFormat":`), iotest.ErrReader(boom))
		if _, err := Parse(meta.SBOMFormatCycloneDX, r); !errors.Is(err, boom) || errors.Is(err, ErrInvalid) {
			t.Errorf("err = %v, want the reader's", err)
		}
	})
}

// setVar sets a bound for the length of a test.
func setVar[T any](t testing.TB, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// repeatReader is an endless stream of one byte.
type repeatReader byte

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func TestLimitReaderAfterOver(t *testing.T) {
	l := &limitReader{r: strings.NewReader("abc"), n: 1}
	if _, err := io.ReadAll(l); !errors.Is(err, errOverLimit) || !l.over {
		t.Fatalf("err = %v, over = %v", err, l.over)
	}
	if n, err := l.Read(make([]byte, 4)); n != 0 || !errors.Is(err, errOverLimit) {
		t.Errorf("read after over = %d, %v", n, err)
	}
}

func TestFormats(t *testing.T) {
	for mt, want := range map[string]Kind{
		"application/spdx+json":                       {"spdx", ""},
		"application/spdx+json; version=3.0.1":        {"spdx", ""},
		"text/spdx":                                   {"spdx", "tag-value"},
		"text/spdx; charset=utf-8":                    {"spdx", "tag-value"},
		"application/rdf+xml":                         {"spdx", "rdf-xml"},
		"application/vnd.cyclonedx+json":              {"cyclonedx", ""},
		"application/vnd.cyclonedx+json; version=1.6": {"cyclonedx", ""},
		"application/vnd.cyclonedx+xml":               {"cyclonedx", "xml"},
		"application/vnd.cyclonedx+xml; version=1.6":  {"cyclonedx", "xml"},
		"application/json":                            {},
		"application/xml":                             {},
		"text/xml":                                    {},
		"text/plain":                                  {},
		"application/vnd.cyclonedx+protobuf":          {},
		"":                                            {},
		"a/b; x":                                      {},
	} {
		got, ok := KindForMediaType(mt)
		if got != want || ok != (want != Kind{}) {
			t.Errorf("KindForMediaType(%q) = %+v, %v", mt, got, ok)
		}
		// Every kind read has a media type, a valid encoding of its
		// format, and comes back from its own media type.
		if ok && (!meta.ValidSBOMEncoding(got.Format, got.Encoding) || MediaType(got.Format, got.Encoding) == "") {
			t.Errorf("kind %+v of %q is not a stored kind", got, mt)
		}
	}
	for _, mt := range MediaTypes() {
		k, ok := KindForMediaType(mt)
		if !ok || MediaType(k.Format, k.Encoding) != mt {
			t.Errorf("media type %q = %+v, %v", mt, k, ok)
		}
	}
	for pt, want := range map[string]string{
		PredicateSPDX:                    "spdx",
		PredicateSPDX + "/v2.3":          "spdx",
		PredicateCycloneDX:               "cyclonedx",
		PredicateCycloneDX + "/v1.6":     "cyclonedx",
		PredicateCycloneDX + "x":         "",
		"https://slsa.dev/provenance/v1": "",
	} {
		if got, ok := FormatForPredicateType(pt); got != want || ok != (want != "") {
			t.Errorf("FormatForPredicateType(%q) = %q, %v", pt, got, ok)
		}
	}
	if MediaType("spdx", "") != MediaTypeSPDX || MediaType("cyclonedx", "") != MediaTypeCycloneDX || MediaType("x", "") != "" ||
		MediaType("spdx", "xml") != "" || MediaType("cyclonedx", "tag-value") != "" {
		t.Error("MediaType")
	}
}

func TestDescribe(t *testing.T) {
	w := newWalker(strings.NewReader(`[{"a":[true]}]`))
	for _, want := range []string{"an array", "an object", "a string", "an array", "a boolean"} {
		tok, err := w.token()
		if err != nil || describe(tok) != want {
			t.Errorf("describe(%v) = %q, %v; want %q", tok, describe(tok), err, want)
		}
	}
	if describe(nil) != "null" {
		t.Error("describe(nil)")
	}
}
