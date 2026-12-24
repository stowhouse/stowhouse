package sbom

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func licencesText(f []policy.SBOMLicenceFacts) string {
	var out []string
	for _, s := range f {
		line := fmt.Sprintf("own=%q", s.Own)
		for _, c := range s.Components {
			line += fmt.Sprintf(" %dx%s%q", c.Count, c.Example, c.Licences)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func TestLicenceFacts(t *testing.T) {
	const image = "oci:app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cdx := func(subject, comps string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + comps + `],"metadata":{"component":` + subject + `}}`
	}
	lib := `{"type":"library","name":"lib","version":"1","purl":"pkg:maven/g/lib@1","licenses":[{"license":{"id":"ISC"}}]}`
	for _, tt := range []struct {
		name, coords, format, doc, want string
	}{
		{"syft of an npm package", "npm:acme-app@1.0.0", meta.SBOMFormatCycloneDX, string(readFixture(t, "syft-cyclonedx.json")),
			`own=["MIT"] 1x@acme/util 2.0.0["Apache-2.0 OR MIT"] 1xleft-pad 1.3.0["WTFPL"] 1xrequests 2.32.3[]`},
		{"SPDX", "npm:acme-app@1.0.0", meta.SBOMFormatSPDX, string(readFixture(t, "syft-spdx.json")),
			`own=["MIT"] 1x@acme/util 2.0.0["(Apache-2.0 OR MIT)"] 1xleft-pad 1.3.0["WTFPL"] 1xrequests 2.32.3[]`},
		{"of another package", "npm:other@1.0.0", meta.SBOMFormatCycloneDX, cdx(`{"type":"library","name":"app","version":"1.0.0","licenses":[{"license":{"id":"MIT"}}]}`, lib), `own=[] 1xlib 1["ISC"]`},
		{"metadata.component", "maven:g:app@1.0", meta.SBOMFormatCycloneDX,
			cdx(`{"type":"library","group":"g","name":"app","version":"1.0","purl":"pkg:maven/g/app@1.0?type=jar","licenses":[{"license":{"id":"MIT"}},{"license":{"name":"Odd"}}],"components":[`+lib+`]}`, lib+","+lib),
			`own=["MIT" "Odd"] 2xlib 1["ISC"]`},
		{"metadata.component without a licence", "maven:g:app@1.0", meta.SBOMFormatCycloneDX, cdx(`{"type":"library","name":"app","version":"1.0","purl":"pkg:maven/g/app@1.0"}`, lib), `own=[] 1xlib 1["ISC"]`},
		{"XML", "maven:g:app@1.0", meta.SBOMFormatCycloneDX,
			`<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><metadata><component type="library"><name>app</name><version>1.0</version><licenses><license><id>MIT</id></license></licenses><purl>pkg:maven/g/app@1.0</purl></component></metadata><components/></bom>`,
			`own=["MIT"]`},
		{"by name without a purl", "pypi:app@1.0", meta.SBOMFormatCycloneDX, cdx(`{"type":"application","name":"app","version":"1.0","licenses":[{"expression":"MIT"}]}`, ""), `own=["MIT"]`},
		// The image, its layers and its operating system are no packages.
		{"image", image, meta.SBOMFormatCycloneDX, cdx(`{"type":"container","name":"app","version":"latest"}`,
			`{"type":"operating-system","name":"debian","version":"12"},{"type":"container","name":"app","purl":"pkg:oci/app@sha256:aa"},`+lib+`,{"type":"library","name":"bash","version":"5","purl":"pkg:deb/debian/bash@5"}`),
			`own=[] 1xlib 1["ISC"] 1xbash 5[]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in, store, blobs := newIngester(t)
			s := subject(t, tt.coords)
			kind := Kind{Format: tt.format, Encoding: meta.SBOMEncodingJSON}
			if strings.HasPrefix(tt.doc, "<") {
				kind.Encoding = meta.SBOMEncodingXML
			}
			if _, _, err := in.IngestKind(t.Context(), s, kind, strings.NewReader(tt.doc)); err != nil {
				t.Fatal(err)
			}
			f := NewLicenceFacts(store, blobs)
			for range 2 { // The second is from the cache.
				got, err := f.SBOMLicences(t.Context(), s.Coordinates, s.ArtifactDigest.String())
				if err != nil || licencesText(got) != tt.want {
					t.Errorf("= %s, %v\nwant %s", licencesText(got), err, tt.want)
				}
			}
			for _, d := range []string{"", "sha512:" + strings.Repeat("0", 128), blob.Sum([]byte("other")).String()} {
				if got, err := f.SBOMLicences(t.Context(), s.Coordinates, d); err != nil || len(got) != 0 {
					t.Errorf("for %q = %+v, %v; want none", d, got, err)
				}
			}
		})
	}
}

// TestUnjudgedComponents reads SBOMs of an image as they are stored, in every
// serialisation, and judges them by a rule that refuses unknown licences: a
// component without a package URL and a licence is left out only when the
// document says it is no package, and an image that states a licence is
// judged by it.
func TestUnjudgedComponents(t *testing.T) {
	const image = "oci:app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cdx := func(comps string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"lib","version":"1","purl":"pkg:npm/lib@1","licenses":[{"license":{"id":"MIT"}}]},` + comps + `]}`
	}
	cdxXML := func(typ string) string {
		return `<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components><component type="library"><name>lib</name><licenses><license><id>MIT</id></license></licenses></component><component type="` + typ + `"><name>x</name></component></components></bom>`
	}
	spdx := func(purpose string) string {
		return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"d","packages":[{"name":"lib","licenseDeclared":"MIT"},{"name":"x","licenseDeclared":"NOASSERTION"` + purpose + `}]}`
	}
	tagValue := func(purpose string) string {
		return "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\nPackageName: x\n" + purpose + "PackageName: lib\nPackageLicenseDeclared: MIT\n"
	}
	rdf := func(purpose string) string {
		return `<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#"><spdx:SpdxDocument rdf:about="http://e.org/d#SPDXRef-DOCUMENT"><spdx:specVersion>SPDX-2.3</spdx:specVersion></spdx:SpdxDocument>` +
			`<spdx:Package><spdx:name>lib</spdx:name><spdx:licenseDeclared rdf:resource="http://spdx.org/licenses/MIT"/></spdx:Package><spdx:Package><spdx:name>x</spdx:name>` + purpose + `</spdx:Package></rdf:RDF>`
	}
	spdx3 := func(purpose string) string {
		return `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1"},{"type":"SpdxDocument","spdxId":"urn:d"},` +
			`{"type":"software_Package","spdxId":"urn:lib","name":"lib"},{"type":"Relationship","spdxId":"urn:r","relationshipType":"hasDeclaredLicense","from":"urn:lib","to":["https://spdx.org/licenses/MIT"]},` +
			`{"type":"software_Package","spdxId":"urn:x","name":"x"` + purpose + `}]}`
	}
	const unknown, allowed = "1 of the 2 components in its SBOM: x (no licence)", "all 1 components"
	cycloneDX, spdxFormat := meta.SBOMFormatCycloneDX, meta.SBOMFormatSPDX
	for _, tt := range []struct {
		name, format, encoding, doc string
		verdict                     policy.Verdict
		reason                      string
	}{
		{"library", cycloneDX, "", cdx(`{"type":"library","name":"x"}`), policy.Deny, unknown},
		{"application", cycloneDX, "", cdx(`{"type":"application","name":"x"}`), policy.Deny, unknown},
		{"no type", cycloneDX, "", cdx(`{"name":"x"}`), policy.Deny, unknown},
		{"operating system", cycloneDX, "", cdx(`{"type":"operating-system","name":"debian","version":"12"}`), policy.Allow, allowed},
		{"image", cycloneDX, "", cdx(`{"type":"container","name":"app"}`), policy.Allow, allowed},
		{"image by its package URL", cycloneDX, "", cdx(`{"type":"container","name":"app","purl":"pkg:oci/app@sha256:aa"}`), policy.Allow, allowed},
		{"a package called an image", cycloneDX, "", cdx(`{"type":"container","name":"x","purl":"pkg:npm/x@1"}`), policy.Deny, unknown},
		{"image under a refused licence", cycloneDX, "", cdx(`{"type":"container","name":"base","purl":"pkg:oci/base@sha256:aa","licenses":[{"license":{"id":"GPL-3.0-only"}}]}`), policy.Deny, "1 of the 2 components in its SBOM refused: base (GPL-3.0-only)"},
		{"Docker image under a refused licence", cycloneDX, "", cdx(`{"type":"container","name":"base","purl":"pkg:docker/base@1","licenses":[{"license":{"id":"GPL-3.0-only"}}]}`), policy.Deny, "refused: base (GPL-3.0-only)"},
		{"XML library", cycloneDX, meta.SBOMEncodingXML, cdxXML("library"), policy.Deny, unknown},
		{"XML operating system", cycloneDX, meta.SBOMEncodingXML, cdxXML("operating-system"), policy.Allow, allowed},
		{"SPDX package", spdxFormat, "", spdx(""), policy.Deny, unknown},
		{"SPDX library", spdxFormat, "", spdx(`,"primaryPackagePurpose":"LIBRARY"`), policy.Deny, unknown},
		{"SPDX container", spdxFormat, "", spdx(`,"primaryPackagePurpose":"CONTAINER"`), policy.Allow, allowed},
		{"SPDX operating system", spdxFormat, "", spdx(`,"primaryPackagePurpose":"OPERATING_SYSTEM"`), policy.Allow, allowed},
		{"SPDX directory", spdxFormat, "", spdx(`,"primaryPackagePurpose":"FILE"`), policy.Allow, allowed},
		{"tag-value package", spdxFormat, meta.SBOMEncodingTagValue, tagValue(""), policy.Deny, unknown},
		{"tag-value operating system", spdxFormat, meta.SBOMEncodingTagValue, tagValue("PrimaryPackagePurpose: OPERATING-SYSTEM\n"), policy.Allow, allowed},
		{"RDF package", spdxFormat, meta.SBOMEncodingRDFXML, rdf(""), policy.Deny, unknown},
		{"RDF operating system", spdxFormat, meta.SBOMEncodingRDFXML, rdf(`<spdx:primaryPackagePurpose rdf:resource="http://spdx.org/rdf/terms#purpose_operatingSystem"/>`), policy.Allow, allowed},
		{"SPDX 3 package", spdxFormat, "", spdx3(""), policy.Deny, unknown},
		{"SPDX 3 container", spdxFormat, "", spdx3(`,"software_primaryPurpose":"container"`), policy.Allow, allowed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in, store, blobs := newIngester(t)
			s := subject(t, image)
			if _, _, err := in.IngestKind(t.Context(), s, Kind{Format: tt.format, Encoding: tt.encoding}, strings.NewReader(tt.doc)); err != nil {
				t.Fatal(err)
			}
			eng, err := policy.New(policy.Options{Repo: "img", Store: testutil.NewMemStore(), SBOMs: NewLicenceFacts(store, blobs), Rules: []config.Rule{{
				Name: "licences", Type: config.RuleLicence, OnError: config.FailClosed,
				Params: &config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Sources: []string{config.LicenceSourceSBOM}, SBOMComponents: true},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			res, err := eng.Evaluate(t.Context(), s.Coordinates, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
				return policy.VersionInfo{Coordinates: c, ArtifactDigest: s.ArtifactDigest.String()}, nil
			}))
			if err != nil || res.Verdict != tt.verdict || !strings.Contains(res.Reason, tt.reason) {
				t.Errorf("= %s %q, %v; want %s with %q", res.Verdict, res.Reason, err, tt.verdict, tt.reason)
			}
		})
	}
}

// failingComponents is an SBOM store whose component listing fails.
type failingComponents struct{ meta.SBOMs }

func (failingComponents) ListSBOMComponents(context.Context, int64) ([]meta.SBOMComponent, error) {
	return nil, errors.New("down")
}

func TestLicenceFactsFailures(t *testing.T) {
	in, store, blobs := newIngester(t)
	s := subject(t, "npm:other@1.0.0")
	if _, _, err := in.Ingest(t.Context(), s, meta.SBOMFormatCycloneDX, bytes.NewReader(readFixture(t, "syft-cyclonedx.json"))); err != nil {
		t.Fatal(err)
	}
	empty, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*LicenceFacts{
		"listing": NewLicenceFacts(failingList{store}, blobs), "components": NewLicenceFacts(failingComponents{store}, blobs), "lost document": NewLicenceFacts(store, empty),
	} {
		if got, err := f.SBOMLicences(t.Context(), s.Coordinates, s.ArtifactDigest.String()); err == nil {
			t.Errorf("%s: %+v without an error", name, got)
		}
	}
}

func TestDescribes(t *testing.T) {
	for _, tt := range []struct {
		purl, name string
		c          coord.Coordinates
		want       bool
	}{
		{"pkg:npm/%40acme/lib@1.0.0", "", coord.Coordinates{Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0"}, true},
		{"pkg:npm/lib@1.0.1", "lib", coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}, false},
		{"pkg:pypi/lib@1.0.0", "lib", coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}, false},
		{"pkg:golang/example.org/mod@v1.0.0", "", coord.Coordinates{Ecosystem: "go", Name: "example.org/mod", Version: "v1.0.0"}, true},
		{"pkg:cargo/serde@1.0.0", "", coord.Coordinates{Ecosystem: "cargo", Name: "serde", Version: "1.0.0"}, true},
		{"pkg:composer/acme/web@v1.0.0", "", coord.Coordinates{Ecosystem: "composer", Name: "acme/web", Version: "v1.0.0"}, true},
		{"", "zlib", coord.Coordinates{Ecosystem: "apk", Name: "zlib", Version: "1.3.1.x86_64"}, true},
		{"pkg:apk/alpine/zlib@1.3.1?arch=x86_64", "", coord.Coordinates{Ecosystem: "apk", Name: "zlib", Version: "1.3.1.x86_64"}, false},
		{"pkg:conan/zlib@1.3.1?rrev=0123456789abcdef0123456789abcdef", "", coord.Coordinates{Ecosystem: "conan", Name: "zlib", Version: "1.3.1#0123456789abcdef0123456789abcdef"}, true},
		{"", "zlib", coord.Coordinates{Ecosystem: "conan", Name: "zlib", Version: "1.3.1#0123456789abcdef0123456789abcdef"}, true},
		{"pkg:conan/zlib@1.3.0", "", coord.Coordinates{Ecosystem: "conan", Name: "zlib", Version: "1.3.1#0123456789abcdef0123456789abcdef"}, false},
		{"pkg:maven/g.h/a@1?classifier=sources", "", coord.Coordinates{Ecosystem: "maven", Name: "g.h:a", Version: "1"}, true},
		{"pkg:gem/web@1.0?platform=java", "", coord.Coordinates{Ecosystem: "rubygems", Name: "web", Version: "1.0-java"}, true},
		{"pkg:gem/web@1.1", "", coord.Coordinates{Ecosystem: "rubygems", Name: "web", Version: "1.0"}, false},
		{"pkg:deb/debian/bash@5", "bash", coord.Coordinates{Ecosystem: "apt", Name: "bash", Version: "5"}, false},
	} {
		if got := describes(meta.SBOMComponent{PURL: tt.purl, Name: tt.name, Version: tt.c.Version}, tt.c); got != tt.want {
			t.Errorf("describes(%q, %s) = %v", tt.purl, tt.c, got)
		}
	}
}

// TestLicenceFactsUpstream: the facts say which SBOM an upstream sent, also
// after its source has changed, which the cache must not hide.
func TestLicenceFactsUpstream(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	c, d := coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}, blob.Sum([]byte("tarball"))
	statement := &sigstore.Statement{PredicateType: PredicateCycloneDX, Predicate: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)}
	a, f, docs := NewAttacher(NewIngester(store, blobs, nil), nil), NewLicenceFacts(store, blobs), NewFacts(store, blobs)
	if stored, err := a.AttachUpstream(t.Context(), c, d, statement); err != nil || !stored {
		t.Fatalf("stored = %v, %v", stored, err)
	}
	for _, upstream := range []bool{true, false} {
		got, err := f.SBOMLicences(t.Context(), c, d.String())
		if err != nil || len(got) != 1 || got[0].Upstream != upstream {
			t.Errorf("facts = %+v, %v; want upstream %v", got, err, upstream)
		}
		facts, err := docs.StoredFacts(t.Context(), policy.FactSBOM, c, d.String())
		if err != nil || (len(facts) == 0) != upstream {
			t.Errorf("%d documents for rules, %v; from upstream %v", len(facts), err, upstream)
		}
		trusted, sent, err := a.Attached(t.Context(), c, d)
		if err != nil || trusted == upstream || sent != upstream {
			t.Errorf("attached = %v, %v, %v", trusted, sent, err)
		}
		// An attestation that a rule verified takes its place.
		a.AttachStatement(t.Context(), c, d, statement, "upstream")
	}
	for _, st := range []*sigstore.Statement{
		{PredicateType: "https://slsa.dev/provenance/v1", Predicate: []byte(`{}`)},
		{PredicateType: PredicateCycloneDX, Predicate: []byte(`{}`)},
	} {
		if stored, err := a.AttachUpstream(t.Context(), c, d, st); err != nil || stored {
			t.Errorf("%s: stored = %v, %v", st.PredicateType, stored, err)
		}
	}
}
