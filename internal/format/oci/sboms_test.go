package oci

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// sbomFixture is one of internal/sbom's test documents.
func sbomFixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../sbom/testdata/" + name) //nolint:gosec // A fixture of this repository.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// indexSBOMs mounts repoImages with an SBOM index, as the server wires it,
// and returns its log.
func (e *env) indexSBOMs() *testutil.SyncBuffer {
	log := &testutil.SyncBuffer{}
	l := slog.New(slog.NewTextHandler(log, nil))
	e.deps.SBOMs = sbom.NewAttacher(sbom.NewIngester(e.store, e.blobs, nil), l)
	e.deps.Logger = l
	e.sign()
	return log
}

// sbomImage is the image the SBOM tests push to.
const sbomImage = "acme/app"

// sbomsOf are the SBOMs indexed for manifest d of sbomImage.
func (e *env) sbomsOf(d blob.Digest) []meta.SBOM {
	e.t.Helper()
	rows, err := e.store.ListSBOMs(e.t.Context(), meta.SBOMFilter{Coordinates: coords(sbomImage, d), ArtifactDigest: d})
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

// predicate is an SBOM fixture as a statement's predicate.
func predicate(t testing.TB, name string) json.RawMessage {
	return json.RawMessage(sbomFixture(t, name))
}

// buildkitIndex pushes to sbomImage an index of children and an entry for the attestation
// manifest att with BuildKit's annotations, saying it is about about.
func (e *env) buildkitIndex(children []blob.Digest, att blob.Digest, about string) {
	e.t.Helper()
	var entries []string
	entry := func(d blob.Digest, annotations string) {
		entries = append(entries, fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":2%s}`, MediaTypeImageManifest, d, annotations))
	}
	for _, c := range children {
		entry(c, "")
	}
	entry(att, fmt.Sprintf(`,"annotations":{%q:%q,%q:%q}`, annotationRefType, refTypeAttestation, annotationRefDigest, about))
	body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, MediaTypeImageIndex, strings.Join(entries, ","))
	want(e.t, "push index", e.pushManifest(repoImages, sbomImage, "multi", tokAdmin, MediaTypeImageIndex, body), http.StatusCreated)
}

// Every way a tool attaches an SBOM to an image indexes it for the image's
// manifest, whoever signed it and whether anybody did (#362).
func TestHostedIndexesAttachedSBOMs(t *testing.T) {
	const image = sbomImage
	spdx := sbomFixture(t, "syft-spdx.json")
	fs, _, key := testSigstore(t)
	bundle := func(b []byte, err error) evLayer {
		if err != nil {
			t.Fatal(err)
		}
		return bundleLayer(string(b))
	}
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	for name, tt := range map[string]struct {
		attach                   func(e *env, img blob.Digest)
		source, format, encoding string
	}{
		"oras attach, by artifact type": {func(e *env, img blob.Digest) {
			e.pushEvidence(image, "", sbom.MediaTypeSPDX, img, evLayer{mediaType: "application/vnd.oci.image.layer.v1.tar", data: spdx})
		}, meta.SBOMSourceReferrer, meta.SBOMFormatSPDX, ""},
		"oras attach, by layer type": {func(e *env, img blob.Digest) {
			e.pushEvidence(image, "", "application/vnd.acme.release", img, evLayer{mediaType: "text/plain", data: "notes"},
				evLayer{mediaType: sbom.MediaTypeCycloneDXXML, data: sbomFixture(t, "syft-cyclonedx.xml")})
		}, meta.SBOMSourceReferrer, meta.SBOMFormatCycloneDX, meta.SBOMEncodingXML},
		"cosign attach sbom": {func(e *env, img blob.Digest) {
			e.pushEvidence(image, cosignTag(img, ".sbom"), "", blob.Digest{}, evLayer{mediaType: cosignSPDXJSON, data: spdx})
		}, meta.SBOMSourceReferrer, meta.SBOMFormatSPDX, ""},
		"cosign attest, keyless": {func(e *env, img blob.Digest) {
			e.pushEvidence(image, "", bundleType, img, bundle(fs.Attest(releaseID,
				fakesigstore.Statement(sbom.PredicateCycloneDX, predicate(t, "syft-cyclonedx.json"), manifestSubject(img)), fakesigstore.Options{})))
		}, meta.SBOMSourceAttestation, meta.SBOMFormatCycloneDX, ""},
		"cosign attest --key": {func(e *env, img blob.Digest) {
			e.pushEvidence(image, "", bundleType, img, bundle(key.Attest(
				fakesigstore.Statement(sbom.PredicateSPDX, predicate(t, "syft-spdx.json"), manifestSubject(img)), fakesigstore.Options{})))
		}, meta.SBOMSourceAttestation, meta.SBOMFormatSPDX, ""},
		"BuildKit": {func(e *env, img blob.Digest) {
			att := e.pushEvidence(image, "", "", blob.Digest{},
				evLayer{mediaType: mediaTypeInToto, data: string(fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, manifestSubject(img)))},
				evLayer{mediaType: mediaTypeInToto, data: string(fakesigstore.Statement(sbom.PredicateSPDX, predicate(t, "syft-spdx.json"), manifestSubject(img)))})
			if n := len(e.sbomsOf(img)); n != 0 {
				t.Errorf("%d SBOMs before the index says what the attestations are about", n)
			}
			e.buildkitIndex([]blob.Digest{img}, att, img.String())
		}, meta.SBOMSourceAttestation, meta.SBOMFormatSPDX, ""},
		"BuildKit, as a referrer": {func(e *env, img blob.Digest) {
			e.pushEvidence(image, "", "application/vnd.docker.attestation.manifest.v1+json", img,
				evLayer{mediaType: mediaTypeInToto, data: string(fakesigstore.Statement(sbom.PredicateSPDX, predicate(t, "syft-spdx.json"), manifestSubject(img)))})
		}, meta.SBOMSourceAttestation, meta.SBOMFormatSPDX, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, false)
			log := e.indexSBOMs()
			img, _ := e.pushImageHTTP(repoImages, image, "1.0", tokAdmin, "layer")
			tt.attach(e, img)
			rows := e.sbomsOf(img)
			if len(rows) != 1 || rows[0].Source != tt.source || rows[0].Format != tt.format || rows[0].Encoding != tt.encoding ||
				rows[0].Components == 0 || rows[0].CreatedBy != "admin" {
				t.Fatalf("SBOMs = %+v\n%s", rows, log)
			}
		})
	}
}

// What is not an SBOM of the manifest it is attached to is not indexed,
// and never fails the push.
func TestHostedAttachedSBOMsNotIndexed(t *testing.T) {
	const image = sbomImage
	e := newEnv(t, false)
	log := e.indexSBOMs()
	img, _ := e.pushImageHTTP(repoImages, image, "1.0", tokAdmin, "layer")
	other, _ := e.pushImageHTTP(repoImages, image, "2.0", tokAdmin, "other layer")
	_, _, key := testSigstore(t)
	about := func(predicateType string, d blob.Digest) string {
		return string(fakesigstore.Statement(predicateType, predicate(t, "syft-spdx.json"), manifestSubject(d)))
	}
	keyed, err := key.Attest([]byte(about(sbom.PredicateSPDX, other)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Statements about another manifest than the one they are attached to,
	// and of another predicate type.
	e.pushEvidence(image, "", "", img, bundleLayer(string(keyed)))
	e.pushEvidence(image, "", "", img, evLayer{mediaType: mediaTypeInToto, data: about(sbom.PredicateSPDX, other)},
		evLayer{mediaType: mediaTypeInToto, data: about("https://example.com/other", img)}, evLayer{mediaType: mediaTypeInToto, data: "{"})
	// An SBOM attached to nothing.
	e.pushEvidence(image, "sbom", sbom.MediaTypeSPDX, blob.Digest{}, evLayer{mediaType: sbom.MediaTypeSPDX, data: sbomFixture(t, "syft-spdx.json")})
	// BuildKit entries about a manifest the index does not list, about
	// themselves and about nothing.
	att := e.pushEvidence(image, "", "", blob.Digest{}, evLayer{mediaType: mediaTypeInToto, data: about(sbom.PredicateSPDX, img)})
	for _, ref := range []string{img.String(), att.String(), "nonsense"} {
		e.buildkitIndex([]blob.Digest{other}, att, ref)
	}
	if log.String() != "" {
		t.Errorf("logged:\n%s", log)
	}
	// A document that is not what its type says is refused, and logged.
	e.pushEvidence(image, "", sbom.MediaTypeCycloneDX, img, evLayer{mediaType: sbom.MediaTypeCycloneDX, data: `{"bomFormat":"nope"}`})
	if s := log.String(); !strings.Contains(s, "refused") || !strings.Contains(s, img.String()) {
		t.Errorf("a refused document was logged as:\n%s", s)
	}
	for _, d := range []blob.Digest{img, other} {
		if rows := e.sbomsOf(d); len(rows) != 0 {
			t.Errorf("SBOMs of %s = %+v", d, rows)
		}
	}
}

// An SBOM pushed before its image is indexed for it all the same.
func TestHostedSBOMBeforeSubject(t *testing.T) {
	e := newEnv(t, false)
	e.indexSBOMs()
	later := blob.Sum([]byte("pushed later"))
	e.pushEvidence(sbomImage, "", sbom.MediaTypeSPDX, later, evLayer{mediaType: sbom.MediaTypeSPDX, data: sbomFixture(t, "syft-spdx.json")})
	if rows := e.sbomsOf(later); len(rows) != 1 {
		t.Errorf("SBOMs = %+v", rows)
	}
}
