package oci

import (
	"encoding/json/v2"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/notation"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil/fakenotation"
)

// The test's Notary Project signers: a CA the rules trust and a release
// certificate it issued, and a CA they do not.
var notationWorld = sync.OnceValue(func() (w struct {
	ca, stranger    *fakenotation.CA
	release, rogue  *fakenotation.Signer
	strangersSigner *fakenotation.Signer
}) {
	var err error
	must := func(e error) {
		if e != nil {
			panic(e)
		}
	}
	w.ca, err = fakenotation.NewCA("acme root")
	must(err)
	w.stranger, err = fakenotation.NewCA("stranger root")
	must(err)
	w.release, err = w.ca.Issue(fakenotation.Cert{CommonName: "release"})
	must(err)
	w.rogue, err = w.ca.Issue(fakenotation.Cert{CommonName: "rogue"})
	must(err)
	w.strangersSigner, err = w.stranger.Issue(fakenotation.Cert{CommonName: "release"})
	must(err)
	return w
})

// notationRule is a signature rule trusting the test CA and its release
// certificate's subject, with extra lines in its signature block.
func notationRule(t testing.TB, extra string) config.Rule {
	t.Helper()
	w := notationWorld()
	pem := strings.ReplaceAll(strings.TrimSpace(w.ca.PEM()), "\n", "\n        ")
	return ruleOf(t, "name: signature\ntype: signature\non_error: fail-closed\nsignature:\n  notation:\n    ca_certificates:\n      - |\n        "+pem+
		"\n    trusted_identities: [\""+w.release.Subject()+"\"]\n"+extra)
}

// notationLayer is a signature envelope by s over manifest d with bytes
// body, as a layer of a signature manifest.
func notationLayer(t testing.TB, s *fakenotation.Signer, mediaType string, d blob.Digest, manifestType, body string) evLayer {
	t.Helper()
	env, err := s.Sign(mediaType, notation.Descriptor{MediaType: manifestType, Digest: d.String(), Size: int64(len(body))}, fakenotation.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return evLayer{mediaType: mediaType, data: string(env)}
}

// A signature rule with a notation trust policy on a hosted repository:
// an image is refused until a Notary Project signature by a trusted
// identity is pushed as its referrer, in either envelope format and in
// either manifest form; the signature manifests are judged by their
// subject.
func TestHostedNotationRule(t *testing.T) {
	e := newEnv(t, false)
	e.sign(notationRule(t, ""))
	w := notationWorld()
	const name = "acme/app"
	pull := func(ref string) int { return e.get(repoImages, name+"/manifests/"+ref, tokReader).Code }

	img, body := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "jws layer")
	rec := e.get(repoImages, name+"/manifests/"+img.String(), tokReader)
	wantError(t, "unsigned pull", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "no signature covers sha256:") {
		t.Errorf("refusal = %s", rec.Body.String())
	}

	// Signatures that do not count, each refused for its own reason: a
	// certificate of an authority the trust store lacks, a certificate
	// the trust store vouches for under another identity, and a signature
	// of another manifest attached to this one.
	other, otherBody := e.pushImageHTTP(repoImages, name, "2.0", tokAdmin, "cose layer")
	e.pushEvidence(name, "", notation.ArtifactType, img, notationLayer(t, w.strangersSigner, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))
	e.pushEvidence(name, "", notation.ArtifactType, img, notationLayer(t, w.rogue, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))
	e.pushEvidence(name, "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, other, MediaTypeImageManifest, otherBody))
	rec = e.get(repoImages, name+"/manifests/"+img.String(), tokReader)
	wantError(t, "pull with signatures that do not count", rec, http.StatusForbidden, CodeDenied)
	for _, why := range []string{"does not contain any trusted certificate", "does not match the X.509 trusted identities", "the signature is of " + other.String()} {
		if !strings.Contains(rec.Body.String(), why) {
			t.Errorf("refusal lacks %q: %s", why, rec.Body.String())
		}
	}

	// notation sign: a JWS envelope as an OCI 1.1 referrer.
	sig := e.pushEvidence(name, "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))
	if got := pull(img.String()); got != http.StatusOK {
		t.Fatalf("signed pull = %d: %s", got, e.get(repoImages, name+"/manifests/"+img.String(), tokReader).Body)
	}
	if got := pull("1.0"); got != http.StatusOK {
		t.Errorf("signed pull by tag = %d", got)
	}
	rec = e.get(repoImages, name+"/referrers/"+img.String()+"?artifactType="+notation.ArtifactType, tokReader)
	want(t, "referrers", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), sig.String()) {
		t.Errorf("referrers = %s", rec.Body.String())
	}
	// notation verify reads the signature manifest: judged by its subject.
	if got := pull(sig.String()); got != http.StatusOK {
		t.Errorf("pull of the signature = %d", got)
	}

	// A COSE envelope, in the manifest form written for a registry
	// without OCI 1.1: no artifactType, the config's media type instead.
	if got := pull(other.String()); got != http.StatusForbidden {
		t.Fatalf("unsigned pull of the other image = %d", got)
	}
	legacy := e.pushEvidenceConfig(evLayer{mediaType: notation.ArtifactType, data: "{}"}, other,
		notationLayer(t, w.release, notation.MediaTypeCOSE, other, MediaTypeImageManifest, otherBody))
	if got := pull(other.String()); got != http.StatusOK {
		t.Errorf("pull after a COSE signature = %d: %s", got, e.get(repoImages, name+"/manifests/"+other.String(), tokReader).Body)
	}
	if got := pull(legacy.String()); got != http.StatusOK {
		t.Errorf("pull of the COSE signature = %d", got)
	}

	// A Notary Project signature has no anchor without a rule's trust
	// store: none is recorded as an attestation.
	rows, err := e.store.ListAttestations(t.Context(), coords(name, img))
	if err != nil || len(rows) != 0 {
		t.Errorf("recorded attestations = %+v, %v", rows, err)
	}
}

// The payload names the manifest's media type and size beside its digest;
// a signature whose payload has another size or media type is refused.
func TestHostedNotationPayloadDescriptor(t *testing.T) {
	e := newEnv(t, false)
	e.sign(notationRule(t, ""))
	w := notationWorld()
	img, body := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	e.pushEvidence("acme/app", "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body+" "))
	e.pushEvidence("acme/app", "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeDockerManifest, body))
	rec := e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader)
	wantError(t, "wrong size and media type", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "the signature is of "+img.String()) {
		t.Errorf("refusal = %s", rec.Body.String())
	}
}

// notation signs what a reference resolves to: for a multi-platform tag
// the index, whose signature covers the platform manifests it lists
// unless the rule says index_covers_children: false.
func TestHostedNotationIndexCoversChildren(t *testing.T) {
	for _, tc := range []struct {
		extra string
		child int
	}{{"", http.StatusOK}, {"  index_covers_children: false\n", http.StatusForbidden}} {
		e := newEnv(t, false)
		e.sign(notationRule(t, tc.extra))
		w := notationWorld()
		const name = "acme/multi"
		amd, _ := e.pushImageHTTP(repoImages, name, "", tokAdmin, "amd64")
		arm, _ := e.pushImageHTTP(repoImages, name, "", tokAdmin, "arm64")
		idx := e.pushIndex(repoImages, name, "1.0", amd, arm)
		idxBody, err := readBlob(t.Context(), e.blobs, idx, MaxManifestBytes)
		if err != nil {
			t.Fatal(err)
		}
		e.pushEvidence(name, "", notation.ArtifactType, idx, notationLayer(t, w.release, notation.MediaTypeJWS, idx, MediaTypeImageIndex, string(idxBody)))
		if got := e.get(repoImages, name+"/manifests/1.0", tokReader).Code; got != http.StatusOK {
			t.Errorf("%q: signed index = %d", tc.extra, got)
		}
		if got := e.get(repoImages, name+"/manifests/"+amd.String(), tokReader).Code; got != tc.child {
			t.Errorf("%q: child of the signed index = %d, want %d", tc.extra, got, tc.child)
		}
	}
}

// A manifest dressed as a Notary Project signature is evidence only when
// its content is one: a layer that is not a signature envelope, or a
// config a runtime could read, leaves it judged as itself.
func TestNotationDisguisedEvidence(t *testing.T) {
	e := newEnv(t, false)
	e.sign(notationRule(t, ""))
	w := notationWorld()
	const name = "acme/app"
	img, body := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	e.pushEvidence(name, "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))
	good := notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body)

	notEnvelope := e.pushEvidence(name, "", notation.ArtifactType, img, evLayer{mediaType: notation.MediaTypeJWS, data: `{"payload":"e30"}`})
	tarball := e.pushEvidence(name, "", notation.ArtifactType, img, evLayer{mediaType: notation.MediaTypeCOSE, data: "\x1f\x8b\x08\x00 not cbor"})
	runnable := e.pushEvidenceConfig(evLayer{mediaType: notation.ArtifactType, data: `{"os":"linux","config":{"Cmd":["/bin/sh"]}}`}, img, good)
	mixed := e.pushEvidence(name, "", notation.ArtifactType, img, good, evLayer{mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", data: "a layer"})
	for what, d := range map[string]blob.Digest{"a layer that is no envelope": notEnvelope, "a layer that is no CBOR": tarball, "a config that starts a process": runnable, "an image layer beside the envelope": mixed} {
		if got := e.get(repoImages, name+"/manifests/"+d.String(), tokReader).Code; got != http.StatusForbidden {
			t.Errorf("%s: pull = %d, want 403 (judged as itself)", what, got)
		}
	}
	// The image itself is still served on its genuine signature.
	if got := e.get(repoImages, name+"/manifests/"+img.String(), tokReader).Code; got != http.StatusOK {
		t.Errorf("signed image = %d", got)
	}
}

// A promotion carries an image's Notary Project signature with it, and
// judges the image on the evidence the target will then hold.
func TestPromotionClosureNotation(t *testing.T) {
	e := newEnv(t, false)
	w := notationWorld()
	const name = "acme/app"
	img, body := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	sig := e.pushEvidence(name, "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))

	c, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img)
	if err != nil {
		t.Fatal(err)
	}
	judged := map[blob.Digest]bool{}
	var evidence []provenance.Bundle
	for _, m := range c.Manifests {
		judged[m.Manifest.Digest] = m.Judged
		if m.Manifest.Digest == img {
			evidence = m.Evidence
		}
	}
	if j, ok := judged[sig]; !ok || j {
		t.Fatalf("the signature manifest: in the closure %v, judged %v; want copied and judged by its subject", ok, j)
	}
	if len(evidence) != 1 || evidence[0].Source != provenance.SourceNotation {
		t.Fatalf("evidence of the image = %+v, want its Notary Project signature", evidence)
	}
	got, err := provenance.ParseNotationSignature(evidence[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	if want := (notation.Descriptor{MediaType: MediaTypeImageManifest, Digest: img.String(), Size: int64(len(body))}); got.Subject != want || got.MediaType != notation.MediaTypeJWS {
		t.Errorf("signature = %+v %s, want subject %+v", got.Subject, got.MediaType, want)
	}
}

// A notation rule on a proxy judges the upstream's signatures, found
// through the referrers API or, without one, the referrers tag schema.
func TestProxyNotationRule(t *testing.T) {
	e := newProxyEnv(t)
	e.signedProxy(notationRule(t, ""))
	w := notationWorld()
	put := func(name, tag, layer string) (blob.Digest, string) {
		cfg := mustDigest(t, e.reg.PutBlob([]byte(`{"os":"linux"}`)))
		l := mustDigest(t, e.reg.PutBlob([]byte(layer)))
		body := imageManifest(cfg, l)
		return mustDigest(t, e.reg.PutManifest(name, tag, MediaTypeImageManifest, []byte(body))), body
	}
	referrers := func(ds ...blob.Digest) []byte {
		var ms []map[string]any
		for _, d := range ds {
			ms = append(ms, map[string]any{"mediaType": MediaTypeImageManifest, "digest": d.String(), "size": 1, "artifactType": notation.ArtifactType})
		}
		b, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": MediaTypeImageIndex, "manifests": ms})
		return b
	}

	img, body := put("acme/app", "1.0", "one")
	rec := e.get(repoHub, "acme/app/manifests/1.0")
	wantError(t, "unsigned", rec, http.StatusForbidden, CodeDenied)
	sig := e.putEvidence("acme/app", "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))
	e.reg.SetReferrers("acme/app", img.String(), referrers(sig))
	e.clock.Advance(48 * time.Hour) // past the cached 404 of the referrers
	want(t, "signed", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "the signature, judged by its subject", e.get(repoHub, "acme/app/manifests/"+sig.String()), http.StatusOK)
	if rows, err := e.store.ListAttestations(t.Context(), coords("acme/app", img)); err != nil || len(rows) != 0 {
		t.Errorf("recorded attestations = %+v, %v", rows, err)
	}

	// Without a referrers API: the tag schema's index, tagged sha256-<hex>.
	other, otherBody := put("acme/other", "1.0", "two")
	wantError(t, "unsigned other", e.get(repoHub, "acme/other/manifests/1.0"), http.StatusForbidden, CodeDenied)
	osig := e.putEvidence("acme/other", "", notation.ArtifactType, other, notationLayer(t, w.release, notation.MediaTypeCOSE, other, MediaTypeImageManifest, otherBody))
	mustDigest(t, e.reg.PutManifest("acme/other", "sha256-"+other.Hex(), MediaTypeImageIndex, referrers(osig)))
	e.clock.Advance(48 * time.Hour)
	want(t, "signed through the tag schema", e.get(repoHub, "acme/other/manifests/"+other.String()), http.StatusOK)

	// A stranger's signature of a third image.
	third, thirdBody := put("acme/third", "1.0", "three")
	tsig := e.putEvidence("acme/third", "", notation.ArtifactType, third, notationLayer(t, w.strangersSigner, notation.MediaTypeJWS, third, MediaTypeImageManifest, thirdBody))
	e.reg.SetReferrers("acme/third", third.String(), referrers(tsig))
	rec = e.get(repoHub, "acme/third/manifests/1.0")
	wantError(t, "signed by a stranger", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "does not contain any trusted certificate") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
}

// A rule without a notation trust policy does not count a Notary Project
// signature, and says so.
func TestNotationSignatureUnderSigstoreRule(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	w := notationWorld()
	img, body := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	e.pushEvidence("acme/app", "", notation.ArtifactType, img, notationLayer(t, w.release, notation.MediaTypeJWS, img, MediaTypeImageManifest, body))
	rec := e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader)
	wantError(t, "notation signature, sigstore rule", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "the rule has no notation trust policy") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
}
