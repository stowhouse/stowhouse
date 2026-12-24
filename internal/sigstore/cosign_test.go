package sigstore_test

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// image is the manifest a cosign signature in these tests is about.
var image = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)

func imagePayload() []byte {
	return fakesigstore.SimpleSigning("registry.example/acme/app", sha256Of(image).String())
}

// layer converts a fakesigstore cosign layer to the sigstore form.
func layer(l fakesigstore.CosignLayer) sigstore.CosignLayer {
	return sigstore.CosignLayer{MediaType: l.MediaType, Data: l.Payload, Annotations: maps.Clone(l.Annotations)}
}

// mustLayer returns a function taking what a fakesigstore cosign method
// returns, failing t on its error: mustLayer(t)(fs.CosignSign(...)).
func mustLayer(t *testing.T) func(fakesigstore.CosignLayer, error) sigstore.CosignLayer {
	return func(l fakesigstore.CosignLayer, err error) sigstore.CosignLayer {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return layer(l)
	}
}

func mustBundle(t *testing.T, l sigstore.CosignLayer) []byte {
	t.Helper()
	b, err := l.Bundle()
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	return b
}

func TestCosignKeylessSignature(t *testing.T) {
	fs, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	b := mustBundle(t, mustLayer(t)(fs.CosignSign(release, imagePayload(), fakesigstore.Options{})))

	pb, err := sigstore.ParseBundle(b)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if pb.Kind != sigstore.KindCosignSignature || pb.MediaType != sigstore.CosignSignatureMediaType || pb.Version != "v0.1" {
		t.Errorf("parsed = %+v", pb)
	}
	if !pb.Covers(sha256Of(image)) || pb.Covers(sha256Of(artifact)) || pb.Covers(sha512Of(image)) {
		t.Error("Covers is not exactly the payload's manifest digest")
	}
	if _, err := pb.Statement(); !errors.Is(err, sigstore.ErrInvalidBundle) {
		t.Errorf("Statement of a cosign signature: %v", err)
	}

	res, err := v.Verify(b, sha256Of(image), releasePolicy())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Kind != sigstore.KindCosignSignature || res.Statement != nil || res.Signer.Subject != release.Subject || len(res.Timestamps) != 1 {
		t.Errorf("result = %+v", res)
	}
	if _, err := v.VerifyChain(b, sha256Of(image)); err != nil {
		t.Errorf("VerifyChain: %v", err)
	}
	if _, err := v.Verify(b, sha256Of(artifact), releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("another manifest: err = %v, want ErrUnverified", err)
	}
	if _, err := v.Verify(b, sha256Of(image), sigstore.Policy{Identities: []sigstore.Identity{{Issuer: attacker.Issuer, Subject: attacker.Subject}}}); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("another identity: err = %v, want ErrUnverified", err)
	}
	if _, err := v.VerifyStatement(b, releasePolicy()); !errors.Is(err, sigstore.ErrInvalidPolicy) {
		t.Errorf("VerifyStatement: err = %v, want ErrInvalidPolicy", err)
	}
}

func TestCosignKeylessSignatureNotLogged(t *testing.T) {
	fs, tr := testSigstore(t)
	b := mustBundle(t, mustLayer(t)(fs.CosignSign(release, imagePayload(), fakesigstore.Options{NoTlog: true})))
	if _, err := sigstore.NewVerifier(tr).Verify(b, sha256Of(image), releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("unlogged keyless signature under a root with a log: err = %v, want ErrUnverified", err)
	}
}

func TestCosignForgedPayload(t *testing.T) {
	fs, tr := testSigstore(t)
	b := mustBundle(t, mustLayer(t)(fs.CosignSign(release, imagePayload(), fakesigstore.Options{})))
	// The signature over a payload naming image, moved to a payload naming
	// another manifest (whose digest the bundle is rewritten to claim).
	other := mustBundle(t, mustLayer(t)(fs.CosignSign(release, fakesigstore.SimpleSigning("r/x", sha256Of(artifact).String()), fakesigstore.Options{})))
	var doc, otherDoc map[string]json.RawMessage
	if json.Unmarshal(b, &doc) != nil || json.Unmarshal(other, &otherDoc) != nil {
		t.Fatal("documents do not decode")
	}
	doc["payload"] = otherDoc["payload"]
	forged, _ := json.Marshal(doc)
	if _, err := sigstore.ParseBundle(forged); !errors.Is(err, sigstore.ErrInvalidBundle) {
		t.Errorf("payload not signed by the bundle: err = %v, want ErrInvalidBundle", err)
	}
	var inner, otherInner map[string]any
	if json.Unmarshal(doc["bundle"], &inner) != nil || json.Unmarshal(otherDoc["bundle"], &otherInner) != nil {
		t.Fatal("bundles do not decode")
	}
	inner["messageSignature"].(map[string]any)["messageDigest"] = otherInner["messageSignature"].(map[string]any)["messageDigest"]
	doc["bundle"], _ = json.Marshal(inner)
	forged, _ = json.Marshal(doc)
	if _, err := sigstore.NewVerifier(tr).Verify(forged, sha256Of(artifact), releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("signature moved to another payload: err = %v, want ErrUnverified", err)
	}
}

func TestCosignKeyBased(t *testing.T) {
	_, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	k, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sigstore.ParsePublicKey(k.PublicKeyPEM())
	if err != nil {
		t.Fatal(err)
	}
	keys := sigstore.Policy{Keys: []*sigstore.PublicKey{mustKey(t), pub}}
	t.Run("signature", func(t *testing.T) {
		b := mustBundle(t, mustLayer(t)(k.CosignSign(imagePayload())))
		res, err := v.Verify(b, sha256Of(image), keys)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if res.Signer != (sigstore.Signer{Kind: sigstore.SignerKey, KeyID: pub.ID}) || res.Kind != sigstore.KindCosignSignature {
			t.Errorf("result = %+v", res)
		}
		if _, err := v.VerifyChain(b, sha256Of(image)); !errors.Is(err, sigstore.ErrUnverified) {
			t.Errorf("VerifyChain of a key signature: err = %v, want ErrUnverified", err)
		}
		if _, err := v.Verify(b, sha256Of(image), sigstore.Policy{Keys: []*sigstore.PublicKey{mustKey(t)}}); !errors.Is(err, sigstore.ErrUnverified) {
			t.Errorf("other key: err = %v, want ErrUnverified", err)
		}
	})
	t.Run("attestation", func(t *testing.T) {
		stmt := fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, fakesigstore.SHA256Subject("registry.example/acme/app", image))
		b := mustBundle(t, mustLayer(t)(k.CosignAttest(stmt)))
		res, err := v.Verify(b, sha256Of(image), keys)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if res.Kind != sigstore.KindDSSE || res.PredicateType() != fakesigstore.SLSAProvenanceV1 {
			t.Errorf("result = %+v", res)
		}
	})
}

func TestCosignKeylessAttestation(t *testing.T) {
	fs, tr := testSigstore(t)
	stmt := fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, fakesigstore.SHA256Subject("registry.example/acme/app", image))
	b := mustBundle(t, mustLayer(t)(fs.CosignAttest(release, stmt, fakesigstore.Options{})))
	res, err := sigstore.NewVerifier(tr).Verify(b, sha256Of(image), releasePolicy())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Kind != sigstore.KindDSSE || res.BundleVersion != "v0.1" || res.Signer.Subject != release.Subject {
		t.Errorf("result = %+v", res)
	}
}

func TestSignerExtensions(t *testing.T) {
	fs, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	caller := fakesigstore.GitHubRun("evil/app", ".github/workflows/ci.yml", "refs/heads/main")
	tests := []struct {
		name string
		id   fakesigstore.Identity
		want sigstore.Signer
	}{
		{"own workflow", fakesigstore.GitHubRun("acme/app", ".github/workflows/release.yml", "refs/heads/main"), sigstore.Signer{
			Kind: sigstore.SignerCertificate, Issuer: fakesigstore.GitHubIssuer, Subject: release.Subject,
			SourceRepository: "https://github.com/acme/app", SourceRef: "refs/heads/main", BuildConfig: release.Subject, BuildSigner: release.Subject,
		}},
		// A run of evil/app calling acme/app's workflow as a reusable
		// workflow has acme/app's SAN; only the extensions say whose run.
		{"reusable workflow", fakesigstore.GitHubReusable(caller, "acme/app", ".github/workflows/release.yml", "refs/heads/main"), sigstore.Signer{
			Kind: sigstore.SignerCertificate, Issuer: fakesigstore.GitHubIssuer, Subject: release.Subject,
			SourceRepository: "https://github.com/evil/app", SourceRef: "refs/heads/main", BuildConfig: caller.Subject, BuildSigner: release.Subject,
		}},
		{"email", fakesigstore.Identity{Issuer: "https://accounts.example", Subject: "dev@example.com"}, sigstore.Signer{
			Kind: sigstore.SignerCertificate, Issuer: "https://accounts.example", Subject: "dev@example.com",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := mustBundle(t, mustLayer(t)(fs.CosignSign(tt.id, imagePayload(), fakesigstore.Options{})))
			res, err := v.VerifyChain(b, sha256Of(image))
			if err != nil {
				t.Fatal(err)
			}
			if res.Signer != tt.want {
				t.Errorf("signer = %+v, want %+v", res.Signer, tt.want)
			}
		})
	}
}

func TestCosignLayerInvalid(t *testing.T) {
	fs, _ := testSigstore(t)
	good := mustLayer(t)(fs.CosignSign(release, imagePayload(), fakesigstore.Options{}))
	att := mustLayer(t)(fs.CosignAttest(release, provenance(), fakesigstore.Options{}))
	with := func(l sigstore.CosignLayer, f func(*sigstore.CosignLayer)) sigstore.CosignLayer {
		l.Annotations = maps.Clone(l.Annotations)
		f(&l)
		return l
	}
	annotation := func(l sigstore.CosignLayer, k, v string) sigstore.CosignLayer {
		return with(l, func(l *sigstore.CosignLayer) { l.Annotations[k] = v })
	}
	payload := func(p string) sigstore.CosignLayer {
		return with(good, func(l *sigstore.CosignLayer) { l.Data = []byte(p) })
	}
	certPEM := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	tests := []struct {
		name  string
		layer sigstore.CosignLayer
	}{
		{"too large", with(good, func(l *sigstore.CosignLayer) { l.Data = make([]byte, sigstore.MaxBundleBytes+1) })},
		{"unknown media type", with(good, func(l *sigstore.CosignLayer) { l.MediaType = "text/plain" })},
		{"certificate not PEM", annotation(good, sigstore.CosignAnnotationCertificate, "not pem")},
		{"certificate does not parse", annotation(good, sigstore.CosignAnnotationCertificate, certPEM)},
		{"bundle not JSON", annotation(good, sigstore.CosignAnnotationBundle, "{")},
		{"bundle body not base64", annotation(good, sigstore.CosignAnnotationBundle, `{"SignedEntryTimestamp":"AA==","Payload":{"body":"!","logID":"00"}}`)},
		{"bundle log ID not hex", annotation(good, sigstore.CosignAnnotationBundle, `{"SignedEntryTimestamp":"AA==","Payload":{"body":"e30=","logID":"zz"}}`)},
		{"bundle body not an entry", annotation(good, sigstore.CosignAnnotationBundle, `{"SignedEntryTimestamp":"AA==","Payload":{"body":"e30=","logID":"00"}}`)},
		{"bundle without SET", annotation(good, sigstore.CosignAnnotationBundle,
			`{"Payload":{"body":"eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiaGFzaGVkcmVrb3JkIn0=","logID":"00"}}`)},
		{"signature not base64", annotation(good, sigstore.CosignAnnotationSignature, "!")},
		{"no signature", annotation(good, sigstore.CosignAnnotationSignature, "")},
		{"payload not UTF-8", payload("\xff")},
		{"payload not JSON", payload("{")},
		{"payload of another type", payload(`{"critical":{"type":"atomic container signature","image":{"docker-manifest-digest":"` + sha256Of(image).String() + `"}}}`)},
		{"payload without a digest", payload(`{"critical":{"type":"cosign container image signature"}}`)},
		{"payload with a sha512 digest", payload(`{"critical":{"type":"cosign container image signature","image":{"docker-manifest-digest":"` + sha512Of(image).String() + `"}}}`)},
		{"envelope not JSON", with(att, func(l *sigstore.CosignLayer) { l.Data = []byte("{") })},
		{"envelope of another payload type", with(att, func(l *sigstore.CosignLayer) {
			l.Data = []byte(`{"payloadType":"text/plain","payload":"","signatures":[{"sig":"AA=="}]}`)
		})},
		{"envelope with two signatures", with(att, func(l *sigstore.CosignLayer) {
			l.Data = []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"","signatures":[{"sig":"AA=="},{"sig":"AA=="}]}`)
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if b, err := tt.layer.Bundle(); !errors.Is(err, sigstore.ErrInvalidBundle) {
				t.Fatalf("Bundle = %.80s, %v; want ErrInvalidBundle", b, err)
			}
		})
	}
}

func TestParseCosignDocumentInvalid(t *testing.T) {
	fs, _ := testSigstore(t)
	good := mustBundle(t, mustLayer(t)(fs.CosignSign(release, imagePayload(), fakesigstore.Options{})))
	attest := mustAttest(t, release, provenance(), fakesigstore.Options{})
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(good, &doc); err != nil {
		t.Fatal(err)
	}
	with := func(k string, v []byte) []byte {
		d := maps.Clone(doc)
		d[k] = v
		b, _ := json.Marshal(d)
		return b
	}
	b64 := func(s string) []byte { return []byte(`"` + encodeB64([]byte(s)) + `"`) }
	tests := []struct {
		name string
		data []byte
	}{
		{"payload not base64", with("payload", []byte(`"!"`))},
		{"payload not simple signing", with("payload", b64(`{}`))},
		{"bundle a cosign document", with("bundle", good)},
		{"bundle not a bundle", with("bundle", []byte(`{}`))},
		{"bundle a DSSE bundle", with("bundle", attest)},
		{"bundle of another payload", with("payload", b64(string(fakesigstore.SimpleSigning("r", sha256Of(artifact).String()))))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if b, err := sigstore.ParseBundle(tt.data); !errors.Is(err, sigstore.ErrInvalidBundle) {
				t.Fatalf("ParseBundle = %+v, %v; want ErrInvalidBundle", b, err)
			}
		})
	}
}

func TestParseSimpleSigning(t *testing.T) {
	ss, err := sigstore.ParseSimpleSigning(imagePayload())
	if err != nil {
		t.Fatal(err)
	}
	if ss.Image.String() != sha256Of(image).String() || ss.Reference != "registry.example/acme/app" {
		t.Errorf("parsed = %+v", ss)
	}
}

// FuzzCosignLayer feeds arbitrary layer bytes and annotations to the
// legacy cosign converter, which reads untrusted registry content (an
// upstream's or a pusher's signature manifests). It must never panic, and
// whatever it converts must parse as a bundle.
func FuzzCosignLayer(f *testing.F) {
	fs, err := fakesigstore.New()
	if err != nil {
		f.Fatal(err)
	}
	ss := fakesigstore.SimpleSigning("r/a", "sha256:"+hexOf(make([]byte, 32)))
	sig, err := fs.CosignSign(release, ss, fakesigstore.Options{})
	if err != nil {
		f.Fatal(err)
	}
	att, err := fs.CosignAttest(release, fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, fakesigstore.SHA256Subject("a", []byte("a"))), fakesigstore.Options{})
	if err != nil {
		f.Fatal(err)
	}
	// The certificate is left out: x509 parsing is the standard library's,
	// and the log entry's body sigstore-go parses is FuzzParseBundle's.
	for _, l := range []fakesigstore.CosignLayer{sig, att} {
		f.Add(l.MediaType == sigstore.DSSEEnvelopeMediaType, l.Payload, l.Annotations[sigstore.CosignAnnotationSignature], l.Annotations[sigstore.CosignAnnotationBundle])
	}
	f.Fuzz(func(t *testing.T, dsse bool, data []byte, sig, bundle string) {
		l := sigstore.CosignLayer{MediaType: sigstore.CosignSimpleSigningMediaType, Data: data, Annotations: map[string]string{
			sigstore.CosignAnnotationSignature: sig, sigstore.CosignAnnotationBundle: bundle,
		}}
		if dsse {
			l.MediaType = sigstore.DSSEEnvelopeMediaType
		}
		b, err := l.Bundle()
		if err != nil {
			if !errors.Is(err, sigstore.ErrInvalidBundle) {
				t.Fatalf("Bundle error does not wrap ErrInvalidBundle: %v", err)
			}
			return
		}
		if len(b) == 0 {
			t.Fatal("converted to nothing")
		}
		if _, err := sigstore.ParseSimpleSigning(data); !dsse && err != nil {
			t.Fatalf("signature layer converted with a payload that does not parse: %v", err)
		}
	})
}
