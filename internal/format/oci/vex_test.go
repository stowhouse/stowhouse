package oci

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
	"github.com/stowhouse/stowhouse/internal/vex"
)

// Every way a tool attaches an OpenVEX document to an image stores it for the
// image's manifest once, in the name of who pushed it.
func TestHostedStoresAttachedVEX(t *testing.T) {
	fs, _, key := testSigstore(t)
	bundle := func(b []byte, err error) evLayer {
		if err != nil {
			t.Fatal(err)
		}
		return bundleLayer(string(b))
	}
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	doc := func(img blob.Digest) string {
		return fmt.Sprintf(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex","author":"Acme","timestamp":"2026-01-02T00:00:00Z","version":1,
			"statements":[{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:oci/app@%s"}],"status":"fixed"}]}`, img)
	}
	predicate := func(img blob.Digest) json.RawMessage { return json.RawMessage(doc(img)) }
	for name, attach := range map[string]func(e *env, img blob.Digest){
		"oras attach, by artifact type": func(e *env, img blob.Digest) {
			e.pushEvidence(sbomImage, "", vex.MediaTypeOpenVEX, img, evLayer{mediaType: "application/vnd.oci.image.layer.v1.tar", data: doc(img)})
		},
		"oras attach, by layer type": func(e *env, img blob.Digest) {
			e.pushEvidence(sbomImage, "", "application/vnd.acme.release", img, evLayer{mediaType: vex.MediaTypeOpenVEX, data: doc(img)})
		},
		"cosign attest, keyless": func(e *env, img blob.Digest) {
			e.pushEvidence(sbomImage, "", bundleType, img, bundle(fs.Attest(releaseID,
				fakesigstore.Statement("https://openvex.dev/ns/v0.2.0", predicate(img), manifestSubject(img)), fakesigstore.Options{})))
		},
		"cosign attest --key": func(e *env, img blob.Digest) {
			e.pushEvidence(sbomImage, "", bundleType, img, bundle(key.Attest(
				fakesigstore.Statement("https://openvex.dev/ns", predicate(img), manifestSubject(img)), fakesigstore.Options{})))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, false)
			log := e.indexSBOMs()
			e.deps.VEX = vex.NewAttacher(e.store, slog.New(slog.NewTextHandler(&testutil.SyncBuffer{}, nil)))
			e.sign()
			img, _ := e.pushImageHTTP(repoImages, sbomImage, "1.0", tokAdmin, "layer")
			attach(e, img)
			ds, err := e.store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: coords(sbomImage, img)})
			if err != nil || len(ds) != 1 || ds[0].ArtifactDigest != img || ds[0].Source != meta.VEXSourceReferrer || ds[0].CreatedBy != "admin" ||
				len(ds[0].Statements) != 1 {
				t.Errorf("documents = %+v, %v; log %s", ds, err, log)
			}
			if n := len(e.sbomsOf(img)); n != 0 {
				t.Errorf("%d SBOMs", n)
			}
		})
	}
}
