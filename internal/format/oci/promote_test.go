package oci

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// PromotionClosure holds an index, its platform manifests, every
// referrer of them and of those referrers (an SBOM and its signature
// included), the cosign tags and the blobs they reference, in an order
// whose children and evidence come first; and nothing of another image.
// The image's manifests and the SBOM are judged, each with the source's
// evidence; the signatures are judged by their subject.
func TestPromotionClosure(t *testing.T) {
	e := newEnv(t, false)
	const name = "acme/multi"
	amd, _ := e.pushImageHTTP(repoImages, name, "", tokAdmin, "amd64")
	arm, _ := e.pushImageHTTP(repoImages, name, "", tokAdmin, "arm64")
	idx := e.pushIndex(repoImages, name, "1.0", amd, arm)
	sig := e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", idx, bundleLayer(keyBundle(t, idx, cosignSignPredicate)))
	_, _, k := testSigstore(t)
	legacy := e.pushEvidence(name, cosignTag(amd, ".sig"), "", blob.Digest{},
		cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/"+name, amd.String()))))
	sbom := e.pushEvidence(name, "", "application/spdx+json", idx, evLayer{mediaType: "application/spdx+json", data: `{"spdxVersion":"SPDX-2.3"}`})
	sbomSig := e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", sbom, bundleLayer(keyBundle(t, sbom, cosignSignPredicate)))
	other, _ := e.pushImageHTTP(repoImages, name, "2.0", tokAdmin, "other")
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", other, bundleLayer(keyBundle(t, other, cosignSignPredicate)))

	c, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, idx)
	if err != nil {
		t.Fatal(err)
	}
	var order []blob.Digest
	judged := map[blob.Digest]bool{}
	evidence := map[blob.Digest][]provenance.Bundle{}
	for _, m := range c.Manifests {
		order = append(order, m.Manifest.Digest)
		judged[m.Manifest.Digest] = m.Judged
		evidence[m.Manifest.Digest] = m.Evidence
	}
	want := []blob.Digest{idx, amd, arm, sig, legacy, sbom, sbomSig}
	if len(order) != len(want) || order[len(order)-1] != idx {
		t.Fatalf("closure = %v, want %v with the index last", order, want)
	}
	for _, d := range want {
		if !slices.Contains(order, d) {
			t.Errorf("closure lacks %s", d)
		}
	}
	pos := func(d blob.Digest) int { return slices.Index(order, d) }
	if pos(amd) > pos(idx) || pos(arm) > pos(idx) || pos(sig) > pos(amd) || pos(legacy) > pos(amd) {
		t.Errorf("order = %v: the evidence and the children must come before the image and its index", order)
	}
	for d, j := range map[blob.Digest]bool{idx: true, amd: true, arm: true, sbom: true, sig: false, legacy: false, sbomSig: false} {
		if judged[d] != j {
			t.Errorf("%s judged = %v, want %v", d, judged[d], j)
		}
	}
	if len(evidence[idx]) != 1 || evidence[idx][0].Digest != "" {
		t.Errorf("evidence of the index = %+v, want its signature", evidence[idx])
	}
	var fromIndex, own int
	for _, b := range evidence[amd] {
		switch b.Digest {
		case idx.String():
			fromIndex++
		case "":
			own++
		}
	}
	if fromIndex != 1 || own != 1 {
		t.Errorf("evidence of the amd64 manifest = %+v, want its legacy signature and the index's", evidence[amd])
	}
	if len(evidence[sbom]) != 1 {
		t.Errorf("evidence of the SBOM = %+v, want its signature", evidence[sbom])
	}
	if !slices.Equal(c.Tags, []meta.OCIPromotedTag{{Tag: cosignTag(amd, ".sig"), Digest: legacy}}) {
		t.Errorf("tags = %+v", c.Tags)
	}
	links := map[blob.Digest]bool{}
	for _, l := range c.Links {
		links[l.Digest] = true
	}
	for _, m := range c.Manifests {
		for _, r := range m.Refs {
			if r.Kind == meta.OCIRefBlob && !links[r.Digest] {
				t.Errorf("manifest %s references blob %s, which the closure does not link", m.Manifest.Digest, r.Digest)
			}
		}
	}
	if !slices.IsSortedFunc(c.Links, func(a, b meta.OCIBlobLink) int { return slices.Compare(a.Digest[:], b.Digest[:]) }) {
		t.Error("links are not sorted by digest")
	}

	if _, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, blob.Sum([]byte("nothing"))); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("closure of a manifest the image does not hold = %v", err)
	}
	if _, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", "acme/none", idx); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("closure in another image = %v", err)
	}
}

// The manifests of a closure are held in memory while it is worked out,
// so their bytes are bounded as their number is.
func TestPromotionClosureBytes(t *testing.T) {
	e := newEnv(t, false)
	const name = "acme/big"
	img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	m, err := e.store.GetOCIManifest(t.Context(), repoImages, name, img)
	if err != nil {
		t.Fatal(err)
	}
	setVar(t, &maxPromotedManifestBytes, m.Size+1)
	if _, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img); !errors.Is(err, ErrClosureTooLarge) {
		t.Errorf("closure over the byte bound = %v, want ErrClosureTooLarge", err)
	}
	setVar(t, &maxPromotedManifestBytes, 1<<20)
	if c, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img); err != nil || len(c.Manifests) != 2 {
		t.Errorf("closure within the byte bound = %+v, %v", c, err)
	}
}

// vanishingLinks is a store whose link of blob d is gone from its
// after-th read on, as when the source's image changes while a closure is
// read.
type vanishingLinks struct {
	meta.OCI
	d     blob.Digest
	after int
	reads int
}

func (s *vanishingLinks) GetOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIBlobLink, error) {
	if d == s.d {
		if s.reads++; s.reads >= s.after {
			return meta.OCIBlobLink{}, fmt.Errorf("link %s: %w", d, meta.ErrNotFound)
		}
	}
	return s.OCI.GetOCIBlobLink(ctx, repo, name, d)
}

// Evidence that goes while it is read for a manifest is a source that
// changed, which the caller may retry, not a root the image lacks.
func TestPromotionClosureEvidenceGone(t *testing.T) {
	e := newEnv(t, false)
	const name = "acme/app"
	img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	bundle := keyBundle(t, img, cosignSignPredicate)
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(bundle))
	// The signature's layer is read once to prove the signature evidence,
	// then for the image's evidence.
	store := &vanishingLinks{OCI: e.store, d: blob.Sum([]byte(bundle)), after: 2}
	_, err := PromotionClosure(t.Context(), store, e.blobs, repoImages, "prod", name, img)
	if !errors.Is(err, meta.ErrSourceChanged) {
		t.Fatalf("closure whose evidence went while it was read = %v, want ErrSourceChanged", err)
	}
}

// Concurrent promotions are bounded together: the manifest bytes they
// hold at once come from one budget of the process, a promotion that
// finds it spent fails without waiting, and every promotion gives back
// what it took, whether it succeeds or fails.
func TestPromotionClosureGroupBytes(t *testing.T) {
	e := newEnv(t, false)
	const name = "acme/shared"
	img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	m, err := e.store.GetOCIManifest(t.Context(), repoImages, name, img)
	if err != nil {
		t.Fatal(err)
	}
	setVar(t, &maxPromotionsManifestBytes, 1<<20)
	before := promotionsManifestBytes.Load()
	if c, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img); err != nil || len(c.Manifests) != 2 {
		t.Fatalf("closure with the budget free = %+v, %v", c, err)
	}
	if got := promotionsManifestBytes.Load(); got != before {
		t.Fatalf("a finished promotion still holds %d bytes", got-before)
	}
	// Other promotions in flight hold all but less than the image needs.
	others := maxPromotionsManifestBytes - m.Size + 1
	promotionsManifestBytes.Add(others)
	t.Cleanup(func() { promotionsManifestBytes.Add(-others) })
	_, err = PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img)
	if !errors.Is(err, ErrPromotionsBusy) || errors.Is(err, ErrClosureTooLarge) {
		t.Fatalf("closure with the budget spent = %v, want ErrPromotionsBusy", err)
	}
	if got := promotionsManifestBytes.Load(); got != before+others {
		t.Fatalf("a refused promotion still holds %d bytes", got-before-others)
	}
}
