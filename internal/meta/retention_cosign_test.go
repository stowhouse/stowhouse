package meta

import (
	"context"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// testRetentionCosignTagScheme checks DeleteOCIManifestIf keeps cosign
// tag-scheme referrers of a live image: manifests with no subject field,
// linked to their image only by a fallback tag (sha256-<hex>.sig), also
// through more than one hop (a signature of an attestation of the image).
// Once the image is gone they may go.
func testRetentionCosignTagScheme(t *testing.T, s Store) {
	ctx := context.Background()
	img := retManifest(t, s, "oci", "cosign", "image", "v1", blob.Digest{}, nil, t0)
	sig := retManifest(t, s, "oci", "cosign", "sig", "sha256-"+img.Hex()+".sig", blob.Digest{}, nil, t0)
	att := retManifest(t, s, "oci", "cosign", "att", "sha256-"+img.Hex()+".att", blob.Digest{}, nil, t0)
	attSig := retManifest(t, s, "oci", "cosign", "att-sig", "sha256-"+att.Hex()+".sig", blob.Digest{}, nil, t0)
	cond := func(d blob.Digest) OCIManifestCond {
		return OCIManifestCond{Repo: "oci", Name: "cosign", Digest: d, CreatedBefore: retFar(), UnusedBefore: retFar()}
	}
	for name, d := range map[string]blob.Digest{"signature": sig, "attestation": att, "signature of the attestation": attSig} {
		_, err := s.DeleteOCIManifestIf(ctx, cond(d))
		if err == nil {
			t.Fatalf("the %s of a tagged image was deleted", name)
		}
		retKept(t, err, KeptReferenced)
	}
	// The image untagged and deleted: its referrers are no longer kept.
	retManifest(t, s, "oci", "cosign", "image2", "v2", blob.Digest{}, nil, t0.Add(time.Minute))
	counts := func(tag string) bool { return !IsFallbackTag(tag) }
	if err := s.DeleteOCITagIf(ctx, OCITagCond{Repo: "oci", Name: "cosign", Tag: "v1", Digest: img, UpdatedAt: t0, UpdatedBefore: retFar(),
		KeepNewer: 1, Counts: counts}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteOCIManifestIf(ctx, cond(img)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []blob.Digest{att, attSig, sig} {
		if _, err := s.DeleteOCIManifestIf(ctx, cond(d)); err != nil {
			t.Fatalf("a referrer of a deleted image was kept: %v", err)
		}
	}
}
