package meta

import (
	"context"
	"fmt"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// testRetentionSubjectDepthFailsSafe checks the referrer-hop bound only
// keeps: a fallback-tag chain longer than MaxOCISubjectDepth hanging off
// an untagged, unused image is kept (its liveness was not proved either
// way), while a short chain off the same dead image may go.
func testRetentionSubjectDepthFailsSafe(t *testing.T, s Store) {
	ctx := context.Background()
	root := retManifest(t, s, "oci", "deep", "root", "", blob.Digest{}, nil, t0)
	prev := root
	var chain []blob.Digest
	for i := range MaxOCISubjectDepth + 2 {
		d := retManifest(t, s, "oci", "deep", fmt.Sprintf("link-%d", i), "sha256-"+prev.Hex()+".sig", blob.Digest{}, nil, t0)
		chain = append(chain, d)
		prev = d
	}
	cond := func(d blob.Digest) OCIManifestCond {
		return OCIManifestCond{Repo: "oci", Name: "deep", Digest: d, CreatedBefore: retFar(), UnusedBefore: retFar()}
	}
	_, err := s.DeleteOCIManifestIf(ctx, cond(chain[len(chain)-1]))
	if err == nil {
		t.Fatal("the end of a chain longer than the bound was deleted")
	}
	retKept(t, err, KeptReferenced)
	// Two hops off the dead root: provably dead, deleted.
	if _, err := s.DeleteOCIManifestIf(ctx, cond(chain[1])); err != nil {
		t.Errorf("a short chain off a dead image was kept: %v", err)
	}
}

// testRetentionSweepFactsNonHexVersion checks the facts sweep does not
// fail on a fact whose version looks like a digest but is not one
// ("sha256:" and no 64 hex digits): it is held by no manifest, so it goes.
func testRetentionSweepFactsNonHexVersion(t *testing.T, s Store) {
	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "oci", Name: "odd", Version: "sha256:not-hex"}
	a := testAttestation(t, "npm:placeholder@1.0.0", sha512Digest, "bundle-odd")
	a.Coordinates = c
	if _, err := s.PutAttestation(ctx, a); err != nil {
		t.Fatal(err)
	}
	n, err := s.SweepOrphanFacts(ctx, retFar())
	if err != nil || n != 1 {
		t.Fatalf("SweepOrphanFacts = %d, %v; want 1", n, err)
	}
}
