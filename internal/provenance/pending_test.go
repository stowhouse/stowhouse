package provenance_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// TestWithPending: a checked bundle a request carries is evidence for its
// own artifact only, once even when it is also stored, and is never
// written to the store.
func TestWithPending(t *testing.T) {
	w := newWorld(t)
	bundle := attest(t, release, npmSubject(tarball))
	chk, err := w.recorder().Check(bundle, npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	ctx := provenance.WithPending(t.Context(), npmLib, chk, provenance.SourcePublish)
	facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball))
	if err != nil || len(facts) != 1 || facts[0].Source != provenance.SourcePublish || string(facts[0].Data) != string(bundle) {
		t.Fatalf("facts with a pending bundle = %+v, %v", facts, err)
	}
	for name, tc := range map[string]struct {
		c      string
		digest string
	}{
		"other artifact": {"npm", npmDigest(wheel)},
		"other version":  {"pypi", pypiDigest(tarball)},
		"every artifact": {"npm", ""},
	} {
		c := npmLib
		if tc.c == "pypi" {
			c = pypiLib
		}
		if facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, c, tc.digest); err != nil || len(facts) != 0 {
			t.Errorf("%s: facts = %+v, %v", name, facts, err)
		}
	}
	if rows, err := w.store.ListAttestations(t.Context(), npmLib); err != nil || len(rows) != 0 {
		t.Errorf("a pending bundle was stored: %+v, %v", rows, err)
	}
	w.put(t, npmLib, npmDigest(tarball), bundle)
	if facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball)); err != nil || len(facts) != 1 || facts[0].Source != "upload" {
		t.Errorf("stored and pending = %+v, %v; want the stored row once", facts, err)
	}
}

// TestWithBundles: the evidence a request carries for an artifact (an OCI
// promotion's, for what its target will hold) stands in the place of what
// the facts' Sources would fetch for that artifact only: after the stored
// bundles and once each, with an index's bundle about the index, and with
// the error that came with it. It is never stored, and the Sources are
// asked for any other artifact as usual.
func TestWithBundles(t *testing.T) {
	bundle := attest(t, release, npmSubject(tarball))
	other := attest(t, release, npmSubject(wheel))
	fetched := attest(t, release, npmSubject(tarball))
	var asked []string
	w := newWorld(t, sourceFunc(func(_ context.Context, _ coord.Coordinates, digest string) ([]provenance.Bundle, error) {
		asked = append(asked, digest)
		return []provenance.Bundle{{Data: fetched, Source: provenance.SourceReferrer}}, nil
	}))
	const index = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	ctx := provenance.WithBundles(t.Context(), npmLib, npmDigest(tarball), []provenance.Bundle{
		{Data: bundle, Source: provenance.SourceReferrer},
		{Data: bundle, Source: provenance.SourceReferrer},
		{Data: other, Source: provenance.SourceCosignTag, Digest: index},
	}, nil)
	facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball))
	if err != nil || len(facts) != 2 || facts[0].Source != provenance.SourceReferrer || string(facts[0].Data) != string(bundle) ||
		facts[0].Digest != npmDigest(tarball) || facts[1].Digest != index || string(facts[1].Data) != string(other) {
		t.Fatalf("facts with carried bundles = %+v, %v", facts, err)
	}
	if len(asked) != 0 {
		t.Errorf("the Source was asked for an artifact whose evidence the request carries: %v", asked)
	}
	// Carrying none is carrying the answer that there is none.
	none := provenance.WithBundles(t.Context(), npmLib, npmDigest(tarball), nil, nil)
	if facts, err := w.facts.StoredFacts(none, policy.FactAttestation, npmLib, npmDigest(tarball)); err != nil || len(facts) != 0 || len(asked) != 0 {
		t.Errorf("facts with no carried bundle = %+v, %v (asked %v); want none and no Source asked", facts, err, asked)
	}
	unreadable := provenance.WithBundles(t.Context(), npmLib, npmDigest(tarball), []provenance.Bundle{{Data: bundle}}, provenance.ErrEvidenceUnreadable)
	if facts, err := w.facts.StoredFacts(unreadable, policy.FactAttestation, npmLib, npmDigest(tarball)); !errors.Is(err, provenance.ErrEvidenceUnreadable) || len(facts) != 1 {
		t.Errorf("facts carried with an error = %+v, %v; want the bundle and the error", facts, err)
	}
	if facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(wheel)); err != nil || len(facts) != 1 || string(facts[0].Data) != string(fetched) {
		t.Errorf("other artifact: facts = %+v, %v; want the Source's", facts, err)
	}
	if facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, ""); err != nil || len(facts) != 0 {
		t.Errorf("every artifact: facts = %+v, %v", facts, err)
	}
	if facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, pypiLib, npmDigest(tarball)); err != nil || len(facts) != 1 || string(facts[0].Data) != string(fetched) {
		t.Errorf("other version: facts = %+v, %v; want the Source's", facts, err)
	}
	if rows, err := w.store.ListAttestations(t.Context(), npmLib); err != nil || len(rows) != 0 {
		t.Errorf("a carried bundle was stored: %+v, %v", rows, err)
	}
	w.put(t, npmLib, npmDigest(tarball), bundle)
	if facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball)); err != nil || len(facts) != 2 || facts[0].Source != "upload" {
		t.Errorf("stored and carried = %+v, %v; want the stored row once, then the index's", facts, err)
	}
}
