package retention

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

func TestOCICosignTagScheme(t *testing.T) {
	// Cosign's tag scheme stores signatures and attestations with no
	// subject field, tagged sha256-<image hex>.sig/.att: they live and die
	// with the image the tag names, also a signature of an attestation.
	e := ociEnv(t, &config.RepositoryRetention{KeepLastTags: 1, UntaggedAfter: days(7)})
	keep := e.push("oci", "app", "keep", "v2", 10*day, blob.Digest{})
	keepSig := e.push("oci", "app", "keep-sig", "sha256-"+keep.Hex()+".sig", 10*day, blob.Digest{})
	keepAtt := e.push("oci", "app", "keep-att", "sha256-"+keep.Hex()+".att", 10*day, blob.Digest{})
	keepAttSig := e.push("oci", "app", "keep-att-sig", "sha256-"+keepAtt.Hex()+".sig", 10*day, blob.Digest{})
	drop := e.push("oci", "app", "drop", "v1", 20*day, blob.Digest{})
	dropSig := e.push("oci", "app", "drop-sig", "sha256-"+drop.Hex()+".sig", 20*day, blob.Digest{})
	rep := e.apply()
	// The plan itself sees them as live; the store's recheck is the
	// second line, not the first.
	if s := summary(t, rep, "oci"); s.KeptOnRecheck != 0 {
		t.Errorf("the plan nominated live referrers: %+v", s)
	}
	ms := e.manifests("app")
	for name, d := range map[string]blob.Digest{"image": keep, "signature": keepSig, "attestation": keepAtt, "attestation's signature": keepAttSig} {
		if !has(ms, d) {
			t.Errorf("the kept image's %s was deleted", name)
		}
	}
	if has(ms, drop) || has(ms, dropSig) {
		t.Errorf("the dropped image or its signature was kept: %v", ms)
	}
}
