package retention

import (
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func ociEnv(t *testing.T, b *config.RepositoryRetention, immutable ...string) *env {
	t.Helper()
	r := hostedRepo("oci", config.FormatOCI, b)
	if len(immutable) > 0 {
		r.OCI = &config.OCISettings{ImmutableTags: immutable}
	}
	return newEnv(t, r)
}

func (e *env) manifests(name string) []blob.Digest {
	e.t.Helper()
	img, err := e.store.RetentionOCIImage(e.t.Context(), "oci", name)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []blob.Digest
	for _, m := range img.Manifests {
		out = append(out, m.Digest)
	}
	return out
}

func (e *env) tags(name string) []string { //nolint:unparam // As manifests.
	e.t.Helper()
	img, err := e.store.RetentionOCIImage(e.t.Context(), "oci", name)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, tg := range img.Tags {
		out = append(out, tg.Tag)
	}
	return out
}

func has(ds []blob.Digest, d blob.Digest) bool { return slices.Contains(ds, d) }

func TestOCIKeepLastTags(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{KeepLastTags: 2, Protect: config.RetentionProtect{Tags: []string{"latest"}}})
	for i := range 5 {
		e.push("oci", "app", "m"+string(rune('0'+i)), "build-"+string(rune('0'+i)), time.Duration(20-i)*day, blob.Digest{})
	}
	e.push("oci", "app", "m0", "latest", 30*day, blob.Digest{})
	rep := e.apply()
	if got := e.tags("app"); !slices.Equal(got, []string{"build-3", "build-4", "latest"}) {
		t.Fatalf("tags %v", got)
	}
	// Without untagged_after no manifest is deleted, only tags.
	if n := len(e.manifests("app")); n != 5 {
		t.Errorf("%d manifests left, want 5", n)
	}
	if ev := e.auditEvents(meta.ActionRetentionUntag); len(ev) != 3 {
		t.Errorf("untag audit = %v", ev)
	}
	if s := summary(t, rep, "oci"); s.Deleted != 3 {
		t.Errorf("summary = %+v", s)
	}
}

func TestOCIUntaggedAfterMultiArch(t *testing.T) {
	// A kept tag on an index keeps its platform manifests; an untagged,
	// unused index goes with its children.
	e := ociEnv(t, &config.RepositoryRetention{UntaggedAfter: days(7)})
	layer := e.link("oci", "app", "layer", 30*day)
	amd := e.push("oci", "app", "amd64", "", 30*day, blob.Digest{}, meta.OCIRef{Kind: meta.OCIRefBlob, Digest: layer})
	arm := e.push("oci", "app", "arm64", "", 30*day, blob.Digest{}, meta.OCIRef{Kind: meta.OCIRefBlob, Digest: layer})
	idx := e.push("oci", "app", "index", "v1", 30*day, blob.Digest{}, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: amd}, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: arm})
	oldLayer := e.link("oci", "app", "old-layer", 30*day)
	oldChild := e.push("oci", "app", "old-amd64", "", 30*day, blob.Digest{}, meta.OCIRef{Kind: meta.OCIRefBlob, Digest: oldLayer})
	oldIdx := e.push("oci", "app", "old-index", "", 30*day, blob.Digest{}, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: oldChild})
	e.apply()
	ms := e.manifests("app")
	if !has(ms, idx) || !has(ms, amd) || !has(ms, arm) || has(ms, oldIdx) || has(ms, oldChild) {
		t.Fatalf("manifests %v", ms)
	}
	if _, err := e.store.GetOCIBlobLink(t.Context(), "oci", "app", oldLayer); err == nil {
		t.Error("the dropped image's layer link was kept")
	}
	if _, err := e.store.GetOCIBlobLink(t.Context(), "oci", "app", layer); err != nil {
		t.Errorf("a kept image's layer link went: %v", err)
	}
}

func TestOCIReferrersFollowSubject(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{KeepLastTags: 1, UntaggedAfter: days(7)})
	keep := e.push("oci", "app", "keep", "v2", 10*day, blob.Digest{})
	keepSig := e.push("oci", "app", "keep-sig", "sha256-"+keep.Hex()+".sig", 10*day, keep)
	keepSBOM := e.push("oci", "app", "keep-sbom", "", 10*day, keep)
	drop := e.push("oci", "app", "drop", "v1", 20*day, blob.Digest{})
	dropSig := e.push("oci", "app", "drop-sig", "sha256-"+drop.Hex()+".sig", 20*day, drop)
	dropAtt := e.push("oci", "app", "drop-att", "", 20*day, drop)
	rep := e.apply()
	ms := e.manifests("app")
	if !has(ms, keep) || !has(ms, keepSig) || !has(ms, keepSBOM) {
		t.Errorf("a kept image lost its referrers: %v", ms)
	}
	if has(ms, drop) || has(ms, dropSig) || has(ms, dropAtt) {
		t.Errorf("a dropped image kept its referrers: %v", ms)
	}
	if got := e.tags("app"); !slices.Equal(got, []string{"sha256-" + keep.Hex() + ".sig", "v2"}) {
		t.Errorf("tags %v", got)
	}
	if s := summary(t, rep, "oci"); s.Deleted != 4 || s.Considered != 10 {
		t.Errorf("summary = %+v (1 tag and 3 manifests deleted; 4 tags and 6 manifests considered)", s)
	}
}

func TestOCIImmutableTags(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{KeepLastTags: 1, UntaggedAfter: days(7)}, "v*", "sha256-*")
	a := e.push("oci", "app", "a", "v1", 30*day, blob.Digest{})
	e.push("oci", "app", "b", "v2", 20*day, blob.Digest{})
	c := e.push("oci", "app", "c", "dev-1", 25*day, blob.Digest{})
	e.push("oci", "app", "d", "dev-2", 10*day, blob.Digest{})
	sig := e.push("oci", "app", "sig", "sha256-"+c.Hex()+".sig", 25*day, c)
	e.apply()
	if got := e.tags("app"); !slices.Equal(got, []string{"dev-2", "sha256-" + c.Hex() + ".sig", "v1", "v2"}) {
		t.Errorf("tags %v", got)
	}
	ms := e.manifests("app")
	// dev-1's tag went, and its manifest with it; the signature, named by
	// an immutable tag, stays (a referrer keeps no subject alive).
	if !has(ms, a) || has(ms, c) || !has(ms, sig) {
		t.Errorf("manifests %v", ms)
	}
}

func TestOCIPushInProgress(t *testing.T) {
	// Blobs linked minutes ago, before their manifest exists, are kept.
	e := ociEnv(t, &config.RepositoryRetention{UntaggedAfter: days(1)})
	fresh := e.link("oci", "app", "fresh-layer", 10*time.Minute)
	old := e.link("oci", "app", "abandoned-layer", 30*day)
	young := e.push("oci", "app", "young", "", time.Hour, blob.Digest{})
	e.apply()
	if _, err := e.store.GetOCIBlobLink(t.Context(), "oci", "app", fresh); err != nil {
		t.Errorf("a push in progress lost its blob link: %v", err)
	}
	if _, err := e.store.GetOCIBlobLink(t.Context(), "oci", "app", old); err == nil {
		t.Error("an abandoned blob link was kept")
	}
	if !has(e.manifests("app"), young) {
		t.Error("a manifest younger than min_age was deleted")
	}
}

func TestOCIProtectDigestsAndUse(t *testing.T) {
	m := blob.Sum([]byte("pinned"))
	e := ociEnv(t, &config.RepositoryRetention{UntaggedAfter: days(7), Protect: config.RetentionProtect{Digests: []string{m.String()}}})
	e.push("oci", "app", "pinned", "", 30*day, blob.Digest{})
	used := e.push("oci", "app", "used", "", 30*day, blob.Digest{})
	gone := e.push("oci", "app", "gone", "", 30*day, blob.Digest{})
	e.touch("oci", "app", meta.OCIDigestVersion(used), day)
	e.apply()
	ms := e.manifests("app")
	if !has(ms, m) || !has(ms, used) || has(ms, gone) {
		t.Errorf("manifests %v", ms)
	}
}

func TestOCIProtectPackages(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{UntaggedAfter: days(7), Packages: []string{"team/*"}, Protect: config.RetentionProtect{Packages: []string{"team/base"}}})
	base := e.push("oci", "team/base", "base", "", 30*day, blob.Digest{})
	app := e.push("oci", "team/app", "app", "", 30*day, blob.Digest{})
	other := e.push("oci", "other", "other", "", 30*day, blob.Digest{})
	e.apply()
	if !has(e.manifests("team/base"), base) || has(e.manifests("team/app"), app) || !has(e.manifests("other"), other) {
		t.Error("protect.packages or packages scope ignored")
	}
}
