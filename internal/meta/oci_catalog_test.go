package meta

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// testOCICatalogNames checks CatalogOCINames on a hosted repository (manifests,
// claims) and on a proxy's cache, with the cursor, the prefix and the limit.
func testOCICatalogNames(t *testing.T, s Store) {
	ctx := context.Background()
	list := func(f OCICatalogFilter) []OCICatalogName {
		t.Helper()
		got, err := s.CatalogOCINames(ctx, f)
		if err != nil || got == nil {
			t.Fatalf("CatalogOCINames(%+v) = %v, %v", f, got, err)
		}
		return got
	}
	check := func(f OCICatalogFilter, want ...OCICatalogName) {
		t.Helper()
		if got := list(f); !slices.Equal(got, want) {
			t.Errorf("CatalogOCINames(%+v) = %v, want %v", f, got, want)
		}
	}
	check(OCICatalogFilter{Repo: "oci"})
	check(OCICatalogFilter{Repo: "oci", Cached: true})
	check(OCICatalogFilter{})

	put := func(repo, name, content string) {
		t.Helper()
		m := ociManifest(name, content)
		m.Repo = repo
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	// In byte order '-' and '.' sort before '/', and '_' after digits.
	for _, n := range []string{"team/app", "team-b/app", "team.c", "team/app/web", "zeta", "team_d"} {
		put("oci", n, n)
		put("oci", n, n+" again")
	}
	put("other", "team/hidden", "x")
	ociLink(t, s, "oci", "team/blobs-only", "layer")
	full := func(n string) OCICatalogName { return OCICatalogName{Name: n, Manifests: true} }
	all := []OCICatalogName{full("team-b/app"), full("team.c"), full("team/app"), full("team/app/web"), {Name: "team/blobs-only"}, full("team_d"), full("zeta")}
	check(OCICatalogFilter{Repo: "oci"}, all...)
	check(OCICatalogFilter{Repo: "oci", Limit: 2}, all[:2]...)
	check(OCICatalogFilter{Repo: "oci", After: "team.c", Limit: 2}, all[2:4]...)
	check(OCICatalogFilter{Repo: "oci", After: "team/app!"}, all[3:]...)
	check(OCICatalogFilter{Repo: "oci", After: "zeta"})
	check(OCICatalogFilter{Repo: "oci", Prefix: "team/"}, all[2:5]...)
	check(OCICatalogFilter{Repo: "oci", Prefix: "team/", Limit: 1}, all[2])
	check(OCICatalogFilter{Repo: "oci", Prefix: "team/", After: "team/app"}, all[3:5]...)
	check(OCICatalogFilter{Repo: "oci", Prefix: "team/", After: "team_d"})
	check(OCICatalogFilter{Repo: "oci", Prefix: "team/", After: "a"}, all[2:5]...)
	check(OCICatalogFilter{Repo: "oci", Prefix: "none"})
	check(OCICatalogFilter{Repo: "oci", After: "bad\x00"})
	check(OCICatalogFilter{Repo: "oci", Prefix: "\xff"})
	check(OCICatalogFilter{Repo: "oci", Cached: true})

	// A proxy's cache: many entries of one image are one name, and one
	// with no manifest left says so.
	cache := func(name, file, content string) {
		t.Helper()
		d := blob.Sum([]byte(content))
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "hub", Filename: file,
			Coordinates: coord.Coordinates{Ecosystem: "oci", Name: name, Version: d.String()}}, Digest: d, Size: 1, CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 20 {
		cache("library/alpine", "blob", fmt.Sprint("layer", i))
	}
	cache("library/alpine", OCICachedManifestFilename, "m1")
	cache("library/alpine", OCICachedManifestFilename, "m2")
	cache("evicted", "blob", "layer")
	cache("zz", OCICachedManifestFilename, "m1")
	check(OCICatalogFilter{Repo: "hub", Cached: true}, OCICatalogName{Name: "evicted"}, full("library/alpine"), full("zz"))
	check(OCICatalogFilter{Repo: "hub", Cached: true, After: "evicted", Limit: 1}, full("library/alpine"))
	check(OCICatalogFilter{Repo: "hub", Cached: true, Prefix: "library/"}, full("library/alpine"))
	check(OCICatalogFilter{Repo: "hub"})
}
