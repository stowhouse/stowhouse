package meta

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// testOCIClaims: every write that makes an image name exist claims it,
// the first claim is kept, the name stays the repository's when its
// content is gone, and the claim is released only then (ADR 0041, as
// amended).
func testOCIClaims(t *testing.T, s Store) {
	ctx := context.Background()
	const repo = "oci"
	claim := func(name string) HostedClaim {
		t.Helper()
		c, err := s.GetHostedClaim(ctx, repo, name)
		if err != nil {
			t.Fatalf("claim of %s: %v", name, err)
		}
		return c
	}
	held := func(what, name string, want bool) {
		t.Helper()
		if ok, err := s.HasOCIName(ctx, repo, name); err != nil || ok != want {
			t.Errorf("%s: HasOCIName(%s) = %v, %v, want %v", what, name, ok, err, want)
		}
	}
	inUse := func(what, name string) {
		t.Helper()
		if _, err := s.DeleteHostedClaim(ctx, repo, name); !errors.Is(err, ErrClaimInUse) || !errors.Is(err, ErrConflict) {
			t.Errorf("%s: release of %s = %v, want ErrClaimInUse", what, name, err)
		}
	}

	// An upload session claims the name before any blob lands.
	held("before anything", "app", false)
	if _, err := s.GetHostedClaim(ctx, repo, "app"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("claim before anything: %v", err)
	}
	if err := s.CreateOCIUpload(ctx, ociUpload("claim-u1"), 0); err != nil {
		t.Fatal(err)
	}
	if c := claim("app"); c.Repo != repo || c.Name != "app" || c.ClaimedBy != "ci" || !c.ClaimedAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("claim by a session = %+v", c)
	}
	held("open upload", "app", true)
	inUse("open upload", "app")

	// Later writes by others keep the first claim.
	later := t0.Add(time.Hour)
	layer := ociLink(t, s, repo, "app", "claim layer")
	img := ociManifest("app", "claim manifest")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, layer}}, Tag: "v1",
		Actor: "other", Time: later}); err != nil {
		t.Fatal(err)
	}
	if c := claim("app"); c.ClaimedBy != "ci" || !c.ClaimedAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("claim after later writes = %+v", c)
	}

	// The claim is in use while a session, a manifest or a link is left.
	if err := s.DeleteOCIUpload(ctx, "claim-u1", "", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	inUse("manifest and link", "app")
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: "app", Digest: img.Digest}); err != nil {
		t.Fatal(err)
	}
	inUse("link", "app")
	if err := s.DeleteOCIBlobLink(ctx, repo, "app", layer); err != nil {
		t.Fatal(err)
	}
	// Deleted, the name is still the repository's, and listed as claimed.
	held("deleted", "app", true)
	cs, err := s.ListHostedClaims(ctx, HostedNameFilter{Repo: repo})
	if err != nil || len(cs) != 1 || cs[0].Name != "app" {
		t.Errorf("claims = %+v, %v", cs, err)
	}
	if c, err := s.DeleteHostedClaim(ctx, repo, "app"); err != nil || c.ClaimedBy != "ci" {
		t.Fatalf("release = %+v, %v", c, err)
	}
	held("released", "app", false)

	// A blob link and a manifest each claim a name with no session, and a
	// push after a release claims the name anew.
	ociLink(t, s, repo, "linked", "claim layer")
	if c := claim("linked"); c.ClaimedBy != "ci" || !c.ClaimedAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("claim by a link = %+v", c)
	}
	bare := ociManifest("bare", "claim index")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: bare, Actor: "other", Time: later}); err != nil {
		t.Fatal(err)
	}
	if c := claim("bare"); c.ClaimedBy != "other" || !c.ClaimedAt.Equal(later.Truncate(time.Microsecond)) {
		t.Errorf("claim by a manifest = %+v", c)
	}
	inUse("manifest only", "bare")
	ociLink(t, s, repo, "app", "claim layer")
	if c := claim("app"); c.ClaimedBy != "ci" {
		t.Errorf("claim after a release = %+v", c)
	}

	// A refused write claims nothing.
	if err := s.CreateOCIUpload(ctx, OCIUpload{ID: "claim-u2", Repo: repo, Name: "capped", CreatedBy: "ci", CreatedAt: t0,
		ExpiresAt: t0.Add(time.Hour)}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOCIUpload(ctx, OCIUpload{ID: "claim-u3", Repo: repo, Name: "refused", CreatedBy: "ci", CreatedAt: t0,
		ExpiresAt: t0.Add(time.Hour)}, 1); !errors.Is(err, ErrOCIUploadLimit) {
		t.Fatalf("over the session cap: %v", err)
	}
	missing := ociManifest("refused", "claim manifest two")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: missing, Refs: []OCIRef{{OCIRefBlob, layer}}, Actor: "ci", Time: t0}); err == nil {
		t.Fatal("a manifest of an unlinked layer was stored")
	}
	held("refused writes", "refused", false)
}

// testOCIClaimConcurrent races releases of a claim with writes that claim
// the name: a write never commits content under a name without its claim.
func testOCIClaimConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "raced"
	for i := range 20 {
		d := ociLink(t, s, repo, name, "raced layer")
		if err := s.DeleteOCIBlobLink(ctx, repo, name, d); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var linkErr, releaseErr error
		wg.Go(func() {
			linkErr = s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: name, Digest: d, CreatedAt: t0, CreatedBy: "ci"})
		})
		wg.Go(func() { _, releaseErr = s.DeleteHostedClaim(ctx, repo, name) })
		wg.Wait()
		if linkErr != nil {
			t.Fatalf("round %d: link: %v", i, linkErr)
		}
		if releaseErr != nil && !errors.Is(releaseErr, ErrClaimInUse) {
			t.Fatalf("round %d: release: %v", i, releaseErr)
		}
		if _, err := s.GetHostedClaim(ctx, repo, name); err != nil {
			t.Fatalf("round %d: a link without its claim (release: %v): %v", i, releaseErr, err)
		}
	}
}
