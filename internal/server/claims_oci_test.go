package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestClaimNotifierOCI: the oci writes that claim an image name (ADR
// 0041, as amended) and a claim import move the claim generation when
// they insert the claim, so a proxy's dependency-confusion rule reloads
// the claims at once instead of serving the name from its warm cache;
// later writes under a claimed name, and refused writes, do not, so the
// layers of a push do not each reload the claims.
func TestClaimNotifierOCI(t *testing.T) {
	ctx := context.Background()
	var gen atomic.Uint64
	s := claimNotifier{Store: testutil.NewStore(), gen: &gen}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	moved := func(what string, want bool, fn func() error) {
		t.Helper()
		before := gen.Load()
		err := fn()
		if (err == nil) != (what != "refused session") {
			t.Errorf("%s: %v", what, err)
		}
		if got := gen.Load() != before; got != want {
			t.Errorf("%s: generation moved = %v, want %v (err %v)", what, got, want, err)
		}
	}
	upload := func(id, name string) func() error {
		return func() error {
			return s.CreateOCIUpload(ctx, meta.OCIUpload{ID: id, Repo: "images", Name: name, CreatedBy: "ci", CreatedAt: at, ExpiresAt: at.Add(time.Hour)}, 0)
		}
	}
	d := blob.Sum([]byte("layer"))
	link := func(name string) func() error {
		return func() error {
			return s.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: name, Digest: d, CreatedAt: at, CreatedBy: "ci",
				Pin: testutil.PinBlob(t, s, d)})
		}
	}
	manifest := func(name string) func() error {
		return func() error {
			body := "manifest of " + name
			md := blob.Sum([]byte(body))
			_, err := s.PutOCIManifest(ctx, meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: "images", Name: name, Digest: md,
				MediaType: "application/vnd.oci.image.index.v1+json", Size: int64(len(body))}, Actor: "ci", Time: at,
				Pin: testutil.PinBlob(t, s, md)})
			return err
		}
	}
	moved("first session of a name", true, upload("u1", "app"))
	moved("second session of the name", false, upload("u2", "app"))
	moved("link under the name", false, link("app"))
	moved("manifest under the name", false, manifest("app"))
	moved("link under a new name", true, link("mounted"))
	moved("manifest under a new name", true, manifest("bare"))
	moved("refused session", false, upload("", "refused"))
	moved("session of the refused name", true, upload("u3", "refused"))
	moved("imported claim", true, func() error {
		_, err := s.ImportHostedClaim(ctx, meta.HostedClaim{Repo: "images", Name: "imported", ClaimedAt: at, ClaimedBy: "ci"})
		return err
	})
	moved("imported claim again", false, func() error {
		_, err := s.ImportHostedClaim(ctx, meta.HostedClaim{Repo: "images", Name: "imported", ClaimedAt: at, ClaimedBy: "ci"})
		return err
	})
	// The store, not the notifier, knows the name is claimed: a push
	// under an imported claim does not reload the claims.
	moved("link under the imported claim", false, link("imported"))
	claim := func(name, by string) func() error {
		return func() error {
			return s.ClaimOCIName(ctx, meta.HostedClaim{Repo: "images", Name: name, ClaimedAt: at, ClaimedBy: by})
		}
	}
	moved("claim of a new name", true, claim("monolithic", "ci"))
	moved("claim of the name again", false, claim("monolithic", "other"))
	moved("link under the claimed name", false, link("monolithic"))
	replace := func(name, by string) func() error {
		return func() error {
			_, _, err := s.ReplaceHostedClaim(ctx, meta.HostedClaim{Repo: "images", Name: name, ClaimedAt: at, ClaimedBy: by})
			return err
		}
	}
	moved("replaced claim", false, replace("monolithic", "source"))
	moved("replacing claim of a new name", true, replace("replicated", "source"))
	// A release forgets the name: the push after it claims anew.
	if err := s.DeleteOCIBlobLink(ctx, "images", "mounted", d); err != nil {
		t.Fatal(err)
	}
	moved("release", true, func() error { _, err := s.DeleteHostedClaim(ctx, "images", "mounted"); return err })
	moved("link after the release", true, link("mounted"))
}

// TestClaimNotifierReleaseOnAnotherReplica: two replicas share the store
// and each has its own notifier. A name one replica claimed and another
// released is claimed anew by its next push, on whichever replica takes
// it, and that replica's proxies must reload the claims at once: the
// store says the claim was inserted, where a record kept by the replica
// of the names it had claimed still held the released one.
func TestClaimNotifierReleaseOnAnotherReplica(t *testing.T) {
	ctx := context.Background()
	store := testutil.NewStore()
	var genA, genB atomic.Uint64
	a, b := claimNotifier{Store: store, gen: &genA}, claimNotifier{Store: store, gen: &genB}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d := blob.Sum([]byte("layer"))
	link := func() error {
		return a.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "app", Digest: d, CreatedAt: at, CreatedBy: "ci",
			Pin: testutil.PinBlob(t, a, d)})
	}
	if err := link(); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteOCIBlobLink(ctx, "images", "app", d); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeleteHostedClaim(ctx, "images", "app"); err != nil {
		t.Fatal(err)
	}
	// A proxy of replica a loads the claims now, without the name.
	before := genA.Load()
	if err := link(); err != nil {
		t.Fatal(err)
	}
	if genA.Load() != before+1 {
		t.Errorf("the push that claimed a name released on another replica moved the generation by %d, want 1", genA.Load()-before)
	}
	before = genA.Load()
	// Many names later the replica still moves the generation exactly
	// once per name: there is no set to fill up.
	for i := range 5000 {
		name := fmt.Sprintf("build-%d", i)
		for range 2 {
			if err := a.ClaimOCIName(ctx, meta.HostedClaim{Repo: "images", Name: name, ClaimedAt: at, ClaimedBy: "ci"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, want := genA.Load(), before+5000; got != want {
		t.Errorf("generation after 5000 new names, each claimed twice = %d, want %d", got, want)
	}
}

// afterLink is a store that runs after once a LinkOCIBlob or an
// ImportHostedClaim has committed,
// before it returns: the window in which another request can delete the
// link and release the name.
type afterLink struct {
	meta.Store
	after func()
}

func (s *afterLink) LinkOCIBlob(ctx context.Context, l meta.OCIBlobLink) error {
	err := s.Store.LinkOCIBlob(ctx, l)
	if f := s.after; f != nil && err == nil {
		s.after = nil
		f()
	}
	return err
}

func (s *afterLink) ImportHostedClaim(ctx context.Context, c meta.HostedClaim) (bool, error) {
	wrote, err := s.Store.ImportHostedClaim(ctx, c)
	if f := s.after; f != nil && err == nil {
		s.after = nil
		f()
	}
	return wrote, err
}

// TestClaimNotifierPromotedFile: a file's promotion claims its path, so it
// moves the generation; one that changes nothing does not.
func TestClaimNotifierPromotedFile(t *testing.T) {
	ctx := t.Context()
	var gen atomic.Uint64
	s := claimNotifier{Store: testutil.NewStore(), gen: &gen}
	d := blob.Sum([]byte("a"))
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.PutHosted(ctx, meta.HostedPublish{Repo: "files", Name: "a", Actor: "ci", Time: at,
		Files: []meta.HostedFile{{Path: "a", Digest: d, Size: 1, SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, s, d)}}}); err != nil {
		t.Fatal(err)
	}
	f, err := s.GetHostedFile(ctx, "files", "a")
	if err != nil {
		t.Fatal(err)
	}
	for i, moves := range []bool{true, false} {
		before := gen.Load()
		if _, err := s.PromoteHostedFile(ctx, meta.FilePromotion{From: "files", To: "prod", Path: "a", ToPath: "b", Expect: f, Actor: "ci", Time: at}); err != nil {
			t.Fatal(err)
		}
		if moved := gen.Load() != before; moved != moves {
			t.Errorf("promotion %d moved the generation: %t, want %t", i, moved, moves)
		}
	}
}

// TestClaimNotifierReleaseDuringImport is the same window for a claim
// import: the claim is released before the import's notification runs,
// and the push that claims the name next must move the generation.
func TestClaimNotifierReleaseDuringImport(t *testing.T) {
	ctx := context.Background()
	var gen atomic.Uint64
	inner := &afterLink{Store: testutil.NewStore()}
	s := claimNotifier{Store: inner, gen: &gen}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	inner.after = func() {
		if _, err := s.DeleteHostedClaim(ctx, "images", "app"); err != nil {
			t.Error(err)
		}
	}
	if _, err := s.ImportHostedClaim(ctx, meta.HostedClaim{Repo: "images", Name: "app", ClaimedAt: at, ClaimedBy: "ci"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetHostedClaim(ctx, "images", "app"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("claim after the release: %v", err)
	}
	before := gen.Load()
	d := blob.Sum([]byte("layer"))
	if err := s.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "app", Digest: d, CreatedAt: at, CreatedBy: "ci",
		Pin: testutil.PinBlob(t, s, d)}); err != nil {
		t.Fatal(err)
	}
	if gen.Load() == before {
		t.Error("the push that claimed the name after its release did not move the generation")
	}
}

// TestClaimNotifierReleaseDuringWrite checks a write whose notification
// is delayed past a release of its name: the name must not be remembered
// as claimed, or the push that claims it next would leave the proxies
// answering from a claim set without it.
func TestClaimNotifierReleaseDuringWrite(t *testing.T) {
	ctx := context.Background()
	var gen atomic.Uint64
	inner := &afterLink{Store: testutil.NewStore()}
	s := claimNotifier{Store: inner, gen: &gen}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d := blob.Sum([]byte("layer"))
	link := func() error {
		return s.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "app", Digest: d, CreatedAt: at, CreatedBy: "ci",
			Pin: testutil.PinBlob(t, s, d)})
	}
	inner.after = func() {
		if err := s.DeleteOCIBlobLink(ctx, "images", "app", d); err != nil {
			t.Error(err)
		}
		if _, err := s.DeleteHostedClaim(ctx, "images", "app"); err != nil {
			t.Error(err)
		}
	}
	if err := link(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetHostedClaim(ctx, "images", "app"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("claim after the release: %v", err)
	}
	// A proxy loads the claims now, without the name.
	before := gen.Load()
	if err := link(); err != nil {
		t.Fatal(err)
	}
	if gen.Load() == before {
		t.Error("the push that claimed the name after its release did not move the generation")
	}
	before = gen.Load()
	if err := link(); err != nil {
		t.Fatal(err)
	}
	if gen.Load() != before {
		t.Error("a second write of the claimed name moved the generation")
	}
}
