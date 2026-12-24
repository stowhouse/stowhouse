package meta

import (
	"context"
	"errors"
	"testing"
	"time"
)

// testOCIClaimReport holds a store to ClaimReport: every oci write that
// claims its image name reports exactly the claim it inserted, so the
// server reloads its proxies' claims for the first write of a name and
// for the first after a release, and for no other.
func testOCIClaimReport(t *testing.T, s Store) {
	ctx := context.Background()
	inserted := func(what string, want bool, write func(context.Context) error) {
		t.Helper()
		rctx, report := WithClaimReport(ctx)
		if err := write(rctx); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := report.Inserted(); got != want {
			t.Errorf("%s: reported an inserted claim = %v, want %v", what, got, want)
		}
	}
	upload := func(id, name string) func(context.Context) error {
		return func(ctx context.Context) error {
			return s.CreateOCIUpload(ctx, OCIUpload{ID: id, Repo: "oci", Name: name, CreatedBy: "ci", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, 0)
		}
	}
	link := func(name string) func(context.Context) error {
		return func(ctx context.Context) error {
			return s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: name, Digest: ociManifest(name, "report layer").Digest, CreatedAt: t0, CreatedBy: "ci"})
		}
	}
	manifest := func(name, content string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest(name, content), Actor: "ci", Time: t0})
			return err
		}
	}
	claim := func(name, by string) func(context.Context) error {
		return func(ctx context.Context) error {
			return s.ClaimOCIName(ctx, HostedClaim{Repo: "oci", Name: name, ClaimedAt: t0, ClaimedBy: by})
		}
	}
	inserted("the first session of a name", true, upload("report-u1", "app"))
	inserted("a second session", false, upload("report-u2", "app"))
	inserted("a link under the name", false, link("app"))
	inserted("a manifest under the name", false, manifest("app", "report manifest"))
	inserted("the first link of a name", true, link("mounted"))
	inserted("the first manifest of a name", true, manifest("bare", "report index"))
	inserted("a claim alone", true, claim("monolithic", "pusher"))
	inserted("the claim again", false, claim("monolithic", "other"))
	inserted("a link under the claim", false, link("monolithic"))
	if c, err := s.GetHostedClaim(ctx, "oci", "monolithic"); err != nil || c.ClaimedBy != "pusher" || !c.ClaimedAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("claim of monolithic = %+v, %v; want the first one kept", c, err)
	}
	if ok, err := s.HasOCIName(ctx, "oci", "monolithic"); err != nil || !ok {
		t.Errorf("HasOCIName of a name claimed alone = %v, %v", ok, err)
	}
	// A refused session claims nothing and reports nothing.
	rctx, report := WithClaimReport(ctx)
	if err := upload("report-u1", "refused")(rctx); !errors.Is(err, ErrExists) {
		t.Fatalf("session with a taken id: %v", err)
	}
	if report.Inserted() {
		t.Error("a refused session reported an inserted claim")
	}
	// A released name is claimed anew by its next write.
	if err := s.DeleteOCIBlobLink(ctx, "oci", "mounted", ociManifest("mounted", "report layer").Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedClaim(ctx, "oci", "mounted"); err != nil {
		t.Fatal(err)
	}
	inserted("the first link after a release", true, link("mounted"))
	// A promotion claims the name in its target.
	img := pushOCIImage(t, s, "report")
	p := img.promotion(t, s)
	promote := func(ctx context.Context) error { _, err := s.PromoteOCI(ctx, p); return err }
	inserted("the first promotion of a name", true, promote)
	inserted("the promotion again", false, promote)
	// A write without a report is unchanged.
	if err := link("plain")(ctx); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []HostedClaim{{Name: "x", ClaimedAt: t0, ClaimedBy: "a"}, {Repo: "oci", Name: "x\x00", ClaimedAt: t0, ClaimedBy: "a"}, {Repo: "oci", Name: "x", ClaimedBy: "a"}} {
		if err := s.ClaimOCIName(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ClaimOCIName(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}

// testReplaceHostedClaim: a claim record replaces the writer and time of
// a claim the store made from content, creates the claim of a name that
// has none, and writes nothing for a claim that says the same already.
func testReplaceHostedClaim(t *testing.T, s Store) {
	ctx := context.Background()
	later := t0.Add(time.Hour)
	// The target's own write claimed the name for the content's writer.
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: "app", Digest: ociManifest("app", "replace layer").Digest,
		CreatedAt: later, CreatedBy: "content-writer"}); err != nil {
		t.Fatal(err)
	}
	src := HostedClaim{Repo: "oci", Name: "app", ClaimedAt: t0, ClaimedBy: "first-pusher"}
	check := func(what string, c HostedClaim, wantCreated, wantReplaced bool) {
		t.Helper()
		created, replaced, err := s.ReplaceHostedClaim(ctx, c)
		if err != nil || created != wantCreated || replaced != wantReplaced {
			t.Fatalf("%s = created %v, replaced %v, %v; want %v, %v", what, created, replaced, err, wantCreated, wantReplaced)
		}
		got, err := s.GetHostedClaim(ctx, c.Repo, c.Name)
		if err != nil || got.ClaimedBy != c.ClaimedBy || !got.ClaimedAt.Equal(c.ClaimedAt.Truncate(time.Microsecond)) {
			t.Errorf("%s: claim = %+v, %v; want %+v", what, got, err, c)
		}
	}
	check("a claim made from content", src, false, true)
	check("the same record again", src, false, false)
	check("a name with no claim", HostedClaim{Repo: "oci", Name: "bare", ClaimedAt: t0, ClaimedBy: "first-pusher"}, true, false)
	// The content the claim is held for is untouched, and the name still
	// cannot be released.
	if _, err := s.DeleteHostedClaim(ctx, "oci", "app"); !errors.Is(err, ErrClaimInUse) {
		t.Errorf("release of a replaced claim with content = %v, want ErrClaimInUse", err)
	}
	for _, bad := range []HostedClaim{{Name: "x", ClaimedAt: t0, ClaimedBy: "a"}, {Repo: "r", Name: "x\x00", ClaimedAt: t0, ClaimedBy: "a"}, {Repo: "r", Name: "x", ClaimedBy: "a"}} {
		if _, _, err := s.ReplaceHostedClaim(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ReplaceHostedClaim(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}
