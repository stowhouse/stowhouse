package bundle

import (
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// sourceClaim is the claim the source holds of the image "app": by its
// first pusher, before any content the source still holds was written
// (the first layers were deleted since), so it is not what a target
// would make of the content it is sent.
var sourceClaim = meta.HostedClaim{Repo: "images", Name: "app", ClaimedAt: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), ClaimedBy: "first-pusher"}

func claimIs(t *testing.T, tg *target, want meta.HostedClaim, what string) {
	t.Helper()
	got, err := tg.store.GetHostedClaim(t.Context(), want.Repo, want.Name)
	if err != nil || !got.ClaimedAt.Equal(want.ClaimedAt) || got.ClaimedBy != want.ClaimedBy {
		t.Errorf("%s: claim of %s = %+v, %v; want %+v", what, want.Name, got, err, want)
	}
}

// TestApplyPageOCIClaimAttribution: a replicated image name is claimed
// on the target for the source's writer and time (ADR 0041 and 0045, as
// amended). A page carries the claim with the name's content, and the
// applier writes it first whatever the page's order; a target that was
// sent the content without the claim (by a source that did not claim
// names yet, or whose claims the migration put after the content in the
// feed) made a claim of its own from the content, and the source's claim
// record replaces it when it arrives.
func TestApplyPageOCIClaimAttribution(t *testing.T) {
	ps := newPageSource(t)
	ctx := t.Context()
	claim := record.FromHostedClaim(sourceClaim)

	// A page as the feed now renders it, content first in the lines.
	tg := newTarget(t, importConfig(t, nil, nil))
	page := ps.imagesPage(t, tg)
	page.Lines = append(page.Lines, record.Line{Kind: record.KindHostedName, V: 1, Op: record.OpPut, Rec: claim})
	rep, err := ApplyPage(ctx, tg.pageOptions(), page)
	if err != nil || len(rep.Refusals) != 0 || rep.Counts[record.KindHostedName].Written != 1 {
		t.Fatalf("ApplyPage = %+v, %v", rep, err)
	}
	claimIs(t, tg, sourceClaim, "a page with the claim")

	// A target that got the content alone claimed the name itself.
	tg = newTarget(t, importConfig(t, nil, nil))
	if rep, err := ApplyPage(ctx, tg.pageOptions(), ps.imagesPage(t, tg)); err != nil || len(rep.Refusals) != 0 {
		t.Fatalf("ApplyPage = %+v, %v", rep, err)
	}
	own, err := tg.store.GetHostedClaim(ctx, "images", "app")
	if err != nil || own.ClaimedBy == sourceClaim.ClaimedBy || own.ClaimedAt.Equal(sourceClaim.ClaimedAt) {
		t.Fatalf("claim made from content = %+v, %v; want one that is not the source's", own, err)
	}
	// The source's claim record arrives later, alone.
	rep, err = ApplyPage(ctx, tg.pageOptions(), ps.page(t, tg, "images", claim))
	if err != nil || len(rep.Refusals) != 0 || rep.Counts[record.KindHostedName].Written != 1 {
		t.Fatalf("ApplyPage of the claim = %+v, %v", rep, err)
	}
	claimIs(t, tg, sourceClaim, "the claim record after the content")
	if n := strings.Count(tg.audit.String(), "imported the claim of app in images"); n != 1 {
		t.Errorf("%d audit events for the replaced claim, want 1", n)
	}
	// Sent again, with the content it now precedes, it writes nothing.
	page = ps.imagesPage(t, tg)
	page.Lines = append(page.Lines, record.Line{Kind: record.KindHostedName, V: 1, Op: record.OpPut, Rec: claim})
	rep, err = ApplyPage(ctx, tg.pageOptions(), page)
	if err != nil || rep.Counts[record.KindHostedName].Written != 0 || rep.Counts[record.KindHostedName].Identical != 1 {
		t.Fatalf("ApplyPage again = %+v, %v", rep, err)
	}
	claimIs(t, tg, sourceClaim, "the claim record again")
	// The image is still whole, and the name still the repository's.
	if ok, err := tg.store.HasOCIName(ctx, "images", "app"); err != nil || !ok {
		t.Errorf("HasOCIName = %v, %v", ok, err)
	}
}

// TestImportOCIClaimAttribution is the same for a bundle: its claims come
// before its oci content, so an image name new to the target is claimed
// for the source's writer and time; a name the target claimed already
// from content keeps its claim unless the import replaces conflicting
// rows.
func TestImportOCIClaimAttribution(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	if created, replaced, err := s.store.ReplaceHostedClaim(ctx, sourceClaim); err != nil || created || !replaced {
		t.Fatalf("seeding the source's claim = %v, %v, %v", created, replaced, err)
	}
	b := fullExport(s)

	fresh := newTarget(t, importConfig(t, nil, nil))
	if _, err := fresh.importBytes(b, fresh.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	claimIs(t, fresh, sourceClaim, "a new name")

	for _, mode := range []OnConflict{ConflictSkip, ConflictReplace} {
		tg := newTarget(t, importConfig(t, nil, nil))
		// Content of the name reached the target before any claim record.
		d := blob.Sum([]byte("an earlier layer"))
		at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		own := meta.HostedClaim{Repo: "images", Name: "app", ClaimedAt: at, ClaimedBy: "content-writer"}
		if err := tg.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "app", Digest: d, CreatedAt: at, CreatedBy: own.ClaimedBy,
			Pin: testutil.PinBlob(t, tg.store, d)}); err != nil {
			t.Fatal(err)
		}
		claimIs(t, tg, own, "before the import")
		opts := tg.opts(s.pub)
		opts.OnConflict = mode
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		want := own
		if mode == ConflictReplace {
			want = sourceClaim
		}
		claimIs(t, tg, want, "on-conflict="+string(mode))
		if len(rep.Conflicts) != 0 {
			t.Errorf("%s: the claim was reported as a conflict: %+v", mode, rep.Conflicts)
		}
	}
}
