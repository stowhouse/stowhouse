package meta

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The GC conformance suite (ADR 0038): the predicates of the protocol's
// transactions, held by Postgres (TestPostgresGC) and by the in-memory
// store (the named tests of gc_memstore_external_test.go). Each
// transaction is atomic, so an interleaving of committed transactions is
// an order of calls; the suite runs those orders, with real (short)
// durations where a deadline or a pin must pass, because Postgres's clock
// cannot be moved.

// gcShort is a pin lifetime or fence the suite waits out.
const gcShort = 60 * time.Millisecond

// gcWait outlasts gcShort.
func gcWait() { time.Sleep(gcShort + 40*time.Millisecond) }

func gcDigest(t *testing.T, s string) blob.Digest {
	return blob.Sum([]byte(t.Name() + "/" + s))
}

func gcPin(t *testing.T, s Store, d blob.Digest, ttl time.Duration) (blob.PinID, bool) {
	t.Helper()
	p, force, err := s.PinBlob(context.Background(), d, ttl)
	if err != nil || p == 0 {
		t.Fatalf("PinBlob(%s) = %d, %v", d, p, err)
	}
	return p, force
}

// gcPinHeld pins d for as long as the test needs it: the pin goes away
// with release, not with time, so a slow store cannot lose it early.
func gcPinHeld(t *testing.T, s Store, d blob.Digest) (p blob.PinID, release func()) {
	t.Helper()
	ctx := WithPinOwner(context.Background(), "test:"+d.Hex())
	p, _, err := s.PinBlob(ctx, d, time.Hour)
	if err != nil || p == 0 {
		t.Fatalf("PinBlob(%s) = %d, %v", d, p, err)
	}
	return p, func() {
		t.Helper()
		if n, err := s.ReleasePins(ctx, "test:"+d.Hex()); err != nil || n != 1 {
			t.Fatalf("ReleasePins(%s) = %d, %v; want 1", d, n, err)
		}
	}
}

func gcCandidate(t *testing.T, s Store, d blob.Digest) *GCCandidate {
	t.Helper()
	e, err := s.ExplainBlob(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	return e.Candidate
}

func gcExplain(t *testing.T, s Store, d blob.Digest) GCExplanation {
	t.Helper()
	e, err := s.ExplainBlob(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// gcMark marks d and returns its candidate; want is how many MarkBlobs
// must report.
func gcMark(t *testing.T, s Store, d blob.Digest, want int) *GCCandidate {
	t.Helper()
	n, err := s.MarkBlobs(context.Background(), []GCMark{{Digest: d, Size: 3, MTime: t0}})
	if err != nil || n != want {
		t.Fatalf("MarkBlobs(%s) = %d, %v; want %d", d, n, err, want)
	}
	return gcCandidate(t, s, d)
}

// gcNow is the store's GC clock, the asOf of an eligibility query that
// means "now".
func gcNow(t *testing.T, s Store) time.Time {
	t.Helper()
	now, err := s.GCClock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return now
}

func gcRun(t *testing.T, s Store) int64 {
	t.Helper()
	id, err := s.StartGCRun(context.Background(), GCRun{Mode: GCModeDelete, Trigger: "test", Principal: "t"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func gcDecide(t *testing.T, s Store, c GCCandidate, run int64, fence time.Duration) GCDecision {
	t.Helper()
	dec, err := s.DecideBlobDelete(context.Background(), c, run, 0, fence)
	if err != nil {
		t.Fatal(err)
	}
	return dec
}

// gcDeleting marks d and moves it to deleting with fence; it returns the
// run and the deleting candidate.
func gcDeleting(t *testing.T, s Store, d blob.Digest, fence time.Duration) (int64, GCCandidate) {
	t.Helper()
	c := gcMark(t, s, d, 1)
	run := gcRun(t, s)
	dec := gcDecide(t, s, *c, run, fence)
	if !dec.Proceed {
		t.Fatalf("decision = %+v", dec)
	}
	got := gcCandidate(t, s, d)
	if got == nil || got.State != GCDeleting || got.RunID != run || !got.Deadline.Equal(dec.Deadline) {
		t.Fatalf("candidate after A = %+v, decision %+v", got, dec)
	}
	return run, *got
}

func gcArtifact(t *testing.T, d blob.Digest, file string, pin blob.PinID) Artifact {
	return Artifact{ArtifactKey: ArtifactKey{Repo: "pypi", Coordinates: mustCoord(t, "pypi:gc@1.0"), Filename: file},
		Digest: d, Size: 3, UpstreamURL: "https://example.org/" + file, CreatedAt: t0, Pin: pin}
}

// GCConformance exposes the suite to the external test package, which
// holds the in-memory store to it.
var GCConformance = map[string]func(t *testing.T, s Store){
	"PinBlobForceFlag":                          testPinBlobForceFlag,
	"PinBlobsBatch":                             testPinBlobsBatch,
	"PinBlobThenStatEquivalentToPut":            testPinBlobThenStatEquivalentToPut,
	"GuardRejectsForeignPin":                    testGuardRejectsForeignPin,
	"GuardRejectsExpiredOwnPin":                 testGuardRejectsExpiredOwnPin,
	"GuardAcceptsExistingRef":                   testGuardAcceptsExistingRef,
	"ReleasePins":                               testReleasePins,
	"InterleaveAFailVsMark":                     testInterleaveAFailVsMark,
	"InterleaveBVsTakeover":                     testInterleaveBVsTakeover,
	"InterleaveMarkVsMark":                      testInterleaveMarkVsMark,
	"InterleaveDeletingBeforeDeadlineUntouched": testInterleaveDeletingBeforeDeadlineUntouched,
	"InterleaveTPAfterDeadline":                 testInterleaveTPAfterDeadline,
	"InterleaveGuardVsMark":                     testInterleaveGuardVsMark,
	"InterleavePinVsMark":                       testInterleavePinVsMark,
	"PropertyContinuity":                        testPropertyContinuity,
	"PromotionVersusDeleting":                   testPromotionVersusDeleting,
	"PromotionVersusSweep":                      testPromotionVersusSweep,
	"PromotionFileVersusDeleting":               testPromotionFileVersusDeleting,
	"PromotionFileVersusSweep":                  testPromotionFileVersusSweep,
	"SBOMVersusDeleting":                        testSBOMVersusDeleting,
	"SBOMKeepsDocument":                         testSBOMKeepsDocument,
	"PinForcesAfterGCDeleted":                   testPinForcesAfterGCDeleted,
	"PinForcesAfterExpiredDeleting":             testPinForcesAfterExpiredDeleting,
	"TakeoverRecorded":                          testTakeoverRecorded,
	"DeletedRecordedBeforeDelete":               testDeletedRecordedBeforeDelete,
	"ConformanceBlobRefLive":                    testConformanceBlobRefLive,
	"GCRuns":                                    testGCRuns,
	"GCState":                                   testGCState,
	"GCPurge":                                   testGCPurge,
	"GCEligible":                                testGCEligible,
	"GCEligibleAsOf":                            testGCEligibleAsOf,
	"GCClearMarked":                             testGCClearMarked,
	"GCOlderTransactions":                       testGCOlderTransactions,
	"GCValidation":                              testGCValidation,
}

// testPinBlobForceFlag: TP forces the upload exactly when the store must
// not trust an existence check: d was deleted by GC, or a deleting row of
// it expired; a marked candidate is dropped without forcing.
func testPinBlobForceFlag(t *testing.T, s Store) {
	fresh := gcDigest(t, "fresh")
	if _, force := gcPin(t, s, fresh, time.Hour); force {
		t.Error("a fresh digest forces")
	}
	marked := gcDigest(t, "marked")
	gcMark(t, s, marked, 1)
	if _, force := gcPin(t, s, marked, time.Hour); force {
		t.Error("a marked digest forces")
	}
	if c := gcCandidate(t, s, marked); c != nil {
		t.Errorf("the pin left the candidate: %+v", c)
	}
	deleted := gcDigest(t, "deleted")
	run, c := gcDeleting(t, s, deleted, time.Hour)
	if err := s.FinishBlobDelete(context.Background(), run, deleted, c.Deadline); err != nil {
		t.Fatal(err)
	}
	if _, force := gcPin(t, s, deleted, time.Hour); !force {
		t.Error("a digest GC deleted does not force")
	}
	expired := gcDigest(t, "expired")
	gcDeleting(t, s, expired, gcShort)
	gcWait()
	if _, force := gcPin(t, s, expired, time.Hour); !force {
		t.Error("a digest whose delete expired does not force")
	}
}

// testPinBlobsBatch: PinBlobs is PinBlob for each digest: every digest
// gets a pin that keeps it from being marked, a marked candidate is
// dropped, the force flags match TP's, and a bad batch is refused whole.
func testPinBlobsBatch(t *testing.T, s Store) {
	ctx := context.Background()
	fresh, marked, deleted := gcDigest(t, "fresh"), gcDigest(t, "marked"), gcDigest(t, "deleted")
	gcMark(t, s, marked, 1)
	run, c := gcDeleting(t, s, deleted, time.Hour)
	if err := s.FinishBlobDelete(ctx, run, deleted, c.Deadline); err != nil {
		t.Fatal(err)
	}
	pins, force, err := s.PinBlobs(ctx, []blob.Digest{marked, fresh, deleted}, time.Hour)
	if err != nil || len(pins) != 3 || !slices.Equal(force, []bool{false, false, true}) {
		t.Fatalf("PinBlobs = %v, %v, %v", pins, force, err)
	}
	for i, d := range []blob.Digest{marked, fresh, deleted} {
		if pins[i] == 0 || slices.Contains(pins[i+1:], pins[i]) {
			t.Errorf("pins %v are not distinct and non-zero", pins)
		}
		if e := gcExplain(t, s, d); e.LivePins != 1 || e.Candidate != nil {
			t.Errorf("%d: explain after the batch = %+v", i, e)
		}
		gcMark(t, s, d, 0)
	}
	if p, f, err := s.PinBlobs(ctx, nil, time.Hour); err != nil || len(p) != 0 || len(f) != 0 {
		t.Errorf("empty batch = %v, %v, %v", p, f, err)
	}
	for name, ds := range map[string][]blob.Digest{
		"twice":    {fresh, fresh},
		"zero":     {fresh, {}},
		"too many": make([]blob.Digest, MaxPinBatch+1),
	} {
		if _, _, err := s.PinBlobs(ctx, ds, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := s.PinBlobs(ctx, []blob.Digest{fresh}, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero ttl: %v", err)
	}
}

// testPinBlobThenStatEquivalentToPut: a pin PinBlob returns (the bundle
// import path: pin, then Stat, then Put only if missing) is a writer's own
// pin exactly as Put's is: the guard accepts it, and it keeps the digest
// from being marked or deleted while it lives.
func testPinBlobThenStatEquivalentToPut(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	p, _ := gcPin(t, s, d, time.Hour)
	gcMark(t, s, d, 0)
	if e := gcExplain(t, s, d); e.LivePins != 1 || e.Pins != 1 || e.Candidate != nil {
		t.Errorf("explain after pin = %+v", e)
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); err != nil {
		t.Fatalf("write with PinBlob's pin: %v", err)
	}
	if e := gcExplain(t, s, d); !slices.Equal(e.References, []string{"artifacts.digest"}) {
		t.Errorf("references = %v", e.References)
	}
	// The same pin covers further writes while it lives.
	if err := s.PutDocument(ctx, Document{Repo: "npm", Key: "/gc", FetchedAt: t0, Digest: d, Size: 3, Pin: p}); err != nil {
		t.Fatalf("second write with the pin: %v", err)
	}
	if n, err := s.LivePinCount(ctx); err != nil || n < 1 {
		t.Errorf("LivePinCount = %d, %v", n, err)
	}
}

// testGuardRejectsForeignPin: R accepts only the writer's own pin of the
// digest written, never a live pin of another digest or an unknown id.
func testGuardRejectsForeignPin(t *testing.T, s Store) {
	ctx := context.Background()
	d, other := gcDigest(t, "d"), gcDigest(t, "other")
	p, _ := gcPin(t, s, other, time.Hour)
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); !errors.Is(err, ErrBlobUnpinned) {
		t.Errorf("write with another digest's pin: %v", err)
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p+1000)); !errors.Is(err, ErrBlobUnpinned) {
		t.Errorf("write with an unknown pin: %v", err)
	}
	if _, err := s.GetArtifact(ctx, gcArtifact(t, d, "a.whl", 0).ArtifactKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused write left a row: %v", err)
	}
}

// testGuardRejectsExpiredOwnPin: a pin past its lifetime proves nothing.
func testGuardRejectsExpiredOwnPin(t *testing.T, s Store) {
	d := gcDigest(t, "d")
	p, _ := gcPin(t, s, d, gcShort)
	gcWait()
	if err := s.PutArtifact(context.Background(), gcArtifact(t, d, "a.whl", p)); !errors.Is(err, ErrBlobUnpinned) {
		t.Errorf("write with an expired pin: %v", err)
	}
	if e := gcExplain(t, s, d); e.LivePins != 0 || e.Pins != 1 {
		t.Errorf("pins = %d live of %d", e.LivePins, e.Pins)
	}
}

// testReleasePins: ReleasePins drops every pin of its owner, taken by
// PinBlob or PinBlobs, and no other: a released digest is markable at
// once, a released pin no longer passes the guard, and the pins of
// another owner or of none stay. The empty owner and an overlong one
// are refused.
func testReleasePins(t *testing.T, s Store) {
	ctx := context.Background()
	mine, theirs, anon, written := gcDigest(t, "mine"), gcDigest(t, "theirs"), gcDigest(t, "anon"), gcDigest(t, "written")
	a, b := WithPinOwner(ctx, "job:a"), WithPinOwner(ctx, "job:b")
	p, _, err := s.PinBlob(a, mine, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PinBlobs(a, []blob.Digest{mine, written}, time.Hour); err != nil {
		t.Fatal(err)
	}
	wp, _, err := s.PinBlob(a, written, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, written, "w.whl", wp)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PinBlob(b, theirs, time.Hour); err != nil {
		t.Fatal(err)
	}
	gcPin(t, s, anon, time.Hour)

	if n, err := s.ReleasePins(ctx, "job:a"); err != nil || n != 4 {
		t.Fatalf("ReleasePins(job:a) = %d, %v; want 4", n, err)
	}
	if e := gcExplain(t, s, mine); e.LivePins != 0 || e.Pins != 0 {
		t.Errorf("released digest: pins = %d live of %d", e.LivePins, e.Pins)
	}
	for _, d := range []blob.Digest{theirs, anon} {
		if e := gcExplain(t, s, d); e.LivePins != 1 {
			t.Errorf("%s: another's pin was released: %+v", d, e)
		}
	}
	gcMark(t, s, mine, 1)
	gcMark(t, s, theirs, 0)
	// The committed reference keeps what the released pin guarded.
	gcMark(t, s, written, 0)
	if err := s.PutArtifact(ctx, gcArtifact(t, mine, "a.whl", p)); !errors.Is(err, ErrBlobUnpinned) {
		t.Errorf("write with a released pin: %v", err)
	}
	if n, err := s.ReleasePins(ctx, "job:a"); err != nil || n != 0 {
		t.Errorf("second ReleasePins(job:a) = %d, %v", n, err)
	}
	if _, err := s.ReleasePins(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReleasePins with no owner: %v", err)
	}
	long := strings.Repeat("x", MaxPinOwner+1)
	if _, err := s.ReleasePins(ctx, long); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReleasePins with an overlong owner: %v", err)
	}
	if _, _, err := s.PinBlob(WithPinOwner(ctx, long), anon, time.Hour); !errors.Is(err, ErrInvalid) {
		t.Errorf("PinBlob with an overlong owner: %v", err)
	}
}

// testGuardAcceptsExistingRef: without a pin, R accepts a digest a
// committed row references, and refuses one nothing references.
func testGuardAcceptsExistingRef(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", 0)); !errors.Is(err, ErrBlobUnpinned) {
		t.Fatalf("first write without a pin: %v", err)
	}
	p, _ := gcPin(t, s, d, time.Hour)
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "b.whl", 0)); err != nil {
		t.Errorf("write claiming the existing reference: %v", err)
	}
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: "app", Digest: d, CreatedAt: t0, CreatedBy: "ci"}); err != nil {
		t.Errorf("another table claiming the existing reference: %v", err)
	}
}

// testInterleaveAFailVsMark: A's failure branch and the missing-blob drop
// remove a candidate only as they read it: after a pin dropped the mark
// they read and a later mark made a new one, they leave the new one.
func testInterleaveAFailVsMark(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	old := gcMark(t, s, d, 1)
	gcPin(t, s, d, gcShort) // a writer: drops the mark
	gcWait()                // ...and goes away without a reference
	cur := gcMark(t, s, d, 1)
	if cur.MarkedAt.Equal(old.MarkedAt) {
		t.Fatalf("the new mark has the old time %v", cur.MarkedAt)
	}
	run := gcRun(t, s)
	if dec := gcDecide(t, s, *old, run, time.Hour); dec.Proceed || dec.Reason != GCSkipChanged {
		t.Errorf("A on the stale candidate = %+v", dec)
	}
	if err := s.DropMarkedCandidate(ctx, *old); err != nil {
		t.Fatal(err)
	}
	if got := gcCandidate(t, s, d); got == nil || got.State != GCMarked || !got.MarkedAt.Equal(cur.MarkedAt) {
		t.Errorf("the new candidate after stale A and drop = %+v", got)
	}
	// As read, the drop removes it.
	if err := s.DropMarkedCandidate(ctx, *cur); err != nil {
		t.Fatal(err)
	}
	if got := gcCandidate(t, s, d); got != nil {
		t.Errorf("the drop as read left %+v", got)
	}
}

// testInterleaveBVsTakeover: B removes the candidate only if it is still
// deleting under its run and deadline: after a takeover and a later
// sweeper's A, a late B leaves the later delete alone.
func testInterleaveBVsTakeover(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	run1, first := gcDeleting(t, s, d, gcShort)
	gcWait()
	if _, force := gcPin(t, s, d, gcShort); !force { // the takeover
		t.Fatal("the takeover did not force")
	}
	gcWait()
	run2, second := gcDeleting(t, s, d, time.Hour)
	if err := s.FinishBlobDelete(ctx, run1, d, first.Deadline); err != nil {
		t.Fatal(err)
	}
	if got := gcCandidate(t, s, d); got == nil || got.RunID != run2 || !got.Deadline.Equal(second.Deadline) {
		t.Errorf("the late B touched the later delete: %+v", got)
	}
	if err := s.FinishBlobDelete(ctx, run2, d, second.Deadline); err != nil {
		t.Fatal(err)
	}
	if got := gcCandidate(t, s, d); got != nil {
		t.Errorf("B as read left %+v", got)
	}
}

// testInterleaveMarkVsMark: M never replaces a candidate: concurrent
// marks of one digest make one row, at the first mark's time.
func testInterleaveMarkVsMark(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	var wg sync.WaitGroup
	counts := make([]int, 8)
	for i := range counts {
		wg.Go(func() {
			n, err := s.MarkBlobs(ctx, []GCMark{{Digest: d, Size: 3, MTime: t0}})
			if err != nil {
				t.Error(err)
			}
			counts[i] = n
		})
	}
	wg.Wait()
	total := 0
	for _, n := range counts {
		total += n
	}
	if total != 1 {
		t.Errorf("concurrent marks made %d rows", total)
	}
	c := gcCandidate(t, s, d)
	gcMark(t, s, d, 0)
	if again := gcCandidate(t, s, d); again == nil || !again.MarkedAt.Equal(c.MarkedAt) {
		t.Errorf("a second mark changed the row: %+v, was %+v", again, c)
	}
}

// testInterleaveDeletingBeforeDeadlineUntouched: until its deadline a
// deleting row is touched by nothing: not A, not M, not the drop, and TP
// waits rather than take it over.
func testInterleaveDeletingBeforeDeadlineUntouched(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	_, c := gcDeleting(t, s, d, time.Hour)
	if dec := gcDecide(t, s, c, gcRun(t, s), time.Hour); dec.Proceed || dec.Reason != GCSkipDeadline {
		t.Errorf("A on a live deleting row = %+v", dec)
	}
	gcMark(t, s, d, 0)
	if err := s.DropMarkedCandidate(ctx, c); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if _, _, err := s.PinBlob(wctx, d, time.Hour); err == nil {
		t.Error("TP pinned a digest being deleted")
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", 0)); !errors.Is(err, ErrBlobUnpinned) {
		t.Errorf("a write during the delete: %v", err)
	}
	if cs, err := s.EligibleBlobCandidates(ctx, gcNow(t, s), 0, blob.Digest{}, 100); err != nil || slices.ContainsFunc(cs, func(x GCCandidate) bool { return x.Digest == d }) {
		t.Errorf("eligible = %v, %v", cs, err)
	}
	if got := gcCandidate(t, s, d); got == nil || got.State != GCDeleting || !got.Deadline.Equal(c.Deadline) || got.RunID != c.RunID {
		t.Errorf("the deleting row changed: %+v, was %+v", got, c)
	}
}

// testInterleaveTPAfterDeadline: past its deadline TP takes a deleting row
// over (conditionally on that deadline), records it, and forces; the
// dead sweeper's stale A then finds it changed.
func testInterleaveTPAfterDeadline(t *testing.T, s Store) {
	d := gcDigest(t, "d")
	_, c := gcDeleting(t, s, d, gcShort)
	gcWait()
	if _, force := gcPin(t, s, d, time.Hour); !force {
		t.Error("the takeover did not force")
	}
	if got := gcCandidate(t, s, d); got != nil {
		t.Errorf("the takeover left %+v", got)
	}
	if e := gcExplain(t, s, d); e.Takeovers != 1 {
		t.Errorf("takeovers = %d", e.Takeovers)
	}
	if dec := gcDecide(t, s, c, gcRun(t, s), time.Hour); dec.Proceed || dec.Reason != GCSkipChanged {
		t.Errorf("stale A after the takeover = %+v", dec)
	}
}

// testInterleaveGuardVsMark: a guarded write drops a mark, so A on the mark
// it read finds it changed; and M after the write marks nothing.
func testInterleaveGuardVsMark(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	c := gcMark(t, s, d, 1)
	p, release := gcPinHeld(t, s, d)
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); err != nil {
		t.Fatal(err)
	}
	release() // the pin is gone; the reference keeps d
	if dec := gcDecide(t, s, *c, gcRun(t, s), time.Hour); dec.Proceed || dec.Reason != GCSkipChanged {
		t.Errorf("A after a guarded write = %+v", dec)
	}
	gcMark(t, s, d, 0)
	// An existing-reference write also drops a mark: a second digest
	// marked, referenced by pin, then claimed again.
	e := gcDigest(t, "e")
	ce := gcMark(t, s, e, 1)
	pe, _ := gcPin(t, s, e, time.Hour)
	if dec := gcDecide(t, s, *ce, gcRun(t, s), time.Hour); dec.Proceed {
		t.Errorf("A on a pinned digest = %+v", dec)
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, e, "e.whl", pe)); err != nil {
		t.Fatal(err)
	}
}

// testInterleavePinVsMark: a pin drops a mark (A on it then finds it
// changed); M marks nothing while a pin lives, and marks again after.
func testInterleavePinVsMark(t *testing.T, s Store) {
	d := gcDigest(t, "d")
	c := gcMark(t, s, d, 1)
	_, release := gcPinHeld(t, s, d)
	if got := gcCandidate(t, s, d); got != nil {
		t.Errorf("the pin left %+v", got)
	}
	gcMark(t, s, d, 0)
	if dec := gcDecide(t, s, *c, gcRun(t, s), time.Hour); dec.Proceed || dec.Reason != GCSkipChanged {
		t.Errorf("A after a pin = %+v", dec)
	}
	release()
	gcMark(t, s, d, 1)
}

// testPinForcesAfterGCDeleted: P-8 for a delete that finished, and for
// one that was only attempted (its outcome unknown).
func testPinForcesAfterGCDeleted(t *testing.T, s Store) {
	ctx := context.Background()
	done := gcDigest(t, "done")
	run, c := gcDeleting(t, s, done, time.Hour)
	if err := s.FinishBlobDelete(ctx, run, done, c.Deadline); err != nil {
		t.Fatal(err)
	}
	if _, force := gcPin(t, s, done, time.Hour); !force {
		t.Error("no force after a finished delete")
	}
	// Forced every time, not only the first.
	if _, force := gcPin(t, s, done, time.Hour); !force {
		t.Error("no force on the second pin after a delete")
	}
}

// testPinForcesAfterExpiredDeleting: P-8 for a deleting row past its
// deadline whose sweeper never finished.
func testPinForcesAfterExpiredDeleting(t *testing.T, s Store) {
	d := gcDigest(t, "d")
	gcDeleting(t, s, d, gcShort)
	gcWait()
	if _, force := gcPin(t, s, d, time.Hour); !force {
		t.Error("no force after an expired delete")
	}
}

// testTakeoverRecorded: P-10's takeover record, which the post-delete
// check reads once something references the digest again.
func testTakeoverRecorded(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	since := gcNow(t, s).Add(-time.Minute)
	gcDeleting(t, s, d, gcShort)
	gcWait()
	p, _ := gcPin(t, s, d, time.Hour)
	if e := gcExplain(t, s, d); e.Takeovers != 1 || e.Deleted != 1 {
		t.Errorf("explain = %+v", e)
	}
	if ds, err := s.GCRecheckDigests(ctx, since); err != nil || len(ds) != 0 {
		t.Errorf("recheck before a reference = %v, %v", ds, err)
	}
	if err := s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p)); err != nil {
		t.Fatal(err)
	}
	if ds, err := s.GCRecheckDigests(ctx, since); err != nil || !slices.Equal(ds, []blob.Digest{d}) {
		t.Errorf("recheck = %v, %v", ds, err)
	}
}

// testDeletedRecordedBeforeDelete: P-10: once A says proceed, the attempt
// is durable in gc_deleted (counted by the window, rechecked, forcing),
// before any DELETE is sent; B only marks it done.
func testDeletedRecordedBeforeDelete(t *testing.T, s Store) {
	ctx := context.Background()
	since := gcNow(t, s).Add(-time.Minute)
	d := gcDigest(t, "d")
	run, c := gcDeleting(t, s, d, time.Hour)
	n, bytes, err := s.GCDeletedSince(ctx, since)
	if err != nil || n != 1 || bytes != 3 {
		t.Errorf("GCDeletedSince after A = %d, %d, %v", n, bytes, err)
	}
	if e := gcExplain(t, s, d); e.Deleted != 1 {
		t.Errorf("deleted = %d", e.Deleted)
	}
	if err := s.FinishBlobDelete(ctx, run, d, c.Deadline); err != nil {
		t.Fatal(err)
	}
	if n, _, err := s.GCDeletedSince(ctx, since); err != nil || n != 1 {
		t.Errorf("GCDeletedSince after B = %d, %v", n, err)
	}
	if n, _, err := s.GCDeletedSince(ctx, gcNow(t, s).Add(time.Minute)); err != nil || n != 0 {
		t.Errorf("GCDeletedSince the future = %d, %v", n, err)
	}
}

// blobRefWriters write one row of each registered column referencing d
// with pin p.
func blobRefWriters(t *testing.T) map[string]func(s Store, d blob.Digest, p blob.PinID) error {
	ctx := context.Background()
	return map[string]func(Store, blob.Digest, blob.PinID) error{
		"documents.digest": func(s Store, d blob.Digest, p blob.PinID) error {
			return s.PutDocument(ctx, Document{Repo: "npm", Key: "/gc", FetchedAt: t0, Digest: d, Size: 3, Pin: p})
		},
		"artifacts.digest": func(s Store, d blob.Digest, p blob.PinID) error {
			return s.PutArtifact(ctx, gcArtifact(t, d, "a.whl", p))
		},
		"hosted_files.digest": func(s Store, d blob.Digest, p blob.PinID) error {
			f := hostedFile("gc/-/gc-1.0.0.tgz", "x")
			f.Digest, f.Pin = d, p
			_, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "gc", Version: &HostedVersion{Version: "1.0.0"},
				Files: []HostedFile{f}, Actor: "ci", Time: t0})
			return err
		},
		"oci_manifests.digest": func(s Store, d blob.Digest, p blob.PinID) error {
			m := ociManifest("app", "m")
			m.Digest = d
			_, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0, Pin: p})
			return err
		},
		"oci_blob_links.digest": func(s Store, d blob.Digest, p blob.PinID) error {
			return s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: "app", Digest: d, CreatedAt: t0, CreatedBy: "ci", Pin: p})
		},
		"oci_uploads.chunks": func(s Store, d blob.Digest, p blob.PinID) error {
			id := fmt.Sprint("gc-", p)
			if err := s.CreateOCIUpload(ctx, ociUpload(id), 0); err != nil {
				return err
			}
			_, err := s.AppendOCIUpload(ctx, OCIUploadAppend{ID: id, Offset: 0, Chunk: d, Size: 3,
				ExpiresAt: t0.Add(time.Hour), Now: t0.Add(time.Minute), Pin: p})
			return err
		},
		"attestations.bundle_digest": func(s Store, d blob.Digest, p blob.PinID) error {
			a := testAttestation(t, "npm:@acme/lib@1.0.0", sha512Digest, "bundle")
			a.BundleDigest, a.Pin = d, p
			_, err := s.PutAttestation(ctx, a)
			return err
		},
		"sboms.document_digest": func(s Store, d blob.Digest, p blob.PinID) error {
			sb := testSBOM(t, "npm:@acme/lib@1.0.0", "artifact", "document")
			sb.DocumentDigest, sb.Pin = d, p
			_, _, err := s.PutSBOM(ctx, sb, sbomComponents)
			return err
		},
		"trash_blobs.digest": func(s Store, d blob.Digest, p blob.PinID) error {
			// The only writer of the column is a delete that moves a file
			// to the trash (ADR 0137): afterwards the entry alone
			// references d.
			f := hostedFile("trashed.bin", "x")
			f.Digest, f.Pin = d, p
			if _, err := s.PutHosted(ctx, HostedPublish{Repo: "files", Name: "trashed.bin", Files: []HostedFile{f}, Actor: "ci", Time: t0}); err != nil {
				return err
			}
			_, err := s.DeleteHostedFile(WithTrash(ctx, TrashIntent{Actor: "admin", Cause: TrashCauseAdmin, Retention: time.Hour}), "files", "trashed.bin")
			return err
		},
		"bundle_imports.manifest_digest":  bundleImportWriter,
		"bundle_imports.signature_digest": bundleImportWriter,
	}
}

// bundleImportWriter records a bundle import run whose manifest and
// signature are both d.
func bundleImportWriter(s Store, d blob.Digest, p blob.PinID) error {
	_, err := s.StartBundleImport(context.Background(), BundleImport{BundleID: "gc", ManifestDigest: d, SignatureDigest: d,
		ManifestPin: p, SignaturePin: p, State: BundleImportRunning, StartedAt: t0, Actor: "importer"})
	return err
}

// testConformanceBlobRefLive: REG-3: a row of each registered column keeps
// its digest live: M refuses it, a stale candidate of it is not deleted,
// and explain, the reference scan and the recheck report it. A write
// without a pin is refused for each.
func testConformanceBlobRefLive(t *testing.T, s Store) {
	writers := blobRefWriters(t)
	for _, c := range BlobRefColumns {
		col := c.Table + "." + c.Column
		write, ok := writers[col]
		if !ok {
			t.Errorf("no writer for registered column %s", col)
			continue
		}
		t.Run(c.Table, func(t *testing.T) {
			ctx := context.Background()
			since := gcNow(t, s).Add(-time.Minute)
			d := gcDigest(t, col)
			if err := write(s, d, 0); !errors.Is(err, ErrBlobUnpinned) {
				t.Fatalf("write without a pin or reference: %v", err)
			}
			// d was deleted once, so the recheck covers it.
			run, dc := gcDeleting(t, s, d, time.Hour)
			if err := s.FinishBlobDelete(ctx, run, d, dc.Deadline); err != nil {
				t.Fatal(err)
			}
			p, release := gcPinHeld(t, s, d)
			if err := write(s, d, p); err != nil {
				t.Fatalf("write with a pin: %v", err)
			}
			release() // only the row keeps d now
			gcMark(t, s, d, 0)
			if dec := gcDecide(t, s, GCCandidate{Digest: d, State: GCMarked, MarkedAt: t0}, run, time.Hour); dec.Proceed {
				t.Errorf("A on a referenced digest = %+v", dec)
			}
			if e := gcExplain(t, s, d); !slices.Contains(e.References, col) {
				t.Errorf("references = %v, want %s", e.References, col)
			}
			if refs, more, err := s.BlobReferrers(ctx, d, 10); err != nil || more || !slices.ContainsFunc(refs, func(r BlobReferrer) bool {
				return r.Source == col && r.Name != "" && (r.Repo != "") == (c.Repo != "")
			}) {
				t.Errorf("BlobReferrers = %+v, %v, %v; want one of %s", refs, more, err, col)
			}
			ds, err := s.ListReferencedDigests(ctx, blob.Digest{}, 10000)
			if err != nil || !slices.Contains(ds, d) {
				t.Errorf("ListReferencedDigests lacks it: %v", err)
			}
			if rs, err := s.GCRecheckDigests(ctx, since); err != nil || !slices.Contains(rs, d) {
				t.Errorf("GCRecheckDigests = %v, %v", rs, err)
			}
		})
	}
}

// testGCRuns: runs are recorded, finished, listed newest first and read
// back, with their skip counts.
func testGCRuns(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.StartGCRun(ctx, GCRun{Mode: "sweep"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad mode: %v", err)
	}
	a, err := s.StartGCRun(ctx, GCRun{Mode: GCModeDryRun, Trigger: "cli", Principal: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	b := gcRun(t, s)
	if b <= a {
		t.Errorf("ids %d then %d", a, b)
	}
	got, err := s.GetGCRun(ctx, a)
	if err != nil || got.Mode != GCModeDryRun || got.Trigger != "cli" || got.Principal != "alice" || got.StartedAt.IsZero() || !got.FinishedAt.IsZero() {
		t.Fatalf("started run = %+v, %v", got, err)
	}
	fin := GCRun{ID: a, Mode: GCModeDryRun, Listed: 10, ListedBytes: 100, Eligible: 2, EligibleBytes: 20, Marked: 3,
		Deleted: 1, DeletedBytes: 9, Skipped: map[string]int64{GCSkipBusy: 2, GCSkipNotYet: 1}, Forced: true, Error: "boom"}
	if err := s.FinishGCRun(ctx, fin); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetGCRun(ctx, a)
	if err != nil || got.FinishedAt.IsZero() || got.Listed != 10 || got.ListedBytes != 100 || got.Eligible != 2 || got.EligibleBytes != 20 ||
		got.Marked != 3 || got.Deleted != 1 || got.DeletedBytes != 9 || got.Skipped[GCSkipBusy] != 2 || !got.Forced || got.Error != "boom" ||
		got.Principal != "alice" {
		t.Errorf("finished run = %+v, %v", got, err)
	}
	if err := s.FinishGCRun(ctx, GCRun{ID: b, Mode: GCModeDelete}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetGCRun(ctx, b); err != nil || got.Skipped == nil {
		t.Errorf("run without skips = %+v, %v", got, err)
	}
	if err := s.FinishGCRun(ctx, GCRun{ID: b + 1000, Mode: GCModeDelete}); !errors.Is(err, ErrNotFound) {
		t.Errorf("finish a missing run: %v", err)
	}
	if err := s.FinishGCRun(ctx, GCRun{ID: a, Mode: "x"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("finish with a bad mode: %v", err)
	}
	if _, err := s.GetGCRun(ctx, b+1000); !errors.Is(err, ErrNotFound) {
		t.Errorf("get a missing run: %v", err)
	}
	runs, err := s.ListGCRuns(ctx, 1)
	if err != nil || len(runs) != 1 || runs[0].ID != b {
		t.Errorf("newest run = %+v, %v", runs, err)
	}
	if _, err := s.ListGCRuns(ctx, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0: %v", err)
	}
	// History purge keeps unfinished runs.
	c := gcRun(t, s)
	if err := s.PurgeGCHistory(ctx, gcNow(t, s).Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetGCRun(ctx, a); !errors.Is(err, ErrNotFound) {
		if _, isPG := s.(*Postgres); isPG {
			t.Errorf("a finished run survived the purge: %v", err)
		}
	}
	if _, err := s.GetGCRun(ctx, c); err != nil {
		t.Errorf("an unfinished run was purged: %v", err)
	}
}

// testGCState: the installation's state starts empty with an install id,
// each field is set on its own, and the dangling block is cleared only by
// the count it was set with.
func testGCState(t *testing.T, s Store) {
	ctx := context.Background()
	st, err := s.GCState(ctx)
	if err != nil || st.InstallID == "" || st.Epoch != 0 || st.MarkerWritten || st.Enforce || st.Dangling != "" ||
		st.DatabaseOID == "" || st.Schema == "" {
		t.Fatalf("initial state = %+v, %v", st, err)
	}
	for want := int64(1); want <= 2; want++ {
		if e, err := s.BumpGCEpoch(ctx); err != nil || e != want {
			t.Errorf("BumpGCEpoch = %d, %v; want %d", e, err, want)
		}
	}
	if err := s.SetGCMarkerWritten(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGCEnforce(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGCDangling(ctx, "sha256:00 missing"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GCState(ctx)
	if err != nil || got.InstallID != st.InstallID || got.Epoch != 2 || !got.MarkerWritten || !got.Enforce || got.Dangling != "sha256:00 missing" ||
		got.DanglingSeq != st.DanglingSeq+1 {
		t.Errorf("state = %+v, %v", got, err)
	}
	// A scan that began before the block was set does not clear it; one
	// that began after it does, once.
	if ok, err := s.ClearGCDangling(ctx, st.DanglingSeq); err != nil || ok {
		t.Errorf("ClearGCDangling with the count from before the block = %t, %v", ok, err)
	}
	if kept, _ := s.GCState(ctx); kept.Dangling != got.Dangling || kept.DanglingSeq != got.DanglingSeq {
		t.Errorf("state after a clear that was too old = %+v", kept)
	}
	if err := s.SetGCDangling(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetGCDangling with no reason = %v, want ErrInvalid", err)
	}
	if ok, err := s.ClearGCDangling(ctx, got.DanglingSeq); err != nil || !ok {
		t.Errorf("ClearGCDangling = %t, %v", ok, err)
	}
	if ok, err := s.ClearGCDangling(ctx, got.DanglingSeq); err != nil || ok {
		t.Errorf("ClearGCDangling of no block = %t, %v", ok, err)
	}
	if after, _ := s.GCState(ctx); after.Dangling != "" || after.DanglingSeq != got.DanglingSeq {
		t.Errorf("state after the clear = %+v", after)
	}
	if err := s.SetGCEnforce(ctx, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GCState(ctx); got.Enforce {
		t.Error("enforce stayed on")
	}
	cur, latest, err := s.GCSchemaVersion(ctx)
	if err != nil || cur != latest || cur < 1 {
		t.Errorf("schema version = %d, %d, %v", cur, latest, err)
	}
	if names, err := s.UntaggedSessions(ctx); err != nil || len(names) != 0 {
		t.Errorf("untagged sessions = %q, %v", names, err)
	}
}

// testGCPurge: expired pins are purged and live ones counted; done
// deletes and takeovers older than the cutoff go, attempted ones stay.
func testGCPurge(t *testing.T, s Store) {
	ctx := context.Background()
	live, dead := gcDigest(t, "live"), gcDigest(t, "dead")
	gcPin(t, s, live, time.Hour)
	gcPin(t, s, dead, gcShort)
	gcWait()
	if n, err := s.LivePinCount(ctx); err != nil || n != 1 {
		t.Errorf("LivePinCount = %d, %v", n, err)
	}
	if n, err := s.PurgeExpiredPins(ctx); err != nil || n != 1 {
		t.Errorf("PurgeExpiredPins = %d, %v", n, err)
	}
	if e := gcExplain(t, s, dead); e.Pins != 0 {
		t.Errorf("the expired pin survived: %+v", e)
	}
	done, attempted := gcDigest(t, "done"), gcDigest(t, "attempted")
	run, c := gcDeleting(t, s, done, time.Hour)
	if err := s.FinishBlobDelete(ctx, run, done, c.Deadline); err != nil {
		t.Fatal(err)
	}
	gcDeleting(t, s, attempted, time.Hour)
	if err := s.PurgeGCHistory(ctx, gcNow(t, s).Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if e := gcExplain(t, s, done); e.Deleted != 0 {
		t.Errorf("a done delete survived the purge: %+v", e)
	}
	if e := gcExplain(t, s, attempted); e.Deleted != 1 {
		t.Errorf("an attempted delete was purged: %+v", e)
	}
}

// testGCEligibleAsOf: eligibility is evaluated as of the time the caller
// passes, so marks that mature after a sweep's start are not listed or
// counted by it.
func testGCEligibleAsOf(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "as-of")
	gcMark(t, s, d, 1)
	before := gcNow(t, s).Add(-time.Hour)
	if n, _, err := s.CountEligibleBlobCandidates(ctx, before, 0); err != nil || n != 0 {
		t.Errorf("count as of before the mark = %d, %v", n, err)
	}
	if cs, err := s.EligibleBlobCandidates(ctx, before, 0, blob.Digest{}, 10); err != nil || len(cs) != 0 {
		t.Errorf("eligible as of before the mark = %v, %v", cs, err)
	}
	after := gcNow(t, s).Add(time.Second)
	if n, _, err := s.CountEligibleBlobCandidates(ctx, after, 0); err != nil || n != 1 {
		t.Errorf("count as of after the mark = %d, %v", n, err)
	}
}

// testGCClearMarked: ClearMarkedCandidates drops marked rows and keeps a
// deleting one.
func testGCClearMarked(t *testing.T, s Store) {
	ctx := context.Background()
	kept, gone := gcDigest(t, "clear-deleting"), gcDigest(t, "clear-marked")
	c := gcMark(t, s, kept, 1)
	gcMark(t, s, gone, 1)
	dec, err := s.DecideBlobDelete(ctx, *c, gcRun(t, s), 0, time.Hour)
	if err != nil || !dec.Proceed {
		t.Fatalf("decide = %+v, %v", dec, err)
	}
	if n, err := s.ClearMarkedCandidates(ctx); err != nil || n != 1 {
		t.Fatalf("ClearMarkedCandidates = %d, %v", n, err)
	}
	if got := gcCandidate(t, s, gone); got != nil {
		t.Errorf("marked row kept: %+v", got)
	}
	if got := gcCandidate(t, s, kept); got == nil || got.State != GCDeleting {
		t.Errorf("deleting row = %+v", got)
	}
}

// testGCOlderTransactions: no other session is in a transaction that
// began an hour ago.
func testGCOlderTransactions(t *testing.T, s Store) {
	if n, err := s.OlderTransactions(context.Background(), gcNow(t, s).Add(-time.Hour)); err != nil || n != 0 {
		t.Errorf("OlderTransactions an hour ago = %d, %v", n, err)
	}
}

// testGCEligible: eligible candidates are listed in digest order after a
// cursor, paged, counted with their bytes; sweep_delay holds new marks
// back.
func testGCEligible(t *testing.T, s Store) {
	ctx := context.Background()
	var ds []blob.Digest
	for i := range 5 {
		d := gcDigest(t, fmt.Sprint(i))
		gcMark(t, s, d, 1)
		ds = append(ds, d)
	}
	slices.SortFunc(ds, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })
	if n, b, err := s.CountEligibleBlobCandidates(ctx, gcNow(t, s), time.Hour); err != nil || n != 0 || b != 0 {
		t.Errorf("count with a long delay = %d, %d, %v", n, b, err)
	}
	if n, b, err := s.CountEligibleBlobCandidates(ctx, gcNow(t, s), 0); err != nil || n != 5 || b != 15 {
		t.Errorf("count = %d, %d, %v", n, b, err)
	}
	var got []blob.Digest
	var after blob.Digest
	for {
		page, err := s.EligibleBlobCandidates(ctx, gcNow(t, s), 0, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("page of %d", len(page))
		}
		for _, c := range page {
			got = append(got, c.Digest)
			if c.State != GCMarked || c.Size != 3 || !c.MTime.Equal(us(t0)) {
				t.Errorf("candidate = %+v", c)
			}
		}
		after = page[len(page)-1].Digest
	}
	if !slices.Equal(got, ds) {
		t.Errorf("paged %v, want %v", got, ds)
	}
	refs, err := s.ListReferencedDigests(ctx, blob.Digest{}, 1)
	if err != nil || len(refs) > 1 {
		t.Errorf("ListReferencedDigests limit 1 = %v, %v", refs, err)
	}
}

// testGCValidation: invalid arguments are refused.
func testGCValidation(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "d")
	if _, _, err := s.PinBlob(ctx, blob.Digest{}, time.Hour); !errors.Is(err, ErrInvalid) {
		t.Errorf("pin zero digest: %v", err)
	}
	if _, _, err := s.PinBlob(ctx, d, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("pin zero ttl: %v", err)
	}
	if _, err := s.MarkBlobs(ctx, []GCMark{{}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("mark zero digest: %v", err)
	}
	if _, err := s.DecideBlobDelete(ctx, GCCandidate{Digest: d, State: GCMarked}, 0, 0, time.Hour); !errors.Is(err, ErrInvalid) {
		t.Errorf("decide run 0: %v", err)
	}
	if err := s.FinishBlobDelete(ctx, 1, blob.Digest{}, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("finish zero digest: %v", err)
	}
	if err := s.DropMarkedCandidate(ctx, GCCandidate{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("drop zero digest: %v", err)
	}
	if _, err := s.ExplainBlob(ctx, blob.Digest{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("explain zero digest: %v", err)
	}
	for _, limit := range []int{0, 10001} {
		if _, err := s.EligibleBlobCandidates(ctx, gcNow(t, s), 0, blob.Digest{}, limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("eligible limit %d: %v", limit, err)
		}
		if _, err := s.ListReferencedDigests(ctx, blob.Digest{}, limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("referenced limit %d: %v", limit, err)
		}
	}
}

// testPropertyContinuity drives random sequences of pins, guarded writes,
// unreferencing writes, marks and sweeps over a few digests and checks,
// after every step, against a model:
//   - P-5: a marked candidate exists only if the digest has had no pin and
//     no reference since it was marked;
//   - the claim of the proof: a committed reference names a present blob
//     (a guarded write never succeeds for a deleted one);
//   - P-8: a pin forces exactly when GC deleted the digest before;
//   - A on a marked candidate proceeds (it found nothing live, by P-5).
//
// Pins live gcShort (the scripted tail's, a second); the model treats a pin
// as live or dead only with a margin either side, and skips the checks that
// depend on it in between.
func testPropertyContinuity(t *testing.T, s Store) {
	seeds, steps := 4, 200
	if _, pg := s.(*Postgres); pg {
		seeds, steps = 2, 60
	}
	for seed := range uint64(seeds) {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) { t.Parallel(); propertyRun(t, s, seed, steps) })
	}
}

type modelDigest struct {
	d            blob.Digest
	pinTTL       time.Duration
	present      bool
	deletedEver  bool
	refs         map[string]bool
	pin          blob.PinID
	pinExpires   time.Time   // no earlier than the store's expiry
	pinLiveUntil time.Time   // no later than the store's expiry
	pinnedAt     []time.Time // every pin's expiry
	marked       bool
	touchedSince bool // a pin or reference since the mark
}

func (m *modelDigest) referenced() bool {
	for _, r := range m.refs {
		if r {
			return true
		}
	}
	return false
}

// pinState is whether any pin of m is surely live, surely dead, or
// neither (too close to an expiry to tell).
func (m *modelDigest) pinState() (live, dead bool) {
	const margin = 25 * time.Millisecond
	now := time.Now()
	dead = true
	for _, e := range m.pinnedAt {
		switch {
		case now.Before(e.Add(-margin)):
			return true, false
		case now.Before(e.Add(margin)):
			dead = false
		}
	}
	return false, dead
}

func propertyRun(t *testing.T, s Store, seed uint64, steps int) {
	ctx := context.Background()
	r := rand.New(rand.NewPCG(seed, 38)) //nolint:gosec // A reproducible test sequence, not a secret.
	ds := make([]*modelDigest, 4)
	for i := range ds {
		ds[i] = &modelDigest{d: gcDigest(t, fmt.Sprint(i)), pinTTL: gcShort, refs: map[string]bool{}}
	}
	key := func(m *modelDigest, k int) string { return "/" + m.d.Hex()[:8] + "/" + fmt.Sprint(k) }
	ops := map[string]int{}
	// act runs op on m (k picks the document key) and updates the model.
	var act func(step int, m *modelDigest, op, k int)
	act = func(step int, m *modelDigest, op, k int) {
		live, dead := m.pinState()
		switch op {
		case 0: // TP, as Put: the blob is (re)uploaded or deduplicated.
			before := time.Now()
			p, force, err := s.PinBlob(ctx, m.d, m.pinTTL)
			if err != nil {
				t.Fatalf("step %d: pin: %v", step, err)
			}
			if force != m.deletedEver {
				t.Fatalf("step %d: force = %t, deleted before = %t", step, force, m.deletedEver)
			}
			if force {
				ops["forced"]++
			}
			m.present, m.pin, m.pinExpires, m.pinLiveUntil = true, p, time.Now().Add(m.pinTTL), before.Add(m.pinTTL)
			m.pinnedAt = append(m.pinnedAt, m.pinExpires)
			m.marked, m.touchedSince = false, true
		case 1: // A guarded write with the writer's own pin, after a Put when none is live.
			if m.pin == 0 || time.Until(m.pinExpires) < 25*time.Millisecond {
				act(step, m, 0, 0)
				if time.Until(m.pinExpires) < 25*time.Millisecond {
					return // The pin took too long to tell whether it is still live.
				}
			}
			k := key(m, k%2)
			err := s.PutDocument(ctx, Document{Repo: "npm", Key: k, FetchedAt: t0, Digest: m.d, Size: 3, Pin: m.pin})
			if errors.Is(err, ErrBlobUnpinned) && !time.Now().Before(m.pinLiveUntil) {
				return // The write took so long that the pin died under it: refusing it is right.
			}
			if err != nil {
				t.Fatalf("step %d: write with a live pin: %v", step, err)
			}
			m.refs[k], m.marked, m.touchedSince = true, false, true
			ops["guarded"]++
		case 2: // A write claiming an existing reference.
			k := key(m, 2+k%2)
			err := s.PutDocument(ctx, Document{Repo: "npm", Key: k, FetchedAt: t0, Digest: m.d, Size: 3})
			switch {
			case m.referenced() && err != nil:
				t.Fatalf("step %d: existing-reference write refused: %v", step, err)
			case !m.referenced() && !errors.Is(err, ErrBlobUnpinned):
				t.Fatalf("step %d: write without pin or reference = %v", step, err)
			case err == nil:
				m.refs[k], m.marked, m.touchedSince = true, false, true
			}
		case 3: // Remove a reference.
			k := key(m, k%4)
			if err := s.PutDocument(ctx, Document{Repo: "npm", Key: k, FetchedAt: t0, NotFound: true}); err != nil {
				t.Fatalf("step %d: unreference: %v", step, err)
			}
			m.refs[k] = false
		case 4: // M.
			if !live && !dead {
				return
			}
			n, err := s.MarkBlobs(ctx, []GCMark{{Digest: m.d, Size: 3, MTime: t0}})
			if err != nil {
				t.Fatalf("step %d: mark: %v", step, err)
			}
			// A listing may still show a deleted blob: marking it is
			// harmless, so presence does not matter here.
			want := 0
			if !m.marked && !m.referenced() && dead {
				want = 1
			}
			if n != want {
				t.Fatalf("step %d: mark = %d, want %d (model %+v)", step, n, want, m)
			}
			if n == 1 {
				m.marked, m.touchedSince = true, false
				ops["mark"]++
			}
		case 5: // A, then the delete and B.
			c := gcCandidate(t, s, m.d)
			if c == nil || c.State != GCMarked {
				return
			}
			run := gcRun(t, s)
			dec := gcDecide(t, s, *c, run, time.Hour)
			if !dec.Proceed {
				t.Fatalf("step %d: A on a marked candidate = %+v (model %+v)", step, dec, m)
			}
			if err := s.FinishBlobDelete(ctx, run, m.d, dec.Deadline); err != nil {
				t.Fatal(err)
			}
			m.present, m.deletedEver, m.marked = false, true, false
			ops["delete"]++
		case 6:
			time.Sleep(gcShort / 2)
		}
	}
	// check asserts the invariants after a step on m.
	check := func(step int, m *modelDigest) {
		c := gcCandidate(t, s, m.d)
		switch {
		case c != nil && c.State == GCDeleting:
			t.Fatalf("step %d: a deleting row outlived its B: %+v", step, c)
		case c != nil && (!m.marked || m.touchedSince || m.referenced()):
			t.Fatalf("step %d: P-5: marked candidate %+v, but the digest was live since (model %+v)", step, c, m)
		case c == nil && m.marked:
			t.Fatalf("step %d: the mark vanished (model %+v)", step, m)
		}
		for _, x := range ds {
			if x.referenced() && !x.present {
				t.Fatalf("step %d: a reference names a deleted blob (model %+v)", step, x)
			}
		}
	}
	for step := range steps {
		m := ds[r.IntN(len(ds))]
		act(step, m, r.IntN(7), r.IntN(4))
		check(step, m)
	}
	// A scripted tail on a fresh digest takes every seed through a whole
	// cycle (a Put and its write, the unreference, a mark once the pin is
	// dead, A and the delete, then a forced pin), however slowly the store
	// ran the random steps, under the same model and checks. Its pin lives
	// long enough for a slow store to write under it.
	tail := &modelDigest{d: gcDigest(t, fmt.Sprint("tail", seed)), pinTTL: time.Second, refs: map[string]bool{}}
	ds = append(ds, tail)
	const waitPinDeath = -1
	for i, op := range []int{1, 3, waitPinDeath, 4, 5, 0} {
		step := steps + i
		if op == waitPinDeath {
			time.Sleep(time.Until(tail.pinExpires) + 50*time.Millisecond)
			continue
		}
		act(step, tail, op, 0)
		check(step, tail)
	}
	t.Logf("ops: %v", ops)
	for _, op := range []string{"guarded", "mark", "delete", "forced"} {
		if ops[op] == 0 {
			t.Errorf("the sequence exercised too little (no %s): %v", op, ops)
		}
	}
}
