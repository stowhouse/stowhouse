package meta_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// The ADR 0038 predicates' named tests, on the in-memory store the gc
// package's and the handlers' tests use. TestPostgresGC runs the same
// suite on Postgres.

func runGC(t *testing.T, name string) {
	t.Helper()
	fn, ok := meta.GCConformance[name]
	if !ok {
		t.Fatalf("no GC conformance test %q", name)
	}
	fn(t, testutil.NewStore())
}

func TestPinBlobForceFlag(t *testing.T)               { runGC(t, "PinBlobForceFlag") }
func TestPinBlobsBatch(t *testing.T)                  { runGC(t, "PinBlobsBatch") }
func TestPinBlobThenStatEquivalentToPut(t *testing.T) { runGC(t, "PinBlobThenStatEquivalentToPut") }
func TestGuardRejectsForeignPin(t *testing.T)         { runGC(t, "GuardRejectsForeignPin") }
func TestGuardRejectsExpiredOwnPin(t *testing.T)      { runGC(t, "GuardRejectsExpiredOwnPin") }
func TestGuardAcceptsExistingRef(t *testing.T)        { runGC(t, "GuardAcceptsExistingRef") }
func TestReleasePins(t *testing.T)                    { runGC(t, "ReleasePins") }
func TestInterleaveAFailVsMark(t *testing.T)          { runGC(t, "InterleaveAFailVsMark") }
func TestInterleaveBVsTakeover(t *testing.T)          { runGC(t, "InterleaveBVsTakeover") }
func TestInterleaveMarkVsMark(t *testing.T)           { runGC(t, "InterleaveMarkVsMark") }
func TestInterleaveTPAfterDeadline(t *testing.T)      { runGC(t, "InterleaveTPAfterDeadline") }
func TestInterleaveGuardVsMark(t *testing.T)          { runGC(t, "InterleaveGuardVsMark") }
func TestInterleavePinVsMark(t *testing.T)            { runGC(t, "InterleavePinVsMark") }
func TestPropertyContinuity(t *testing.T)             { runGC(t, "PropertyContinuity") }
func TestPromotionVersusDeleting(t *testing.T)        { runGC(t, "PromotionVersusDeleting") }
func TestPromotionVersusSweep(t *testing.T)           { runGC(t, "PromotionVersusSweep") }
func TestPromotionFileVersusDeleting(t *testing.T)    { runGC(t, "PromotionFileVersusDeleting") }
func TestPromotionFileVersusSweep(t *testing.T)       { runGC(t, "PromotionFileVersusSweep") }
func TestSBOMVersusDeleting(t *testing.T)             { runGC(t, "SBOMVersusDeleting") }
func TestSBOMKeepsDocument(t *testing.T)              { runGC(t, "SBOMKeepsDocument") }
func TestPinForcesAfterGCDeleted(t *testing.T)        { runGC(t, "PinForcesAfterGCDeleted") }
func TestPinForcesAfterExpiredDeleting(t *testing.T)  { runGC(t, "PinForcesAfterExpiredDeleting") }
func TestTakeoverRecorded(t *testing.T)               { runGC(t, "TakeoverRecorded") }
func TestDeletedRecordedBeforeDelete(t *testing.T)    { runGC(t, "DeletedRecordedBeforeDelete") }
func TestConformanceBlobRefLive(t *testing.T)         { runGC(t, "ConformanceBlobRefLive") }

func TestInterleaveDeletingBeforeDeadlineUntouched(t *testing.T) {
	runGC(t, "InterleaveDeletingBeforeDeadlineUntouched")
}

// TestInMemoryGC runs the rest of the suite: runs, state, purge, paging
// and validation.
func TestInMemoryGC(t *testing.T) {
	for _, name := range []string{"GCRuns", "GCState", "GCPurge", "GCEligible", "GCEligibleAsOf", "GCClearMarked", "GCOlderTransactions", "GCValidation"} {
		t.Run(name, func(t *testing.T) { runGC(t, name) })
	}
}
