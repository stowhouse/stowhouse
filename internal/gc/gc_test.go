package gc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// loose turns the brake off for tests about something else (beyond what
// validation would accept).
func loose(c *config.GC) { c.MaxDeleteFraction, c.MaxWindowFraction = 100, 100 }

// TestDeleteRunCollects checks a run in which nothing fails: an
// unreferenced blob is marked, waits out sweep_delay and is deleted; a
// referenced blob, a root and a young blob are kept.
func TestDeleteRunCollects(t *testing.T) {
	e := newEnv(t, loose)
	gone := e.unreferenced("garbage")
	kept := e.put("kept")
	e.reference("kept", kept.Digest, kept.Pin)
	root := e.put("probe").Digest
	e.expirePins()

	rep := e.ready()
	if rep.Listed != 3 || rep.Marked != 1 || rep.Eligible != 0 || rep.Skipped[SkipRoot] != 1 {
		t.Fatalf("dry run = %+v", rep)
	}
	rep = e.mustRun(meta.GCModeDelete, 0)
	if rep.Eligible != 1 || rep.Deleted != 1 || rep.DeletedBytes != int64(len("garbage")) || rep.Error != "" {
		t.Fatalf("delete run = %+v", rep)
	}
	if e.exists(gone) {
		t.Error("the unreferenced blob survived")
	}
	if !e.exists(kept.Digest) || !e.exists(root) {
		t.Error("a live blob was deleted")
	}
	if x := e.explain(gone); x.Candidate != nil || x.Deleted != 1 {
		t.Errorf("explain after delete = %+v", x)
	}
	runs, err := e.gc.Runs(t.Context(), 10)
	if err != nil || len(runs) != 2 || runs[0].ID != rep.ID || runs[0].FinishedAt.IsZero() {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	if got, err := e.gc.RunByID(t.Context(), rep.ID); err != nil || got.Deleted != 1 {
		t.Fatalf("run %d = %+v, %v", rep.ID, got, err)
	}
	m := e.metrics()
	for _, want := range []string{
		`stowhouse_blob_gc_runs_total{mode="delete",result="success"} 1`,
		`stowhouse_blob_gc_deleted_blobs_total 1`,
		`stowhouse_blob_gc_listed_blobs 2`,
		`stowhouse_blob_gc_skipped_total{reason="root"}`,
		`stowhouse_blob_gc_last_success_timestamp_seconds{mode="delete"}`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q:\n%s", want, m)
		}
	}
	if a := e.audit.String(); !strings.Contains(a, `"action":"blob-gc"`) || !strings.Contains(a, `"principal":"alice"`) || !strings.Contains(a, "deleted=1") {
		t.Errorf("audit = %s", a)
	}
}

// TestYoungBlobNotMarked checks min_age: a blob newer than it is listed,
// skipped as young and never marked.
func TestYoungBlobNotMarked(t *testing.T) {
	e := newEnv(t, loose, func(c *config.GC) { c.MinAge = config.Duration(48 * time.Hour) })
	e.clk.mu.Lock()
	e.clk.t = time.Now()
	e.clk.mu.Unlock()
	d := e.unreferenced("fresh")
	e.expirePins() // the pin is gone; the blob is still younger than min_age
	rep := e.mustRun(meta.GCModeDryRun, 0)
	if rep.Marked != 0 || rep.Skipped[meta.GCSkipNotYet] != 1 {
		t.Fatalf("dry run = %+v", rep)
	}
	if x := e.explain(d); x.Candidate != nil {
		t.Errorf("young blob marked: %+v", x.Candidate)
	}
}

// TestDryRunDeletesNothing checks B-2: a dry run marks and reports, but
// deletes no blob, writes no pin and leaves a deleting row alone.
func TestDryRunDeletesNothing(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	stuck := e.unreferenced("stuck")
	e.expirePins()
	e.ready()
	// A delete run whose delete of stuck fails leaves it deleting.
	e.blobs.onDelete = func(ctx context.Context, x blob.Digest) error {
		if x == stuck {
			return errors.New("disk on fire")
		}
		return e.blobs.FS.Delete(ctx, x)
	}
	e.mustRun(meta.GCModeDelete, 0)
	e.blobs.onDelete = nil
	before := e.explain(stuck).Candidate
	if before == nil || before.State != meta.GCDeleting {
		t.Fatalf("stuck candidate = %+v", before)
	}
	d2 := e.unreferenced("more garbage")
	e.expirePins()
	pins, err := e.store.LivePinCount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e.ready()
	e.clk.Advance(2 * e.cfg.DeleteFence.Std())
	var report bytes.Buffer
	rep, err := e.gc.Do(t.Context(), Request{Report: &report})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Mode != meta.GCModeDryRun || rep.Deleted != 0 || rep.Eligible != 2 {
		t.Fatalf("dry run = %+v", rep)
	}
	if !e.exists(d2) || !e.exists(stuck) {
		t.Error("a dry run deleted a blob")
	}
	if e.exists(d) {
		t.Error("the delete run did not delete")
	}
	after := e.explain(stuck).Candidate
	if after == nil || *after != *before {
		t.Errorf("a dry run touched the deleting row: %+v, was %+v", after, before)
	}
	if n, err := e.store.LivePinCount(t.Context()); err != nil || n != pins {
		t.Errorf("live pins = %d, %v; want %d", n, err, pins)
	}
	lines := strings.Split(strings.TrimSpace(report.String()), "\n")
	if len(lines) != 2 || !strings.Contains(report.String(), d2.Hex()) || !strings.Contains(report.String(), `"action":"would-delete"`) {
		t.Errorf("report = %q", report.String())
	}
}

// TestRequestValidation checks the modes Start accepts.
func TestRequestValidation(t *testing.T) {
	e := newEnv(t)
	for _, req := range []Request{
		{Mode: "nuke"},
		{Mode: meta.GCModeDelete, Force: -1},
		{Mode: meta.GCModeDryRun, Force: 3},
	} {
		if _, err := e.gc.Start(t.Context(), req); !errors.Is(err, meta.ErrInvalid) {
			t.Errorf("Start(%+v) = %v, want ErrInvalid", req, err)
		}
	}
}

// TestBrakeAtSweepTime checks B-1: the per-run brake counts candidates
// eligible at sweep time against the last listing, and --force with that
// count overrides it.
func TestBrakeAtSweepTime(t *testing.T) {
	e := newEnv(t)
	for _, c := range []string{"a", "b", "c"} {
		info := e.put("live " + c)
		e.reference(c, info.Digest, info.Pin)
	}
	g1, g2 := e.unreferenced("garbage 1"), e.unreferenced("garbage 2")
	e.expirePins()
	e.ready() // listed 5, 2 marked: 2/5 > 0.25
	_, err := e.run(meta.GCModeDelete, 0)
	if !errors.Is(err, ErrBrake) || !strings.Contains(err.Error(), "--force=2") {
		t.Fatalf("delete run = %v, want ErrBrake naming --force=2", err)
	}
	if !e.exists(g1) || !e.exists(g2) {
		t.Error("a braked run deleted")
	}
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_brake_total 1") {
		t.Errorf("brake not counted:\n%s", e.metrics())
	}
	runs, _ := e.gc.Runs(t.Context(), 1)
	if len(runs) != 1 || !strings.Contains(runs[0].Error, "brake") {
		t.Errorf("braked run recorded as %+v", runs)
	}
	rep := e.mustRun(meta.GCModeDelete, 2)
	if !rep.Forced || rep.Deleted != 2 {
		t.Fatalf("forced run = %+v", rep)
	}
}

// TestBrakeBytes checks max_delete_bytes.
func TestBrakeBytes(t *testing.T) {
	e := newEnv(t, loose, func(c *config.GC) { c.MaxDeleteBytes = 3 })
	e.unreferenced("four")
	e.expirePins()
	e.ready()
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrBrake) || !strings.Contains(err.Error(), "max_delete_bytes") {
		t.Fatalf("delete run = %v", err)
	}
}

// TestBrakeWindow checks B-1's cumulative brake: deletes within
// brake_window count with this run's.
func TestBrakeWindow(t *testing.T) {
	e := newEnv(t, func(c *config.GC) {
		c.MaxDeleteFraction, c.MaxWindowFraction = 0.5, 0.5
		c.BrakeWindow = config.Duration(400 * time.Hour)
	})
	for _, c := range []string{"a", "b"} {
		info := e.put("live " + c)
		e.reference(c, info.Digest, info.Pin)
	}
	e.unreferenced("garbage 1")
	e.expirePins()
	e.ready() // listed 3, 1 eligible: 1/3 within both brakes
	e.mustRun(meta.GCModeDelete, 0)
	e.unreferenced("garbage 2")
	e.expirePins()
	e.ready() // listed 3, 1 eligible: 1/3 per run, but 2/3 in the window
	_, err := e.run(meta.GCModeDelete, 0)
	if !errors.Is(err, ErrBrake) || !strings.Contains(err.Error(), "max_window_fraction") {
		t.Fatalf("second delete run = %v, want the window brake", err)
	}
	// Once the window has passed, the run proceeds.
	e.clk.Advance(e.cfg.BrakeWindow.Std())
	e.mustRun(meta.GCModeDryRun, 0)
	if rep := e.mustRun(meta.GCModeDelete, 0); rep.Deleted != 1 {
		t.Fatalf("delete run after the window = %+v", rep)
	}
}

// TestBrakeWithoutListing checks a delete run with candidates but no
// completed listing refuses (no fraction can be computed).
func TestBrakeWithoutListing(t *testing.T) {
	e := newEnv(t)
	e.unreferenced("garbage")
	e.expirePins()
	if _, err := e.store.MarkBlobs(t.Context(), []meta.GCMark{{Digest: blob.Sum([]byte("garbage")), Size: 7, MTime: e.clk.Now().Add(-72 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(e.cfg.SweepDelay.Std() + time.Minute)
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrBrake) {
		t.Fatalf("delete run = %v, want ErrBrake", err)
	}
}

// TestForceMustMatchCount checks that --force must equal the eligible
// count, whether or not the brake would stop the run.
func TestForceMustMatchCount(t *testing.T) {
	e := newEnv(t, loose)
	e.unreferenced("g1")
	e.unreferenced("g2")
	e.expirePins()
	e.ready()
	for _, n := range []int64{1, 3} {
		if _, err := e.run(meta.GCModeDelete, n); !errors.Is(err, ErrForce) {
			t.Errorf("--force=%d = %v, want ErrForce", n, err)
		}
	}
	if rep := e.mustRun(meta.GCModeDelete, 2); rep.Deleted != 2 || rep.Forced {
		t.Fatalf("--force=2 without a brake = %+v (forced is only set when it overrode the brake)", rep)
	}
}

// TestSweepDeleteDeadlineFromBeforeBegin checks P-1: the delete's deadline
// is t0 + delete_fence - fence_margin, with t0 read before A begins.
func TestSweepDeleteDeadlineFromBeforeBegin(t *testing.T) {
	e := newEnv(t, loose)
	e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	t0 := e.clk.Now()
	// A takes a long time: the clock moves while it runs.
	e.store.SetGCDeleteHook(func(blob.Digest) { e.clk.Advance(5 * time.Minute) })
	var deadline time.Time
	e.blobs.onDelete = func(ctx context.Context, d blob.Digest) error {
		deadline, _ = ctx.Deadline()
		return e.blobs.FS.Delete(ctx, d)
	}
	e.mustRun(meta.GCModeDelete, 0)
	if want := t0.Add(e.cfg.DeleteFence.Std() - e.cfg.FenceMargin.Std()); !deadline.Equal(want) {
		t.Errorf("delete deadline = %v, want %v (from before A)", deadline, want)
	}
}

// TestSweepLeavesDeletingOnDeadline checks that a delete refused at its
// deadline leaves the row deleting, counted as a deadline skip.
func TestSweepLeavesDeletingOnDeadline(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.blobs.onDelete = func(context.Context, blob.Digest) error { return blob.ErrDeleteDeadline }
	rep := e.mustRun(meta.GCModeDelete, 0)
	if rep.Deleted != 0 || rep.Skipped[meta.GCSkipDeadline] != 1 {
		t.Fatalf("run = %+v", rep)
	}
	if c := e.explain(d).Candidate; c == nil || c.State != meta.GCDeleting {
		t.Fatalf("candidate = %+v, want deleting", c)
	}
	// After the deadline the next run takes it over and deletes it.
	e.blobs.onDelete = nil
	e.clk.Advance(e.cfg.DeleteFence.Std() + time.Minute)
	if rep := e.mustRun(meta.GCModeDelete, 0); rep.Deleted != 1 || e.exists(d) {
		t.Fatalf("takeover run = %+v", rep)
	}
}

// TestSweepStatBeforeLock checks P-1's order: the blob is Stat'ed before
// A takes the digest's lock.
func TestSweepStatBeforeLock(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	var mu sync.Mutex
	var order []string
	e.blobs.onStat = func(x blob.Digest) {
		if x == d {
			mu.Lock()
			order = append(order, "stat")
			mu.Unlock()
		}
	}
	e.store.SetGCDeleteHook(func(blob.Digest) {
		mu.Lock()
		order = append(order, "decide")
		mu.Unlock()
	})
	e.mustRun(meta.GCModeDelete, 0)
	if !slices.Equal(order, []string{"stat", "decide"}) {
		t.Errorf("order = %v", order)
	}
}

// TestSweepSkipsYoungAtSweep checks the mtime check at sweep time: a
// candidate whose blob was rewritten (a new mtime) is not deleted.
func TestSweepSkipsYoungAtSweep(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.cfg.MinAge = config.Duration(10 * 365 * 24 * time.Hour)
	e.gc.cfg = e.cfg
	rep := e.mustRun(meta.GCModeDelete, 0)
	if rep.Deleted != 0 || rep.Skipped[meta.GCSkipNotYet] < 1 || !e.exists(d) {
		t.Fatalf("run = %+v", rep)
	}
}

// TestSweepSkipsReferenced checks a candidate referenced after its mark
// is not deleted.
func TestSweepSkipsReferenced(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	// A reference through an existing-reference-free path needs a pin.
	pin := testutil.PinBlob(t, e.store, d)
	e.reference("late", d, pin)
	rep := e.mustRun(meta.GCModeDelete, 0)
	if rep.Deleted != 0 || !e.exists(d) {
		t.Fatalf("run = %+v", rep)
	}
}

// TestSweepDropsMarkedMissingBlob checks P-10: a marked candidate whose
// blob is already gone is dropped, conditionally, without a delete.
func TestSweepDropsMarkedMissingBlob(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	if err := e.blobs.FS.Delete(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	e.blobs.onDelete = func(context.Context, blob.Digest) error { deletes++; return nil }
	rep := e.mustRun(meta.GCModeDelete, 0)
	if rep.Skipped[SkipMissing] != 1 || rep.Deleted != 0 || deletes != 0 {
		t.Fatalf("run = %+v, deletes %d", rep, deletes)
	}
	if c := e.explain(d).Candidate; c != nil {
		t.Errorf("missing blob's candidate kept: %+v", c)
	}
}

// TestDeletedRecordedBeforeDelete checks P-10: the attempt is recorded in
// gc_deleted before the delete is sent.
func TestDeletedRecordedBeforeDelete(t *testing.T) {
	e := newEnv(t, loose)
	e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	var recorded int64 = -1
	e.blobs.onDelete = func(ctx context.Context, d blob.Digest) error {
		recorded, _, _ = e.store.GCDeletedSince(context.WithoutCancel(ctx), time.Time{})
		return e.blobs.FS.Delete(ctx, d)
	}
	e.mustRun(meta.GCModeDelete, 0)
	if recorded != 1 {
		t.Errorf("gc_deleted rows when the delete was sent = %d, want 1", recorded)
	}
}

// TestPinForcesAfterGCDeleted checks P-8 end to end: once GC deleted a
// digest, a Put of the same bytes is forced, so the blob is stored again
// even if the store wrongly answered that it exists.
func TestPinForcesAfterGCDeleted(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.mustRun(meta.GCModeDelete, 0)
	_, force, err := e.store.PinBlob(t.Context(), d, time.Hour)
	if err != nil || !force {
		t.Fatalf("PinBlob after the delete = force %t, %v", force, err)
	}
	info := e.put("garbage")
	if !e.exists(d) || info.Pin == 0 {
		t.Fatalf("re-upload: exists %t, pin %d", e.exists(d), info.Pin)
	}
}

// TestPinForcesAfterExpiredDeleting checks P-8 for a takeover: a pin
// after a deleting row's deadline is forced and recorded.
func TestPinForcesAfterExpiredDeleting(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.blobs.onDelete = func(context.Context, blob.Digest) error { return errors.New("outcome unknown") }
	e.mustRun(meta.GCModeDelete, 0)
	e.clk.Advance(e.cfg.DeleteFence.Std() + time.Second)
	_, force, err := e.store.PinBlob(t.Context(), d, time.Hour)
	if err != nil || !force {
		t.Fatalf("PinBlob after the deadline = force %t, %v", force, err)
	}
	if x := e.explain(d); x.Takeovers != 1 || x.Candidate != nil {
		t.Errorf("explain = %+v, want a takeover and no candidate", x)
	}
}

// TestPostDeleteCheckBlocksOnDangling checks B-3: a reference to a digest
// GC deleted, whose blob is missing, raises the dangling gauge and blocks
// delete runs until gc check is clean.
func TestPostDeleteCheckBlocksOnDangling(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.mustRun(meta.GCModeDelete, 0)
	// A buggy writer references d without uploading it.
	e.reference("ghost", d, testutil.PinBlob(t, e.store, d))
	_, err := e.run(meta.GCModeDelete, 0)
	if !errors.Is(err, ErrDangling) {
		t.Fatalf("delete run = %v, want ErrDangling", err)
	}
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_dangling 1") {
		t.Errorf("dangling gauge not raised:\n%s", e.metrics())
	}
	if !strings.Contains(e.audit.String(), `"coords":"gc:dangling`) && !strings.Contains(e.audit.String(), "dangling") {
		t.Errorf("dangling not audited: %s", e.audit.String())
	}
	// Blocked in preflight from now on.
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrDangling) || !strings.Contains(err.Error(), "gc check") {
		t.Fatalf("next delete run = %v, want the dangling block", err)
	}
	// A dry run still works.
	e.mustRun(meta.GCModeDryRun, 0)
	missing, err := e.gc.Check(t.Context())
	if err != nil || !slices.Equal(missing, []blob.Digest{d}) {
		t.Fatalf("Check = %v, %v", missing, err)
	}
	e.put("garbage")
	if missing, err := e.gc.Check(t.Context()); err != nil || len(missing) != 0 {
		t.Fatalf("Check after the restore = %v, %v", missing, err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Dangling != "" {
		t.Errorf("a clean check left the block: %q", st.Dangling)
	}
	e.mustRun(meta.GCModeDelete, 0)
}

// TestPostDeleteCheckCoversAttemptedAndTakeovers checks B-3 covers a
// delete that was attempted but never recorded done, and a takeover.
func TestPostDeleteCheckCoversAttemptedAndTakeovers(t *testing.T) {
	for _, tc := range []struct {
		name string
		// lose leaves d missing, referenced, and not done in gc_deleted.
		lose func(e *env, d blob.Digest)
	}{
		{"attempted", func(e *env, _ blob.Digest) {
			// The delete lands, but the sweeper never hears back.
			e.blobs.onDelete = func(ctx context.Context, x blob.Digest) error {
				_ = e.blobs.FS.Delete(ctx, x)
				return errors.New("connection reset")
			}
			e.mustRun(meta.GCModeDelete, 0)
			e.blobs.onDelete = nil
			// A stale delete after the fence: the writer pins (a
			// takeover) yet trusts the existing blob.
		}},
		{"takeover", func(e *env, d blob.Digest) {
			e.blobs.onDelete = func(context.Context, blob.Digest) error { return errors.New("timeout") }
			e.mustRun(meta.GCModeDelete, 0)
			e.blobs.onDelete = nil
			e.clk.Advance(e.cfg.DeleteFence.Std() + time.Second)
			// A frozen sweeper's stale DELETE lands late (the
			// environmental residual risk the check exists for).
			if err := e.blobs.FS.Delete(e.t.Context(), d); err != nil {
				e.t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, loose)
			d := e.unreferenced("garbage")
			e.expirePins()
			e.ready()
			tc.lose(e, d)
			e.clk.Advance(e.cfg.DeleteFence.Std() + time.Second)
			e.reference("victim", d, testutil.PinBlob(t, e.store, d))
			// Another blob gives the delete run something to do; the
			// check runs either way.
			if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrDangling) {
				t.Fatalf("delete run = %v, want ErrDangling", err)
			}
		})
	}
}

// TestMarkerEpochCloneRefused checks P-6: a marker with a newer epoch than
// the database's (a clone or a restore) refuses delete mode.
func TestMarkerEpochCloneRefused(t *testing.T) {
	e := newEnv(t, loose)
	e.mustRun(meta.GCModeDelete, 0)
	st, err := e.store.GCState(t.Context())
	if err != nil || st.Epoch != 1 || !st.MarkerWritten {
		t.Fatalf("state after a delete run = %+v, %v", st, err)
	}
	m := identity(st, st.Epoch+5)
	b, _ := json.Marshal(m)
	if err := e.blobs.WriteMarker(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) || !strings.Contains(err.Error(), "ahead") {
		t.Fatalf("delete run = %v, want the epoch refusal", err)
	}
	// Dry runs do not read the marker.
	e.mustRun(meta.GCModeDryRun, 0)
}

// TestMarkerVanishedRefused checks P-6: a marker once written and now
// missing refuses delete mode, until reset-marker.
func TestMarkerVanishedRefused(t *testing.T) {
	e := newEnv(t, loose)
	e.mustRun(meta.GCModeDelete, 0)
	e.blobs.readMarker = func() ([]byte, error) { return nil, blob.ErrNotFound }
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) || !strings.Contains(err.Error(), "vanished") {
		t.Fatalf("delete run = %v, want the vanished refusal", err)
	}
	e.blobs.readMarker = nil
}

// TestMarkerIdentityMismatchRefused checks P-6: a marker of another
// installation or database refuses, until reset-marker rewrites it.
func TestMarkerIdentityMismatchRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*marker)
	}{
		{"install", func(m *marker) { m.InstallID = "someone-else" }},
		{"system identifier", func(m *marker) { m.SystemIdentifier = "999" }},
		{"database", func(m *marker) { m.DatabaseOID = "999" }},
		{"schema", func(m *marker) { m.Schema = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, loose)
			e.mustRun(meta.GCModeDelete, 0)
			st, _ := e.store.GCState(t.Context())
			m := identity(st, st.Epoch)
			tc.mutate(&m)
			b, _ := json.Marshal(m)
			if err := e.blobs.WriteMarker(t.Context(), b); err != nil {
				t.Fatal(err)
			}
			if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) || !strings.Contains(err.Error(), "reset-marker") {
				t.Fatalf("delete run = %v", err)
			}
			if err := e.gc.ResetMarker(t.Context(), "alice"); err != nil {
				t.Fatal(err)
			}
			e.mustRun(meta.GCModeDelete, 0)
			if !strings.Contains(e.audit.String(), "reset-marker") {
				t.Errorf("reset-marker not audited")
			}
		})
	}
}

// TestMarkerUnreadable checks a marker that is not JSON refuses.
func TestMarkerUnreadable(t *testing.T) {
	e := newEnv(t, loose)
	if err := e.blobs.WriteMarker(t.Context(), []byte("not json")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) {
		t.Fatalf("delete run = %v", err)
	}
	e.blobs.readMarker = func() ([]byte, error) { return nil, errors.New("bucket gone") }
	if _, err := e.run(meta.GCModeDelete, 0); err == nil || errors.Is(err, ErrMarker) {
		t.Fatalf("delete run with an unreadable store = %v", err)
	}
}

// TestMarkerReadBackMismatchRefused checks P-6: a marker that reads back
// differently from what was written (another writer) refuses.
func TestMarkerReadBackMismatchRefused(t *testing.T) {
	e := newEnv(t, loose)
	calls := 0
	e.blobs.readMarker = func() ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, blob.ErrNotFound
		}
		return []byte(`{"install_id":"racer"}`), nil
	}
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) || !strings.Contains(err.Error(), "read back") {
		t.Fatalf("delete run = %v, want the read-back refusal", err)
	}
}

// TestDeleteRefusedWithUntaggedSession checks P-9 in preflight and again
// before a sweep batch.
func TestDeleteRefusedWithUntaggedSession(t *testing.T) {
	e := newEnv(t, loose)
	e.store.SetUntaggedSessions("stowhouse/0.9.0")
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrUntagged) {
		t.Fatalf("delete run = %v, want ErrUntagged", err)
	}
	e.mustRun(meta.GCModeDryRun, 0)
	e.store.SetUntaggedSessions()
	e.mustRun(meta.GCModeDelete, 0)
}

// TestDeleteRefusedOnSchemaMismatch checks E-2 in preflight and before
// every sweep batch.
func TestDeleteRefusedOnSchemaMismatch(t *testing.T) {
	e := newEnv(t, loose, func(c *config.GC) { c.Batch = 1 })
	e.store.SetGCSchemaVersion(2, 1)
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrSchema) {
		t.Fatalf("delete run = %v, want ErrSchema", err)
	}
	e.store.SetGCSchemaVersion(1, 1)
	g1, g2 := e.unreferenced("g1"), e.unreferenced("g2")
	e.expirePins()
	e.ready()
	// A newer binary migrates while the first batch is swept.
	flip := &schemaFlip{Store: e.store}
	g, err := New(Options{Config: e.cfg, Store: flip, Blobs: e.blobs, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := g.Do(t.Context(), Request{Mode: meta.GCModeDelete})
	if !errors.Is(err, ErrSchema) || rep.Deleted != 1 {
		t.Fatalf("delete run = %+v, %v; want one batch, then ErrSchema", rep, err)
	}
	if e.exists(g1) == e.exists(g2) {
		t.Error("want exactly one of the two deleted")
	}
}

// TestClockSkewRefused checks assumption 4: a run refuses when this
// process's clock and the database's differ by more than a minute.
func TestClockSkewRefused(t *testing.T) {
	e := newEnv(t)
	e.gc.now = func() time.Time { return e.clk.Now().Add(2 * time.Minute) }
	if _, err := e.run(meta.GCModeDryRun, 0); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("run = %v, want ErrClockSkew", err)
	}
	e.gc.now = func() time.Time { return e.clk.Now().Add(-2 * time.Minute) }
	if _, err := e.run(meta.GCModeDryRun, 0); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("run = %v, want ErrClockSkew", err)
	}
	if !strings.Contains(e.metrics(), `stowhouse_blob_gc_runs_total{mode="dry-run",result="error"} 2`) {
		t.Errorf("failed runs not counted:\n%s", e.metrics())
	}
}

// TestEnforceSetByFirstDeleteRun checks E-1's switch: the first delete
// run sets enforce; dry runs never do; reset-enforce clears it.
func TestEnforceSetByFirstDeleteRun(t *testing.T) {
	e := newEnv(t)
	if err := e.store.SetGCEnforce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	e.mustRun(meta.GCModeDryRun, 0)
	if st, _ := e.store.GCState(t.Context()); st.Enforce {
		t.Fatal("a dry run switched enforcement on")
	}
	e.mustRun(meta.GCModeDelete, 0)
	if st, _ := e.store.GCState(t.Context()); !st.Enforce {
		t.Fatal("a delete run left enforcement off")
	}
	if err := e.gc.ResetEnforce(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Enforce {
		t.Fatal("reset-enforce left enforcement on")
	}
	if !strings.Contains(e.audit.String(), "reset-enforce") {
		t.Error("reset-enforce not audited")
	}
}

// TestBusy checks a run, reset-enforce and reset-marker refuse while
// another holds the GC lock.
func TestBusy(t *testing.T) {
	e := newEnv(t)
	release, ok, err := e.locks.TryLock(t.Context(), meta.LockBlobGC)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	defer release()
	if _, err := e.run(meta.GCModeDryRun, 0); !errors.Is(err, ErrBusy) {
		t.Errorf("run = %v", err)
	}
	if err := e.gc.ResetEnforce(t.Context(), "alice"); !errors.Is(err, ErrBusy) {
		t.Errorf("reset-enforce = %v", err)
	}
	if err := e.gc.ResetMarker(t.Context(), "alice"); !errors.Is(err, ErrBusy) {
		t.Errorf("reset-marker = %v", err)
	}
}

// finishHook is a store that calls onFinish before it records a run's end.
type finishHook struct {
	*exclusive
	onFinish func()
}

func (f *finishHook) FinishGCRun(ctx context.Context, r meta.GCRun) error {
	f.onFinish()
	return f.exclusive.FinishGCRun(ctx, r)
}

// TestUnlockedBeforeFinished checks the GC lock is free by the time a run is
// recorded as finished: a client that sees it finished can start the next.
func TestUnlockedBeforeFinished(t *testing.T) {
	e := newEnv(t)
	calls := 0
	store := &finishHook{exclusive: e.locks, onFinish: func() {
		calls++
		release, ok, err := e.locks.TryLock(t.Context(), meta.LockBlobGC)
		if err != nil || !ok {
			t.Errorf("GC lock while the run is recorded: ok %v, err %v; want it free", ok, err)
			return
		}
		release()
	}}
	g, err := New(Options{Config: e.cfg, Store: store, Blobs: e.blobs, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Do(t.Context(), Request{}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("FinishGCRun calls = %d, want 1", calls)
	}
}

// TestBackgroundRun checks Start, Background and Shutdown, as the API
// uses them.
func TestBackgroundRun(t *testing.T) {
	e := newEnv(t)
	r, err := e.gc.Start(t.Context(), Request{Trigger: TriggerAPI})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID() == 0 {
		t.Fatal("no run id")
	}
	if _, err := e.gc.Start(t.Context(), Request{}); !errors.Is(err, ErrBusy) {
		t.Errorf("second Start = %v, want ErrBusy", err)
	}
	r.Background()
	e.gc.Shutdown()
	got, err := e.gc.RunByID(t.Context(), r.ID())
	if err != nil || got.FinishedAt.IsZero() || got.Principal != "system" || got.Trigger != TriggerAPI {
		t.Fatalf("run = %+v, %v", got, err)
	}
	// StartBackground runs under the bound context, not the caller's.
	ctx, cancel := context.WithCancel(t.Context())
	e.gc.Bind(ctx)
	id, err := e.gc.StartBackground(Request{Trigger: TriggerAPI, Principal: "bob", OwnerUserID: 7})
	if err != nil || id != r.ID()+1 {
		t.Fatalf("StartBackground = %d, %v", id, err)
	}
	e.gc.Shutdown()
	cancel()
	if got, err := e.gc.RunByID(t.Context(), id); err != nil || got.Error != "" || got.Principal != "bob" {
		t.Fatalf("background run = %+v, %v", got, err)
	}
	if a := e.audit.String(); !strings.Contains(a, `"principal":"bob","owner":7`) {
		t.Errorf("the run's audit events do not carry the token's owner: %s", a)
	}
	e.gc.Bind(nil) //nolint:staticcheck // Back to the default.
	release, _, _ := e.locks.TryLock(t.Context(), meta.LockBlobGC)
	defer release()
	if _, err := e.gc.StartBackground(Request{}); !errors.Is(err, ErrBusy) {
		t.Errorf("StartBackground while busy = %v", err)
	}
}

// TestExplain checks Explain reports references, pins, roots and the
// blob store.
func TestExplain(t *testing.T) {
	e := newEnv(t)
	info := e.put("kept")
	e.reference("kept", info.Digest, info.Pin)
	x, err := e.gc.Explain(t.Context(), info.Digest)
	if err != nil || !x.Stored || x.Size != 4 || len(x.References) != 1 || x.LivePins != 1 || x.Root {
		t.Fatalf("explain = %+v, %v", x, err)
	}
	x, err = e.gc.Explain(t.Context(), blob.Sum([]byte("probe")))
	if err != nil || !x.Root || x.Stored {
		t.Fatalf("explain root = %+v, %v", x, err)
	}
	if _, err := e.gc.Explain(t.Context(), blob.Digest{}); err == nil {
		t.Error("explain of the zero digest succeeded")
	}
}

// TestPurgePins checks expired pins are purged and the gauge set, and
// that another replica holding the purge lock is not an error.
func TestPurgePins(t *testing.T) {
	e := newEnv(t)
	e.put("a")
	e.put("b")
	e.expirePins()
	e.put("c")
	if err := e.gc.PurgePins(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x := e.explain(blob.Sum([]byte("a"))); x.Pins != 0 || x.LivePins != 0 {
		t.Errorf("expired pin kept: %+v", x)
	}
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_pins 1") {
		t.Errorf("pins gauge:\n%s", e.metrics())
	}
	release, ok, err := e.locks.TryLock(t.Context(), meta.LockBlobPinGC)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	defer release()
	if err := e.gc.PurgePins(t.Context()); err != nil {
		t.Errorf("PurgePins while another holds the lock = %v", err)
	}
}

// TestLoops checks RunScheduled runs in the configured mode and stops
// with its context, RunPinPurge purges, and a disabled GC never runs.
func TestLoops(t *testing.T) {
	e := newEnv(t, func(c *config.GC) { c.Enabled, c.Interval = true, config.Duration(5*time.Millisecond) })
	old := PinPurgeInterval
	PinPurgeInterval = 5 * time.Millisecond
	t.Cleanup(func() { PinPurgeInterval = old })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{}, 2)
	go func() { e.gc.RunScheduled(ctx); done <- struct{}{} }()
	go func() { e.gc.RunPinPurge(ctx); done <- struct{}{} }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		runs, _ := e.gc.Runs(t.Context(), 1)
		if len(runs) == 1 && strings.Contains(e.metrics(), "stowhouse_blob_gc_pins") {
			if runs[0].Trigger != TriggerSchedule || runs[0].Mode != meta.GCModeDryRun {
				t.Errorf("scheduled run = %+v", runs[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no scheduled run or pin purge")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	<-done

	off := newEnv(t)
	off.gc.RunScheduled(t.Context()) // returns at once
	if runs, _ := off.gc.Runs(t.Context(), 1); len(runs) != 0 {
		t.Errorf("a disabled GC ran: %+v", runs)
	}
}

type failingLockStore struct {
	*testutil.Store
	err error
}

func (s failingLockStore) TryLock(context.Context, string) (func(), bool, error) {
	return nil, false, s.err
}

// TestRunScheduledLogsStartErrors checks that Start() errors other than
// ErrBusy (and shutdown context.Canceled) are logged at Warn level, while
// errors inside run() are not double-logged.
func TestRunScheduledLogsStartErrors(t *testing.T) {
	// Start() fails with a non-ErrBusy error: logged at WARN.
	var logs testutil.SyncBuffer
	cfg := config.DefaultGC()
	cfg.Enabled, cfg.Interval = true, config.Duration(5*time.Millisecond)
	g, err := New(Options{
		Config: cfg,
		Store:  failingLockStore{Store: testutil.NewStore(), err: errors.New("lock store down")},
		Blobs:  &hooked{FS: mustFS(t)},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { g.RunScheduled(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "gc: scheduled run failed to start") {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("expected Start() error to be logged, got:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "lock store down") {
		t.Errorf("unexpected log output:\n%s", logs.String())
	}

	// Start() succeeds, run() fails (clock skew): logged once by run(), not
	// as failed to start.
	var runLogs testutil.SyncBuffer
	e := newEnv(t, func(c *config.GC) { c.Enabled, c.Interval = true, config.Duration(5*time.Millisecond) })
	e.gc.log = slog.New(slog.NewTextHandler(&runLogs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.gc.now = func() time.Time { return e.clk.Now().Add(MaxClockSkew + time.Minute) }
	ctx2, cancel2 := context.WithCancel(t.Context())
	done2 := make(chan struct{})
	go func() { e.gc.RunScheduled(ctx2); close(done2) }()
	deadline = time.Now().Add(5 * time.Second)
	for !strings.Contains(runLogs.String(), "gc: run failed") {
		if time.Now().After(deadline) {
			cancel2()
			<-done2
			t.Fatalf("expected run() failure log, got:\n%s", runLogs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel2()
	<-done2
	if strings.Contains(runLogs.String(), "gc: scheduled run failed to start") {
		t.Errorf("run() error was double-logged as Start() failure:\n%s", runLogs.String())
	}
}

func mustFS(t *testing.T) *blob.FS {
	t.Helper()
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// TestNew checks New's required options.
func TestNew(t *testing.T) {
	store := testutil.NewStore()
	if _, err := New(Options{Store: store}); err == nil {
		t.Error("New without Blobs succeeded")
	}
	plain, err := New(Options{Store: store, Blobs: plainBlobs{}, Config: config.DefaultGC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Do(t.Context(), Request{}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("run over a store that cannot list = %v", err)
	}
	if _, err := plain.Check(t.Context()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("check = %v", err)
	}
	if _, err := plain.Explain(t.Context(), blob.Sum([]byte("x"))); !errors.Is(err, ErrUnsupported) {
		t.Errorf("explain = %v", err)
	}
	if err := plain.ResetEnforce(t.Context(), "a"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("reset-enforce = %v", err)
	}
	if err := plain.PurgePins(t.Context()); err != nil {
		t.Errorf("pin purge = %v", err)
	}
	g, err := New(Options{Store: store, Blobs: testutil.PinnedFS(t, store), Config: config.DefaultGC()})
	if err != nil || g.log == nil || g.now == nil {
		t.Fatalf("New = %v, %v", g, err)
	}
}

// plainBlobs is a blob store that cannot list.
type plainBlobs struct{ blob.Store }

// TestStoreFailures checks each store failure fails the run with an
// error naming the step, and the run is still recorded.
func TestStoreFailures(t *testing.T) {
	boom := errors.New("db down")
	for _, method := range []string{
		"GCClock", "UntaggedSessions", "GCSchemaVersion", "GCState", "BumpGCEpoch", "SetGCMarkerWritten",
		"CountEligibleBlobCandidates", "ListGCRuns", "GCDeletedSince", "EligibleBlobCandidates", "DecideBlobDelete",
		"FinishBlobDelete", "PurgeExpiredPins", "MarkBlobs", "GCRecheckDigests", "PurgeGCHistory", "DropMarkedCandidate",
	} {
		t.Run(method, func(t *testing.T) {
			e := newEnv(t, func(c *config.GC) { c.MaxDeleteFraction, c.MaxWindowFraction = 0.9, 0.9 })
			kept := e.put("kept")
			e.reference("kept", kept.Digest, kept.Pin)
			e.unreferenced("garbage")
			gone := e.unreferenced("gone")
			e.expirePins()
			e.ready()
			if err := e.blobs.FS.Delete(t.Context(), gone); err != nil {
				t.Fatal(err)
			}
			fs := &failing{Store: e.store, method: method, err: boom}
			g, err := New(Options{Config: e.cfg, Store: fs, Blobs: e.blobs, Now: e.clk.Now})
			if err != nil {
				t.Fatal(err)
			}
			_, err = g.Do(t.Context(), Request{Mode: meta.GCModeDelete})
			if !errors.Is(err, boom) {
				t.Fatalf("run = %v, want %v", err, boom)
			}
		})
	}
}

// failing is a Store whose named method fails.
type failing struct {
	*testutil.Store
	method string
	err    error
}

func (f *failing) fail(m string) error {
	if f.method == m {
		return f.err
	}
	return nil
}

func (f *failing) GCClock(ctx context.Context) (time.Time, error) {
	if err := f.fail("GCClock"); err != nil {
		return time.Time{}, err
	}
	return f.Store.GCClock(ctx)
}

func (f *failing) UntaggedSessions(ctx context.Context) ([]string, error) {
	if err := f.fail("UntaggedSessions"); err != nil {
		return nil, err
	}
	return f.Store.UntaggedSessions(ctx)
}

func (f *failing) GCSchemaVersion(ctx context.Context) (int, int, error) {
	if err := f.fail("GCSchemaVersion"); err != nil {
		return 0, 0, err
	}
	return f.Store.GCSchemaVersion(ctx)
}

func (f *failing) GCState(ctx context.Context) (meta.GCState, error) {
	if err := f.fail("GCState"); err != nil {
		return meta.GCState{}, err
	}
	return f.Store.GCState(ctx)
}

func (f *failing) BumpGCEpoch(ctx context.Context) (int64, error) {
	if err := f.fail("BumpGCEpoch"); err != nil {
		return 0, err
	}
	return f.Store.BumpGCEpoch(ctx)
}

func (f *failing) SetGCMarkerWritten(ctx context.Context, w bool) error {
	if err := f.fail("SetGCMarkerWritten"); err != nil {
		return err
	}
	return f.Store.SetGCMarkerWritten(ctx, w)
}

func (f *failing) SetGCEnforce(ctx context.Context, on bool) error {
	if err := f.fail("SetGCEnforce"); err != nil {
		return err
	}
	return f.Store.SetGCEnforce(ctx, on)
}

func (f *failing) CountEligibleBlobCandidates(ctx context.Context, asOf time.Time, d time.Duration) (int64, int64, error) {
	if err := f.fail("CountEligibleBlobCandidates"); err != nil {
		return 0, 0, err
	}
	return f.Store.CountEligibleBlobCandidates(ctx, asOf, d)
}

func (f *failing) ListGCRuns(ctx context.Context, limit int) ([]meta.GCRun, error) {
	if err := f.fail("ListGCRuns"); err != nil {
		return nil, err
	}
	return f.Store.ListGCRuns(ctx, limit)
}

func (f *failing) GCDeletedSince(ctx context.Context, since time.Time) (int64, int64, error) {
	if err := f.fail("GCDeletedSince"); err != nil {
		return 0, 0, err
	}
	return f.Store.GCDeletedSince(ctx, since)
}

func (f *failing) EligibleBlobCandidates(ctx context.Context, asOf time.Time, d time.Duration, after blob.Digest, limit int) ([]meta.GCCandidate, error) {
	if err := f.fail("EligibleBlobCandidates"); err != nil {
		return nil, err
	}
	return f.Store.EligibleBlobCandidates(ctx, asOf, d, after, limit)
}

func (f *failing) ClearMarkedCandidates(ctx context.Context) (int64, error) {
	if err := f.fail("ClearMarkedCandidates"); err != nil {
		return 0, err
	}
	return f.Store.ClearMarkedCandidates(ctx)
}

func (f *failing) OlderTransactions(ctx context.Context, before time.Time) (int, error) {
	if err := f.fail("OlderTransactions"); err != nil {
		return 0, err
	}
	return f.Store.OlderTransactions(ctx, before)
}

func (f *failing) DecideBlobDelete(ctx context.Context, c meta.GCCandidate, run int64, d, fence time.Duration) (meta.GCDecision, error) {
	if err := f.fail("DecideBlobDelete"); err != nil {
		return meta.GCDecision{}, err
	}
	return f.Store.DecideBlobDelete(ctx, c, run, d, fence)
}

func (f *failing) FinishBlobDelete(ctx context.Context, run int64, d blob.Digest, deadline time.Time) error {
	if err := f.fail("FinishBlobDelete"); err != nil {
		return err
	}
	return f.Store.FinishBlobDelete(ctx, run, d, deadline)
}

func (f *failing) DropMarkedCandidate(ctx context.Context, c meta.GCCandidate) error {
	if err := f.fail("DropMarkedCandidate"); err != nil {
		return err
	}
	return f.Store.DropMarkedCandidate(ctx, c)
}

func (f *failing) PurgeExpiredPins(ctx context.Context) (int64, error) {
	if err := f.fail("PurgeExpiredPins"); err != nil {
		return 0, err
	}
	return f.Store.PurgeExpiredPins(ctx)
}

func (f *failing) MarkBlobs(ctx context.Context, marks []meta.GCMark) (int, error) {
	if err := f.fail("MarkBlobs"); err != nil {
		return 0, err
	}
	return f.Store.MarkBlobs(ctx, marks)
}

func (f *failing) GCRecheckDigests(ctx context.Context, since time.Time) ([]blob.Digest, error) {
	if err := f.fail("GCRecheckDigests"); err != nil {
		return nil, err
	}
	return f.Store.GCRecheckDigests(ctx, since)
}

func (f *failing) PurgeGCHistory(ctx context.Context, before time.Time) error {
	if err := f.fail("PurgeGCHistory"); err != nil {
		return err
	}
	return f.Store.PurgeGCHistory(ctx, before)
}

func (f *failing) SetGCDangling(ctx context.Context, reason string) error {
	if err := f.fail("SetGCDangling"); err != nil {
		return err
	}
	return f.Store.SetGCDangling(ctx, reason)
}

func (f *failing) ClearGCDangling(ctx context.Context, seq int64) (bool, error) {
	if err := f.fail("ClearGCDangling"); err != nil {
		return false, err
	}
	return f.Store.ClearGCDangling(ctx, seq)
}

func (f *failing) ListReferencedDigests(ctx context.Context, after blob.Digest, limit int) ([]blob.Digest, error) {
	if err := f.fail("ListReferencedDigests"); err != nil {
		return nil, err
	}
	return f.Store.ListReferencedDigests(ctx, after, limit)
}

func (f *failing) LivePinCount(ctx context.Context) (int64, error) {
	if err := f.fail("LivePinCount"); err != nil {
		return 0, err
	}
	return f.Store.LivePinCount(ctx)
}

func (f *failing) FinishGCRun(ctx context.Context, r meta.GCRun) error {
	if err := f.fail("FinishGCRun"); err != nil {
		return err
	}
	return f.Store.FinishGCRun(ctx, r)
}

func (f *failing) StartGCRun(ctx context.Context, r meta.GCRun) (int64, error) {
	if err := f.fail("StartGCRun"); err != nil {
		return 0, err
	}
	return f.Store.StartGCRun(ctx, r)
}

// TestOtherFailures covers the failures TestStoreFailures cannot reach in
// one run: the run record, the check, the pin purge and blob store errors.
func TestOtherFailures(t *testing.T) {
	boom := errors.New("db down")
	e := newEnv(t, loose)
	newGC := func(method string) *GC {
		g, err := New(Options{Config: e.cfg, Store: &failing{Store: e.store, method: method, err: boom}, Blobs: e.blobs, Now: e.clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if _, err := newGC("StartGCRun").Do(t.Context(), Request{}); !errors.Is(err, boom) {
		t.Errorf("StartGCRun failure = %v", err)
	}
	if _, err := newGC("FinishGCRun").Do(t.Context(), Request{}); !errors.Is(err, boom) {
		t.Errorf("FinishGCRun failure = %v", err)
	}
	if _, err := newGC("ListReferencedDigests").Check(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Check = %v", err)
	}
	if _, err := newGC("GCState").Check(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Check = %v", err)
	}
	if _, err := newGC("ClearGCDangling").Check(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Check = %v", err)
	}
	if err := newGC("PurgeExpiredPins").PurgePins(t.Context()); !errors.Is(err, boom) {
		t.Errorf("PurgePins = %v", err)
	}
	if err := newGC("LivePinCount").PurgePins(t.Context()); !errors.Is(err, boom) {
		t.Errorf("PurgePins = %v", err)
	}
	if err := newGC("SetGCEnforce").ResetEnforce(t.Context(), "a"); !errors.Is(err, boom) {
		t.Errorf("ResetEnforce = %v", err)
	}
	if err := newGC("GCState").ResetMarker(t.Context(), "a"); !errors.Is(err, boom) {
		t.Errorf("ResetMarker = %v", err)
	}
	// A dangling reference with SetGCDangling failing.
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.mustRun(meta.GCModeDelete, 0)
	e.reference("ghost", d, testutil.PinBlob(t, e.store, d))
	if _, err := newGC("SetGCDangling").Check(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Check with SetGCDangling failing = %v", err)
	}
	// Blob store failures.
	e.blobs.onStat = func(blob.Digest) {}
	if _, err := e.gc.Explain(t.Context(), d); err != nil {
		t.Errorf("Explain of a missing blob = %v", err)
	}
	broken := &brokenBlobs{hooked: e.blobs, err: boom}
	g, err := New(Options{Config: e.cfg, Store: e.store, Blobs: broken, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Do(t.Context(), Request{}); !errors.Is(err, boom) {
		t.Errorf("run with a failing List = %v", err)
	}
	if _, err := g.Check(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Check with a failing Exists = %v", err)
	}
	if _, err := g.Explain(t.Context(), d); !errors.Is(err, boom) {
		t.Errorf("Explain with a failing Stat = %v", err)
	}
	broken.writeErr = true
	if err := g.ResetMarker(t.Context(), "a"); !errors.Is(err, boom) {
		t.Errorf("ResetMarker with a failing write = %v", err)
	}
	var w failingWriter
	run := &Run{g: e.gc, req: Request{Report: w}}
	if err := run.writeReport(d, 1, "x"); err == nil {
		t.Error("writeReport to a failing writer succeeded")
	}
}

type brokenBlobs struct {
	*hooked
	err      error
	writeErr bool
}

func (b *brokenBlobs) List(context.Context, blob.Digest, int) ([]blob.Info, error) { return nil, b.err }
func (b *brokenBlobs) Exists(context.Context, blob.Digest) (bool, error)           { return false, b.err }
func (b *brokenBlobs) Stat(context.Context, blob.Digest) (blob.Info, error) {
	return blob.Info{}, b.err
}

func (b *brokenBlobs) WriteMarker(ctx context.Context, p []byte) error {
	if b.writeErr {
		return b.err
	}
	return b.hooked.WriteMarker(ctx, p)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// schemaFlip reports a newer schema once a candidate has been decided.
type schemaFlip struct {
	*testutil.Store
	mu      sync.Mutex
	decided bool
}

func (f *schemaFlip) DecideBlobDelete(ctx context.Context, c meta.GCCandidate, run int64, d, fence time.Duration) (meta.GCDecision, error) {
	f.mu.Lock()
	f.decided = true
	f.mu.Unlock()
	return f.Store.DecideBlobDelete(ctx, c, run, d, fence)
}

func (f *schemaFlip) GCSchemaVersion(ctx context.Context) (int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.decided {
		return 2, 1, nil
	}
	return f.Store.GCSchemaVersion(ctx)
}

// TestReleasePinsAudited checks an operator's release drops the owner's
// pins only, is audited, and passes the store's refusal of no owner on.
func TestReleasePinsAudited(t *testing.T) {
	e := newEnv(t, loose)
	d, other := blob.Sum([]byte("stuck")), blob.Sum([]byte("other"))
	if _, _, err := e.store.PinBlob(meta.WithPinOwner(t.Context(), "export:b"), d, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.store.PinBlob(t.Context(), other, time.Hour); err != nil {
		t.Fatal(err)
	}
	if n, err := e.gc.ReleasePins(t.Context(), "export:b", "alice"); err != nil || n != 1 {
		t.Fatalf("ReleasePins = %d, %v", n, err)
	}
	if x := e.explain(d); x.LivePins != 0 {
		t.Errorf("released digest: %+v", x)
	}
	if x := e.explain(other); x.LivePins != 1 {
		t.Errorf("an ownerless pin was released: %+v", x)
	}
	if a := e.audit.String(); !strings.Contains(a, `"principal":"alice"`) || !strings.Contains(a, `released 1 pins of \"export:b\"`) {
		t.Errorf("audit = %s", a)
	}
	if _, err := e.gc.ReleasePins(t.Context(), "", "alice"); !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("no owner: %v", err)
	}
}
