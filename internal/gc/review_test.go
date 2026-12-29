package gc

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestPostDeleteCheckAfterPartialRun checks B-3 for a delete run that a
// later step stopped after it had deleted: the post-delete check still
// runs, and a dangling reference is flagged alongside the run's error.
func TestPostDeleteCheckAfterPartialRun(t *testing.T) {
	e := newEnv(t, loose, func(c *config.GC) { c.Batch = 1 })
	ghost := e.unreferenced("ghost")
	e.expirePins()
	e.ready()
	e.mustRun(meta.GCModeDelete, 0)
	// A buggy writer references the deleted digest without uploading it.
	e.reference("ghost", ghost, testutil.PinBlob(t, e.store, ghost))
	e.unreferenced("g1")
	e.unreferenced("g2")
	e.expirePins()
	e.ready()
	// A newer binary migrates while the first batch is swept.
	g, err := New(Options{Config: e.cfg, Store: &schemaFlip{Store: e.store}, Blobs: e.blobs, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := g.Do(t.Context(), Request{Mode: meta.GCModeDelete})
	if !errors.Is(err, ErrSchema) || !errors.Is(err, ErrDangling) || rep.Deleted != 1 {
		t.Fatalf("run = %+v, %v; want one deletion, ErrSchema and ErrDangling", rep, err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Dangling == "" {
		t.Error("the dangling reference was not recorded")
	}
}

// pausedList is a Store whose second page of referenced digests waits for
// release: a scan that has checked its first page and has not finished.
type pausedList struct {
	*testutil.Store
	calls   atomic.Int32
	reached chan struct{}
	release chan struct{}
}

func (p *pausedList) ListReferencedDigests(ctx context.Context, after blob.Digest, limit int) ([]blob.Digest, error) {
	if p.calls.Add(1) == 2 {
		close(p.reached)
		<-p.release
	}
	return p.Store.ListReferencedDigests(ctx, after, limit)
}

// TestCheckKeepsBlockSetWhileItRan checks B-3 against a scan that began
// before a blob went missing: it finds nothing, and does not clear the
// block another scan set meanwhile.
func TestCheckKeepsBlockSetWhileItRan(t *testing.T) {
	e := newEnv(t, loose)
	kept := e.put("kept")
	e.reference("kept", kept.Digest, kept.Pin)
	p := &pausedList{Store: e.store, reached: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(p.release) })
	defer release()
	older, err := New(Options{Config: e.cfg, Store: p, Blobs: e.blobs, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := older.Check(t.Context())
		done <- err
	}()
	<-p.reached // the older scan saw the blob present
	if err := e.blobs.FS.Delete(t.Context(), kept.Digest); err != nil {
		t.Fatal(err)
	}
	if missing, err := e.gc.Check(t.Context()); err != nil || !slices.Equal(missing, []blob.Digest{kept.Digest}) {
		t.Fatalf("Check = %v, %v", missing, err)
	}
	release()
	if err := <-done; !errors.Is(err, ErrDangling) || !strings.Contains(err.Error(), "check again") {
		t.Errorf("the older scan = %v, want ErrDangling and to check again", err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Dangling == "" {
		t.Fatal("a scan that began before the blob went missing cleared the block")
	}
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_dangling 1") {
		t.Errorf("the older scan reset the dangling gauge:\n%s", e.metrics())
	}
	// A scan that begins after the block was set clears it.
	e.put("kept")
	if missing, err := e.gc.Check(t.Context()); err != nil || len(missing) != 0 {
		t.Fatalf("Check after the restore = %v, %v", missing, err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Dangling != "" {
		t.Errorf("a clean check left the block: %q", st.Dangling)
	}
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_dangling 0") {
		t.Errorf("the dangling gauge after a clean check:\n%s", e.metrics())
	}
}

// TestDeleteRefusedWithoutSystemIdentifier checks P-6: without the
// cluster's system identifier a delete run refuses, and no marker without
// one is ever written.
func TestDeleteRefusedWithoutSystemIdentifier(t *testing.T) {
	e := newEnv(t, loose)
	e.store.SetGCIdentity("", "1", "public")
	_, err := e.run(meta.GCModeDelete, 0)
	if !errors.Is(err, ErrIdentity) || !strings.Contains(err.Error(), "pg_control_system") {
		t.Fatalf("delete run = %v, want ErrIdentity", err)
	}
	if _, err := e.blobs.ReadMarker(t.Context()); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("a marker was written: %v", err)
	}
	if err := e.gc.ResetMarker(t.Context(), "alice"); !errors.Is(err, ErrIdentity) {
		t.Errorf("reset-marker = %v, want ErrIdentity", err)
	}
	// Dry runs do not need it.
	e.mustRun(meta.GCModeDryRun, 0)
}

// firstEnforce returns an env whose enforcement is still off, as before
// the first delete run.
func firstEnforce(t *testing.T, mutate ...func(*config.GC)) *env {
	t.Helper()
	e := newEnv(t, append([]func(*config.GC){loose}, mutate...)...)
	if err := e.store.SetGCEnforce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestFirstEnforceClearsMarks checks the P-5 continuity note: marks taken
// before enforcement first switched on restart sweep_delay.
func TestFirstEnforceClearsMarks(t *testing.T) {
	e := firstEnforce(t)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready() // marked while enforcement was off
	rep := e.mustRun(meta.GCModeDelete, 0)
	if rep.Deleted != 0 || !e.exists(d) {
		t.Fatalf("first delete run = %+v; a mark from before enforcement was swept", rep)
	}
	if c := e.explain(d).Candidate; c == nil || c.State != meta.GCMarked {
		t.Fatalf("candidate after the first run = %+v, want a fresh mark", c)
	}
	// The fresh mark matures after a full sweep_delay.
	e.clk.Advance(e.cfg.SweepDelay.Std() + time.Minute)
	if rep := e.mustRun(meta.GCModeDelete, 0); rep.Deleted != 1 {
		t.Fatalf("later delete run = %+v", rep)
	}
}

// TestFirstEnforceFailureStartsOver checks a first delete run that fails
// while it switches enforcement on leaves the switch off, so the next run
// still restarts the marks taken before enforcement and deletes nothing.
func TestFirstEnforceFailureStartsOver(t *testing.T) {
	boom := errors.New("db down")
	for _, method := range []string{"ClearMarkedCandidates", "SetGCEnforce"} {
		t.Run(method, func(t *testing.T) {
			e := firstEnforce(t)
			d := e.unreferenced("garbage")
			e.expirePins()
			e.ready() // marked while enforcement was off
			g, err := New(Options{Config: e.cfg, Store: &failing{Store: e.store, method: method, err: boom}, Blobs: e.blobs, Now: e.clk.Now})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.Do(t.Context(), Request{Mode: meta.GCModeDelete}); !errors.Is(err, boom) {
				t.Fatalf("first delete run = %v, want %v", err, boom)
			}
			if st, _ := e.store.GCState(t.Context()); st.Enforce {
				t.Error("enforcement is on after a switch that failed")
			}
			rep := e.mustRun(meta.GCModeDelete, 0)
			if rep.Deleted != 0 || !e.exists(d) {
				t.Fatalf("the run after the failure = %+v; a mark from before enforcement was swept", rep)
			}
			if st, _ := e.store.GCState(t.Context()); !st.Enforce {
				t.Error("enforcement is off after a delete run that passed")
			}
		})
	}
}

// TestFirstEnforceWaitsForOlderTransactions checks E-1's switch waits for
// transactions that began before it, and refuses the run on timeout,
// leaving enforcement on for the next run.
func TestFirstEnforceWaitsForOlderTransactions(t *testing.T) {
	old := enforceDrainPoll
	enforceDrainPoll = time.Millisecond
	t.Cleanup(func() { enforceDrainPoll = old })

	t.Run("drains", func(t *testing.T) {
		e := firstEnforce(t, func(c *config.GC) { c.EnforceDrainTimeout = config.Duration(10 * time.Second) })
		e.store.SetOlderTransactions(1, e.clk.Now().Add(time.Hour))
		// The older transaction ends while the run waits.
		go func() {
			time.Sleep(20 * time.Millisecond)
			e.store.SetOlderTransactions(0, time.Time{})
		}()
		if _, err := e.run(meta.GCModeDelete, 0); err != nil {
			t.Fatalf("delete run = %v", err)
		}
	})
	t.Run("times out", func(t *testing.T) {
		e := firstEnforce(t, func(c *config.GC) { c.EnforceDrainTimeout = config.Duration(20 * time.Millisecond) })
		d := e.unreferenced("garbage")
		e.expirePins()
		e.store.SetOlderTransactions(2, e.clk.Now().Add(time.Hour))
		_, err := e.run(meta.GCModeDelete, 0)
		if !errors.Is(err, ErrEnforceDrain) || !strings.Contains(err.Error(), "next run") {
			t.Fatalf("delete run = %v, want ErrEnforceDrain", err)
		}
		if st, _ := e.store.GCState(t.Context()); !st.Enforce {
			t.Error("enforcement switched back off")
		}
		if !e.exists(d) {
			t.Error("a timed-out run deleted")
		}
		// The next run does not wait again.
		e.mustRun(meta.GCModeDelete, 0)
	})
	t.Run("store failures", func(t *testing.T) {
		boom := errors.New("db down")
		for _, method := range []string{"SetGCEnforce", "ClearMarkedCandidates", "OlderTransactions"} {
			e := firstEnforce(t)
			g, err := New(Options{Config: e.cfg, Store: &failing{Store: e.store, method: method, err: boom}, Blobs: e.blobs, Now: e.clk.Now})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.Do(t.Context(), Request{Mode: meta.GCModeDelete}); !errors.Is(err, boom) {
				t.Errorf("%s failing: %v", method, err)
			}
		}
		// The run's context ends while it waits.
		e := firstEnforce(t, func(c *config.GC) { c.EnforceDrainTimeout = config.Duration(time.Hour) })
		e.store.SetOlderTransactions(1, e.clk.Now().Add(time.Hour))
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if _, err := e.gc.Do(ctx, Request{Mode: meta.GCModeDelete}); err == nil {
			t.Error("a cancelled wait succeeded")
		}
	})
}

// TestZeroModTimeIsYoung checks a blob whose store reports no mtime is
// treated as young, by the mark and by the sweep.
func TestZeroModTimeIsYoung(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("no mtime")
	e.expirePins()
	e.blobs.noMTime = true
	rep := e.mustRun(meta.GCModeDryRun, 0)
	if rep.Marked != 0 || rep.Skipped[meta.GCSkipNotYet] != 1 {
		t.Fatalf("dry run = %+v, want the blob skipped as young", rep)
	}
	// Marked while its mtime was known, it is still not swept once the
	// store stops reporting one.
	e.blobs.noMTime = false
	e.ready()
	e.blobs.noMTime = true
	rep = e.mustRun(meta.GCModeDelete, 0)
	if rep.Deleted != 0 || !e.exists(d) || rep.Skipped[meta.GCSkipNotYet] < 1 {
		t.Fatalf("delete run = %+v", rep)
	}
}

// TestSweepBoundedToCountedCandidates checks a sweep deletes only what it
// counted at its start: a mark that matures mid-run waits for the next
// run, so --force=N and max_delete_bytes hold exactly.
func TestSweepBoundedToCountedCandidates(t *testing.T) {
	e := newEnv(t, loose, func(c *config.GC) { c.Batch = 1 })
	first := e.unreferenced("first")
	e.expirePins()
	e.mustRun(meta.GCModeDryRun, 0) // marks first
	second := e.unreferenced("second")
	e.expirePins()
	e.mustRun(meta.GCModeDryRun, 0) // marks second, a pin TTL later
	// Only the first mark is old enough when the run starts.
	e.clk.Advance(e.cfg.SweepDelay.Std() - testutil.TestPinTTL)
	// While the first is decided, the clock passes the second's maturity.
	e.store.SetGCDeleteHook(func(blob.Digest) { e.clk.Advance(2 * testutil.TestPinTTL) })
	rep := e.mustRun(meta.GCModeDelete, 1)
	if rep.Eligible != 1 || rep.Deleted != 1 || e.exists(first) || !e.exists(second) {
		t.Fatalf("run = %+v; first exists %t, second exists %t", rep, e.exists(first), e.exists(second))
	}
}

// TestPutWaitsMetric checks the put-waits counter.
func TestPutWaitsMetric(t *testing.T) {
	e := newEnv(t)
	e.gc.metrics.PutWait()
	(*Metrics)(nil).PutWait()
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_put_waits_total 1") {
		t.Errorf("metrics:\n%s", e.metrics())
	}
}

// TestPinWaitHookCounts checks the memory store reports a pin that waited
// out a deletion, once, to its PinWaitObserver hook, as the server wires
// it to the put-waits counter.
func TestPinWaitHookCounts(t *testing.T) {
	e := newEnv(t, loose)
	d := e.unreferenced("garbage")
	e.expirePins()
	e.ready()
	e.blobs.onDelete = func(context.Context, blob.Digest) error { return errors.New("stuck") }
	e.mustRun(meta.GCModeDelete, 0) // leaves d deleting
	e.store.SetPinWaitHook(e.gc.metrics.PutWait)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, _, err := e.store.PinBlob(ctx, d, time.Hour); err == nil {
		t.Fatal("a pin of a digest being deleted did not wait")
	}
	if !strings.Contains(e.metrics(), "stowhouse_blob_gc_put_waits_total 1") {
		t.Errorf("metrics:\n%s", e.metrics())
	}
}
