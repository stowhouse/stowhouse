package gc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// moving gives e a pair of stores: e.blobs, the new one, and the old one it
// returns.
func moving(t *testing.T, e *env) *blob.FS {
	t.Helper()
	old := testutil.PinnedFS(t, e.store)
	g, err := New(Options{Config: e.cfg, Store: e.locks, Blobs: blob.NewDual(e.blobs, old), Audit: e.gc.audit, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	e.gc = g
	return old
}

// TestCollectDuringMove checks a delete run collects from both stores of a
// move, and leaves what is referenced wherever it is.
func TestCollectDuringMove(t *testing.T) {
	e := newEnv(t, loose)
	old := moving(t, e)
	in := func(s blob.Store, d blob.Digest) bool {
		t.Helper()
		ok, err := s.Exists(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	putOld := func(content string) blob.Info {
		t.Helper()
		i, err := old.Put(t.Context(), strings.NewReader(content), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	both, onlyOld, kept := e.put("garbage in both"), putOld("garbage in the old one"), putOld("kept")
	putOld("garbage in both")
	e.reference("kept", kept.Digest, kept.Pin)

	e.clk.Advance(e.cfg.MinAge.Std() + e.cfg.PinTTL.Std())
	e.mustRun(meta.GCModeDelete, 0)
	e.clk.Advance(e.cfg.SweepDelay.Std() * 2)
	e.mustRun(meta.GCModeDelete, 0)
	if in(old, both.Digest) || in(e.blobs, both.Digest) || in(old, onlyOld.Digest) {
		t.Error("garbage is left in a store")
	}
	if !in(old, kept.Digest) {
		t.Error("a referenced blob of the old store was deleted")
	}
	a, errA := old.ReadMarker(t.Context())
	b, errB := e.blobs.ReadMarker(t.Context())
	if errA != nil || errB != nil || string(a) != string(b) {
		t.Errorf("markers = %s, %v and %s, %v", a, errA, b, errB)
	}
}

// TestSweepSkipsYoungInOtherStore checks the age check at sweep time sees
// both copies of a move: an old one in the store that is asked first does not
// hide one the other store has just got.
func TestSweepSkipsYoungInOtherStore(t *testing.T) {
	e := newEnv(t, loose)
	other := &hooked{FS: testutil.PinnedFS(t, e.store)}
	g, err := New(Options{Config: e.cfg, Store: e.locks, Blobs: blob.NewDual(e.blobs, other), Audit: e.gc.audit, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	e.gc = g
	d := e.unreferenced("garbage")
	if _, err := other.Put(t.Context(), strings.NewReader("garbage"), blob.Digest{}); err != nil {
		t.Fatal(err)
	}
	e.expirePins()
	e.ready()
	other.noMTime = true // Not known to be old.
	rep := e.mustRun(meta.GCModeDelete, 0)
	if rep.Deleted != 0 || rep.Skipped[meta.GCSkipNotYet] < 1 || !e.exists(d) {
		t.Fatalf("run = %+v", rep)
	}
}

// TestMarkerOfEachStoreOfMove checks a delete run wants both stores to be
// this installation's, and one marker to be enough.
func TestMarkerOfEachStoreOfMove(t *testing.T) {
	e := newEnv(t, loose)
	e.mustRun(meta.GCModeDelete, 0) // e.blobs has a marker.
	old := moving(t, e)
	e.mustRun(meta.GCModeDelete, 0)

	st, err := e.store.GCState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	m := identity(st, st.Epoch)
	m.InstallID = "someone-else"
	b, _ := json.Marshal(m)
	if err := old.WriteMarker(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) {
		t.Errorf("delete run with another installation's store = %v", err)
	}
}

// TestMarkerVanishedFromMove checks that neither store having the marker
// is refused as one store without it is.
func TestMarkerVanishedFromMove(t *testing.T) {
	e := newEnv(t, loose)
	e.mustRun(meta.GCModeDelete, 0)
	e.blobs = &hooked{FS: testutil.PinnedFS(t, e.store)}
	moving(t, e)
	if _, err := e.run(meta.GCModeDelete, 0); !errors.Is(err, ErrMarker) {
		t.Errorf("delete run = %v", err)
	}
}
