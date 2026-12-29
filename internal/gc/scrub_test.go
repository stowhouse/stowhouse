package gc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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

// setVar sets a timing of the scrub for one test.
func setVar(t *testing.T, v *time.Duration, d time.Duration) {
	t.Helper()
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

// scrubEnv is an env with the scrub on, no pause before a second read, and
// a log to look at.
type scrubEnv struct {
	*env
	dir string
	log *testutil.SyncBuffer
}

func newScrubEnv(t *testing.T, mutate ...func(*config.GC)) *scrubEnv {
	t.Helper()
	setVar(t, &scrubRetryDelay, 0)
	e := &scrubEnv{env: newEnv(t, append([]func(*config.GC){func(c *config.GC) { c.Scrub.Enabled = true }}, mutate...)...),
		dir: t.TempDir(), log: &testutil.SyncBuffer{}}
	fs, err := blob.NewFS(t.Context(), e.dir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	e.blobs.FS = fs
	e.gc.log = slog.New(slog.NewJSONHandler(e.log, nil))
	return e
}

// used stores content as package name and returns its digest.
func (e *scrubEnv) used(name, content string) blob.Digest {
	e.t.Helper()
	info := e.put(content)
	e.reference(name, info.Digest, info.Pin)
	return info.Digest
}

func (e *scrubEnv) path(d blob.Digest) string {
	return filepath.Join(e.dir, "sha256", d.Hex()[:2], d.Hex())
}

// damage replaces the stored bytes of d behind the store's back.
func (e *scrubEnv) damage(d blob.Digest, content string) {
	e.t.Helper()
	if err := os.WriteFile(e.path(d), []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *scrubEnv) findings() map[blob.Digest]string {
	e.t.Helper()
	fs, err := e.store.BlobScrubFindings(e.t.Context(), time.Time{}, 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[blob.Digest]string{}
	for _, f := range fs {
		out[f.Digest] = f.Problem
	}
	return out
}

func (e *scrubEnv) wantFindings(want map[blob.Digest]string) {
	e.t.Helper()
	got := e.findings()
	if len(got) != len(want) {
		e.t.Fatalf("findings = %v, want %v", got, want)
	}
	for d, p := range want {
		if got[d] != p {
			e.t.Errorf("finding of %s = %q, want %q", d, got[d], p)
		}
	}
}

func (e *scrubEnv) state() meta.BlobScrubState {
	e.t.Helper()
	st, err := e.store.BlobScrubState(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *scrubEnv) verify(ds ...blob.Digest) (VerifyReport, map[blob.Digest]Problem, error) {
	e.t.Helper()
	got := map[blob.Digest]Problem{}
	rep, err := e.gc.Verify(e.t.Context(), VerifyRequest{Digests: ds, Report: func(p Problem) error { got[p.Digest] = p; return nil }})
	return rep, got, err
}

func (e *scrubEnv) wantMetric(line string) {
	e.t.Helper()
	if !strings.Contains(e.metrics(), line+"\n") {
		e.t.Errorf("no metric %q in:\n%s", line, grep(e.metrics(), "blob_scrub"))
	}
}

func grep(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// brokenReader fails after some bytes, as a cut connection or a bad disk
// sector does.
type brokenReader struct{ r io.Reader }

func (b brokenReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (brokenReader) Close() error { return nil }

// TestVerifyTellsProblemsApart: content that changed, in place or in
// length, is a mismatch; a lost blob is missing; one the store cannot
// return is unreadable. Each names what uses the blob. Sound blobs and
// damaged garbage are no problem, and nothing is written or deleted.
func TestVerifyTellsProblemsApart(t *testing.T) {
	e := newScrubEnv(t)
	sound := e.used("sound", "sound content")
	flipped := e.used("flipped", "flipped content")
	short := e.used("short", "short content")
	gone := e.used("gone", "gone content")
	bad := e.used("bad", "bad sector")
	garbage := e.unreferenced("garbage")
	e.damage(flipped, "FLIPPED content")
	e.damage(short, "short")
	e.damage(garbage, "damaged garbage")
	if err := os.Remove(e.path(gone)); err != nil {
		t.Fatal(err)
	}
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) {
		if d == bad {
			return brokenReader{strings.NewReader("bad")}, nil
		}
		return nil, nil
	}

	rep, got, err := e.verify()
	if err != nil {
		t.Fatal(err)
	}
	if want := (meta.BlobScrubCounts{Blobs: 3, Bytes: rep.Bytes, Mismatched: 2, Missing: 1, Unreadable: 1}); rep.BlobScrubCounts != want || rep.Unreferenced != 0 {
		t.Errorf("report = %+v, want %+v", rep, want)
	}
	want := map[blob.Digest]string{flipped: meta.BlobMismatch, short: meta.BlobMismatch, gone: meta.BlobMissing, bad: meta.BlobUnreadable}
	e.wantFindings(want)
	for d, problem := range want {
		p := got[d]
		if p.Problem != problem || p.Detail == "" || !p.CachedOnly || p.UsedByMore || len(p.UsedBy) != 1 ||
			p.UsedBy[0].Repo != "npm" || !strings.Contains(p.UsedBy[0].Name, "@1.0.0") {
			t.Errorf("problem of %s = %+v, want %s", d, p, problem)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d problems reported, want %d", len(got), len(want))
	}
	if !e.exists(flipped) || !e.exists(short) || !e.exists(sound) || !e.exists(garbage) {
		t.Error("a blob was deleted")
	}
	if b, _ := os.ReadFile(e.path(flipped)); string(b) != "FLIPPED content" {
		t.Errorf("a damaged blob was rewritten: %q", b)
	}
	// Missing blobs block delete runs, as gc check's do.
	if st, _ := e.store.GCState(t.Context()); !strings.Contains(st.Dangling, gone.String()) {
		t.Errorf("dangling = %q, want %s", st.Dangling, gone)
	}
	if !strings.Contains(e.audit.String(), "mismatched=2 missing=1 unreadable=1") {
		t.Errorf("not audited: %s", e.audit.String())
	}

	// Repair all but the unreadable one: the findings close, but the block
	// stays, since not every blob was seen present.
	e.used("flipped", "flipped content")
	e.used("short", "short content")
	e.used("gone", "gone content")
	if rep, _, err := e.verify(); err != nil || rep.Problems() != 1 {
		t.Fatalf("after the repair: %+v, %v", rep, err)
	}
	e.wantFindings(map[blob.Digest]string{bad: meta.BlobUnreadable})
	if st, _ := e.store.GCState(t.Context()); st.Dangling == "" {
		t.Error("the dangling block was cleared with a blob unreadable")
	}
	e.blobs.onGet = nil
	if rep, _, err := e.verify(); err != nil || rep.Problems() != 0 || rep.Blobs != 5 {
		t.Fatalf("all repaired: %+v, %v", rep, err)
	}
	e.wantFindings(nil)
	if st, _ := e.store.GCState(t.Context()); st.Dangling != "" {
		t.Errorf("a clean verify left the block: %q", st.Dangling)
	}
}

// TestVerifyKeepsBlockSetWhileItRan: like Check, a verify that found
// nothing missing clears only the block that was there when it began.
func TestVerifyKeepsBlockSetWhileItRan(t *testing.T) {
	e := newScrubEnv(t)
	e.used("a", "a content")
	var once sync.Once
	e.blobs.onGet = func(blob.Digest) (io.ReadCloser, error) {
		once.Do(func() {
			if err := e.store.SetGCDangling(t.Context(), "post-delete check: found meanwhile"); err != nil {
				t.Error(err)
			}
		})
		return nil, nil
	}
	rep, _, err := e.verify()
	if !errors.Is(err, ErrDangling) || !strings.Contains(err.Error(), "check again") || rep.Problems() != 0 {
		t.Fatalf("verify = %+v, %v; want ErrDangling and to check again", rep, err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Dangling == "" {
		t.Fatal("a verify cleared a block set while it ran")
	}
	if rep, _, err := e.verify(); err != nil || rep.Problems() != 0 {
		t.Fatalf("the next verify = %+v, %v", rep, err)
	}
	if st, _ := e.store.GCState(t.Context()); st.Dangling != "" {
		t.Errorf("a clean verify left the block: %q", st.Dangling)
	}
}

// TestVerifyDigests: given digests, only those are read, and the dangling
// block is not touched.
func TestVerifyDigests(t *testing.T) {
	e := newScrubEnv(t)
	a, b := e.used("a", "a content"), e.used("b", "b content")
	e.damage(a, "x")
	e.damage(b, "y")
	if err := e.store.SetGCDangling(t.Context(), "earlier"); err != nil {
		t.Fatal(err)
	}
	never := blob.Sum([]byte("never stored"))
	rep, got, err := e.verify(a, never)
	if err != nil || rep.Mismatched != 1 || rep.Missing != 0 || rep.Unreferenced != 1 || len(got) != 1 {
		t.Fatalf("verify a = %+v, %v, %v", rep, got, err)
	}
	e.wantFindings(map[blob.Digest]string{a: meta.BlobMismatch})
	e.used("a", "a content")
	if rep, _, err := e.verify(a); err != nil || rep.Problems() != 0 || rep.Blobs != 1 {
		t.Fatalf("verify the repaired a = %+v, %v", rep, err)
	}
	e.wantFindings(nil)
	if st, _ := e.store.GCState(t.Context()); st.Dangling != "earlier" {
		t.Errorf("dangling = %q, want it as it was", st.Dangling)
	}
}

// TestVerifyRaces: what looks like damage but is a blob on its way out or
// in is no problem: the second read, or the references, tell.
func TestVerifyRaces(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// first happens after the first Get of the damaged blob d.
		first func(e *scrubEnv, d blob.Digest)
		// damage prepares d.
		damage       func(e *scrubEnv, d blob.Digest)
		blobs        int64
		unreferenced int64
	}{
		{"collected while listed", func(*scrubEnv, blob.Digest) {}, func(e *scrubEnv, d blob.Digest) {
			if err := e.store.DeleteDocument(ctx, "npm", "/raced"); err != nil {
				e.t.Fatal(err)
			}
			_ = os.Remove(e.path(d))
		}, 0, 1},
		{"damaged and no longer used", func(e *scrubEnv, _ blob.Digest) {
			_ = e.store.DeleteDocument(ctx, "npm", "/raced")
		}, func(e *scrubEnv, d blob.Digest) { e.damage(d, "damaged") }, 0, 1},
		{"stored anew by a proxy", func(e *scrubEnv, _ blob.Digest) { e.put("raced content") },
			func(e *scrubEnv, d blob.Digest) { e.damage(d, "damaged") }, 1, 0},
		{"missing, then stored anew", func(e *scrubEnv, _ blob.Digest) { e.put("raced content") },
			func(e *scrubEnv, d blob.Digest) { _ = os.Remove(e.path(d)) }, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newScrubEnv(t)
			info := e.put("raced content")
			d := info.Digest
			if err := e.store.PutDocument(ctx, meta.Document{Repo: "npm", Key: "/raced", FetchedAt: e.clk.Now(), Digest: d, Size: info.Size, Pin: info.Pin}); err != nil {
				t.Fatal(err)
			}
			tc.damage(e, d)
			gets := 0
			e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) {
				gets++
				if gets != 1 {
					return nil, nil
				}
				// Open what is stored now, then let the world move on.
				rc, _, err := e.blobs.FS.Get(ctx, d)
				tc.first(e, d)
				return rc, err
			}
			rep, got, err := e.verify(d)
			if err != nil || len(got) != 0 || rep.Problems() != 0 || rep.Blobs != tc.blobs || rep.Unreferenced != tc.unreferenced {
				t.Errorf("verify = %+v, %v, %v; want no problem", rep, got, err)
			}
			e.wantFindings(nil)
		})
	}
}

// TestVerifyTransientError: a read that fails once and then works is
// sound.
func TestVerifyTransientError(t *testing.T) {
	e := newScrubEnv(t)
	d := e.used("a", "content")
	failed := false
	e.blobs.onGet = func(blob.Digest) (io.ReadCloser, error) {
		if failed {
			return nil, nil
		}
		failed = true
		return nil, errors.New("503 slow down")
	}
	if rep, got, err := e.verify(); err != nil || rep.Problems() != 0 || rep.Blobs != 1 {
		t.Errorf("verify %s = %+v, %v, %v", d, rep, got, err)
	}
}

// TestStoreFailingIsNotDamage: when blob after blob is unreadable the walk
// stops, records nothing and keeps the position before the first of them.
func TestStoreFailingIsNotDamage(t *testing.T) {
	e := newScrubEnv(t)
	var ds []blob.Digest
	for i := range 2 * maxUnreadable {
		ds = append(ds, e.used(fmt.Sprint("p", i), fmt.Sprint("content ", i)))
	}
	slices.SortFunc(ds, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	down := errors.New("connection refused")
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) {
		if bytes.Compare(d[:], ds[2][:]) > 0 {
			return nil, down
		}
		return nil, nil
	}
	if err := e.gc.scrubPass(t.Context()); !errors.Is(err, ErrStoreFailing) || !strings.Contains(err.Error(), down.Error()) {
		t.Fatalf("pass with the store down = %v, want ErrStoreFailing", err)
	}
	e.wantFindings(nil)
	st := e.state()
	if st.Position != ds[2] || st.Counts.Blobs != 3 || st.Counts.Problems() != 0 || st.StartedAt.IsZero() {
		t.Errorf("state = %+v, want position %s", st, ds[2])
	}
	if _, _, err := e.verify(); !errors.Is(err, ErrStoreFailing) {
		t.Errorf("Verify with the store down = %v", err)
	}
	// The store is back: the cycle goes on from there and finishes.
	var read []blob.Digest
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) { read = append(read, d); return nil, nil }
	if err := e.gc.scrubPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(read, ds[3:]) {
		t.Errorf("read %d blobs after the failure, want the %d left", len(read), len(ds[3:]))
	}
	if st := e.state(); st.Last.Blobs != int64(len(ds)) || !st.StartedAt.IsZero() {
		t.Errorf("state = %+v, want a finished cycle of %d", st, len(ds))
	}
}

// TestScrubCycle: a cycle reads every referenced blob, records problems and
// names them in the log once, reports in the metrics, and waits for the
// interval before the next.
func TestScrubCycle(t *testing.T) {
	e := newScrubEnv(t)
	e.used("sound", "sound content")
	bad := e.used("bad", "bad content")
	e.damage(bad, "BAD content")
	pass := func() {
		t.Helper()
		if err := e.gc.scrubPass(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := e.gc.scrubGauges(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	e.wantFindings(map[blob.Digest]string{bad: meta.BlobMismatch})
	st := e.state()
	if !st.StartedAt.IsZero() || st.Last.Blobs != 2 || st.Last.Mismatched != 1 || st.LastCompletedAt.IsZero() {
		t.Errorf("state = %+v", st)
	}
	e.wantMetric(`stowhouse_blob_scrub_findings{problem="mismatch"} 1`)
	e.wantMetric(`stowhouse_blob_scrub_findings{problem="missing"} 0`)
	e.wantMetric(`stowhouse_blob_scrub_problems_total{problem="mismatch"} 1`)
	e.wantMetric(`stowhouse_blob_scrub_blobs_total 2`)
	e.wantMetric(`stowhouse_blob_scrub_cycle_progress_ratio 0`)
	if !strings.Contains(e.metrics(), "stowhouse_blob_scrub_last_completed_timestamp_seconds ") {
		t.Error("no completion time")
	}
	if n := strings.Count(e.log.String(), `"gc: scrub: damaged blob"`); n != 1 || !strings.Contains(e.log.String(), `"repo":"npm","name":"bad@1.0.0 bad-1.0.0.tgz"`) {
		t.Errorf("%d log lines for the damaged blob:\n%s", n, e.log.String())
	}
	// A missing blob is reported, but the scrub does not stop collection.
	if err := os.Remove(e.path(bad)); err != nil {
		t.Fatal(err)
	}

	// Not due yet: no blob is read.
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) { t.Errorf("read %s before it is due", d); return nil, nil }
	e.clk.Advance(time.Hour)
	pass()
	e.blobs.onGet = nil

	e.clk.Advance(e.cfg.Scrub.Interval.Std())
	pass()
	e.wantFindings(map[blob.Digest]string{bad: meta.BlobMissing})
	if st, _ := e.store.GCState(t.Context()); st.Dangling != "" {
		t.Errorf("the scrub blocked delete runs: %q", st.Dangling)
	}
	if st := e.state(); st.Last.Missing != 1 || st.Last.Mismatched != 0 {
		t.Errorf("second cycle = %+v", st.Last)
	}

	// The status names it.
	s, err := e.gc.ScrubStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	if !s.Enabled || s.Running != nil || s.Last == nil || s.Last.Missing != 1 || len(s.Findings) != 1 || !strings.Contains(string(b), `"name":"bad@1.0.0 bad-1.0.0.tgz"`) {
		t.Errorf("status = %s", b)
	}
}

// TestScrubRecheck: an open finding is read again a day after it was last
// checked, without a cycle, so a repair closes it; a blob that can no
// longer be read keeps the finding it had.
func TestScrubRecheck(t *testing.T) {
	e := newScrubEnv(t)
	a, b := e.used("a", "a content"), e.used("b", "b content")
	e.damage(a, "x")
	e.damage(b, "y")
	pass := func() {
		t.Helper()
		if err := e.gc.scrubPass(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	e.used("a", "a content")
	pass()
	e.wantFindings(map[blob.Digest]string{a: meta.BlobMismatch, b: meta.BlobMismatch})
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) {
		if d == b {
			return nil, errors.New("i/o error")
		}
		return nil, nil
	}
	e.clk.Advance(scrubRecheckAge + time.Minute)
	pass()
	e.wantFindings(map[blob.Digest]string{b: meta.BlobMismatch})
	if st := e.state(); st.Last.Blobs != 2 || st.Last.Mismatched != 2 {
		t.Errorf("a recheck changed the cycle's counts: %+v", st.Last)
	}
}

// TestScrubResumes: a cycle cut short by a shutdown keeps its position, and
// the next replica carries on from there.
func TestScrubResumes(t *testing.T) {
	e := newScrubEnv(t)
	const n = 12
	for i := range n {
		e.used(fmt.Sprint("p", i), fmt.Sprint("content ", i))
	}
	read := map[blob.Digest]int{}
	ctx, cancel := context.WithCancel(t.Context())
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) {
		if len(read) == 5 {
			cancel()
			return nil, context.Canceled
		}
		read[d]++
		return nil, nil
	}
	if err := e.gc.scrubPass(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("pass = %v, want canceled", err)
	}
	st := e.state()
	if st.Counts.Blobs != 5 || st.Position.IsZero() || st.StartedAt.IsZero() {
		t.Fatalf("state after the shutdown = %+v", st)
	}
	if err := e.gc.scrubGauges(t.Context()); err != nil || strings.Contains(e.metrics(), "cycle_progress_ratio 0\n") {
		t.Errorf("no progress reported (%v)", err)
	}
	if s, err := e.gc.ScrubStatus(t.Context()); err != nil || s.Running == nil || s.Running.Blobs != 5 || s.Last != nil {
		t.Errorf("status = %+v, %v", s, err)
	}
	other, err := New(Options{Config: e.cfg, Store: e.locks, Blobs: e.blobs, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	e.blobs.onGet = func(d blob.Digest) (io.ReadCloser, error) { read[d]++; return nil, nil }
	if err := other.scrubPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(read) != n {
		t.Errorf("%d blobs read, want %d", len(read), n)
	}
	for d, k := range read {
		if k != 1 {
			t.Errorf("%s read %d times", d, k)
		}
	}
	if st := e.state(); st.Last.Blobs != n || st.LastStartedAt.IsZero() {
		t.Errorf("last cycle = %+v", st)
	}
}

// TestScrubSavesWhileRunning: a replica that dies without a shutdown loses
// only what it did since the last save, and long cycles recheck findings.
func TestScrubSavesWhileRunning(t *testing.T) {
	setVar(t, &scrubSaveEvery, 0)
	setVar(t, &scrubRecheckPoll, 0)
	e := newScrubEnv(t)
	for i := range 3 {
		e.used(fmt.Sprint("p", i), fmt.Sprint("content ", i))
	}
	var seen []int64
	e.blobs.onGet = func(blob.Digest) (io.ReadCloser, error) {
		seen = append(seen, e.state().Counts.Blobs)
		return nil, nil
	}
	if err := e.gc.scrubPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen, []int64{0, 1, 2}) {
		t.Errorf("saved counts at each read = %v", seen)
	}
}

// TestScrubLock: one replica scrubs at a time, GC runs do not stop it, and
// Verify needs no lock.
func TestScrubLock(t *testing.T) {
	e := newScrubEnv(t)
	e.used("a", "a content")
	release, ok, err := e.locks.TryLock(t.Context(), meta.LockBlobScrub)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := e.gc.scrubPass(t.Context()); err != nil || !e.state().LastCompletedAt.IsZero() {
		t.Errorf("a pass with the lock held elsewhere: %v, %+v", err, e.state())
	}
	if rep, _, err := e.verify(); err != nil || rep.Blobs != 1 {
		t.Errorf("Verify with the lock held = %+v, %v", rep, err)
	}
	release()
	release, _, _ = e.locks.TryLock(t.Context(), meta.LockBlobGC)
	defer release()
	if err := e.gc.scrubPass(t.Context()); err != nil || e.state().Last.Blobs != 1 {
		t.Errorf("a pass during a GC run: %v, %+v", err, e.state())
	}
}

// TestFindingsBounded: a store that lost everything is counted in full, but
// the findings, and the log lines, stop at maxFindings.
func TestFindingsBounded(t *testing.T) {
	e := newScrubEnv(t)
	const n = maxFindings + 25
	for i := range n {
		d := blob.Sum([]byte(fmt.Sprint("lost ", i)))
		e.reference(fmt.Sprint("p", i), d, testutil.PinBlob(t, e.store, d))
	}
	if err := e.gc.scrubPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(e.findings()); got != maxFindings {
		t.Errorf("%d findings, want %d", got, maxFindings)
	}
	if st := e.state(); st.Last.Missing != n {
		t.Errorf("%d missing counted, want %d", st.Last.Missing, n)
	}
	if got := strings.Count(e.log.String(), "damaged blob\""); got != maxFindings {
		t.Errorf("%d log lines, want %d", got, maxFindings)
	}
	if got := strings.Count(e.log.String(), "too many damaged blobs"); got != 1 {
		t.Errorf("the limit was logged %d times", got)
	}
}

// TestUsedByBounded: a blob many packages share names a few of them, and
// one a hosted repository uses is not called cached only.
func TestUsedByBounded(t *testing.T) {
	e := newScrubEnv(t)
	info := e.put("shared")
	for i := range maxUsedBy + 1 {
		e.reference(fmt.Sprint("p", i), info.Digest, info.Pin)
	}
	if err := e.store.PutDocument(t.Context(), meta.Document{Repo: "npm", Key: "/d", FetchedAt: e.clk.Now(), Digest: info.Digest, Size: info.Size, Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
	e.damage(info.Digest, "x")
	_, got, err := e.verify()
	if p := got[info.Digest]; err != nil || len(p.UsedBy) != maxUsedBy || !p.UsedByMore || !p.CachedOnly {
		t.Errorf("problem = %+v, %v", p, err)
	}
	if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "files", Name: "x", Actor: "t", Time: e.clk.Now(),
		Files: []meta.HostedFile{{Path: "x", Digest: info.Digest, Size: 1, SHA1: make([]byte, 20), Pin: info.Pin}}}); err != nil {
		t.Fatal(err)
	}
	if _, got, err := e.verify(); err != nil || got[info.Digest].CachedOnly {
		t.Errorf("problem = %+v, %v; want not cached only", got[info.Digest], err)
	}
}

// TestThrottle: reads are held to the rate on average, a pause earns no
// burst, and no rate is no limit.
func TestThrottle(t *testing.T) {
	th := throttle{perSecond: 1 << 20}
	start := time.Now()
	for range 4 {
		if err := th.wait(t.Context(), 32<<10); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took < 120*time.Millisecond {
		t.Errorf("128 KiB at 1 MiB/s took %v, want at least 125ms", took)
	}
	time.Sleep(50 * time.Millisecond)
	start = time.Now()
	_ = th.wait(t.Context(), 32<<10)
	if took := time.Since(start); took < 25*time.Millisecond {
		t.Errorf("a pause earned a burst: %v", took)
	}
	free := throttle{}
	if err := free.wait(t.Context(), 1<<40); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := th.wait(ctx, 1<<30); !errors.Is(err, context.Canceled) {
		t.Errorf("wait after cancel = %v", err)
	}
}

// stalled never returns data until it is told to stop.
type stalled struct{ ctx context.Context }

func (s stalled) Read([]byte) (int, error) { <-s.ctx.Done(); return 0, s.ctx.Err() }
func (stalled) Close() error               { return nil }

// stallingStore returns readers that stall.
type stallingStore struct{ *hooked }

func (s stallingStore) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	return stalled{ctx}, blob.Info{Digest: d}, nil
}

// TestStalledReadIsUnreadable: a store that stops sending does not hold
// the scrub up for ever.
func TestStalledReadIsUnreadable(t *testing.T) {
	setVar(t, &scrubStall, 10*time.Millisecond)
	e := newScrubEnv(t)
	d := e.used("a", "a content")
	g, err := New(Options{Config: e.cfg, Store: e.locks, Blobs: stallingStore{e.blobs}, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := g.Verify(t.Context(), VerifyRequest{})
	if err != nil || rep.Unreadable != 1 {
		t.Errorf("Verify = %+v, %v", rep, err)
	}
	e.wantFindings(map[blob.Digest]string{d: meta.BlobUnreadable})
}

// TestRunScrub: the loop scrubs when enabled, counts a failed pass, and
// does nothing when it is off.
func TestRunScrub(t *testing.T) {
	setVar(t, &scrubPoll, 5*time.Millisecond)
	e := newScrubEnv(t)
	bad := e.used("bad", "bad content")
	e.damage(bad, "x")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.gc.RunScrub(ctx); close(done) }()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(e.metrics(), `stowhouse_blob_scrub_findings{problem="mismatch"} 1`); {
		if time.Now().After(deadline) {
			t.Fatal("no scrub")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	off := newScrubEnv(t, func(c *config.GC) { c.Scrub.Enabled = false })
	off.gc.RunScrub(t.Context()) // returns at once
	if st := off.state(); st != (meta.BlobScrubState{}) || strings.Contains(off.metrics(), "stowhouse_blob_scrub_findings{") {
		t.Errorf("a disabled scrub ran: %+v", st)
	}
}

// failingScrub fails one method of the scrub's store.
type failingScrub struct {
	*exclusive
	method string
	err    error
}

func (f failingScrub) fail(m string) error {
	if f.method == m {
		return f.err
	}
	return nil
}

func (f failingScrub) BlobScrubState(ctx context.Context) (meta.BlobScrubState, error) {
	if err := f.fail("BlobScrubState"); err != nil {
		return meta.BlobScrubState{}, err
	}
	return f.exclusive.BlobScrubState(ctx)
}

func (f failingScrub) SaveBlobScrubState(ctx context.Context, st meta.BlobScrubState) error {
	if err := f.fail("SaveBlobScrubState"); err != nil {
		return err
	}
	return f.exclusive.SaveBlobScrubState(ctx, st)
}

func (f failingScrub) RecordBlobProblem(ctx context.Context, d blob.Digest, p, detail string, limit int) (bool, bool, error) {
	if err := f.fail("RecordBlobProblem"); err != nil {
		return false, false, err
	}
	return f.exclusive.RecordBlobProblem(ctx, d, p, detail, limit)
}

func (f failingScrub) BlobScrubFindings(ctx context.Context, before time.Time, limit int) ([]meta.BlobScrubFinding, error) {
	if err := f.fail("BlobScrubFindings"); err != nil {
		return nil, err
	}
	return f.exclusive.BlobScrubFindings(ctx, before, limit)
}

func (f failingScrub) BlobReferrers(ctx context.Context, d blob.Digest, limit int) ([]meta.BlobReferrer, bool, error) {
	if err := f.fail("BlobReferrers"); err != nil {
		return nil, false, err
	}
	return f.exclusive.BlobReferrers(ctx, d, limit)
}

func (f failingScrub) ExplainBlob(ctx context.Context, d blob.Digest) (meta.GCExplanation, error) {
	if err := f.fail("ExplainBlob"); err != nil {
		return meta.GCExplanation{}, err
	}
	return f.exclusive.ExplainBlob(ctx, d)
}

func (f failingScrub) ListReferencedDigests(ctx context.Context, after blob.Digest, limit int) ([]blob.Digest, error) {
	if err := f.fail("ListReferencedDigests"); err != nil {
		return nil, err
	}
	return f.exclusive.ListReferencedDigests(ctx, after, limit)
}

func (f failingScrub) GCClock(ctx context.Context) (time.Time, error) {
	if err := f.fail("GCClock"); err != nil {
		return time.Time{}, err
	}
	return f.exclusive.GCClock(ctx)
}

// TestScrubStoreFailures: a failing database ends the pass with its error
// and never completes a cycle; the next pass finishes it.
func TestScrubStoreFailures(t *testing.T) {
	boom := errors.New("db down")
	for _, method := range []string{"BlobScrubState", "SaveBlobScrubState", "RecordBlobProblem", "BlobScrubFindings",
		"BlobReferrers", "ExplainBlob", "ListReferencedDigests", "GCClock"} {
		t.Run(method, func(t *testing.T) {
			e := newScrubEnv(t)
			bad := e.used("bad", "bad content")
			e.damage(bad, "x")
			g, err := New(Options{Config: e.cfg, Store: failingScrub{e.locks, method, boom}, Blobs: e.blobs, Now: e.clk.Now})
			if err != nil {
				t.Fatal(err)
			}
			if err := g.scrubPass(t.Context()); !errors.Is(err, boom) {
				t.Errorf("pass = %v, want %v", err, boom)
			}
			if st := e.state(); !st.LastCompletedAt.IsZero() {
				t.Errorf("a failed pass completed the cycle: %+v", st)
			}
			if err := e.gc.scrubPass(t.Context()); err != nil {
				t.Fatal(err)
			}
			e.wantFindings(map[blob.Digest]string{bad: meta.BlobMismatch})
		})
	}
}
