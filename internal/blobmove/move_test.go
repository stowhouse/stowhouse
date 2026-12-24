package blobmove

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func TestMain(m *testing.M) {
	retryDelay = time.Millisecond
	m.Run()
}

// hooked is an FS a test can interfere with.
type hooked struct {
	*blob.FS
	dir   string
	mu    sync.Mutex
	onGet func(ctx context.Context, d blob.Digest) (io.ReadCloser, error)
	onPut func(d blob.Digest) error
	puts  int
}

func (h *hooked) hooks() (func(context.Context, blob.Digest) (io.ReadCloser, error), func(blob.Digest) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.onGet, h.onPut
}

func (h *hooked) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	if f, _ := h.hooks(); f != nil {
		if rc, err := f(ctx, d); rc != nil || err != nil {
			return rc, blob.Info{}, err
		}
	}
	return h.FS.Get(ctx, d)
}

func (h *hooked) Put(ctx context.Context, r io.Reader, expect blob.Digest) (blob.Info, error) {
	if _, f := h.hooks(); f != nil {
		if err := f(expect); err != nil {
			return blob.Info{}, err
		}
	}
	h.mu.Lock()
	h.puts++
	h.mu.Unlock()
	return h.FS.Put(ctx, r, expect)
}

func (h *hooked) Close() error { return nil } // Opened more than once.

// env is an installation with stores by path.
type env struct {
	t      *testing.T
	meta   *testutil.Store
	stores map[string]*hooked
	log    *testutil.SyncBuffer
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, meta: testutil.NewStore(), stores: map[string]*hooked{}, log: &testutil.SyncBuffer{}}
	for _, name := range []string{"/old", "/new"} {
		dir := t.TempDir()
		s, err := blob.NewFS(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		e.stores[name] = &hooked{FS: s, dir: dir}
	}
	return e
}

func at(path string) config.Blob {
	return config.Blob{Type: config.BlobFS, FS: &config.FSBlob{Path: path}}
}

func single(path string) *config.Storage { return &config.Storage{Blob: at(path)} }

// before and after are the configurations with both stores.
func before() *config.Storage {
	to := at("/new")
	return &config.Storage{Blob: at("/old"), BlobMove: &config.BlobMove{To: &to}}
}

func after() *config.Storage {
	from := at("/old")
	return &config.Storage{Blob: at("/new"), BlobMove: &config.BlobMove{From: &from}}
}

var probe = blob.Sum([]byte("probe"))

func (e *env) open(s *config.Storage) (blob.Store, error) {
	return Open(e.t.Context(), Options{Storage: s, Meta: e.meta, Probe: probe, Log: slog.New(slog.NewTextHandler(e.log, nil)),
		OpenBlobs: func(_ context.Context, b config.Blob) (blob.Store, error) { return e.stores[b.FS.Path], nil }})
}

func (e *env) mustOpen(s *config.Storage) blob.Store {
	e.t.Helper()
	bs, err := e.open(s)
	if err != nil {
		e.t.Fatal(err)
	}
	return bs
}

func (e *env) refuses(s *config.Storage, want error) {
	e.t.Helper()
	if _, err := e.open(s); !errors.Is(err, want) {
		e.t.Errorf("Open(%s, move %t) = %v, want %v", s.Blob.FS.Path, s.BlobMove != nil, err, want)
	}
}

func (e *env) run(s *config.Storage, req Request) (Report, error) {
	e.t.Helper()
	m, err := NewMover(s, e.meta, e.mustOpen(s))
	if err != nil {
		e.t.Fatal(err)
	}
	return m.Run(e.t.Context(), req)
}

func (e *env) mustRun(s *config.Storage, req Request) Report {
	e.t.Helper()
	rep, err := e.run(s, req)
	if err != nil {
		e.t.Fatalf("Run: %v (%+v)", err, rep)
	}
	return rep
}

func (e *env) put(store, content string) blob.Digest {
	e.t.Helper()
	i, err := e.stores[store].FS.Put(e.t.Context(), strings.NewReader(content), blob.Digest{})
	if err != nil {
		e.t.Fatal(err)
	}
	return i.Digest
}

func (e *env) has(store string, d blob.Digest) bool {
	e.t.Helper()
	ok, err := e.stores[store].Exists(e.t.Context(), d)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func (e *env) reference(name string, d blob.Digest) {
	e.t.Helper()
	err := e.meta.PutArtifact(e.t.Context(), meta.Artifact{
		ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1.0.0"}, Filename: name + "-1.0.0.tgz"},
		Digest:      d, Size: 1, UpstreamURL: "https://registry.example/" + name, CreatedAt: time.Now(), Pin: testutil.PinBlob(e.t, e.meta, d),
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// TestMove goes through the steps of the runbook, with writes between them.
func TestMove(t *testing.T) {
	e := newEnv(t)
	e.mustOpen(single("/old"))
	first := e.put("/old", "first")
	e.reference("first", first)
	if err := e.stores["/old"].WriteMarker(t.Context(), []byte(`{"install_id":"`+e.install()+`"}`)); err != nil {
		t.Fatal(err)
	}

	// Both stores, the old one written to: a copy ahead of the switch.
	bs := e.mustOpen(before())
	e.refuses(single("/new"), ErrIncomplete)
	rep := e.mustRun(before(), Request{Parallel: 2})
	if !rep.OK || rep.Phase != BeforeSwitch || rep.Copied != 1 || rep.Referenced != 1 || !e.has("/new", first) {
		t.Fatalf("copy before the switch = %+v", rep)
	}
	late, err := bs.Put(t.Context(), strings.NewReader("late"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	e.reference("late", late.Digest)
	// That verdict is about the switch, not about the old store.
	e.refuses(single("/new"), ErrIncomplete)
	e.mustOpen(single("/old")) // Going back is free.

	bs = e.mustOpen(after())
	e.refuses(single("/new"), ErrIncomplete)
	e.refuses(single("/old"), ErrIncomplete) // It lacks what is written now.
	if _, err := bs.Stat(t.Context(), late.Digest); err != nil {
		t.Errorf("a blob that is not copied yet: %v", err)
	}
	if rep := e.mustRun(after(), Request{CheckOnly: true}); rep.OK || rep.Remaining != 1 || rep.Missing != 0 || e.has("/new", late.Digest) {
		t.Fatalf("check after the switch = %+v", rep)
	}
	e.refuses(single("/new"), ErrIncomplete)
	rep = e.mustRun(after(), Request{Parallel: 2})
	if !rep.OK || rep.Phase != AfterSwitch || rep.Copied != 1 || rep.CopiedBytes != 4 || rep.Remaining != 0 || rep.Referenced != 2 {
		t.Fatalf("copy after the switch = %+v", rep)
	}
	e.mustOpen(after()) // A replica restarted meanwhile changes nothing.
	e.mustOpen(single("/new"))
	if !e.has("/old", first) || !e.has("/old", late.Digest) {
		t.Error("the move deleted from the old store")
	}
	if _, err := e.stores["/new"].ReadMarker(t.Context()); err != nil {
		t.Errorf("the collector's marker did not move: %v", err)
	}
	e.refuses(single("/old"), ErrIncomplete)
}

func (e *env) install() string {
	st, err := e.meta.GCState(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return st.InstallID
}

// TestMoveBack goes back after the switch: the same move, the other way.
func TestMoveBack(t *testing.T) {
	e := newEnv(t)
	e.put("/old", "a")
	e.mustRun(before(), Request{})
	bs := e.mustOpen(after())
	d, err := bs.Put(t.Context(), strings.NewReader("written to the new store"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	from := at("/new")
	back := &config.Storage{Blob: at("/old"), BlobMove: &config.BlobMove{From: &from}}
	e.mustOpen(back)
	e.refuses(single("/old"), ErrIncomplete)
	if rep := e.mustRun(back, Request{}); !rep.OK || rep.Copied != 1 || !e.has("/old", d.Digest) {
		t.Fatalf("copy back = %+v", rep)
	}
	e.mustOpen(single("/old"))
	e.refuses(single("/new"), ErrIncomplete)
}

func TestOpenRefusals(t *testing.T) {
	t.Run("a replica with one store", func(t *testing.T) {
		e := newEnv(t)
		session := func(path string, both bool) meta.BlobStoreSession {
			return meta.BlobStoreSession{Application: "stowhouse/x", Store: meta.BlobStoreID("fs " + path), Both: both}
		}
		e.meta.SetBlobStoreSessions(session("/old", false))
		e.refuses(after(), ErrReaders)
		e.mustOpen(before())
		e.meta.SetBlobStoreSessions(session("/old", true), session("/new", true), meta.BlobStoreSession{Application: "stowhouse/old"})
		e.mustOpen(after())
		e.meta.SetBlobStoreSessions(session("/new", false))
		e.refuses(before(), ErrReaders)
	})
	t.Run("a replica from before the switch", func(t *testing.T) {
		e := newEnv(t)
		x := meta.BlobStoreSession{Application: "stowhouse/x", Store: meta.BlobStoreID("fs /old"), Both: true}
		e.meta.SetBlobStoreSessions(x)
		e.refuses(single("/new"), ErrWriters)
		e.mustOpen(single("/old"))
		x.Both = false // Perhaps this store by another name.
		e.meta.SetBlobStoreSessions(x)
		e.mustOpen(single("/new"))
	})
	t.Run("another installation", func(t *testing.T) {
		e := newEnv(t)
		if err := e.stores["/new"].WriteMarker(t.Context(), []byte(`{"install_id":"someone-else"}`)); err != nil {
			t.Fatal(err)
		}
		e.refuses(before(), ErrStores)
		e.refuses(after(), ErrStores)
		e.mustOpen(single("/new")) // The collector's own check is unchanged.
	})
	t.Run("one store twice", func(t *testing.T) {
		e := newEnv(t)
		e.stores["/new"] = e.stores["/old"]
		e.refuses(before(), ErrStores)
		e.mustOpen(single("/old"))
	})
	t.Run("unreadable marker", func(t *testing.T) {
		e := newEnv(t)
		if err := e.stores["/old"].WriteMoveMarker(t.Context(), []byte("?")); err != nil {
			t.Fatal(err)
		}
		e.refuses(single("/old"), ErrIncomplete)
	})
}

// TestOpenWarnsOfUnusedStore checks a start with the wrong store and no
// move, which only warns.
func TestOpenWarnsOfUnusedStore(t *testing.T) {
	e := newEnv(t)
	e.mustOpen(single("/new"))
	if s := e.log.String(); s != "" {
		t.Errorf("a new installation logs %s", s)
	}
	e.reference("a", e.put("/old", "a"))
	e.mustOpen(single("/new"))
	if s := e.log.String(); !strings.Contains(s, "never used") {
		t.Errorf("log = %s", s)
	}
}

// TestInterrupted stops a copy in the middle of a blob and runs it again.
func TestInterrupted(t *testing.T) {
	e := newEnv(t)
	for i := range 20 {
		e.put("/old", fmt.Sprint("blob ", i))
	}
	ctx, cancel := context.WithCancel(t.Context())
	m, err := NewMover(before(), e.meta, e.mustOpen(before()))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	e.stores["/old"].onGet = func(ctx context.Context, _ blob.Digest) (io.ReadCloser, error) {
		if n++; n < 8 {
			return nil, nil
		}
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	rep, err := m.Run(ctx, Request{Parallel: 1})
	if !errors.Is(err, context.Canceled) || rep.OK || rep.Copied != 7 {
		t.Fatalf("interrupted copy = %+v, %v", rep, err)
	}
	e.stores["/old"].onGet = nil
	if rep := e.mustRun(before(), Request{Parallel: 4}); !rep.OK || rep.Copied != 13 || rep.Remaining != 0 {
		t.Errorf("second run = %+v", rep)
	}
	if n := e.stores["/new"].puts; n != 20 {
		t.Errorf("%d blobs written, want each of 20 once", n)
	}
	if rep := e.mustRun(before(), Request{}); rep.Copied != 0 {
		t.Errorf("third run copied %d", rep.Copied)
	}
}

// TestDamagedBlob checks a damaged blob of the old store is not copied.
func TestDamagedBlob(t *testing.T) {
	e := newEnv(t)
	bad, good := e.put("/old", "damaged"), e.put("/old", "sound")
	e.reference("bad", bad)
	e.stores["/old"].onGet = func(_ context.Context, d blob.Digest) (io.ReadCloser, error) {
		if d == bad {
			return io.NopCloser(strings.NewReader("damagEd")), nil
		}
		return nil, nil
	}
	rep := e.mustRun(after(), Request{})
	if rep.OK || rep.Copied != 1 || rep.Failed != 1 || rep.Remaining != 1 || len(rep.Problems) != 1 {
		t.Fatalf("copy = %+v", rep)
	}
	if p := rep.Problems[0]; p.Digest != bad || p.Problem != meta.BlobMismatch || len(p.UsedBy) != 1 || p.UsedBy[0].Repo != "npm" {
		t.Errorf("problem = %+v", p)
	}
	if e.has("/new", bad) || !e.has("/new", good) {
		t.Error("the damaged blob was copied, or the sound one was not")
	}
	e.refuses(single("/new"), ErrIncomplete)
}

// TestDamagedCopy checks a copy cut short in the new store is written over,
// and a sound one is not when the old store's is.
func TestDamagedCopy(t *testing.T) {
	e := newEnv(t)
	truncate := func(store string, d blob.Digest) {
		t.Helper()
		if err := os.Truncate(filepath.Join(e.stores[store].dir, "sha256", d.Hex()[:2], d.Hex()), 2); err != nil {
			t.Fatal(err)
		}
	}
	cut, sound := e.put("/old", "cut short"), e.put("/old", "sound")
	e.put("/new", "cut short")
	e.put("/new", "sound")
	truncate("/new", cut)
	truncate("/old", sound)
	if rep := e.mustRun(after(), Request{}); !rep.OK || rep.Copied != 1 || rep.Failed != 0 {
		t.Errorf("copy = %+v", rep)
	}
	for _, d := range []blob.Digest{cut, sound} {
		rc, _, err := e.stores["/new"].Get(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, rc); err != nil {
			t.Errorf("the new store's copy: %v", err)
		}
		_ = rc.Close()
	}
}

// TestTransient checks a blob that fails twice is copied, and that a store
// that fails for every blob ends the run.
func TestTransient(t *testing.T) {
	e := newEnv(t)
	for i := range 15 {
		e.put("/old", fmt.Sprint(i))
	}
	fails := map[blob.Digest]int{}
	e.stores["/new"].onPut = func(d blob.Digest) error {
		if fails[d]++; fails[d] < attempts {
			return errors.New("slow down")
		}
		return nil
	}
	if rep := e.mustRun(before(), Request{Parallel: 1}); !rep.OK || rep.Copied != 15 {
		t.Errorf("copy = %+v", rep)
	}

	e = newEnv(t)
	for i := range 15 {
		e.put("/old", fmt.Sprint(i))
	}
	e.stores["/new"].onPut = func(blob.Digest) error { return errors.New("access denied") }
	rep, err := e.run(before(), Request{Parallel: 1})
	if !errors.Is(err, ErrStoreFailing) || !strings.Contains(err.Error(), "access denied") || rep.Failed != maxFailing || rep.OK {
		t.Errorf("copy to a broken store = %+v, %v", rep, err)
	}
}

// TestCollectedMeanwhile checks a blob garbage collection deletes between
// the listing and the copy is no failure.
func TestCollectedMeanwhile(t *testing.T) {
	e := newEnv(t)
	d := e.put("/old", "garbage")
	e.stores["/old"].onGet = func(ctx context.Context, d blob.Digest) (io.ReadCloser, error) {
		return nil, e.stores["/old"].Delete(ctx, d)
	}
	if rep := e.mustRun(after(), Request{}); !rep.OK || rep.Copied != 0 || rep.Failed != 0 || e.has("/new", d) {
		t.Errorf("copy = %+v", rep)
	}
}

// TestMissing checks a referenced blob in neither store is never called
// safe.
func TestMissing(t *testing.T) {
	e := newEnv(t)
	d := blob.Sum([]byte("lost"))
	e.reference("lost", d)
	for _, s := range []*config.Storage{before(), after()} {
		rep := e.mustRun(s, Request{})
		if rep.OK || rep.Missing != 1 || len(rep.Problems) != 1 || rep.Problems[0].Problem != meta.BlobMissing || !strings.Contains(rep.Verdict, "neither store") {
			t.Errorf("%s: %+v", rep.Phase, rep)
		}
	}
	e.refuses(single("/new"), ErrIncomplete)
}

// TestOtherWriters checks the old store is not let go while a process that
// may write to it is connected, or was during the copy.
func TestOtherWriters(t *testing.T) {
	e := newEnv(t)
	e.put("/old", "a")
	for _, s := range []meta.BlobStoreSession{
		{Application: "stowhouse/before-the-switch", Store: meta.BlobStoreID("fs /old"), Both: true},
		{Application: "stowhouse/v0.1.0"},
	} {
		e.meta.SetBlobStoreSessions(s)
		if rep := e.mustRun(after(), Request{}); rep.OK || len(rep.OtherWriters) != 1 || rep.OtherWriters[0] != s.Application {
			t.Errorf("with %q: %+v", s.Application, rep)
		}
		e.refuses(single("/new"), ErrIncomplete)
	}
	e.meta.SetBlobStoreSessions()

	// One that starts and goes during the copy leaves its mark.
	e.put("/old", "b")
	e.stores["/old"].onGet = func(context.Context, blob.Digest) (io.ReadCloser, error) {
		e.mustOpen(before())
		return nil, nil
	}
	if rep := e.mustRun(after(), Request{}); rep.OK || !strings.Contains(rep.Verdict, "started meanwhile") {
		t.Errorf("with a replica that came and went: %+v", rep)
	}
	if rep := e.mustRun(after(), Request{CheckOnly: true}); !rep.OK {
		t.Errorf("afterwards: %+v", rep)
	}
}

// TestStall checks a read that gets no data ends, and is tried again.
func TestStall(t *testing.T) {
	old := stall
	stall = 20 * time.Millisecond
	defer func() { stall = old }()
	e := newEnv(t)
	e.put("/old", "a")
	n := 0
	e.stores["/old"].onGet = func(ctx context.Context, _ blob.Digest) (io.ReadCloser, error) {
		if n++; n == 1 {
			return io.NopCloser(blocked{ctx}), nil
		}
		stall = old // A slow machine must not stall the second read.
		return nil, nil
	}
	if rep := e.mustRun(before(), Request{}); rep.Copied != 1 || n < 2 {
		t.Errorf("copy = %+v after %d reads", rep, n)
	}
}

type blocked struct{ ctx context.Context }

func (b blocked) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }

func TestThrottle(t *testing.T) {
	start := time.Now()
	tr := &throttle{perSecond: 1000}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = tr.wait(t.Context(), 25) })
	}
	wg.Wait()
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Errorf("100 bytes at 1000 a second took %v", d)
	}
}

func TestNoMove(t *testing.T) {
	e := newEnv(t)
	if _, err := NewMover(single("/old"), e.meta, e.mustOpen(single("/old"))); !errors.Is(err, ErrNoMove) {
		t.Errorf("NewMover = %v", err)
	}
}
