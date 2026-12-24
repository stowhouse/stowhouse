package gc

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// clock is a settable clock shared by the memstore (the database clock)
// and the GC (this process's clock).
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// hooked is a blob store whose Get, Stat, Delete and marker methods can be
// intercepted.
type hooked struct {
	*blob.FS
	mu     sync.Mutex
	onStat func(d blob.Digest)
	// onGet may answer a Get: a nil reader and error let it through.
	onGet      func(d blob.Digest) (io.ReadCloser, error)
	onDelete   func(ctx context.Context, d blob.Digest) error
	readMarker func() ([]byte, error)
	// noMTime makes Stat and List report no mtime, as an S3 listing
	// without LastModified would.
	noMTime bool
}

func (h *hooked) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	h.mu.Lock()
	f := h.onGet
	h.mu.Unlock()
	if f != nil {
		if rc, err := f(d); rc != nil || err != nil {
			return rc, blob.Info{}, err
		}
	}
	return h.FS.Get(ctx, d)
}

func (h *hooked) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	h.mu.Lock()
	f := h.onStat
	h.mu.Unlock()
	if f != nil {
		f(d)
	}
	info, err := h.FS.Stat(ctx, d)
	if h.noMTime {
		info.ModTime = time.Time{}
	}
	return info, err
}

// List is FS's, without mtimes when noMTime is set.
func (h *hooked) List(ctx context.Context, after blob.Digest, limit int) ([]blob.Info, error) {
	infos, err := h.FS.List(ctx, after, limit)
	if h.noMTime {
		for i := range infos {
			infos[i].ModTime = time.Time{}
		}
	}
	return infos, err
}

func (h *hooked) Delete(ctx context.Context, d blob.Digest) error {
	h.mu.Lock()
	f := h.onDelete
	h.mu.Unlock()
	if f != nil {
		return f(ctx, d)
	}
	return h.FS.Delete(ctx, d)
}

func (h *hooked) ReadMarker(ctx context.Context) ([]byte, error) {
	h.mu.Lock()
	f := h.readMarker
	h.mu.Unlock()
	if f != nil {
		return f()
	}
	return h.FS.ReadMarker(ctx)
}

// env is a GC over the in-memory store and an FS blob store, at a clock
// two days ahead of the files' mtimes, so every stored blob is past
// min_age.
type env struct {
	t     *testing.T
	clk   *clock
	store *testutil.Store
	// locks is the store with exclusive named locks, which the GC uses.
	locks *exclusive
	blobs *hooked
	cfg   config.GC
	reg   *metrics.Registry
	audit *testutil.SyncBuffer
	gc    *GC
}

func newEnv(t *testing.T, mutate ...func(*config.GC)) *env {
	t.Helper()
	e := &env{t: t, clk: &clock{t: time.Now().Add(48 * time.Hour)}, store: testutil.NewStore(),
		cfg: config.DefaultGC(), reg: metrics.NewRegistry(), audit: &testutil.SyncBuffer{}}
	e.store.SetGCClock(e.clk.Now)
	// Enforcement is on, as after the first delete run: that run clears
	// marks and waits for older transactions, which tests of it set up.
	if err := e.store.SetGCEnforce(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	fs := testutil.PinnedFS(t, e.store)
	e.blobs = &hooked{FS: fs}
	for _, m := range mutate {
		m(&e.cfg)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	e.locks = &exclusive{Store: e.store, held: map[string]bool{}}
	e.gc, err = New(Options{Config: e.cfg, Store: e.locks, Blobs: e.blobs, Roots: []blob.Digest{blob.Sum([]byte("probe"))},
		Audit: rec, Metrics: NewMetrics(e.reg), Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// put stores content and returns its Info (with the pin Put took).
func (e *env) put(content string) blob.Info {
	e.t.Helper()
	info, err := e.blobs.Put(e.t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		e.t.Fatal(err)
	}
	return info
}

// reference writes an artifact row referencing info's digest with its pin.
func (e *env) reference(name string, d blob.Digest, pin blob.PinID) {
	e.t.Helper()
	err := e.store.PutArtifact(e.t.Context(), meta.Artifact{
		ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1.0.0"}, Filename: name + "-1.0.0.tgz"},
		Digest:      d, Size: 1, UpstreamURL: "https://registry.example/" + name, CreatedAt: e.clk.Now(),
		Pin: pin,
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// unreferenced stores content and lets its pin expire.
func (e *env) unreferenced(content string) blob.Digest {
	e.t.Helper()
	d := e.put(content).Digest
	return d
}

// expirePins moves past the pin TTL.
func (e *env) expirePins() { e.clk.Advance(testutil.TestPinTTL + time.Minute) }

func (e *env) run(mode string, force int64) (meta.GCRun, error) {
	e.t.Helper()
	return e.gc.Do(e.t.Context(), Request{Mode: mode, Force: force, Trigger: TriggerCLI, Principal: "alice"})
}

func (e *env) mustRun(mode string, force int64) meta.GCRun {
	e.t.Helper()
	rep, err := e.run(mode, force)
	if err != nil {
		e.t.Fatalf("%s run: %v", mode, err)
	}
	return rep
}

func (e *env) exists(d blob.Digest) bool {
	e.t.Helper()
	ok, err := e.blobs.Exists(e.t.Context(), d)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func (e *env) explain(d blob.Digest) meta.GCExplanation {
	e.t.Helper()
	x, err := e.store.ExplainBlob(e.t.Context(), d)
	if err != nil {
		e.t.Fatal(err)
	}
	return x
}

func (e *env) metrics() string {
	var b bytes.Buffer
	e.reg.WriteTo(&b)
	return b.String()
}

// ready marks digests and waits out sweep_delay, so the next delete run
// may delete them: a dry run marks, then the clock passes sweep_delay.
func (e *env) ready() meta.GCRun {
	e.t.Helper()
	rep := e.mustRun(meta.GCModeDryRun, 0)
	e.clk.Advance(e.cfg.SweepDelay.Std() + time.Minute)
	return rep
}

// exclusive is a store whose named locks are exclusive, as Postgres's
// are (the in-memory store grants every lock).
type exclusive struct {
	*testutil.Store
	mu   sync.Mutex
	held map[string]bool
}

func (x *exclusive) TryLock(_ context.Context, name string) (func(), bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.held[name] {
		return nil, false, nil
	}
	x.held[name] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			x.mu.Lock()
			delete(x.held, name)
			x.mu.Unlock()
		})
	}, true, nil
}
