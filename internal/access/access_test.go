package access

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fakeStore records flushes and can fail or block them.
type fakeStore struct {
	mu      sync.Mutex
	calls   [][]meta.AccessTouch
	fail    error
	block   chan struct{}
	entered chan struct{}
	inner   Store
}

func (f *fakeStore) TouchAccess(ctx context.Context, ts []meta.AccessTouch, res time.Duration) (int64, error) {
	f.mu.Lock()
	block, entered, fail := f.block, f.entered, f.fail
	f.calls = append(f.calls, ts)
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
	if fail != nil {
		return 0, fail
	}
	if f.inner != nil {
		return f.inner.TouchAccess(ctx, ts, res)
	}
	return int64(len(ts)), nil
}

func (f *fakeStore) setFail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

func (f *fakeStore) last() []meta.AccessTouch {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return nil
	}
	return f.calls[len(f.calls)-1]
}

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

func newTracker(t *testing.T, store Store, mutate ...func(*config.Access)) (*Tracker, *clock, *metrics.Registry) {
	t.Helper()
	cfg := config.DefaultAccess()
	cfg.MaxPending = 4
	for _, m := range mutate {
		m(&cfg)
	}
	clk := &clock{t: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	reg := metrics.NewRegistry()
	return New(Options{Config: cfg, Store: store, Registry: reg, Now: clk.Now}), clk, reg
}

func npm(name, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}
}

func scrape(reg *metrics.Registry) string {
	var b bytes.Buffer
	reg.WriteTo(&b)
	return b.String()
}

func TestCoalesce(t *testing.T) {
	fs := &fakeStore{}
	tr, clk, _ := newTracker(t, fs)
	for range 1000 {
		tr.Touch("npm", npm("lodash", "4.17.21"))
		clk.Advance(time.Millisecond)
	}
	tr.Touch("npm", npm("lodash", "4.17.20"))
	if n := tr.Pending(); n != 2 {
		t.Fatalf("pending = %d, want 2", n)
	}
	if err := tr.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := fs.last()
	if len(got) != 2 {
		t.Fatalf("flushed %+v", got)
	}
	for _, g := range got {
		if g.Version == "4.17.21" && !g.At.Equal(clk.Now().Add(-time.Millisecond)) {
			t.Errorf("the newest touch did not win: %v", g.At)
		}
	}
	if tr.Pending() != 0 {
		t.Error("buffer not emptied")
	}
}

func TestIgnored(t *testing.T) {
	fs := &fakeStore{}
	tr, _, _ := newTracker(t, fs)
	tr.Touch("", npm("a", "1"))
	tr.Touch("npm", coord.Coordinates{Ecosystem: "npm"})
	tr.Touch("oci", coord.Coordinates{Ecosystem: config.FormatOCI, Name: "app"}) // a blob: not a unit
	if n := tr.Pending(); n != 0 {
		t.Errorf("pending = %d", n)
	}
	tr.Touch("oci", coord.Coordinates{Ecosystem: config.FormatOCI, Name: "app", Version: "sha256:abc"})
	tr.Touch("gen", coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a/b.zip"})
	if n := tr.Pending(); n != 2 {
		t.Errorf("pending = %d, want a manifest and a generic file", n)
	}
	var nilTracker *Tracker
	nilTracker.Touch("npm", npm("a", "1"))
	if nilTracker.Pending() != 0 || nilTracker.Flush(t.Context()) != nil {
		t.Error("nil tracker")
	}
	off, _, _ := newTracker(t, fs, func(c *config.Access) { c.Enabled = false })
	off.Touch("npm", npm("a", "1"))
	if off.Pending() != 0 {
		t.Error("a disabled tracker buffered")
	}
	off.Run(t.Context()) // returns at once
	if New(Options{Config: config.DefaultAccess()}).enabled() {
		t.Error("a tracker without a store is enabled")
	}
	if err := tr.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tr.Flush(t.Context()); err != nil {
		t.Error("an empty flush failed")
	}
}

func TestThrottle(t *testing.T) {
	fs := &fakeStore{}
	tr, clk, _ := newTracker(t, fs)
	tr.Touch("npm", npm("a", "1"))
	if err := tr.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(30 * time.Minute)
	tr.Touch("npm", npm("a", "1"))
	if n := tr.Pending(); n != 0 {
		t.Fatalf("a key persisted 30m ago was buffered (%d)", n)
	}
	clk.Advance(31 * time.Minute)
	tr.Touch("npm", npm("a", "1"))
	if n := tr.Pending(); n != 1 {
		t.Fatalf("a key persisted over an hour ago was not buffered (%d)", n)
	}
	if err := tr.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	// An older re-flush does not move the remembered time back.
	tr.remember(key{"npm", "a", "1"}, clk.Now().Add(-2*time.Hour))
	clk.Advance(time.Minute)
	tr.Touch("npm", npm("a", "1"))
	if n := tr.Pending(); n != 0 {
		t.Errorf("throttle went back in time (%d)", n)
	}
}

func TestThrottleBounded(t *testing.T) {
	fs := &fakeStore{}
	tr, _, _ := newTracker(t, fs)
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		tr.Touch("npm", npm(n, "1"))
		if err := tr.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	tr.mu.Lock()
	n := len(tr.persisted)
	_, oldest := tr.persisted[key{"npm", "a", "1"}]
	tr.mu.Unlock()
	if n != 4 || oldest {
		t.Errorf("throttle holds %d keys (oldest kept: %t), want 4", n, oldest)
	}
}

func TestFlushFailureKeepsTouches(t *testing.T) {
	fs := &fakeStore{fail: errors.New("db down")}
	tr, clk, reg := newTracker(t, fs)
	tr.Touch("npm", npm("a", "1"))
	tr.Touch("npm", npm("b", "1"))
	if err := tr.Flush(t.Context()); err == nil {
		t.Fatal("flush succeeded")
	}
	if n := tr.Pending(); n != 2 {
		t.Fatalf("pending after a failed flush = %d", n)
	}
	// A newer touch of a kept key wins over the failed one.
	clk.Advance(time.Minute)
	tr.Touch("npm", npm("a", "1"))
	// While flushing fails, a full buffer drops new touches; the download
	// never fails.
	tr.Touch("npm", npm("c", "1"))
	tr.Touch("npm", npm("d", "1"))
	tr.Touch("npm", npm("e", "1"))
	if n := tr.Pending(); n != 4 {
		t.Fatalf("pending = %d, want 4 (one dropped)", n)
	}
	m := scrape(reg)
	if !strings.Contains(m, "stowhouse_access_flush_errors_total 1") || !strings.Contains(m, "stowhouse_access_dropped_total 1") ||
		!strings.Contains(m, "stowhouse_access_pending 4") {
		t.Errorf("metrics:\n%s", m)
	}
	fs.setFail(nil)
	if err := tr.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, g := range fs.last() {
		if g.Name == "a" && !g.At.Equal(clk.Now()) {
			t.Errorf("a = %v, want the newer touch", g.At)
		}
	}
	if m := scrape(reg); !strings.Contains(m, "stowhouse_access_flushed_rows_total 4") {
		t.Errorf("metrics:\n%s", m)
	}
}

func TestFullBufferHeadroom(t *testing.T) {
	fs := &fakeStore{}
	tr, _, _ := newTracker(t, fs)
	for i := range 10 {
		tr.Touch("npm", npm(string(rune('a'+i)), "1"))
	}
	// Up to twice max_pending while the flush the full buffer asked for
	// has not run.
	if n := tr.Pending(); n != 8 {
		t.Errorf("pending = %d, want 8", n)
	}
	select {
	case <-tr.full:
	default:
		t.Error("a full buffer did not ask for a flush")
	}
}

func TestTouchNeverWaits(t *testing.T) {
	fs := &fakeStore{block: make(chan struct{}), entered: make(chan struct{}, 1)}
	tr, _, _ := newTracker(t, fs)
	tr.Touch("npm", npm("a", "1"))
	done := make(chan error, 1)
	go func() { done <- tr.Flush(context.Background()) }()
	<-fs.entered
	// The flush is stuck in the store; downloads go on.
	start := time.Now()
	for i := range 3 {
		tr.Touch("npm", npm(string(rune('b'+i)), "1"))
	}
	if time.Since(start) > time.Second {
		t.Error("Touch waited for the flush")
	}
	close(fs.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := tr.Pending(); n != 3 {
		t.Errorf("pending = %d", n)
	}
}

func TestRunFlushesAndShutdown(t *testing.T) {
	store := testutil.NewStore()
	fs := &fakeStore{inner: store}
	tr, _, _ := newTracker(t, fs, func(c *config.Access) { c.FlushInterval = config.Duration(10 * time.Millisecond) })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { tr.Run(ctx); close(done) }()
	tr.Touch("npm", npm("a", "1"))
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := store.GetAccess(t.Context(), "npm", "a", "1"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no periodic flush")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A full buffer flushes before the tick.
	tr2, _, _ := newTracker(t, fs, func(c *config.Access) { c.FlushInterval = config.Duration(time.Hour) })
	ctx2, cancel2 := context.WithCancel(t.Context())
	done2 := make(chan struct{})
	go func() { tr2.Run(ctx2); close(done2) }()
	for _, n := range []string{"p", "q", "r", "s", "t"} {
		tr2.Touch("npm", npm(n, "1"))
	}
	for {
		if _, err := store.GetAccess(t.Context(), "npm", "p", "1"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a full buffer did not flush")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel2()
	<-done2
	// Shutdown flushes what is left.
	cancel()
	<-done
	tr.Touch("npm", npm("late", "1"))
	ctx3, cancel3 := context.WithCancel(t.Context())
	cancel3()
	tr.Run(ctx3)
	if _, err := store.GetAccess(t.Context(), "npm", "late", "1"); err != nil {
		t.Errorf("shutdown did not flush: %v", err)
	}
}

func TestCrossReplica(t *testing.T) {
	// Two replicas touching the same key within resolution write one row
	// once.
	store := testutil.NewStore()
	a, clk, regA := newTracker(t, store)
	b, _, regB := newTracker(t, store)
	b.now = clk.Now
	a.Touch("npm", npm("x", "1"))
	clk.Advance(time.Minute)
	b.Touch("npm", npm("x", "1"))
	if err := a.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := b.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(scrape(regA), "stowhouse_access_flushed_rows_total 1") || !strings.Contains(scrape(regB), "stowhouse_access_flushed_rows_total 0") {
		t.Errorf("a:\n%s\nb:\n%s", scrape(regA), scrape(regB))
	}
}

// TestDownloadsCounted checks that every download is counted, throttled or
// not, while the last access stays throttled.
func TestDownloadsCounted(t *testing.T) {
	store := testutil.NewStore()
	tr, clk, _ := newTracker(t, store)
	first := clk.Now()
	count := func() meta.Downloads {
		t.Helper()
		if err := tr.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		ds, err := store.PackageDownloads(t.Context(), "npm", "a", 0)
		if err != nil || len(ds) != 1 {
			t.Fatalf("counts = %+v, %v", ds, err)
		}
		return ds[0]
	}
	tr.Download("npm", npm("a", "1"))
	tr.Touch("npm", npm("a", "1")) // a revalidation: no download
	tr.Download("npm", npm("a", "1"))
	if d := count(); d.Count != 2 || !d.Last.Equal(first) {
		t.Errorf("first flush = %+v", d)
	}
	clk.Advance(30 * time.Minute)
	tr.Touch("npm", npm("a", "1"))
	if n := tr.Pending(); n != 0 {
		t.Errorf("a throttled touch was buffered (%d)", n)
	}
	tr.Download("npm", npm("a", "1"))
	last := clk.Now()
	if d := count(); d.Count != 3 || !d.Last.Equal(last) {
		t.Errorf("second flush = %+v", d)
	}
	if at, err := store.GetAccess(t.Context(), "npm", "a", "1"); err != nil || !at.Equal(first) {
		t.Errorf("last access = %v, %v; want it throttled at %v", at, err, first)
	}
	// The flush of a count does not start the throttle again.
	clk.Advance(31 * time.Minute)
	tr.Touch("npm", npm("a", "1"))
	if n := tr.Pending(); n != 1 {
		t.Error("the last access is throttled for longer than the resolution")
	}
	tr.Download("oci", coord.Coordinates{Ecosystem: config.FormatOCI, Name: "app"}) // a blob: not a unit
	if n := tr.Pending(); n != 1 {
		t.Errorf("a blob was buffered (%d)", n)
	}
	var none *Tracker
	none.Download("npm", npm("a", "1"))
}

// failAfter fails every flush of touches after n of them.
type failAfter struct {
	Store
	n int
}

func (f *failAfter) TouchAccess(ctx context.Context, ts []meta.AccessTouch, res time.Duration) (int64, error) {
	if f.n == 0 {
		return 0, errors.New("db down")
	}
	f.n--
	return f.Store.TouchAccess(ctx, ts, res)
}

// TestFailedFlushCountsOnce fails a flush after its first chunk: the chunk
// written is not written again, the rest is, with what came since.
func TestFailedFlushCountsOnce(t *testing.T) {
	store := testutil.NewStore()
	fs := &failAfter{Store: store, n: 1}
	tr, _, _ := newTracker(t, fs, func(c *config.Access) { c.MaxPending = 10_000 })
	const units = meta.AccessChunk + 10
	for i := range units {
		tr.Download("npm", npm("a", strconv.Itoa(i)))
	}
	if err := tr.Flush(t.Context()); err == nil {
		t.Fatal("flush succeeded")
	}
	if n := tr.Pending(); n != 10 {
		t.Errorf("pending after a partly failed flush = %d, want 10", n)
	}
	for i := range units {
		tr.Download("npm", npm("a", strconv.Itoa(i)))
	}
	fs.n = -1
	if err := tr.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	ds, err := store.PackageDownloads(t.Context(), "npm", "a", 0)
	if err != nil || len(ds) != units {
		t.Fatalf("%d units counted, %v", len(ds), err)
	}
	for _, d := range ds {
		if d.Count != 2 {
			t.Errorf("%s counted %d times, want 2", d.Version, d.Count)
		}
	}
}
