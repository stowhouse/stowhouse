package scan

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var finding = meta.ScanFinding{ID: "CVE-2024-1", Package: "a", Version: "1.0.0", Severity: meta.SeverityHigh, FixedVersions: []string{"1.0.1"}}

func loopConfig() config.Scan {
	return config.Scan{Enabled: true, Interval: config.Duration(24 * time.Hour), PollInterval: config.Duration(time.Minute),
		Timeout: config.Duration(time.Minute), MaxOutputBytes: 1 << 20, Concurrency: 3}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newRescanner(t *testing.T, e *env, clk *clock, ds ...Driver) *Rescanner {
	t.Helper()
	r, err := New(Options{Config: loopConfig(), Store: e.store, Blobs: e.blobs, Drivers: ds, Now: clk.now,
		Metrics: NewMetrics(metrics.NewRegistry())})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func round(t *testing.T, r *Rescanner) RoundStats {
	t.Helper()
	st, err := r.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func results(t *testing.T, e *env, ids ...int64) []meta.ScanResult {
	t.Helper()
	rs, err := e.store.ListScanResults(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestRescanner(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	trivy, grype := newFakeDriver("trivy"), newFakeDriver("grype")
	grype.kind = "grype"
	trivy.set(func(f *fakeDriver) {
		f.report = Report{ScannerVersion: "0.58.1", Findings: []meta.ScanFinding{finding}}
	})
	r := newRescanner(t, e, clk, trivy, grype)

	a := e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	b := e.putSBOM(t, "npm:b@1.0.0", "b", "b")

	// New SBOMs are scanned by every scanner.
	if st := round(t, r); !st.Ran || st.Scanned != 4 || st.Failed != 0 {
		t.Fatalf("first round = %+v", st)
	}
	rs := results(t, e, a.ID)
	if len(rs) != 2 || rs[1].Scanner != "trivy" || rs[1].DBVersion != "db1" || rs[1].ScannerVersion != "0.58.1" ||
		len(rs[1].Findings) != 1 || !rs[1].ScannedAt.Equal(clk.now()) || rs[0].Driver != "grype" {
		t.Errorf("results of a = %+v", rs)
	}

	// Nothing changed: nothing is scanned.
	clk.add(time.Hour)
	if st := round(t, r); st.Scanned != 0 {
		t.Errorf("quiet round = %+v", st)
	}

	// A new SBOM is scanned alone.
	c := e.putSBOM(t, "npm:c@1.0.0", "c", "c")
	if st := round(t, r); st.Scanned != 2 || len(results(t, e, c.ID)) != 2 {
		t.Errorf("round after a new sbom = %+v", st)
	}

	// A new trivy database rescans everything trivy scanned, only.
	trivy.set(func(f *fakeDriver) { f.db = "db2" })
	if st := round(t, r); st.Scanned != 3 {
		t.Errorf("round after a database change = %+v", st)
	}
	if rs := results(t, e, b.ID); rs[1].DBVersion != "db2" || rs[0].DBVersion != "db1" {
		t.Errorf("results of b = %+v", rs)
	}

	// After the interval, everything is scanned again.
	clk.add(25 * time.Hour)
	if st := round(t, r); st.Scanned != 6 {
		t.Errorf("round after the interval = %+v", st)
	}
	if trivy.total() != 2+1+3+3 || grype.total() != 2+1+3 {
		t.Errorf("scans: trivy %d, grype %d", trivy.total(), grype.total())
	}
}

func TestRescannerFailures(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	d := newFakeDriver("trivy")
	r := newRescanner(t, e, clk, d)
	a := e.putSBOM(t, "npm:a@1.0.0", "a", "a")

	d.set(func(f *fakeDriver) { f.report = Report{Findings: []meta.ScanFinding{finding}} })
	round(t, r)
	gen, _ := e.store.ScanGeneration(context.Background())

	// A failed rescan keeps the findings and records the attempt.
	d.set(func(f *fakeDriver) { f.db, f.scanErr = "db2", errors.New("database \x00locked") })
	clk.add(time.Minute)
	if st := round(t, r); st.Failed != 1 || st.Scanned != 0 {
		t.Errorf("failing round = %+v", st)
	}
	rs := results(t, e, a.ID)
	if len(rs) != 1 || len(rs[0].Findings) != 1 || rs[0].Error != "database locked" || rs[0].AttemptDBVersion != "db2" ||
		!rs[0].AttemptedAt.Equal(clk.now()) || rs[0].DBVersion != "db1" {
		t.Errorf("after a failure = %+v", rs)
	}
	if g, _ := e.store.ScanGeneration(context.Background()); g != gen {
		t.Errorf("a failure moved the generation %d to %d", gen, g)
	}
	// It is not retried until the database or the interval moves.
	if st := round(t, r); st.Failed != 0 || st.Scanned != 0 {
		t.Errorf("retried at once: %+v", st)
	}

	// A database version that cannot be read reuses the last one read.
	d.set(func(f *fakeDriver) { f.dbErr, f.scanErr = errBoom, nil })
	if st := round(t, r); st.Scanned != 0 {
		t.Errorf("a failed version read rescanned: %+v", st)
	}
	// On a replica that never read one, it is unknown, which is no
	// change from db2: no full rescan until the interval passes.
	r2 := newRescanner(t, e, clk, d)
	if st := round(t, r2); st.Scanned != 0 || st.Failed != 0 {
		t.Errorf("unknown database round = %+v", st)
	}
	clk.add(25 * time.Hour)
	if st := round(t, r2); st.Scanned != 1 {
		t.Errorf("unknown database round after the interval = %+v", st)
	}
	if rs := results(t, e, a.ID); rs[0].DBVersion != "" || rs[0].Error != "" || rs[0].AttemptDBVersion != "db2" {
		t.Errorf("after an unknown-database scan = %+v", rs)
	}
}

func TestRescannerUnknownDatabaseNoChange(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	d := newFakeDriver("trivy")
	d.set(func(f *fakeDriver) { f.db, f.dbErr = "", errBoom })
	r := newRescanner(t, e, clk, d)
	e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	if st := round(t, r); st.Scanned != 1 {
		t.Fatalf("first round = %+v", st)
	}
	// The version is still unreadable: "" is no change from "".
	clk.add(time.Minute)
	if st := round(t, r); st.Scanned != 0 {
		t.Errorf("an unreadable version rescanned: %+v", st)
	}
}

func TestRescannerNeverScannedBackoff(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	d := newFakeDriver("trivy")
	d.set(func(f *fakeDriver) { f.scanErr = errBoom })
	r := newRescanner(t, e, clk, d)
	a := e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	if st := round(t, r); st.Failed != 1 {
		t.Fatalf("first round = %+v", st)
	}
	// Retries back off from the poll interval (1m in these tests):
	// due once more than 1m, 2m, 4m, ... have passed, and not only after
	// the 24h interval.
	for i, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		clk.add(wait)
		if st := round(t, r); st.Failed != 0 {
			t.Errorf("retry %d came early: %+v", i, st)
		}
		clk.add(time.Second)
		if st := round(t, r); st.Failed != 1 {
			t.Errorf("retry %d did not come after %s: %+v", i, wait, st)
		}
	}
	if rs := results(t, e, a.ID); rs[0].Failures != 4 {
		t.Errorf("failures = %d, want 4", rs[0].Failures)
	}
	// A success resets the count and the SBOM waits for the interval.
	d.set(func(f *fakeDriver) { f.scanErr = nil })
	clk.add(9 * time.Minute)
	if st := round(t, r); st.Scanned != 1 {
		t.Fatalf("success round = %+v", st)
	}
	if rs := results(t, e, a.ID); rs[0].Failures != 0 {
		t.Errorf("failures after success = %d", rs[0].Failures)
	}
	clk.add(time.Hour)
	if st := round(t, r); st.Scanned != 0 {
		t.Errorf("a scanned SBOM was retried before the interval: %+v", st)
	}
}

// TestRescannerNoTargets: a report with no targets for an SBOM that lists
// components is a failed scan, not a clean one.
func TestRescannerNoTargets(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	d := newFakeDriver("trivy")
	d.set(func(f *fakeDriver) { f.report = Report{Findings: []meta.ScanFinding{}, NoTargets: true} })
	r := newRescanner(t, e, clk, d)
	a := e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	if st := round(t, r); st.Failed != 1 || st.Scanned != 0 {
		t.Errorf("round = %+v", st)
	}
	if rs := results(t, e, a.ID); len(rs) != 1 || rs[0].Scanned() || !strings.Contains(rs[0].Error, "recognised none of the 1 components") {
		t.Errorf("results = %+v", rs)
	}
}

func TestRescannerDocumentMismatch(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Now()}
	d := newFakeDriver("trivy")
	sb := e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	// Another document under the recorded digest: a corrupt store.
	other := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	broken := &badBlobs{Store: e.blobs, data: other}
	r, err := New(Options{Config: loopConfig(), Store: e.store, Blobs: broken, Drivers: []Driver{d}, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if st := round(t, r); st.Failed != 1 || d.total() != 0 {
		t.Errorf("round = %+v, scans %d", st, d.total())
	}
	if rs := results(t, e, sb.ID); len(rs) != 1 || !strings.Contains(rs[0].Error, "is not the") {
		t.Errorf("results = %+v", rs)
	}
	broken.err = errBoom
	clk.add(48 * time.Hour)
	if st := round(t, r); st.Failed != 1 {
		t.Errorf("blob failure round = %+v", st)
	}
}

// badBlobs serves data, or err, for every Get.
type badBlobs struct {
	blob.Store
	data []byte
	err  error
}

func (b *badBlobs) Get(context.Context, blob.Digest) (io.ReadCloser, blob.Info, error) {
	if b.err != nil {
		return nil, blob.Info{}, b.err
	}
	return io.NopCloser(strings.NewReader(string(b.data))), blob.Info{Size: int64(len(b.data))}, nil
}

func TestRescannerLock(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Now()}
	for i := range 6 {
		e.putSBOM(t, "npm:p@1.0."+string(rune('0'+i)), "x"+string(rune('0'+i)), "c")
	}
	// Two replicas sharing the store: while one holds the lock, the
	// other's round does nothing; every SBOM is scanned once.
	d1, d2 := newFakeDriver("trivy"), newFakeDriver("trivy")
	block := make(chan struct{})
	d1.set(func(f *fakeDriver) { f.block = block })
	r1, r2 := newRescanner(t, e, clk, d1), newRescanner(t, e, clk, d2)
	done := make(chan RoundStats)
	go func() {
		st, _ := r1.Round(context.Background())
		done <- st
	}()
	for d1.total() == 0 {
		time.Sleep(time.Millisecond)
	}
	if st := round(t, r2); st.Ran {
		t.Errorf("second replica ran while the first held the lock: %+v", st)
	}
	close(block)
	if st := <-done; !st.Ran || st.Scanned != 6 {
		t.Errorf("first replica = %+v", st)
	}
	if st := round(t, r2); !st.Ran || st.Scanned != 0 || d2.total() != 0 {
		t.Errorf("second replica after = %+v, scans %d", st, d2.total())
	}

	// A lock that cannot be taken is an error; a round stopped by its
	// context reports nothing scanned.
	e.store.tryErr = errBoom
	if _, err := r2.Round(context.Background()); !errors.Is(err, errBoom) {
		t.Errorf("lock failure = %v", err)
	}
	e.store.tryErr = nil
}

func TestRescannerStopped(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Now()}
	e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	d := newFakeDriver("trivy")
	block := make(chan struct{})
	d.set(func(f *fakeDriver) { f.block = block })
	r := newRescanner(t, e, clk, d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	for d.total() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	// The canceled scan is not recorded as the SBOM's failure.
	rs, _ := e.store.ListScanResults(context.Background(), []int64{1})
	if len(rs) != 0 {
		t.Errorf("a canceled scan stored %+v", rs)
	}
}

func TestRescannerStoreFailure(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Now()}
	e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	d := newFakeDriver("trivy")
	fs := &failingScans{exclusiveStore: e.store}
	r, err := New(Options{Config: loopConfig(), Store: fs, Blobs: e.blobs, Drivers: []Driver{d}, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	fs.queueErr = errBoom
	if _, err := r.Round(context.Background()); !errors.Is(err, errBoom) {
		t.Errorf("queue failure = %v", err)
	}
	fs.queueErr, fs.putErr = nil, errBoom
	if _, err := r.Round(context.Background()); !errors.Is(err, errBoom) {
		t.Errorf("put failure = %v", err)
	}
	d.set(func(f *fakeDriver) { f.scanErr = errors.New("bad") })
	fs.putErr, fs.failErr = nil, errBoom
	if _, err := r.Round(context.Background()); !errors.Is(err, errBoom) {
		t.Errorf("record failure = %v", err)
	}
	// An SBOM removed while it was scanned is skipped quietly.
	fs.failErr = meta.ErrNotFound
	if st, err := r.Round(context.Background()); err != nil || st.Failed != 1 {
		t.Errorf("removed during a failed scan = %+v, %v", st, err)
	}
	d.set(func(f *fakeDriver) { f.scanErr = nil })
	fs.failErr, fs.putErr = nil, meta.ErrNotFound
	if st, err := r.Round(context.Background()); err != nil || st.Failed != 1 {
		t.Errorf("removed during a scan = %+v, %v", st, err)
	}
	// The stale queue failing is reported too.
	fs.putErr, fs.staleErr = nil, errBoom
	if _, err := r.Round(context.Background()); !errors.Is(err, errBoom) {
		t.Errorf("stale queue failure = %v", err)
	}
}

// failingScans fails the scan store's methods on demand.
type failingScans struct {
	*exclusiveStore
	queueErr, staleErr, putErr, failErr error
}

func (f *failingScans) ScanQueue(ctx context.Context, q meta.ScanQueueQuery) ([]meta.SBOM, error) {
	if q.Unscanned && f.queueErr != nil {
		return nil, f.queueErr
	}
	if !q.Unscanned && f.staleErr != nil {
		return nil, f.staleErr
	}
	return f.exclusiveStore.ScanQueue(ctx, q)
}

func (f *failingScans) PutScanResult(ctx context.Context, r meta.ScanResult) (meta.ScanResult, error) {
	if f.putErr != nil {
		return meta.ScanResult{}, f.putErr
	}
	return f.exclusiveStore.PutScanResult(ctx, r)
}

func (f *failingScans) RecordScanFailure(ctx context.Context, x meta.ScanFailure) error {
	if f.failErr != nil {
		return f.failErr
	}
	return f.exclusiveStore.RecordScanFailure(ctx, x)
}

func TestNewRescanner(t *testing.T) {
	e := newEnv(t)
	if _, err := New(Options{Config: loopConfig()}); err == nil {
		t.Error("no store accepted")
	}
	cfg := loopConfig()
	cfg.Concurrency = 0
	if _, err := New(Options{Config: cfg, Store: e.store, Blobs: e.blobs}); err == nil {
		t.Error("zero concurrency accepted")
	}
	cfg = loopConfig()
	cfg.Scanners = []config.Scanner{{Name: "x", Driver: "clair", Path: "/x"}}
	if _, err := New(Options{Config: cfg, Store: e.store, Blobs: e.blobs}); err == nil {
		t.Error("unknown driver accepted")
	}
	cfg.Scanners = []config.Scanner{{Name: "t", Driver: "trivy", Path: "/t"}}
	r, err := New(Options{Config: cfg, Store: e.store, Blobs: e.blobs})
	if err != nil || len(r.drivers) != 1 {
		t.Errorf("New = %+v, %v", r, err)
	}
}

// TestRescannerFullRescan covers the full rescan an admin asks for (ADR
// 0055): one round rescans every SBOM with every scanner though neither
// the databases nor the interval moved, a failed scan counts as worked
// through, and the request is finished once.
func TestRescannerFullRescan(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	trivy, grype := newFakeDriver("trivy"), newFakeDriver("grype")
	grype.kind = "grype"
	r := newRescanner(t, e, clk, trivy, grype)
	e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	e.putSBOM(t, "npm:b@1.0.0", "b", "b")
	if st := round(t, r); st.Scanned != 4 || st.Full || st.FullDone {
		t.Fatalf("first round = %+v", st)
	}
	clk.add(time.Hour)
	if st := round(t, r); st.Scanned != 0 {
		t.Fatalf("quiet round = %+v", st)
	}

	req, ok, err := e.store.RequestRescan(ctx, "alice", clk.now())
	if err != nil || !ok {
		t.Fatalf("RequestRescan = %+v, %v, %v", req, ok, err)
	}
	grype.set(func(f *fakeDriver) { f.scanErr = errBoom })
	clk.add(time.Minute)
	if st := round(t, r); !st.Full || !st.FullDone || st.Scanned != 2 || st.Failed != 2 {
		t.Errorf("full round = %+v, want 2 scanned, 2 failed, done", st)
	}
	state, err := e.store.RescanState(ctx)
	if err != nil || state.Pending() || !state.FinishedAt.Equal(clk.now()) || state.RequestedBy != "alice" {
		t.Errorf("state after the full round = %+v, %v", state, err)
	}
	// The next round is an ordinary one.
	grype.set(func(f *fakeDriver) { f.scanErr = nil })
	clk.add(time.Minute)
	if st := round(t, r); st.Full || st.Scanned != 0 || st.Failed != 0 {
		t.Errorf("round after the full rescan = %+v", st)
	}

	// A request from a replica whose clock is ahead of the scanning one
	// is still worked through once, not once per round.
	if _, ok, err := e.store.RequestRescan(ctx, "bob", clk.now().Add(10*time.Minute)); err != nil || !ok {
		t.Fatalf("second RequestRescan: %v, %v", ok, err)
	}
	if st := round(t, r); !st.FullDone || st.Scanned != 4 {
		t.Errorf("full round for a request from the future = %+v", st)
	}
	if st := round(t, r); st.Full || st.Scanned != 0 {
		t.Errorf("round after it = %+v", st)
	}
}

// TestRescannerFullRescanStaysPending keeps the request pending when the
// round could not get through: the next round takes it up again.
func TestRescannerFullRescanStaysPending(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	d := newFakeDriver("trivy")
	r := newRescanner(t, e, clk, d)
	a := e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	round(t, r)
	clk.add(time.Hour)
	if _, ok, err := e.store.RequestRescan(ctx, "alice", clk.now()); err != nil || !ok {
		t.Fatal(ok, err)
	}
	// A result that cannot be stored stops the round.
	e.store.failPut = errBoom
	clk.add(time.Minute)
	if st, err := r.Round(ctx); err == nil || st.FullDone {
		t.Errorf("round with a failing store = %+v, %v; want an error and not done", st, err)
	}
	if state, _ := e.store.RescanState(ctx); !state.Pending() {
		t.Errorf("state after a failed round = %+v, want pending", state)
	}
	e.store.failPut = nil
	clk.add(time.Minute)
	if st := round(t, r); !st.FullDone || st.Scanned != 1 {
		t.Errorf("retry round = %+v", st)
	}
	if rs := results(t, e, a.ID); len(rs) != 1 || !rs[0].ScannedAt.Equal(clk.now()) {
		t.Errorf("results = %+v", rs)
	}
}

// TestRescannerRecordsRuns: a failed round is on record without its error.
func TestRescannerRecordsRuns(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: time.Now()}
	fs := &failingScans{exclusiveStore: e.store, queueErr: errBoom}
	store := testutil.NewStore()
	r, err := New(Options{Config: loopConfig(), Store: fs, Blobs: e.blobs, Drivers: []Driver{newFakeDriver("trivy")}, Now: clk.now, Jobs: jobs.NewRecorder(store, nil)})
	if err != nil {
		t.Fatal(err)
	}
	e.putSBOM(t, "npm:a@1.0.0", "a", "a")
	for _, failed := range []bool{true, false} {
		if _, err := r.Round(t.Context()); (err != nil) != failed {
			t.Fatalf("Round = %v, want an error: %t", err, failed)
		}
		m, err := store.ListJobRuns(t.Context())
		if got, ok := m[jobs.Rescan]; err != nil || !ok || got.Failed != failed || strings.Contains(got.Error, errBoom.Error()) {
			t.Errorf("recorded %+v, %v", m, err)
		}
		fs.queueErr = nil
	}
}
