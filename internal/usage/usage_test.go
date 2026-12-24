package usage

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func repos() []config.Repository {
	return []config.Repository{
		{Name: "npm-int", Type: config.TypeHosted, Format: config.FormatNPM, Quota: &config.RepositoryQuota{MaxBytes: 100}},
		{Name: "npm-proxy", Type: config.TypeProxy, Format: config.FormatNPM, Cache: &config.RepositoryCache{MaxBytes: 50}},
		{Name: "oci", Type: config.TypeHosted, Format: config.FormatOCI},
		{Name: "all", Type: config.TypeGroup, Format: config.FormatNPM},
	}
}

func publish(t *testing.T, s *testutil.Store, repo, content string) {
	t.Helper()
	d := blob.Sum([]byte(content))
	_, err := s.PutHosted(context.Background(), meta.HostedPublish{Repo: repo, Name: "p",
		Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{{Path: "p/-/p-1.0.0.tgz", Digest: d, Size: int64(len(content)), ContentType: "x",
			SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, s, d)}},
		Actor: "ci", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, s *testutil.Store, content string) blob.Digest {
	t.Helper()
	d := blob.Sum([]byte(content))
	err := s.LinkOCIBlob(context.Background(), meta.OCIBlobLink{Repo: "oci", Name: "img", Digest: d,
		Size: int64(len(content)), CreatedAt: t0, CreatedBy: "ci", Pin: testutil.PinBlob(t, s, d)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newUsage(t *testing.T, o Options) *Usage {
	t.Helper()
	if o.Repositories == nil {
		o.Repositories = repos
	}
	u, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestNewRequiresStoreAndRepositories(t *testing.T) {
	if _, err := New(Options{Repositories: repos}); err == nil {
		t.Error("New without a store succeeded")
	}
	if _, err := New(Options{Store: testutil.NewStore()}); err == nil {
		t.Error("New without repositories succeeded")
	}
}

func TestListAndGet(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	publish(t, s, "gone", "abc")
	// An empty row of a repository no longer configured is not listed.
	if _, _, err := s.ReconcileUsage(ctx, "removed", t0); err != nil {
		t.Fatal(err)
	}
	u := newUsage(t, Options{Store: s})
	es, err := u.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Repo)
	}
	// Every configured repository but the group, and one that holds
	// content without a configuration, by name.
	if got := strings.Join(names, ","); got != "gone,npm-int,npm-proxy,oci" {
		t.Fatalf("List names = %s", got)
	}
	byName := map[string]Entry{}
	for _, e := range es {
		byName[e.Repo] = e
	}
	if e := byName["npm-int"]; e.Bytes != 10 || e.Files != 1 || e.LimitBytes != 100 || e.LimitKind != KindQuota || e.ReconciledAt != nil {
		t.Errorf("npm-int = %+v", e)
	}
	if e := byName["npm-proxy"]; e.Bytes != 0 || e.LimitBytes != 50 || e.LimitKind != KindCache {
		t.Errorf("npm-proxy = %+v", e)
	}
	if e := byName["gone"]; e.Bytes != 3 || e.LimitKind != "" {
		t.Errorf("gone = %+v", e)
	}
	if e := byName["oci"]; e.LimitBytes != 0 || e.LimitKind != "" {
		t.Errorf("oci = %+v", e)
	}
	e, err := u.Get(ctx, "npm-int")
	if err != nil || e.Bytes != 10 || e.LimitKind != KindQuota {
		t.Fatalf("Get = %+v, %v", e, err)
	}
	e, err = u.Get(ctx, "unknown")
	if err != nil || e.Bytes != 0 || e.LimitKind != "" {
		t.Fatalf("Get(unknown) = %+v, %v", e, err)
	}
}

func TestLimitOfIgnoresMisplacedBlocks(t *testing.T) {
	// Validation refuses these; the reader must not report them anyway.
	for _, r := range []config.Repository{
		{Type: config.TypeProxy, Quota: &config.RepositoryQuota{MaxBytes: 5}},
		{Type: config.TypeHosted, Cache: &config.RepositoryCache{MaxBytes: 5}},
		{Type: config.TypeHosted, Quota: &config.RepositoryQuota{}},
	} {
		if n, k := limitOf(r); n != 0 || k != "" {
			t.Errorf("limitOf(%+v) = %d %q", r, n, k)
		}
	}
}

// failingStore fails the call its fields name.
type failingStore struct {
	*testutil.Store
	list, get, reconcile, unsized, setSize, lock, namespaces error
	busy                                                     bool
}

func (f *failingStore) ListNamespaceUsage(ctx context.Context, repo string) ([]meta.NamespaceUsage, error) {
	if f.namespaces != nil {
		return nil, f.namespaces
	}
	return f.Store.ListNamespaceUsage(ctx, repo)
}

func (f *failingStore) GetNamespaceUsage(ctx context.Context, repo, ns string) (meta.NamespaceUsage, error) {
	if f.namespaces != nil {
		return meta.NamespaceUsage{}, f.namespaces
	}
	return f.Store.GetNamespaceUsage(ctx, repo, ns)
}

func (f *failingStore) ListUsage(ctx context.Context) ([]meta.RepoUsage, error) {
	if f.list != nil {
		return nil, f.list
	}
	return f.Store.ListUsage(ctx)
}

func (f *failingStore) GetUsage(ctx context.Context, repo string) (meta.RepoUsage, error) {
	if f.get != nil {
		return meta.RepoUsage{}, f.get
	}
	return f.Store.GetUsage(ctx, repo)
}

func (f *failingStore) ReconcileUsage(ctx context.Context, repo string, now time.Time) (meta.RepoUsage, meta.RepoUsage, error) {
	if f.reconcile != nil {
		return meta.RepoUsage{}, meta.RepoUsage{}, f.reconcile
	}
	return f.Store.ReconcileUsage(ctx, repo, now)
}

func (f *failingStore) UnsizedBlobLinks(ctx context.Context, after meta.UnsizedBlobLink, limit int) ([]meta.UnsizedBlobLink, error) {
	if f.unsized != nil {
		return nil, f.unsized
	}
	return f.Store.UnsizedBlobLinks(ctx, after, limit)
}

func (f *failingStore) SetBlobLinkSize(ctx context.Context, l meta.UnsizedBlobLink, size int64) error {
	if f.setSize != nil {
		return f.setSize
	}
	return f.Store.SetBlobLinkSize(ctx, l, size)
}

func (f *failingStore) TryLock(ctx context.Context, name string) (func(), bool, error) {
	if f.lock != nil {
		return nil, false, f.lock
	}
	if f.busy {
		return nil, false, nil
	}
	return f.Store.TryLock(ctx, name)
}

func TestListAndGetFailures(t *testing.T) {
	boom := errors.New("boom")
	u := newUsage(t, Options{Store: &failingStore{Store: testutil.NewStore(), list: boom, get: boom}})
	if _, err := u.List(context.Background()); !errors.Is(err, boom) {
		t.Errorf("List = %v", err)
	}
	if _, err := u.Get(context.Background(), "x"); !errors.Is(err, boom) {
		t.Errorf("Get = %v", err)
	}
}

// blobs is a Stater over a map of sizes.
type blobs map[blob.Digest]int64

func (b blobs) Stat(_ context.Context, d blob.Digest) (blob.Info, error) {
	n, ok := b[d]
	if !ok {
		return blob.Info{}, blob.ErrNotFound
	}
	return blob.Info{Digest: d, Size: n}, nil
}

func TestReconcileMeasuresAndRecomputes(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	sizes := blobs{}
	// More than a page of unmeasured links, one of whose blobs is gone.
	for i := range measureBatch + 3 {
		c := strings.Repeat("l", i+1)
		d := link(t, s, c)
		if !s.UnsizeBlobLink("oci", "img", d) {
			t.Fatal("UnsizeBlobLink failed")
		}
		if i != 7 {
			sizes[d] = int64(len(c))
		}
	}
	reg := metrics.NewRegistry()
	var logs bytes.Buffer
	u := newUsage(t, Options{Store: s, Blobs: sizes, Metrics: reg, Now: func() time.Time { return t0 },
		Logger: testLogger(&logs)})
	rep, err := u.Reconcile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Measured != measureBatch+2 || rep.Unmeasured != 1 {
		t.Fatalf("report = %+v", rep)
	}
	// The in-memory store computes usage, so it never drifts.
	if rep.Repos != 3 || len(rep.Corrections) != 0 {
		t.Fatalf("report = %+v, want 3 repositories and no correction", rep)
	}
	var want int64
	for _, n := range sizes {
		want += n
	}
	e, err := u.Get(ctx, "oci")
	if err != nil || e.Bytes != want || e.ReconciledAt == nil || !e.ReconciledAt.Equal(t0) {
		t.Fatalf("oci after reconcile = %+v, %v; want %d bytes", e, err, want)
	}
	if !strings.Contains(logs.String(), "cannot measure") {
		t.Errorf("no log of the missing blob: %s", logs.String())
	}
	out := scrape(reg)
	for _, line := range []string{
		`stowhouse_usage_reconcile_runs_total{result="success"} 1`,
		`stowhouse_repository_usage_bytes{repo="npm-int"} 10`,
		`stowhouse_repository_quota_bytes{repo="npm-int",kind="quota"} 100`,
		`stowhouse_repository_quota_bytes{repo="npm-proxy",kind="cache"} 50`,
	} {
		if !strings.Contains(out, line) {
			t.Errorf("metrics lack %s:\n%s", line, out)
		}
	}
}

// driftStore reports a different usage before every reconcile, as a
// store whose counters drifted.
type driftStore struct{ *testutil.Store }

func (d driftStore) ReconcileUsage(ctx context.Context, repo string, now time.Time) (meta.RepoUsage, meta.RepoUsage, error) {
	before, after, err := d.Store.ReconcileUsage(ctx, repo, now)
	if repo == "npm-int" {
		before.Bytes, before.Files = before.Bytes+7, before.Files+1
	}
	return before, after, err
}

func TestReconcileReportsCorrections(t *testing.T) {
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	reg := metrics.NewRegistry()
	var logs bytes.Buffer
	u := newUsage(t, Options{Store: driftStore{s}, Metrics: reg, Logger: testLogger(&logs)})
	rep, err := u.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Corrections) != 1 || rep.Corrections[0].Repo != "npm-int" || rep.Corrections[0].BytesDrift != -7 || rep.Corrections[0].FilesDrift != -1 {
		t.Fatalf("corrections = %+v", rep.Corrections)
	}
	if !strings.Contains(scrape(reg), `stowhouse_usage_reconcile_corrections_total{repo="npm-int"} 1`) {
		t.Error("no correction counted")
	}
	if !strings.Contains(logs.String(), "corrected drifted usage") {
		t.Errorf("no log of the correction: %s", logs.String())
	}
}

func TestReconcileFailures(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name string
		fs   failingStore
		want error
	}{
		{"lock", failingStore{lock: boom}, boom},
		{"busy", failingStore{busy: true}, ErrBusy},
		{"unsized", failingStore{unsized: boom}, boom},
		{"list", failingStore{list: boom}, boom},
		{"reconcile", failingStore{reconcile: boom}, boom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testutil.NewStore()
			fs := tc.fs
			fs.Store = s
			reg := metrics.NewRegistry()
			u := newUsage(t, Options{Store: &fs, Blobs: blobs{}, Metrics: reg})
			if _, err := u.Reconcile(context.Background()); !errors.Is(err, tc.want) {
				t.Fatalf("Reconcile = %v, want %v", err, tc.want)
			}
			if !errors.Is(tc.want, ErrBusy) && !strings.Contains(scrape(reg), `stowhouse_usage_reconcile_runs_total{result="error"} 1`) {
				t.Error("the failed run is not counted")
			}
		})
	}
	t.Run("set size", func(t *testing.T) {
		s := testutil.NewStore()
		d := link(t, s, "abc")
		s.UnsizeBlobLink("oci", "img", d)
		u := newUsage(t, Options{Store: &failingStore{Store: s, setSize: boom}, Blobs: blobs{d: 3}})
		if _, err := u.Reconcile(context.Background()); !errors.Is(err, boom) {
			t.Fatalf("Reconcile = %v", err)
		}
	})
	t.Run("refresh after reconcile", func(t *testing.T) {
		// A refresh that fails after a good reconcile is logged, not
		// returned.
		var logs bytes.Buffer
		fs := &countingStore{Store: testutil.NewStore(), failListAfter: 1}
		u := newUsage(t, Options{Store: fs, Metrics: metrics.NewRegistry(), Logger: testLogger(&logs)})
		if _, err := u.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(logs.String(), "refreshing the gauges") {
			t.Errorf("no log of the failed refresh: %s", logs.String())
		}
	})
}

// countingStore fails ListUsage after failListAfter calls.
type countingStore struct {
	*testutil.Store
	mu            sync.Mutex
	calls         int
	failListAfter int
}

func (c *countingStore) ListUsage(ctx context.Context) ([]meta.RepoUsage, error) {
	c.mu.Lock()
	c.calls++
	n := c.calls
	c.mu.Unlock()
	if n > c.failListAfter {
		return nil, errors.New("list failed")
	}
	return c.Store.ListUsage(ctx)
}

func TestReconcileWithoutBlobsLeavesLinksUnmeasured(t *testing.T) {
	s := testutil.NewStore()
	d := link(t, s, "abc")
	s.UnsizeBlobLink("oci", "img", d)
	u := newUsage(t, Options{Store: s})
	rep, err := u.Reconcile(context.Background())
	if err != nil || rep.Measured != 0 {
		t.Fatalf("Reconcile = %+v, %v", rep, err)
	}
	if left, _ := s.UnsizedBlobLinks(context.Background(), meta.UnsizedBlobLink{}, 0); len(left) != 1 {
		t.Fatalf("unsized = %+v", left)
	}
}

func TestRefreshRemovesStaleSeries(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	current := repos()
	reg := metrics.NewRegistry()
	u := newUsage(t, Options{Store: s, Metrics: reg, Repositories: func() []config.Repository { return current }})
	if err := u.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if out := scrape(reg); !strings.Contains(out, `stowhouse_repository_usage_bytes{repo="oci"} 0`) {
		t.Fatalf("no oci series:\n%s", out)
	}
	// npm-int loses its quota, npm-proxy's budget changes, and oci,
	// which holds nothing, leaves the configuration.
	current = []config.Repository{
		{Name: "npm-int", Type: config.TypeHosted, Format: config.FormatNPM},
		{Name: "npm-proxy", Type: config.TypeProxy, Format: config.FormatNPM, Cache: &config.RepositoryCache{MaxBytes: 60}},
	}
	if err := u.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	out := scrape(reg)
	for _, gone := range []string{`repo="oci"`, `stowhouse_repository_quota_bytes{repo="npm-int"`} {
		if strings.Contains(out, gone) {
			t.Errorf("stale series %s remains:\n%s", gone, out)
		}
	}
	for _, kept := range []string{`stowhouse_repository_usage_bytes{repo="npm-int"} 10`, `stowhouse_repository_quota_bytes{repo="npm-proxy",kind="cache"} 60`} {
		if !strings.Contains(out, kept) {
			t.Errorf("series %s missing:\n%s", kept, out)
		}
	}
	// Without metrics a refresh does nothing.
	if err := newUsage(t, Options{Store: s}).Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	// A failing read is returned.
	bad := newUsage(t, Options{Store: &failingStore{Store: s, list: errors.New("boom")}, Metrics: metrics.NewRegistry()})
	if err := bad.Refresh(ctx); err == nil {
		t.Fatal("Refresh with a failing store succeeded")
	}
}

func TestRunRefreshesAndReconciles(t *testing.T) {
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	reg := metrics.NewRegistry()
	var logs syncBuffer
	u := newUsage(t, Options{Store: s, Metrics: reg, Interval: 5 * time.Millisecond, Logger: testLogger(&logs)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(scrape(reg), `stowhouse_usage_reconcile_runs_total{result="success"}`) {
		if time.Now().After(deadline) {
			t.Fatal("no scheduled reconcile ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(scrape(reg), `stowhouse_repository_usage_bytes{repo="npm-int"} 10`) {
		t.Error("Run did not refresh the gauges")
	}
}

func TestTickLogsFailures(t *testing.T) {
	ctx := context.Background()
	var logs bytes.Buffer
	boom := errors.New("boom")
	u := newUsage(t, Options{Store: &failingStore{Store: testutil.NewStore(), list: boom}, Metrics: metrics.NewRegistry(), Logger: testLogger(&logs)})
	u.tick(ctx, false)
	u.tick(ctx, true)
	busy := newUsage(t, Options{Store: &failingStore{Store: testutil.NewStore(), busy: true}, Logger: testLogger(&logs)})
	busy.tick(ctx, true)
	for _, want := range []string{"refreshing the gauges", "reconcile failed", "another replica is reconciling"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %q: %s", want, logs.String())
		}
	}
}

// TestRunWithoutInterval only refreshes.
func TestRunWithoutInterval(t *testing.T) {
	u := newUsage(t, Options{Store: testutil.NewStore()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u.Run(ctx)
}

func TestNilMetricsRecordNothing(*testing.T) {
	var m *usageMetrics
	m.corrected("x")
	m.ran("success")
}
