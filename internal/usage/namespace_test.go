package usage

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func nsRepos(limits map[string]int64) func() []config.Repository {
	return func() []config.Repository {
		return []config.Repository{
			{Name: "npm-ns", Type: config.TypeHosted, Format: config.FormatNPM, Quota: &config.RepositoryQuota{Namespaces: limits}},
			{Name: "npm-plain", Type: config.TypeHosted, Format: config.FormatNPM},
			// Validation refuses namespaces on a proxy; the reader must
			// not report them anyway.
			{Name: "npm-proxy", Type: config.TypeProxy, Format: config.FormatNPM, Quota: &config.RepositoryQuota{Namespaces: limits}},
		}
	}
}

func publishNamed(t *testing.T, s *testutil.Store, repo, name, content string) {
	t.Helper()
	d := blob.Sum([]byte(content))
	_, err := s.PutHosted(context.Background(), meta.HostedPublish{Repo: repo, Name: name,
		Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{{Path: name + "/-/p-1.0.0.tgz", Digest: d, Size: int64(len(content)), ContentType: "x",
			SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, s, d)}},
		Actor: "ci", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
}

// TestNamespaces: List carries the namespaces that have a limit, Get
// every namespace that holds something as well, and the gauges follow
// List.
func TestNamespaces(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	publishNamed(t, s, "npm-ns", "@acme/a", "01234")
	publishNamed(t, s, "npm-ns", "@acme/b", "012")
	publishNamed(t, s, "npm-ns", "@free/a", "0123456")
	publishNamed(t, s, "npm-ns", "plain", "01")
	publishNamed(t, s, "npm-plain", "@acme/a", "0")
	limits := map[string]int64{"@acme": 10, "@empty": 20}
	reg := metrics.NewRegistry()
	u := newUsage(t, Options{Store: s, Metrics: reg, Repositories: func() []config.Repository { return nsRepos(limits)() }})
	es, err := u.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Entry{}
	for _, e := range es {
		by[e.Repo] = e
	}
	want := []NamespaceEntry{{Namespace: "@acme", Bytes: 8, Files: 2, LimitBytes: 10}, {Namespace: "@empty", LimitBytes: 20}}
	if got := by["npm-ns"].Namespaces; !reflect.DeepEqual(got, want) {
		t.Errorf("List namespaces of npm-ns = %+v, want %+v", got, want)
	}
	for _, repo := range []string{"npm-plain", "npm-proxy"} {
		if got := by[repo].Namespaces; got == nil || len(got) != 0 {
			t.Errorf("List namespaces of %s = %#v, want an empty list", repo, got)
		}
	}
	e, err := u.Get(ctx, "npm-ns")
	if err != nil {
		t.Fatal(err)
	}
	want = []NamespaceEntry{{Namespace: "@acme", Bytes: 8, Files: 2, LimitBytes: 10}, {Namespace: "@empty", LimitBytes: 20},
		{Namespace: "@free", Bytes: 7, Files: 1}}
	if !reflect.DeepEqual(e.Namespaces, want) || e.Bytes != 17 {
		t.Errorf("Get namespaces = %+v, want %+v", e.Namespaces, want)
	}
	if e, err := u.Get(ctx, "unknown"); err != nil || e.Namespaces == nil || len(e.Namespaces) != 0 {
		t.Errorf("Get(unknown) = %+v, %v", e, err)
	}

	if err := u.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	out := scrape(reg)
	for _, line := range []string{
		`stowhouse_repository_namespace_usage_bytes{repo="npm-ns",namespace="@acme"} 8`,
		`stowhouse_repository_namespace_usage_files{repo="npm-ns",namespace="@acme"} 2`,
		`stowhouse_repository_namespace_quota_bytes{repo="npm-ns",namespace="@acme"} 10`,
		`stowhouse_repository_namespace_usage_bytes{repo="npm-ns",namespace="@empty"} 0`,
		`stowhouse_repository_namespace_quota_bytes{repo="npm-ns",namespace="@empty"} 20`,
	} {
		if !strings.Contains(out, line) {
			t.Errorf("metrics lack %s:\n%s", line, out)
		}
	}
	// A namespace without a limit has no series, whatever it holds.
	if strings.Contains(out, `namespace="@free"`) || strings.Contains(out, `repo="npm-plain",namespace`) {
		t.Errorf("series of a namespace without a limit:\n%s", out)
	}
	// A limit that goes away takes its series with it, and so does a
	// repository that leaves the configuration.
	limits = map[string]int64{"@acme": 11}
	if err := u.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	out = scrape(reg)
	if strings.Contains(out, `namespace="@empty"`) || !strings.Contains(out, `stowhouse_repository_namespace_quota_bytes{repo="npm-ns",namespace="@acme"} 11`) {
		t.Errorf("series after the limits changed:\n%s", out)
	}
	limits = nil
	if err := u.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if out = scrape(reg); strings.Contains(out, `namespace="`) {
		t.Errorf("namespace series remain without limits:\n%s", out)
	}
}

func TestNamespacesFailures(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	limits := map[string]int64{"@acme": 10}
	u := newUsage(t, Options{Store: &failingStore{Store: testutil.NewStore(), namespaces: boom}, Repositories: nsRepos(limits)})
	if _, err := u.List(ctx); !errors.Is(err, boom) {
		t.Errorf("List = %v", err)
	}
	if _, err := u.Get(ctx, "npm-ns"); !errors.Is(err, boom) {
		t.Errorf("Get = %v", err)
	}
	if _, err := u.Namespaces(ctx, "npm-ns"); !errors.Is(err, boom) {
		t.Errorf("Namespaces = %v", err)
	}
}

// TestMeasurePending: blob links without a size are measured between
// reconciles, without recomputing any repository.
func TestMeasurePending(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	sizes := blobs{}
	var gone blob.Digest
	for i, c := range []string{"aaaa", "bb", "c"} {
		d := link(t, s, c)
		if !s.UnsizeBlobLink("oci", "img", d) {
			t.Fatal("UnsizeBlobLink failed")
		}
		if i == 2 {
			gone = d
			continue
		}
		sizes[d] = int64(len(c))
	}
	var logs bytes.Buffer
	now := t0
	u := newUsage(t, Options{Store: s, Blobs: sizes, Now: func() time.Time { return now }, Logger: testLogger(&logs)})
	rep, err := u.MeasurePending(ctx)
	if err != nil || rep.Measured != 2 || rep.Unmeasured != 1 || rep.Repos != 0 {
		t.Fatalf("MeasurePending = %+v, %v", rep, err)
	}
	if e, err := u.Get(ctx, "oci"); err != nil || e.Bytes != 6 || e.ReconciledAt != nil {
		t.Fatalf("oci = %+v, %v; want 6 bytes and no reconcile", e, err)
	}
	// What is left cannot be measured: Run's pass backs off, and looks
	// again once the time has passed.
	stats := &countingStater{Stater: sizes}
	u.blobs = stats
	u.measurePending(ctx)
	u.measurePending(ctx)
	if stats.n != 1 {
		t.Errorf("stats after a pass that measured nothing = %d, want 1", stats.n)
	}
	sizes[gone] = 1
	now = now.Add(measureBackoff)
	u.measurePending(ctx)
	if links, err := s.UnsizedBlobLinks(ctx, meta.UnsizedBlobLink{}, 0); err != nil || len(links) != 0 {
		t.Fatalf("UnsizedBlobLinks = %+v, %v; want none", links, err)
	}
	if !strings.Contains(logs.String(), "measured blob links") {
		t.Errorf("no log of the measured links: %s", logs.String())
	}
	// Nothing to measure: no lock is taken and nothing is read.
	n := stats.n
	busy := newUsage(t, Options{Store: &failingStore{Store: s, lock: errors.New("boom")}, Blobs: stats})
	if rep, err := busy.MeasurePending(ctx); err != nil || rep.Measured != 0 || stats.n != n {
		t.Errorf("MeasurePending with nothing to measure = %+v, %v", rep, err)
	}
	// Without a blob store nothing is measured.
	if rep, err := newUsage(t, Options{Store: s}).MeasurePending(ctx); err != nil || rep.Measured != 0 {
		t.Errorf("MeasurePending without blobs = %+v, %v", rep, err)
	}
}

func TestMeasurePendingFailures(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	s := testutil.NewStore()
	d := link(t, s, "abc")
	s.UnsizeBlobLink("oci", "img", d)
	sizes := blobs{d: 3}
	for name, f := range map[string]*failingStore{
		"lock": {Store: s, lock: boom}, "set": {Store: s, setSize: boom}, "read": {Store: s, unsized: boom},
	} {
		var logs bytes.Buffer
		u := newUsage(t, Options{Store: f, Blobs: sizes, Logger: testLogger(&logs)})
		if _, err := u.MeasurePending(ctx); !errors.Is(err, boom) {
			t.Errorf("%s: MeasurePending = %v", name, err)
		}
		u.measurePending(ctx)
		if !strings.Contains(logs.String(), "measuring blob links") {
			t.Errorf("%s: no log: %s", name, logs.String())
		}
	}
	// Another replica holds the lock: skipped, not an error.
	u := newUsage(t, Options{Store: &failingStore{Store: s, busy: true}, Blobs: sizes})
	if rep, err := u.MeasurePending(ctx); err != nil || rep.Measured != 0 {
		t.Errorf("MeasurePending while busy = %+v, %v", rep, err)
	}
}

type countingStater struct {
	Stater
	n int
}

func (c *countingStater) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	c.n++
	return c.Stater.Stat(ctx, d)
}
