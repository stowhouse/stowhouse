package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func newJSONLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }

func fakeOptions(cfg *config.Config, store *fakeStore) Options {
	return Options{
		Config:   cfg,
		Version:  "test-build",
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
	}
}

// TestServeWithFakeStore boots the whole node on loopback with the
// in-memory metadata store, against the fake registries, and checks the
// routes, policy refusals, audit log, metrics and shutdown.
func TestServeWithFakeStore(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.config(t, "public"), store))
	scenario(t, r)

	if err := r.stop(t); err != nil {
		t.Fatalf("Serve returned %v after cancel", err)
	}
	if !store.Closed() {
		t.Error("metadata store not closed at shutdown")
	}
	if rows, _ := store.ListAudit(t.Context(), meta.AuditFilter{}); len(rows) == 0 {
		t.Error("audit rows were not flushed to the store at shutdown")
	}
	if strings.Contains(r.logs.String(), "STOWHOUSE_SERVER_TEST_DSN=") {
		t.Error("logs mention the DSN variable's value")
	}
}

func TestReadiness(t *testing.T) {
	synced := meta.FeedState{LastSuccess: time.Now(), LastAttempt: time.Now()}
	tests := []struct {
		name    string
		mutate  func(*config.Config)
		store   func(*fakeStore)
		want    int
		problem string
		absent  string
		failed  string // the check label counted once, if any
		logged  string // in the log, once however often /readyz is asked
	}{
		{name: "all synced", store: syncAll(synced), want: 200},
		{name: "never synced", want: 503, problem: "osv PyPI: never synced", failed: checkOSV},
		{
			name: "attempted but failed", want: 503, problem: "osv npm: never synced; the last attempt failed", absent: "boom", failed: checkOSV,
			store: func(s *fakeStore) {
				_ = s.PutFeedState(context.Background(), meta.FeedState{Ecosystem: "npm", LastAttempt: time.Now(), LastError: "boom"})
			},
		},
		{name: "metadata store down", store: chain(syncAll(synced), func(s *fakeStore) { s.pingErr = errors.New("db down") }), want: 503, problem: "metadata store: the check failed", absent: "db down", logged: "db down", failed: checkMetadataStore},
		{name: "feed state unreadable", store: func(s *fakeStore) { s.feedErr = errors.New("read failed") }, want: 503, problem: "osv npm: reading the feed state", absent: "read failed", logged: "read failed", failed: checkMetadataStore},
		{name: "grace expired", mutate: func(c *config.Config) { c.OSV.ReadinessGrace = config.Duration(time.Nanosecond) }, want: 200},
		{name: "fail-open osv rule does not gate", mutate: func(c *config.Config) { c.Policy.Rules[0].OnError = config.FailOpen }, want: 200},
		{name: "dry-run osv rule does not gate", mutate: func(c *config.Config) { c.Policy.Rules[0].DryRun = true }, want: 200},
		{name: "global dry-run does not gate", mutate: func(c *config.Config) { c.Policy.DryRun = true }, want: 200},
		{name: "repository dry-run does not gate", want: 503, problem: "osv PyPI: never synced", absent: "osv npm", failed: checkOSV,
			mutate: func(c *config.Config) { c.Repositories[0].DryRun = new(true) }},
		{name: "repository enforce overrides global dry-run", want: 503, problem: "osv PyPI: never synced", absent: "osv npm", failed: checkOSV,
			mutate: func(c *config.Config) {
				c.Policy.DryRun = true
				c.Repositories[1].DryRun = new(false)
			}},
		{name: "osv disabled", mutate: func(c *config.Config) {
			c.OSV.Enabled = false
			for i := range c.Repositories {
				c.Repositories[i].Policy = []string{"min-age"}
			}
		}, want: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			cfg := w.config(t, "public")
			if tt.mutate != nil {
				tt.mutate(cfg)
			}
			store := newFakeStore()
			if tt.store != nil {
				store.set(tt.store)
			}
			o := fakeOptions(cfg, store)
			var logs testutil.SyncBuffer
			o.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			srv, err := New(t.Context(), o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close(context.Background()) })
			time.Sleep(time.Millisecond) // let a nanosecond grace pass
			rec := &recorder{header: http.Header{}}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
			srv.Handler().ServeHTTP(rec, req)
			if rec.code != tt.want || !strings.Contains(rec.body.String(), tt.problem) {
				t.Errorf("readyz = %d %q, want %d containing %q", rec.code, rec.body.String(), tt.want, tt.problem)
			}
			if tt.absent != "" && strings.Contains(rec.body.String(), tt.absent) {
				t.Errorf("readyz = %q, must not mention %q", rec.body.String(), tt.absent)
			}
			body := scrapeMetrics(t, srv)
			ready := "stowhouse_ready 1\n"
			if tt.want != http.StatusOK {
				ready = "stowhouse_ready 0\n"
			}
			if !strings.Contains(body, ready) {
				t.Errorf("/metrics lacks %q", ready)
			}
			for _, check := range []string{checkMetadataStore, checkBlobStore, checkOSV} {
				n := "0"
				if check == tt.failed {
					n = "1"
				}
				if want := `stowhouse_readiness_check_failures_total{check="` + check + `"} ` + n + "\n"; !strings.Contains(body, want) {
					t.Errorf("/metrics lacks %q", want)
				}
			}
			srv.Handler().ServeHTTP(&recorder{header: http.Header{}}, req)
			if n := strings.Count(logs.String(), "readiness: a check failed"); tt.logged == "" && n != 0 || tt.logged != "" && (n != 1 || !strings.Contains(logs.String(), tt.logged)) {
				t.Errorf("%d failures logged, want one with %q if that is set:\n%s", n, tt.logged, logs.String())
			}
		})
	}
}

// scrapeMetrics returns srv's /metrics body.
func scrapeMetrics(t *testing.T, srv *Server) string {
	t.Helper()
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.code != http.StatusOK {
		t.Fatalf("/metrics = %d", rec.code)
	}
	return rec.body.String()
}

// TestLastReady checks that LastReady is the latest check's result, that
// it has none before the first, and that a check its caller abandoned
// does not replace it.
func TestLastReady(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	store.set(syncAll(meta.FeedState{LastSuccess: time.Now()}))
	srv, err := New(t.Context(), fakeOptions(w.config(t, "public"), store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	if _, at := srv.LastReady(); !at.IsZero() {
		t.Fatalf("LastReady before any check: checked at %v", at)
	}
	// An abandoned check is not kept even when its probes passed.
	left, leave := context.WithCancel(t.Context())
	leave()
	_, _ = srv.Ready(left)
	if _, at := srv.LastReady(); !at.IsZero() {
		t.Fatalf("an abandoned passing check was kept, checked at %v", at)
	}
	if ok, p := srv.Ready(t.Context()); !ok {
		t.Fatalf("not ready: %v", p)
	}
	if ok, at := srv.LastReady(); !ok || at.IsZero() {
		t.Fatalf("LastReady after a passing check = %v at %v", ok, at)
	}
	store.set(func(s *fakeStore) { s.pingErr = context.Canceled })
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, _ := srv.Ready(gone); ok {
		t.Fatal("Ready with a failing ping")
	}
	if ok, _ := srv.LastReady(); !ok {
		t.Error("an abandoned check replaced the last result")
	}
	store.set(func(s *fakeStore) { s.pingErr = errors.New("down") })
	if ok, _ := srv.Ready(t.Context()); ok {
		t.Fatal("Ready with a failing ping")
	}
	if ok, _ := srv.LastReady(); ok {
		t.Error("LastReady after a failed check = ready")
	}
}

// TestReadinessDrainingMetrics checks that a replica shutting down reports
// stowhouse_ready 0 without counting a failed check: draining is no fault.
func TestReadinessDrainingMetrics(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	store.set(syncAll(meta.FeedState{LastSuccess: time.Now()}))
	srv, err := New(t.Context(), fakeOptions(w.config(t, "public"), store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	if ok, p := srv.Ready(t.Context()); !ok {
		t.Fatalf("not ready: %v", p)
	}
	srv.ready.draining.Store(true)
	// Draining shows at once, before the next check.
	if ok, _ := srv.LastReady(); ok {
		t.Error("LastReady while draining = ready")
	}
	if ok, p := srv.Ready(t.Context()); ok || len(p) != 1 || p[0] != "shutting down" {
		t.Fatalf("Ready while draining = %v %v, want not ready, shutting down", ok, p)
	}
	body := scrapeMetrics(t, srv)
	if !strings.Contains(body, "stowhouse_ready 0\n") {
		t.Error("/metrics lacks stowhouse_ready 0 while draining")
	}
	for _, check := range []string{checkMetadataStore, checkBlobStore, checkOSV} {
		if want := `stowhouse_readiness_check_failures_total{check="` + check + `"} 0` + "\n"; !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q: draining counted as a failure", want)
		}
	}
}

// TestReadinessRunsWithoutProbes checks that a serving node keeps its
// readiness metrics current with no /readyz request: ready at start, not
// ready (and the store failure counted) once the metadata store fails, and
// ready again after.
func TestReadinessRunsWithoutProbes(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	store.set(syncAll(meta.FeedState{LastSuccess: time.Now()}))
	srv, err := New(t.Context(), fakeOptions(w.config(t, "public"), store))
	if err != nil {
		t.Fatal(err)
	}
	srv.ready.interval = 5 * time.Millisecond
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	waitMetric := func(want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(scrapeMetrics(t, srv), want) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("/metrics never had %q", want)
	}
	waitMetric("stowhouse_ready 1\n")
	store.set(func(s *fakeStore) { s.pingErr = errors.New("db down") })
	waitMetric("stowhouse_ready 0\n")
	if strings.Contains(scrapeMetrics(t, srv), `stowhouse_readiness_check_failures_total{check="metadata_store"} 0`+"\n") {
		t.Error("the metadata store failure was not counted")
	}
	store.set(func(s *fakeStore) { s.pingErr = nil })
	waitMetric("stowhouse_ready 1\n")
}

// TestOSVMetricsRestoredAtStart checks that the OSV last-success gauge is
// set from the shared feed state when the server starts, before any sync
// of its own, and absent for an ecosystem that never synced.
func TestOSVMetricsRestoredAtStart(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	last := time.Unix(1_700_000_000, 0)
	store.set(func(s *fakeStore) {
		_ = s.PutFeedState(context.Background(), meta.FeedState{Ecosystem: "npm", LastSuccess: last, LastAttempt: last})
	})
	srv, err := New(t.Context(), fakeOptions(w.config(t, "public"), store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	body := scrapeMetrics(t, srv)
	if want := `stowhouse_osv_last_success_timestamp_seconds{ecosystem="npm"} 1.7e+09` + "\n"; !strings.Contains(body, want) {
		t.Errorf("/metrics lacks %q", want)
	}
	if strings.Contains(body, `stowhouse_osv_last_success_timestamp_seconds{ecosystem="PyPI"}`) {
		t.Error("a never-synced ecosystem has a last-success series")
	}
}

// TestRepositoryInfoMetric checks that every repository the server mounts
// has its stowhouse_repository_info series.
func TestRepositoryInfoMetric(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	srv, err := New(t.Context(), fakeOptions(cfg, newFakeStore()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	body := scrapeMetrics(t, srv)
	for _, repo := range cfg.Repositories {
		want := `stowhouse_repository_info{repo="` + repo.Name + `",type="` + repo.Type + `",format="` + repo.Format + `"} 1` + "\n"
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
}

// TestReadinessDoesNotFlap checks that a feed seen synced keeps the node
// ready when the feed state later cannot be read.
func TestReadinessDoesNotFlap(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	store.set(syncAll(meta.FeedState{LastSuccess: time.Now()}))
	srv, err := New(t.Context(), fakeOptions(w.config(t, "public"), store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	if ok, p := srv.Ready(t.Context()); !ok {
		t.Fatalf("not ready: %v", p)
	}
	store.set(func(s *fakeStore) { s.feedErr = errors.New("transient") })
	if ok, p := srv.Ready(t.Context()); !ok {
		t.Fatalf("readiness flapped on a feed read error: %v", p)
	}
}

func TestNewErrors(t *testing.T) {
	w := newWorld(t)
	t.Run("metadata store", func(t *testing.T) {
		o := fakeOptions(w.config(t, "public"), nil)
		o.OpenMeta = func(context.Context, config.Metadata) (meta.Store, error) { return nil, errors.New("no db") }
		blobsOpened := false
		o.OpenBlobs = func(ctx context.Context, c config.Blob) (blob.Store, error) {
			blobsOpened = true
			return blob.New(ctx, c)
		}
		if _, err := New(t.Context(), o); err == nil || !strings.Contains(err.Error(), "metadata store: no db") {
			t.Errorf("err = %v", err)
		}
		if blobsOpened {
			t.Error("blob store opened after the metadata store failed")
		}
	})
	t.Run("blob store closes metadata store", func(t *testing.T) {
		store := newFakeStore()
		o := fakeOptions(w.config(t, "public"), store)
		o.OpenBlobs = func(context.Context, config.Blob) (blob.Store, error) { return nil, errors.New("no disk") }
		if _, err := New(t.Context(), o); err == nil || !strings.Contains(err.Error(), "blob store: no disk") {
			t.Errorf("err = %v", err)
		}
		if !store.Closed() {
			t.Error("metadata store left open after a later failure")
		}
	})
	t.Run("real metadata store without DSN", func(t *testing.T) {
		t.Setenv("STOWHOUSE_SERVER_TEST_DSN", "")
		o := fakeOptions(w.config(t, "public"), nil)
		o.OpenMeta = nil
		_, err := New(t.Context(), o)
		if err == nil || !strings.Contains(err.Error(), "STOWHOUSE_SERVER_TEST_DSN") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("nil config", func(t *testing.T) {
		if _, err := New(t.Context(), Options{}); err == nil {
			t.Error("New accepted a nil config")
		}
	})
	t.Run("go and cargo groups", func(t *testing.T) {
		cfg := w.config(t, "public")
		for _, f := range []string{config.FormatGo, config.FormatCargo} {
			cfg.Repositories = append(cfg.Repositories, config.Repository{Name: f + "-all", Format: f,
				Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm"}}})
		}
		if _, err := New(t.Context(), fakeOptions(cfg, newFakeStore())); err != nil {
			t.Errorf("err = %v", err)
		}
	})
	// A group of a format with no group handler (validation refuses one;
	// New does not validate again) is refused, not served half-built.
	t.Run("group of a format without groups", func(t *testing.T) {
		// Every format has groups since ADR 0154, so one is stood in for.
		was := formats[config.FormatCargo]
		formats[config.FormatCargo] = struct{ format.Format }{was}
		t.Cleanup(func() { formats[config.FormatCargo] = was })
		cfg := w.config(t, "public")
		cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "all", Format: config.FormatCargo,
			Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm"}}})
		if _, err := New(t.Context(), fakeOptions(cfg, newFakeStore())); err == nil || !strings.Contains(err.Error(), `type "group" is not served yet for format "cargo"`) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestMetricsDisabled(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	cfg.Metrics.Enabled = false
	srv, err := New(t.Context(), fakeOptions(cfg, newFakeStore()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.code != http.StatusNotFound {
		t.Errorf("/metrics with metrics disabled = %d, want 404", rec.code)
	}
}

// TestEndpoints checks that Endpoints lists the built-in routes the
// server mounted, as a copy: with the metrics on, /metrics is one; the
// repositories' routes are not.
func TestEndpoints(t *testing.T) {
	w := newWorld(t)
	srv, err := New(t.Context(), fakeOptions(w.config(t, "public"), newFakeStore()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	eps := srv.Endpoints()
	if !slices.Contains(eps, "GET /healthz") || !slices.ContainsFunc(eps, func(p string) bool { return strings.HasSuffix(p, "/metrics") }) {
		t.Errorf("Endpoints() = %v, want /healthz and /metrics among them", eps)
	}
	if slices.ContainsFunc(eps, func(p string) bool { return strings.Contains(p, "/repository/") }) {
		t.Errorf("Endpoints() = %v lists a repository route", eps)
	}
	eps[0] = "changed"
	if srv.Endpoints()[0] == "changed" {
		t.Error("Endpoints() returned the server's own slice")
	}
}

// TestDryRunStartup checks that a repository in dry-run is announced at
// startup with a WARN and exported as stowhouse_policy_dry_run.
func TestDryRunStartup(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	cfg.Policy.DryRun = true
	cfg.Repositories[1].DryRun = new(false)
	var logs strings.Builder
	o := fakeOptions(cfg, newFakeStore())
	o.Logger = newJSONLogger(&logs)
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	srv.Handler().ServeHTTP(rec, req)
	for _, want := range []string{`stowhouse_policy_dry_run{repo="npm"} 1`, `stowhouse_policy_dry_run{repo="pypi"} 0`} {
		if !strings.Contains(rec.body.String(), want+"\n") {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	var warned []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "policy dry-run") {
			warned = append(warned, line)
		}
	}
	if len(warned) != 1 || !strings.Contains(warned[0], `"repo":"npm"`) {
		t.Errorf("dry-run warnings = %q, want one for npm", warned)
	}
}

func TestPolicyConcurrency(t *testing.T) {
	for _, tt := range []struct{ maxConns, want int }{{0, 8}, {2, 1}, {6, 3}, {16, 8}, {100, 8}} {
		cfg := &config.Config{Storage: config.Storage{Metadata: config.Metadata{Postgres: &config.PostgresMetadata{MaxConns: tt.maxConns}}}}
		if got := policyConcurrency(cfg); got != tt.want {
			t.Errorf("max_conns %d: concurrency %d, want %d", tt.maxConns, got, tt.want)
		}
	}
}

func syncAll(st meta.FeedState) func(*fakeStore) {
	return func(s *fakeStore) {
		for _, eco := range []string{"npm", "PyPI"} {
			st.Ecosystem = eco
			_ = s.ReplaceMalicious(context.Background(), eco, nil, st)
		}
	}
}

func chain(fs ...func(*fakeStore)) func(*fakeStore) {
	return func(s *fakeStore) {
		for _, f := range fs {
			f(s)
		}
	}
}

// recorder is a minimal http.ResponseWriter (httptest.ResponseRecorder does
// not support http.ResponseController deadlines, which is fine: the
// handler ignores that error).
type recorder struct {
	header http.Header
	code   int
	body   strings.Builder
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(c int) {
	if r.code == 0 {
		r.code = c
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.body.Write(b)
}

// TestShutdownDrain checks that cancelling Serve first turns /readyz to
// 503 while the listener still serves, for server.shutdown_drain_delay,
// and only then shuts down.
func TestShutdownDrain(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.config(t, "public")
	cfg.Server.ShutdownDrainDelay = config.Duration(1500 * time.Millisecond)
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)

	r.cancel()
	start := time.Now()
	deadline := start.Add(time.Second)
	sawDrain := false
	for time.Now().Before(deadline) {
		code, body := r.get(t, "/readyz")
		if code == http.StatusServiceUnavailable && strings.Contains(body, "shutting down") {
			sawDrain = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawDrain {
		t.Fatal("/readyz did not answer 503 shutting down during the drain")
	}
	if code, _ := r.get(t, "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz during drain = %d, want 200", code)
	}
	if err := r.stop(t); err != nil {
		t.Fatalf("Serve returned %v", err)
	}
	if d := time.Since(start); d < 1400*time.Millisecond {
		t.Errorf("Serve returned after %v, before the 1.5s drain delay", d)
	}
}
