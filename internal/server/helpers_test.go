package server

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// fakeStore is testutil.Store with a switchable Ping, feed-state read and
// runtime-repository generation read, for readiness and failure tests.
type fakeStore struct {
	*testutil.Store

	mu         sync.Mutex
	pingErr    error
	feedErr    error
	runtimeErr error
}

var _ meta.Store = (*fakeStore)(nil)

func newFakeStore() *fakeStore { return &fakeStore{Store: testutil.NewStore()} }

func (s *fakeStore) GetFeedState(ctx context.Context, eco string) (meta.FeedState, error) {
	s.mu.Lock()
	err := s.feedErr
	s.mu.Unlock()
	if err != nil {
		return meta.FeedState{}, err
	}
	return s.Store.GetFeedState(ctx, eco)
}

func (s *fakeStore) Ping(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pingErr
}

func (s *fakeStore) RuntimeGeneration(ctx context.Context) (int64, error) {
	s.mu.Lock()
	err := s.runtimeErr
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return s.Store.RuntimeGeneration(ctx)
}

func (s *fakeStore) set(f func(*fakeStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

// world is the fake upstream side of a scenario: npm, PyPI and OSV fakes
// seeded with the recorded fixtures, a synthetic dependency tree, a
// synthetic MAL- advisory against a recorded version (left-pad 1.3.0, six
// 1.17.0) and a version published just now.
type world struct {
	npm  *fakeupstream.NPM
	pypi *fakeupstream.PyPI
	osv  *fakeupstream.OSV
}

const (
	malNPM  = "MAL-2099-1001"
	malPyPI = "MAL-2099-1002"
)

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{npm: fakeupstream.NewNPM(t), pypi: fakeupstream.NewPyPI(t), osv: fakeupstream.NewOSV(t)}
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	w.npm.Add(t, "fresh-lib", "1.0.0", nil, time.Now())
	w.pypi.Add(t, "fresh-lib", "1.0.0", nil, time.Now())
	w.npm.Add(t, "app-lib", "1.0.0", map[string]string{"is-number": "^7.0.0"}, old)

	w.osv.Set(t, "npm", append(fakeupstream.RecordedOSV(t, "npm"),
		fakeupstream.MALRecord(t, malNPM, "npm", "left-pad", "1.3.0"))...)
	w.osv.Set(t, "PyPI", append(fakeupstream.RecordedOSV(t, "PyPI"),
		fakeupstream.MALRecord(t, malPyPI, "PyPI", "six", "1.17.0"))...)
	return w
}

// config returns a configuration serving the world through repositories
// "npm" and "pypi", each with an enforcing osv-malicious rule and a 7-day
// min-age rule, readable anonymously.
func (w *world) config(t *testing.T, schema string) *config.Config {
	t.Helper()
	return w.configWith(t, schema, "auth: {anonymous_read: true}\n")
}

// configWith is config with extra appended to the YAML (top-level blocks
// such as auth, which config sets to anonymous read).
func (w *world) configWith(t *testing.T, schema, extra string) *config.Config {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_SERVER_TEST_DSN, schema: %s, max_conns: 8}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: %q, artifact_hosts: []}
    policy: [osv, min-age]
  - name: pypi
    format: pypi
    type: proxy
    upstream: {url: %q, artifact_hosts: []}
    policy: [osv, min-age]
policy:
  rules:
    - {name: osv, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
osv:
  url: %q
  sync_interval: 1h
audit: {output: stderr}
`, filepath.Join(t.TempDir(), "blobs"), schema, w.npm.URL, w.pypi.URL, w.osv.URL) + extra
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// running is a Server serving on loopback.
type running struct {
	srv    *Server
	url    string
	audit  *testutil.SyncBuffer
	logs   *testutil.SyncBuffer
	cancel context.CancelFunc
	done   chan error
	// client sends the requests; nil means http.DefaultClient.
	client *http.Client
}

func start(t *testing.T, o Options) *running {
	t.Helper()
	r := &running{audit: &testutil.SyncBuffer{}, logs: &testutil.SyncBuffer{}, done: make(chan error, 1)}
	if o.AuditOutput == nil {
		o.AuditOutput = r.audit
	}
	if o.Logger == nil {
		o.Logger = newJSONLogger(r.logs)
	}
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	r.serve(t, srv)
	return r
}

// serve runs srv on a port of its own until r.stop.
func (r *running) serve(t *testing.T, srv *Server) {
	t.Helper()
	r.srv = srv
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.url = "http://" + ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() { _ = r.stop(t) })
}

// stop cancels Serve and returns its result.
func (r *running) stop(t *testing.T) error {
	t.Helper()
	r.cancel()
	select {
	case err, ok := <-r.done:
		if !ok {
			return nil
		}
		close(r.done)
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("Serve did not return after cancel")
		return nil
	}
}

func (r *running) get(t *testing.T, path string, hdr ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := cmp.Or(r.client, http.DefaultClient).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// waitReady polls /readyz until it answers 200.
func (r *running) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var body string
	for time.Now().Before(deadline) {
		var code int
		code, body = r.get(t, "/readyz")
		if code == http.StatusOK {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("not ready after 30s: %s\nlogs: %s", body, r.logs.String())
}

// auditHas reports whether the audit log has a refusal of coords by rule
// whose reason contains want.
func auditHas(t *testing.T, buf *testutil.SyncBuffer, coords, rule, want string) bool {
	t.Helper()
	for _, l := range buf.Lines(t) {
		reason, _ := l["reason"].(string)
		if l["coords"] == coords && l["rule"] == rule && l["decision"] != "allow" && strings.Contains(reason, want) {
			return true
		}
	}
	return false
}

// scenario drives a ready server through the proxy paths both the fake
// and the Postgres runs check.
func scenario(t *testing.T, r *running) {
	t.Helper()
	r.waitReady(t)

	for _, tc := range []struct {
		name, path string
		hdr        []string
		want       int
		contains   string
	}{
		{"healthz", "/healthz", nil, 200, "ok"},
		{"version", "/version", nil, 200, "stowhouse test-build"},
		{"npm packument", "/repository/npm/is-number", nil, 200, `"7.0.0"`},
		{"npm tarball", "/repository/npm/is-number/-/is-number-7.0.0.tgz", nil, 200, ""},
		{"npm synthetic dependency tree", "/repository/npm/app-lib", nil, 200, `"is-number":"^7.0.0"`},
		{"npm malicious tarball", "/repository/npm/left-pad/-/left-pad-1.3.0.tgz", nil, 403, malNPM},
		{"npm under min-age tarball", "/repository/npm/fresh-lib/-/fresh-lib-1.0.0.tgz", nil, 403, "min-age"},
		{"pypi page", "/repository/pypi/simple/six/", []string{"Accept", "application/vnd.pypi.simple.v1+json"}, 200, "six-1.16.0-py2.py3-none-any.whl"},
		{"pypi file", "/repository/pypi/files/six/1.16.0/six-1.16.0-py2.py3-none-any.whl", nil, 200, ""},
		{"pypi malicious file", "/repository/pypi/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl", nil, 403, malPyPI},
		{"pypi under min-age file", "/repository/pypi/files/fresh-lib/1.0.0/fresh_lib-1.0.0-py3-none-any.whl", nil, 403, "min-age"},
		{"unknown repository", "/repository/nope/x", nil, 404, ""},
	} {
		code, body := r.get(t, tc.path, tc.hdr...)
		if code != tc.want || !strings.Contains(body, tc.contains) {
			t.Errorf("%s: GET %s = %d, want %d containing %q\n%.400s", tc.name, tc.path, code, tc.want, tc.contains, body)
		}
	}

	for _, c := range []struct{ coords, rule, want string }{
		{"npm:left-pad@1.3.0", "osv", malNPM},
		{"npm:fresh-lib@1.0.0", "min-age", "under the minimum age"},
		{"pypi:six@1.17.0", "osv", malPyPI},
		{"pypi:fresh-lib@1.0.0", "min-age", "under the minimum age"},
	} {
		if !auditHas(t, r.audit, c.coords, c.rule, c.want) {
			t.Errorf("audit log lacks a refusal of %s by %s (%q):\n%s", c.coords, c.rule, c.want, r.audit.String())
		}
	}

	code, body := r.get(t, "/metrics")
	for _, want := range []string{
		`stowhouse_build_info{version="test-build"`,
		`stowhouse_http_requests_total{repo="npm",code_class="4xx",method="GET"}`,
		`stowhouse_policy_verdicts_total{repo="npm",rule="osv",verdict="deny"}`,
		`stowhouse_osv_sync_total{ecosystem="npm",outcome="updated"} 1`,
		`stowhouse_upstream_breaker_state{repo="pypi"} 0`,
	} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("/metrics (%d) lacks %s", code, want)
		}
	}
}
