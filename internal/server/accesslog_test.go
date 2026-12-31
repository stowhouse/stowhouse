package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestAccessLogHandler checks the fields of an access log line, the probe
// exclusion and the field bounds, calling the wrapper directly so every
// line is written before the test reads it.
func TestAccessLogHandler(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	clock := time.Unix(1_700_000_000, 0)
	now := func() time.Time { clock = clock.Add(250 * time.Millisecond); return clock }
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz", "/readyz":
			_, _ = io.WriteString(w, "ok\n")
		case "/repository/npm/missing":
			http.NotFound(w, r)
		default:
			_, _ = io.Copy(w, strings.NewReader("hello, world")) // through ReadFrom
		}
	})
	// The repository chain as New builds it: noteRepo outside
	// authentication, notePrincipal inside.
	repoChain := noteRepo("npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notePrincipal(inner).ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), "ci")))
	}))
	mux := http.NewServeMux()
	mux.Handle("/repository/npm/", repoChain)
	mux.Handle("/", inner)

	const secret = "stw_0123456789abcdef0123456789abcdef"
	longUA := strings.Repeat("a", maxLoggedUserAgent-1) + "é" + strings.Repeat("b", 100)

	for _, tc := range []struct {
		name   string
		probes bool
		req    func() *http.Request
		want   map[string]any // nil: no line
	}{
		{
			name: "repository request",
			req: func() *http.Request {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/repository/npm/is-number?token="+secret+"&write=1", nil)
				r.RemoteAddr = "10.1.2.3:4567"
				r.Header.Set("Authorization", "Bearer "+secret)
				r.Header.Set("X-Forwarded-For", "203.0.113.9")
				r.Header.Set("User-Agent", longUA)
				return r
			},
			want: map[string]any{
				"msg": accessLogMessage, "level": "INFO", "method": "GET", "repo": "npm",
				"path": "/repository/npm/is-number", "status": float64(200), "bytes": float64(12),
				"duration_ms": float64(250), "principal": "ci", "client_ip": "203.0.113.9",
				"user_agent": strings.Repeat("a", maxLoggedUserAgent-1),
			},
		},
		{
			name: "untrusted peer's forwarded header is ignored",
			req: func() *http.Request {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodHead, "/repository/npm/missing", nil)
				r.RemoteAddr = "192.0.2.5:1000"
				r.Header.Set("X-Forwarded-For", "203.0.113.9")
				return r
			},
			want: map[string]any{
				"method": "HEAD", "repo": "npm", "path": "/repository/npm/missing", "status": float64(404),
				"principal": "ci", "client_ip": "192.0.2.5", "user_agent": "",
			},
		},
		{
			name: "built-in endpoint has no repository or principal",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/version", nil)
			},
			want: map[string]any{"repo": "", "principal": "", "path": "/version", "status": float64(200)},
		},
		{
			name: "the token of an npm logout is not logged",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/repository/npm/-/user/token/"+secret, nil)
			},
			want: map[string]any{"path": "/repository/npm/-/user/[redacted]"},
		},
		{
			name: "long path is truncated",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/"+strings.Repeat("p", 2*maxLoggedPath), nil)
			},
			want: map[string]any{"path": "/" + strings.Repeat("p", maxLoggedPath-1)},
		},
		{
			name: "healthz is skipped",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
			},
		},
		{
			name: "readyz is skipped",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
			},
		},
		{
			name:   "probes logged when asked",
			probes: true,
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
			},
			want: map[string]any{"path": "/readyz", "status": float64(200), "bytes": float64(3)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &testutil.SyncBuffer{}
			h := accessLog(newJSONLogger(logs), trusted, tc.probes, now, mux)
			h.ServeHTTP(httptest.NewRecorder(), tc.req())
			lines := logs.Lines(t)
			if tc.want == nil {
				if len(lines) != 0 {
					t.Fatalf("logged %v, want nothing", lines)
				}
				return
			}
			if len(lines) != 1 {
				t.Fatalf("logged %d lines, want 1: %s", len(lines), logs.String())
			}
			for k, v := range tc.want {
				if lines[0][k] != v {
					t.Errorf("%s = %#v, want %#v", k, lines[0][k], v)
				}
			}
			for _, leak := range []string{secret, "token=", "write=1", "Authorization", "Bearer"} {
				if strings.Contains(logs.String(), leak) {
					t.Errorf("access log contains %q: %s", leak, logs.String())
				}
			}
		})
	}
}

// TestAccessLogAgentRun: a request with the token of an agent run has its
// labels, also one that no repository's handler saw; any other has none.
func TestAccessLogAgentRun(t *testing.T) {
	run := audit.Run{ID: 3, AgentName: "bot", Name: "ci/42"}
	logs := &testutil.SyncBuffer{}
	h := accessLog(newJSONLogger(logs), nil, false, time.Now, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/run" {
			audit.NoteRun(r.Context(), "ci", run)
		}
	}))
	for _, p := range []string{"/run", "/other"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, p, nil))
	}
	lines := logs.Lines(t)
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	if l := lines[0]; l["principal"] != "ci" || l["agent_run"] != float64(3) || l["agent_name"] != "bot" || l["run_id"] != "ci/42" {
		t.Errorf("line %v", l)
	}
	if _, ok := lines[1]["agent_run"]; ok || lines[1]["principal"] != "" {
		t.Errorf("a line without a run %v", lines[1])
	}
}

// TestAccessLogServer checks the access log as New wires it: the
// repository and the authenticated principal on a served request, the
// repository on a refused one, no credential in any line, and
// server.access_log: false turning it off.
func TestAccessLogServer(t *testing.T) {
	up := fakeupstream.NewCargo(t)
	token, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	newRunning := func(t *testing.T, server string) *running {
		t.Helper()
		src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s%s}
auth:
  tokens:
    - {name: ci, sha256: %s, repositories: [cargo]}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: cargo
    format: cargo
    type: proxy
    upstream: {url: %q, artifact_hosts: []}
`, server, auth.Hash(token), filepath.Join(t.TempDir(), "blobs"), up.URL)
		cfg, err := config.Parse(strings.NewReader(src))
		if err != nil {
			t.Fatal(err)
		}
		store := newFakeStore()
		r := start(t, Options{
			Config:   cfg,
			Version:  "test-build",
			OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
		})
		r.waitReady(t)
		return r
	}
	isAccess := func(path string, status float64) func(map[string]any) bool {
		return func(l map[string]any) bool {
			return l["msg"] == accessLogMessage && l["path"] == path && l["status"] == status
		}
	}

	t.Run("on by default", func(t *testing.T) {
		r := newRunning(t, "")
		if code, _ := r.get(t, "/repository/cargo/config.json?sig="+wrong, "Authorization", token, "User-Agent", "cargo/1.91.0"); code != 200 {
			t.Fatalf("config.json with a token = %d", code)
		}
		if code, _ := r.get(t, "/repository/cargo/cf/g-/cfg-if", "Authorization", wrong); code != 401 {
			t.Fatalf("index with a wrong token = %d", code)
		}
		served := r.logs.WaitLine(t, 10*time.Second, isAccess("/repository/cargo/config.json", 200))
		refused := r.logs.WaitLine(t, 10*time.Second, isAccess("/repository/cargo/cf/g-/cfg-if", 401))
		if served == nil || refused == nil {
			t.Fatalf("access lines missing: served %v refused %v\n%s", served, refused, r.logs.String())
		}
		if served["repo"] != "cargo" || served["principal"] != "ci" || served["client_ip"] != "127.0.0.1" ||
			served["user_agent"] != "cargo/1.91.0" || served["bytes"].(float64) <= 0 {
			t.Errorf("served line %v", served)
		}
		if refused["repo"] != "cargo" || refused["principal"] != "" {
			t.Errorf("refused line %v", refused)
		}
		for _, leak := range []string{token, wrong, "sig="} {
			if strings.Contains(r.logs.String(), leak) {
				t.Errorf("logs contain %q", leak)
			}
		}
	})

	t.Run("off", func(t *testing.T) {
		r := newRunning(t, ", access_log: false")
		if code, _ := r.get(t, "/repository/cargo/config.json", "Authorization", token); code != 200 {
			t.Fatalf("config.json with a token = %d", code)
		}
		if err := r.stop(t); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(r.logs.String(), accessLogMessage) {
			t.Errorf("access_log: false logged requests:\n%s", r.logs.String())
		}
	})
}

// TestAccessLogAborted: a response its handler cuts off is logged, marked as
// such and with what was sent of it, and the panic still reaches net/http.
func TestAccessLogAborted(t *testing.T) {
	for _, tc := range []struct {
		path          string
		status, bytes float64
	}{{"/midway", 200, 4}, {"/refusing", 502, 0}, {"/unanswered", 0, 0}} {
		logs := &testutil.SyncBuffer{}
		h := accessLog(newJSONLogger(logs), nil, false, time.Now, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/midway":
				_, _ = io.WriteString(w, "part")
			case "/refusing":
				w.WriteHeader(http.StatusBadGateway)
			}
			panic(http.ErrAbortHandler)
		}))
		func() {
			defer func() {
				if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // Sentinel panic value.
					t.Errorf("%s: recovered %v, want http.ErrAbortHandler", tc.path, p)
				}
			}()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil))
		}()
		lines := logs.Lines(t)
		if len(lines) != 1 {
			t.Fatalf("%s: logged %d lines, want 1: %s", tc.path, len(lines), logs.String())
		}
		if l := lines[0]; l["path"] != tc.path || l["status"] != tc.status || l["bytes"] != tc.bytes || l["aborted"] != true {
			t.Errorf("%s: logged %v", tc.path, l)
		}
	}
	logs := &testutil.SyncBuffer{}
	accessLog(newJSONLogger(logs), nil, false, time.Now, http.NotFoundHandler()).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))
	if strings.Contains(logs.String(), "aborted") {
		t.Errorf("a completed response is logged as aborted: %s", logs.String())
	}
}
