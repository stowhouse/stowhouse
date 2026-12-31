//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	dsnEnv     = "STOWHOUSE_TEST_POSTGRES_DSN"
	nodeDSNEnv = "STOWHOUSE_E2E_DSN"
	onlineEnv  = "STOWHOUSE_E2E_ONLINE"
	malNPM     = "MAL-2099-0001"
	malPyPI    = "MAL-2099-0002"
	malGo      = "MAL-2099-0003"
	malCargo   = "MAL-2099-0004"
	// xerrors is a recorded golang.org/x/xerrors pseudo-version.
	xerrors = "golang.org/x/xerrors@v0.0.0-20240903120638-7835f813f4da"
)

// Keep the server binary for the lifetime of the test process. Build it
// lazily so tests that only use the in-process server need no extra build.
var (
	stowhouseBuildDir  string
	buildStowhouseOnce sync.Once
	stowhouseBuildErr  error
)

func TestMain(m *testing.M) {
	var err error
	stowhouseBuildDir, err = os.MkdirTemp("", "stowhouse-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(stowhouseBuildDir)
	if err := os.Setenv(oidcSecretEnv, oidcSecret); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	nextNodePort.Store(uint32(os.Getpid())) //nolint:gosec // G115: any starting point will do.
	pinEnvironment()
	m.Run()
}

// pinEnvironment has Go read the proxy variables and the system's
// certificates now. It reads each once, when first needed, and some tests set
// HTTPS_PROXY and SSL_CERT_FILE for their nodes: the first request of this
// process would otherwise keep a test's values for all the tests after it.
func pinEnvironment() {
	_, _ = http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: "stowhouse.invalid"}})
	_, _ = x509.SystemCertPool()
}

func buildStowhouse(t *testing.T) string {
	t.Helper()
	// make e2e builds it while it compiles the tests.
	if prebuilt := os.Getenv("STOWHOUSE_E2E_BINARY"); prebuilt != "" {
		return prebuilt
	}
	bin := filepath.Join(stowhouseBuildDir, "stowhouse")
	buildStowhouseOnce.Do(func() {
		build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./cmd/stowhouse") //nolint:gosec // Test builds this module.
		build.Dir = fakeupstream.RepoRoot(t)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			stowhouseBuildErr = fmt.Errorf("go build: %w\n%s", err, out)
		}
	})
	if stowhouseBuildErr != nil {
		t.Fatal(stowhouseBuildErr)
	}
	return bin
}

// node is a running stowhouse.
type node struct {
	url       string
	auditPath string
	// cfgPath is the configuration file the node was booted with.
	cfgPath string
	logs    *testutil.SyncBuffer
	stop    func(t *testing.T)
	// exited, when set, is closed once the server process has exited.
	exited <-chan struct{}
	// client reaches url when http.DefaultClient does not trust it.
	client *http.Client
}

// auditLine is one audit log line.
type auditLine struct {
	Action    string `json:"action"`
	Repo      string `json:"repo"`
	Coords    string `json:"coords"`
	Decision  string `json:"decision"`
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	DryRun    bool   `json:"dry_run"`
	Principal string `json:"principal"`
}

func (n *node) audit(t *testing.T) []auditLine {
	t.Helper()
	b, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []auditLine
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l auditLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("audit line %q: %v", sc.Text(), err)
		}
		out = append(out, l)
	}
	return out
}

// served reports whether the audit log has a serve event for coords under
// the token "e2e".
func (n *node) served(t *testing.T, coords string) bool {
	t.Helper()
	for _, l := range n.audit(t) {
		if l.Action == "serve" && l.Coords == coords && l.Principal == "e2e" {
			return true
		}
	}
	return false
}

// accessLine waits for an access log line whose path satisfies match and
// returns it, or nil. The line is written once the handler returns, which
// can be just after the client has its response.
func (n *node) accessLine(t *testing.T, match func(path string) bool) map[string]any {
	t.Helper()
	return n.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
		p, _ := l["path"].(string)
		return l["msg"] == "http request" && match(p)
	})
}

// refusal returns the first audit line refusing coords, or false.
func (n *node) refusal(t *testing.T, coords string) (auditLine, bool) {
	t.Helper()
	for _, l := range n.audit(t) {
		if l.Coords == coords && l.Decision != "allow" {
			return l, true
		}
	}
	return auditLine{}, false
}

// requireRefusal checks the audit log records coords refused by rule with
// a reason containing want, and logs the line: the exit criterion's
// "reason in the log".
func (n *node) requireRefusal(t *testing.T, coords, rule, want string) {
	t.Helper()
	l, ok := n.refusal(t, coords)
	switch {
	case !ok:
		t.Errorf("audit log has no refusal of %s", coords)
	case l.Rule != rule || !strings.Contains(l.Reason, want):
		t.Errorf("audit refusal of %s: rule %q reason %q; want rule %q reason containing %q", coords, l.Rule, l.Reason, rule, want)
	default:
		t.Logf("audit: %s %s by rule %q: %s", coords, l.Decision, l.Rule, l.Reason)
	}
}

// boot writes cfgYAML (with %[1]s the blob directory, %[2]s the audit
// log path and %[3]s the Postgres schema) and starts a node from it.
func boot(t *testing.T, cfgYAML string, readyTimeout time.Duration, env ...string) *node {
	t.Helper()
	return bootWith(t, func(string) string { return cfgYAML }, readyTimeout, false, nil, env...)
}

// bootAt is boot for a configuration that names the node's own URL, as
// server.base_url must with the UI on: cfg gets that URL and returns the
// YAML boot takes.
func bootAt(t *testing.T, cfg func(baseURL string) string, readyTimeout time.Duration) *node {
	t.Helper()
	return bootWith(t, cfg, readyTimeout, true, nil)
}

// bootWith is boot and bootAt. The node's address is chosen before it
// starts when the binary runs (it always is then) or the configuration
// needs it (needsURL); otherwise the in-process server picks its own port
// and cfg gets a URL without one. client is for a configuration with
// server.tls, and nil otherwise.
func bootWith(t *testing.T, cfg func(baseURL string) string, readyTimeout time.Duration, needsURL bool, client *http.Client, env ...string) *node {
	t.Helper()
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.log")
	schema := "e2e_" + randHex(6)
	cfgPath := filepath.Join(dir, "stowhouse.yaml")
	dsn := os.Getenv(dsnEnv)
	addr := "127.0.0.1:0"
	if dsn != "" || needsURL {
		addr = freeAddr(t)
	}
	scheme := "http://"
	if client != nil {
		scheme = "https://"
	}
	src := fmt.Sprintf(cfg(scheme+addr), filepath.Join(dir, "blobs"), auditPath, schema)
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil { //nolint:gosec // G703: cfgPath is in t.TempDir; tests put keys they read from files in the config.
		t.Fatal(err)
	}
	var n *node
	if dsn != "" {
		dropSchemaAtCleanup(t, dsn, schema)
		n = bootBinary(t, cfgPath, dsn, addr, env...)
	} else {
		t.Logf("%s unset: running the server in-process on an in-memory metadata store", dsnEnv)
		n = bootInProcess(t, cfgPath, testutil.NewStore(), addr)
	}
	n.auditPath, n.cfgPath = auditPath, cfgPath
	if client != nil { // server.tls is set.
		n.url, n.client = strings.Replace(n.url, "http://", "https://", 1), client
	}
	waitReady(t, n, readyTimeout)
	return n
}

// bootBinary runs `stowhouse serve` against the
// test Postgres, listening on addr.
func bootBinary(t *testing.T, cfgPath, dsn, addr string, env ...string) *node {
	t.Helper()
	bin := buildStowhouse(t)

	if out, err := exec.CommandContext(t.Context(), bin, "check-config", "-config", cfgPath).CombinedOutput(); err != nil { //nolint:gosec // Test binary.
		t.Fatalf("check-config: %v\n%s", err, out)
	}

	logs := &testutil.SyncBuffer{}
	cmd := exec.Command(bin, "serve", "-config", cfgPath, "-listen", addr) //nolint:gosec,noctx // Stopped with SIGINT below, not by context.
	cmd.Env = append(append(os.Environ(), nodeDSNEnv+"="+dsn), env...)
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	var once sync.Once
	stop := func(t *testing.T) {
		once.Do(func() {
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-done:
				if waitErr != nil {
					t.Errorf("stowhouse serve exited with %v\n%s", waitErr, logs.String())
				}
			case <-time.After(30 * time.Second):
				_ = cmd.Process.Kill()
				t.Errorf("stowhouse serve did not stop within 30s of SIGINT\n%s", logs.String())
			}
		})
	}
	t.Cleanup(func() { stop(t) })
	return &node{url: "http://" + addr, logs: logs, stop: stop, exited: done}
}

// bootInProcess runs internal/server, as `stowhouse serve` does, on addr
// with an in-memory metadata store in place of Postgres. Servers given the
// same store share it as replicas share a database.
func bootInProcess(t *testing.T, cfgPath string, store *testutil.Store, addr string) *node {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	logs := &testutil.SyncBuffer{}
	srv, err := server.New(t.Context(), server.Options{
		Config:   cfg,
		Version:  "e2e",
		Logger:   newLogger(logs),
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	var once sync.Once
	stop := func(t *testing.T) {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Serve: %v", err)
			}
		})
	}
	t.Cleanup(func() { stop(t) })
	return &node{url: "http://" + ln.Addr().String(), logs: logs, stop: stop}
}

func waitReady(t *testing.T, n *node, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		select {
		case <-n.exited:
			t.Fatalf("stowhouse serve exited before becoming ready:\n%s", n.logs.String())
		default:
		}
		code, body, err := getWith(t.Context(), n.client, n.url+"/readyz")
		if err == nil && code == http.StatusOK {
			return
		}
		last = fmt.Sprintf("%d %s %v", code, body, err)
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("not ready after %v: %s\nlogs:\n%s", timeout, last, n.logs.String())
}

func get(ctx context.Context, url string) (int, string, error) { return getWith(ctx, nil, url) }

// getWith is get with client; nil means http.DefaultClient.
func getWith(ctx context.Context, client *http.Client, url string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := cmp.Or(client, http.DefaultClient).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), err
}

// nodePortMin and nodePortMax bound the ports freeAddr gives to a node that
// runs as its own process and binds the port a moment after the test picked
// it. A port the kernel assigns (":0") can be assigned again as soon as it is
// closed, and with tests in parallel another test's listener can take it
// first. The kernel assigns nothing below its ephemeral range (32768 on
// Linux, 49152 on macOS), so freeAddr takes ports from below that, each once.
const (
	nodePortMin = 20000
	nodePortMax = 32000
)

// nextNodePort counts the ports freeAddr has tried. TestMain starts it at the
// process ID, so that two test processes on one machine start apart.
var nextNodePort atomic.Uint32

func freeAddr(t *testing.T) string {
	t.Helper()
	for range nodePortMax - nodePortMin {
		port := nodePortMin + int(nextNodePort.Add(1)%(nodePortMax-nodePortMin))
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
		if err != nil {
			continue // Something else on this machine has the port.
		}
		_ = ln.Close()
		return addr
	}
	t.Fatalf("no free port from %d to %d", nodePortMin, nodePortMax)
	return ""
}

// sharedEnv counts the tests that use each variable setenv set.
var sharedEnv = struct {
	sync.Mutex
	users map[string]int
}{users: map[string]int{}}

// setenv sets an environment variable until the last test that asked for it
// ends. It stands in for t.Setenv in a parallel test, where t.Setenv panics
// because the environment belongs to the whole process: tests that run at
// once must agree on the value, and none may need the variable unset. A
// variable TestMain set stays set.
func setenv(t *testing.T, name, value string) {
	t.Helper()
	sharedEnv.Lock()
	defer sharedEnv.Unlock()
	if was, ok := os.LookupEnv(name); ok {
		if was != value {
			t.Fatalf("setenv: %s has another value, which other tests use", name)
		}
		if sharedEnv.users[name] == 0 {
			return
		}
	} else if err := os.Setenv(name, value); err != nil {
		t.Fatal(err)
	}
	sharedEnv.users[name]++
	t.Cleanup(func() {
		sharedEnv.Lock()
		defer sharedEnv.Unlock()
		if sharedEnv.users[name]--; sharedEnv.users[name] == 0 {
			_ = os.Unsetenv(name)
		}
	})
}

func dropSchemaAtCleanup(t *testing.T, dsn, schema string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop schema: %v", err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// configTemplate is the node configuration both variants use: an npm and a
// PyPI proxy plus the go and cargo repositories in %[6]s, each with an
// enforcing osv-malicious rule and (but for go) a 7-day min-age rule, closed to
// anonymous clients (the production default) with one token, "e2e",
// granted every repository. Loopback is a trusted proxy, so the TLS front
// the go and cargo clients use (tlsFront) is believed about the client's
// scheme, host and address, as an ingress is. It is formatted twice: first
// with the npm, PyPI and OSV URLs, any extra PyPI upstream settings, the
// token's sha256 and the extra repositories (%[1]q..%[6]s), then by boot
// (the doubled %%[n] verbs).
const configTemplate = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: %[1]q, timeout: 120s}
    policy: [osv-malicious, min-age]
  - name: pypi
    format: pypi
    type: proxy
    upstream: {url: %[2]q, timeout: 120s%[4]s}
    policy: [osv-malicious, min-age]
%[6]spolicy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
osv:
  url: %[3]q
  timeout: 15m
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[5]s, repositories: ["*"]}
`

// --- clients ----------------------------------------------------------

// npmRun runs npm in dir against registry with a private cache and config,
// no proxy variables and lifecycle scripts disabled. A non-empty token is
// configured as the registry's _authToken, as operators set it in .npmrc.
func npmRun(t *testing.T, npm, dir, registry, token string, args ...string) (string, error) {
	t.Helper()
	return npmRunEnv(t, npm, dir, registry, token, nil, args...)
}

// npmRunEnv is npmRun with env added to npm's environment.
func npmRunEnv(t *testing.T, npm, dir, registry, token string, env []string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	userconfig := filepath.Join(home, ".npmrc")
	var npmrc string
	if token != "" {
		npmrc = strings.TrimPrefix(strings.TrimPrefix(registry, "http:"), "https:") + "/:_authToken=" + token + "\n"
	}
	if err := os.WriteFile(userconfig, []byte(npmrc), 0o600); err != nil {
		t.Fatal(err)
	}
	args = append(args,
		"--registry", registry+"/",
		"--cache", filepath.Join(home, "cache"),
		"--userconfig", userconfig,
		"--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier",
		"--fetch-retries", "0", "--loglevel", "http")
	cmd := exec.CommandContext(t.Context(), npm, args...) //nolint:gosec // Test runs the npm found on PATH.
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "NO_COLOR=1"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// uvRun runs uv with a private home and cache, no user configuration, no
// proxy variables and no interpreter downloads.
func uvRun(t *testing.T, uv, dir string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.CommandContext(t.Context(), uv, args...) //nolint:gosec // Test runs the uv found on PATH.
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"NO_COLOR=1",
		"UV_CACHE_DIR=" + filepath.Join(home, "uv-cache"),
		"UV_NO_CONFIG=1",
		"UV_PYTHON_DOWNLOADS=never",
		"UV_NO_PROGRESS=1",
		"PYTHONNOUSERSITE=1",
	}
	cmd.Env = append(cmd.Env, testutil.LoaderEnv()...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// withToken returns index with "__token__:<token>" as its user info, the
// way pip and uv take index credentials.
func withToken(t *testing.T, index, token string) string {
	t.Helper()
	u, err := url.Parse(index)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("__token__", token)
	return u.String()
}

// newToken returns a fresh token and its sha256 for the node config.
func newToken(t *testing.T) (token, digest string) {
	t.Helper()
	token, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return token, auth.Hash(token)
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// npmVersion returns the version of an installed package, or "".
func npmVersion(t *testing.T, dir, pkg string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "node_modules", pkg, "package.json")) //nolint:gosec // Test path.
	if err != nil {
		return ""
	}
	var m struct{ Version string }
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m.Version
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// --- offline variant ----------------------------------------------------

// TestExitOffline is the M1 exit test against fake upstreams: the PR gate.
func TestExitOffline(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")

	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	now := time.Now()

	reg := fakeupstream.NewNPM(t)
	// A three-level tree over synthetic and recorded packages. e2e-router
	// 2.1.0 was published just now: the resolver must settle on 2.0.0.
	reg.Add(t, "e2e-log", "1.0.0", map[string]string{"@types/ms": "2.1.0"}, old)
	reg.Add(t, "e2e-router", "2.0.0", map[string]string{"e2e-log": "^1.0.0", "@isaacs/string-locale-compare": "^1.1.0"}, old)
	reg.Add(t, "e2e-router", "2.1.0", map[string]string{"e2e-log": "^1.0.0", "@isaacs/string-locale-compare": "^1.1.0"}, now)
	reg.Add(t, "e2e-web", "1.0.0", map[string]string{"e2e-router": "^2.0.0", "e2e-log": "^1.0.0", "is-number": "^7.0.0"}, old)

	idx := fakeupstream.NewPyPI(t)
	// e2e-core 1.1.0 was uploaded just now; six 1.17.0 (recorded) is the
	// malicious one, so the resolver must settle on e2e-core 1.0.0 and six
	// 1.16.0.
	idx.Add(t, "e2e-core", "1.0.0", nil, old)
	idx.Add(t, "e2e-core", "1.1.0", nil, now)
	idx.Add(t, "e2e-models", "1.0.0", []string{"e2e-core>=1.0", "six>=1.16"}, old)
	idx.Add(t, "e2e-api", "1.0.0", []string{"e2e-models>=1.0", "iniconfig>=2.0", "six"}, old)

	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "npm", append(fakeupstream.RecordedOSV(t, "npm"),
		fakeupstream.MALRecord(t, malNPM, "npm", "left-pad", "1.3.0"))...)
	feed.Set(t, "PyPI", append(fakeupstream.RecordedOSV(t, "PyPI"),
		fakeupstream.MALRecord(t, malPyPI, "PyPI", "six", "1.17.0"))...)

	// A Go module graph: web needs router, router needs log, and log needs
	// xerrors (recorded). router also needs github.com/BurntSushi/toml
	// (recorded, a path that needs case-encoding). log v1.0.1 is the
	// malicious one.
	goUp := fakeupstream.NewGo(t)
	xerrorsPath, xerrorsVersion, _ := strings.Cut(xerrors, "@")
	logMod := map[string]string{
		"go.mod": "module example.com/e2e/log\n\ngo 1.22\n\nrequire " + xerrorsPath + " " + xerrorsVersion + "\n",
		"log.go": "package log\n\nimport \"golang.org/x/xerrors\"\n\nfunc Err() error { return xerrors.New(\"e2e\") }\n",
	}
	routerMod := map[string]string{
		"go.mod":    "module example.com/e2e/router\n\ngo 1.22\n\nrequire (\n\texample.com/e2e/log v1.0.0\n\tgithub.com/BurntSushi/toml v0.2.0\n)\n",
		"router.go": "package router\n\nimport (\n\t\"example.com/e2e/log\"\n\t\"github.com/BurntSushi/toml\"\n)\n\nvar _ = toml.Decode\n\nfunc Route() error { return log.Err() }\n",
	}
	goUp.Add(t, "example.com/e2e/log", "v1.0.0", logMod, old)
	goUp.Add(t, "example.com/e2e/log", "v1.0.1", logMod, old)
	goUp.Add(t, "example.com/e2e/router", "v1.0.0", routerMod, old)
	goUp.Add(t, "example.com/e2e/web", "v1.0.0", map[string]string{
		"go.mod": "module example.com/e2e/web\n\ngo 1.22\n\nrequire example.com/e2e/router v1.0.0\n",
		"web.go": "package web\n\nimport \"example.com/e2e/router\"\n\nvar Err = router.Route()\n",
	}, old)

	// A crate graph: e2e-top needs e2e-dep ^0.1, beside the recorded
	// cfg-if. e2e-dep 0.1.1 is the malicious one and 0.2.0 was published
	// just now, so the resolver must settle on 0.1.0.
	crates := fakeupstream.NewCargo(t)
	crates.Add(t, "e2e-dep", "0.1.0", nil, old)
	crates.Add(t, "e2e-dep", "0.1.1", nil, old)
	crates.Add(t, "e2e-dep", "0.2.0", nil, now)
	crates.Add(t, "e2e-top", "1.0.0", []fakeupstream.CargoDep{{Name: "e2e-dep", Req: "^0.1"}}, old)

	feed.Set(t, "Go", fakeupstream.MALRecord(t, malGo, "Go", "example.com/e2e/log", "1.0.1"))
	feed.Set(t, "crates.io", fakeupstream.MALRecord(t, malCargo, "crates.io", "e2e-dep", "0.1.1"))

	// The go repository verifies against the fake checksum database and
	// proxies it; the fake registry serves crates from its own origin. Go's
	// min-age counts from the first time stowhouse saw a version, so a
	// 7-day rule would hold every module this test fetches:
	// TestGoFirstSeenAcrossReplicas covers it with a shorter age.
	extraRepos := fmt.Sprintf(`  - name: go
    format: go
    type: proxy
    upstream: {url: %q, timeout: 120s}
    policy: [osv-malicious]
    go:
      sumdb: {name: %s, url: %q, public_key: %q}
  - name: cargo
    format: cargo
    type: proxy
    upstream: {url: %q, timeout: 120s, artifact_hosts: []}
    policy: [osv-malicious, min-age]
`, goUp.URL, goUp.SumDBName, goUp.SumDBURL, goUp.SumDBKey, crates.URL)

	token, digest := newToken(t)
	cfg := fmt.Sprintf(configTemplate, reg.URL, idx.URL, feed.URL, ", artifact_hosts: []", digest, extraRepos)
	// npm-dry proxies the same registry in policy dry-run: every rule is
	// evaluated and audited, nothing is refused.
	cfg = strings.Replace(cfg, "repositories:\n", fmt.Sprintf(`repositories:
  - name: npm-dry
    format: npm
    type: proxy
    upstream: {url: %q, timeout: 120s}
    policy: [osv-malicious, min-age]
    dry_run: true
`, reg.URL), 1)
	n := boot(t, cfg, 60*time.Second)
	npmRegistry := n.url + "/repository/npm"
	pypiIndex := withToken(t, n.url+"/repository/pypi/simple/", token)

	t.Run("npm without a token is refused", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "private": true})
		out, err := npmRun(t, npm, dir, npmRegistry, "", "install", "is-number@7.0.0")
		if err == nil || !strings.Contains(out, "401") {
			t.Fatalf("npm install without a token: err %v, want a 401 failure\n%s", err, out)
		}
	})

	t.Run("uv without a token is refused", func(t *testing.T) {
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", t.TempDir(), "--index-url", n.url+"/repository/pypi/simple/", "six==1.16.0")
		if err == nil || !strings.Contains(out, "401") {
			t.Fatalf("uv without a token: err %v, want a 401 failure\n%s", err, out)
		}
	})

	t.Run("npm install", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "app", "version": "1.0.0", "private": true,
			"dependencies": map[string]string{"e2e-web": "^1.0.0", "e2e-router": "^2.0.0"},
		})
		out, err := npmRun(t, npm, dir, npmRegistry, token, "install")
		if err != nil {
			t.Fatalf("npm install: %v\n%s", err, out)
		}
		for pkg, want := range map[string]string{
			"e2e-web": "1.0.0", "e2e-router": "2.0.0", "e2e-log": "1.0.0", "is-number": "7.0.0",
			"@isaacs/string-locale-compare": "1.1.0", "@types/ms": "2.1.0",
		} {
			if got := npmVersion(t, dir, pkg); got != want {
				t.Errorf("%s: installed %q, want %s\n%s", pkg, got, want, out)
			}
		}
		lock, err := os.ReadFile(filepath.Join(dir, "package-lock.json")) //nolint:gosec // Test path.
		if err != nil || !strings.Contains(string(lock), npmRegistry+"/e2e-web/-/e2e-web-1.0.0.tgz") {
			t.Errorf("lockfile does not resolve through stowhouse: %v", err)
		}
	})

	t.Run("npm refuses malicious version", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "private": true})
		out, err := npmRun(t, npm, dir, npmRegistry, token, "install", "left-pad@1.3.0")
		if err == nil {
			t.Fatalf("npm installed a malicious version\n%s", out)
		}
		n.requireRefusal(t, "npm:left-pad@1.3.0", "osv-malicious", malNPM)
	})

	t.Run("npm refuses version under min-age", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "private": true})
		out, err := npmRun(t, npm, dir, npmRegistry, token, "install", "e2e-router@2.1.0")
		if err == nil {
			t.Fatalf("npm installed a version under the minimum age\n%s", out)
		}
		n.requireRefusal(t, "npm:e2e-router@2.1.0", "min-age", "under the minimum age 7d")
	})

	t.Run("npm dry-run installs a would-refuse version", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "private": true})
		out, err := npmRun(t, npm, dir, n.url+"/repository/npm-dry", token, "install", "left-pad@1.3.0")
		if err != nil {
			t.Fatalf("npm install through the dry-run repository: %v\n%s", err, out)
		}
		if got := npmVersion(t, dir, "left-pad"); got != "1.3.0" {
			t.Errorf("installed left-pad %q, want 1.3.0", got)
		}
		var decision, serve bool
		for _, l := range n.audit(t) {
			if l.Repo != "npm-dry" || l.Coords != "npm:left-pad@1.3.0" {
				continue
			}
			if l.Decision != "allow" || !l.DryRun || !strings.Contains(l.Reason, malNPM) {
				t.Errorf("dry-run audit line %+v", l)
			}
			if l.Principal != "e2e" {
				t.Errorf("dry-run audit line principal %q, want e2e", l.Principal)
			}
			decision = decision || l.Action == "decision"
			serve = serve || l.Action == "serve"
		}
		if !decision || !serve {
			t.Errorf("dry-run audit lines: decision %t, serve %t", decision, serve)
		}
	})

	t.Run("uv pip install", func(t *testing.T) {
		target := t.TempDir()
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", target, "--index-url", pypiIndex, "e2e-api")
		if err != nil {
			t.Fatalf("uv pip install: %v\n%s", err, out)
		}
		for _, d := range []string{
			"e2e_api-1.0.0.dist-info", "e2e_models-1.0.0.dist-info", "e2e_core-1.0.0.dist-info",
			"six-1.16.0.dist-info", "iniconfig-2.1.0.dist-info",
		} {
			if !exists(filepath.Join(target, d)) {
				t.Errorf("%s not installed\n%s", d, out)
			}
		}
	})

	t.Run("uv refuses malicious version", func(t *testing.T) {
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", t.TempDir(), "--index-url", pypiIndex, "six==1.17.0")
		if err == nil {
			t.Fatalf("uv installed a malicious version\n%s", out)
		}
		n.requireRefusal(t, "pypi:six@1.17.0", "osv-malicious", malPyPI)
	})

	t.Run("uv refuses version under min-age", func(t *testing.T) {
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", t.TempDir(), "--index-url", pypiIndex, "e2e-core==1.1.0")
		if err == nil {
			t.Fatalf("uv installed a version under the minimum age\n%s", out)
		}
		n.requireRefusal(t, "pypi:e2e-core@1.1.0", "min-age", "under the minimum age 7d")
	})

	goBin := testutil.LookClient(t, "go")
	tls := tlsFront(t, n.url)

	t.Run("go without a token is refused", func(t *testing.T) {
		g := newGoEnv(t, goBin, tls, goUp.SumDBKey, "")
		out, err := g.run(t, t.TempDir(), "mod", "download", "example.com/e2e/web@v1.0.0")
		if err == nil || !strings.Contains(out, "401 Unauthorized") {
			t.Fatalf("go mod download without a token: err %v, want a 401 failure\n%s", err, out)
		}
	})

	t.Run("go get and build", func(t *testing.T) {
		g := newGoEnv(t, goBin, tls, goUp.SumDBKey, token)
		dir := goModule(t, "example.com/e2e/web")
		if out, err := g.run(t, dir, "get", "example.com/e2e/web@v1.0.0"); err != nil {
			t.Fatalf("go get: %v\n%s", err, out)
		}
		if out, err := g.run(t, dir, "build", "-o", filepath.Join(t.TempDir(), "app"), "."); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		gosum, err := os.ReadFile(filepath.Join(dir, "go.sum")) //nolint:gosec // Test temp dir.
		if err != nil {
			t.Fatal(err)
		}
		for _, mv := range []string{
			"example.com/e2e/web v1.0.0 h1:", "example.com/e2e/router v1.0.0 h1:", "example.com/e2e/log v1.0.0 h1:",
			"github.com/BurntSushi/toml v0.2.0 h1:", strings.Replace(xerrors, "@", " ", 1) + " h1:",
		} {
			if !strings.Contains(string(gosum), mv) {
				t.Errorf("go.sum lacks %q:\n%s", mv, gosum)
			}
		}
		for _, coords := range []string{"go:example.com/e2e/web@v1.0.0", "go:github.com/BurntSushi/toml@v0.2.0", "go:" + xerrors} {
			if !n.served(t, coords) {
				t.Errorf("no serve event for %s under the token's name", coords)
			}
		}
		// GOSUMDB names the database without a URL, so the go command
		// reads it through the proxy: stowhouse's passthrough.
		lookup := "/repository/go/sumdb/" + goUp.SumDBName + "/lookup/"
		if l := n.accessLine(t, func(p string) bool { return strings.HasPrefix(p, lookup) }); l == nil {
			t.Errorf("no checksum database lookup through stowhouse in the access log")
		} else if l["principal"] != "e2e" || l["status"] != float64(200) {
			t.Errorf("checksum database lookup access line %v", l)
		}
	})

	t.Run("go refuses malicious version", func(t *testing.T) {
		g := newGoEnv(t, goBin, tls, goUp.SumDBKey, token)
		out, err := g.run(t, t.TempDir(), "mod", "download", "example.com/e2e/log@v1.0.1")
		if err == nil {
			t.Fatalf("go downloaded a malicious version\n%s", out)
		}
		t.Logf("go prints for a malicious version:\n%s", out)
		n.requireRefusal(t, "go:example.com/e2e/log@v1.0.1", "osv-malicious", malGo)
	})

	t.Run("cargo registry config names the TLS front", func(t *testing.T) {
		// Runs without cargo: the download URL cargo will use must be the
		// https front's, built from the forwarded headers of a trusted proxy.
		code, body := tls.get(t, "/repository/cargo/config.json", token)
		want := `"dl":"` + tls.url + `/repository/cargo/api/v1/crates`
		if code != http.StatusOK || !strings.Contains(body, want) || !strings.Contains(body, `"auth-required":true`) {
			t.Errorf("config.json = %d %s, want dl %s and auth-required", code, body, want)
		}
	})

	t.Run("cargo without a token is refused", func(t *testing.T) {
		c := newCargoEnv(t, tls, "")
		out, err := c.run(t, cargoProject(t, `e2e-top = "1"`), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved without a token\n%s", out)
		}
		t.Logf("cargo prints without a token:\n%s", out)
	})

	t.Run("cargo generate-lockfile and fetch", func(t *testing.T) {
		c := newCargoEnv(t, tls, token)
		dir := cargoProject(t, `e2e-top = "1"`, `cfg-if = "=1.0.0"`)
		if out, err := c.run(t, dir, "generate-lockfile"); err != nil {
			t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
		}
		for crate, v := range map[string]string{"e2e-top": "1.0.0", "e2e-dep": "0.1.0", "cfg-if": "1.0.0"} {
			if !lockHas(t, dir, crate, v) {
				t.Errorf("Cargo.lock does not pin %s %s", crate, v)
			}
		}
		if out, err := c.run(t, dir, "fetch"); err != nil {
			t.Fatalf("cargo fetch: %v\n%s", err, out)
		}
		for _, coords := range []string{"cargo:e2e-top@1.0.0", "cargo:e2e-dep@0.1.0", "cargo:cfg-if@1.0.0"} {
			if !n.served(t, coords) {
				t.Errorf("no serve event for %s under the token's name", coords)
			}
		}
	})

	t.Run("cargo refuses malicious version", func(t *testing.T) {
		c := newCargoEnv(t, tls, token)
		out, err := c.run(t, cargoProject(t, `e2e-dep = "=0.1.1"`), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved a malicious version\n%s", out)
		}
		t.Logf("cargo prints for a malicious version:\n%s", out)
		n.requireRefusal(t, "cargo:e2e-dep@0.1.1", "osv-malicious", malCargo)
	})

	t.Run("cargo refuses version under min-age", func(t *testing.T) {
		c := newCargoEnv(t, tls, token)
		out, err := c.run(t, cargoProject(t, `e2e-dep = "=0.2.0"`), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved a version under the minimum age\n%s", out)
		}
		t.Logf("cargo prints for a version under the minimum age:\n%s", out)
		n.requireRefusal(t, "cargo:e2e-dep@0.2.0", "min-age", "under the minimum age 7d")
	})

	n.stop(t)
}

// --- online variant -----------------------------------------------------

// TestExitOnline proxies the public registries and the live OSV feed with
// a mid-size Express app, a FastAPI/requests project, a small Go module
// graph (cobra, through proxy.golang.org and sum.golang.org) and a small
// crate graph (serde_json, through index.crates.io and static.crates.io),
// and checks a real MAL- package from the feed is refused. It runs only with
// STOWHOUSE_E2E_ONLINE=1 (the weekly CI job).
func TestExitOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	npm := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	root := fakeupstream.RepoRoot(t)

	token, digest := newToken(t)
	// The go and cargo repositories take their defaults: proxy.golang.org
	// verified against sum.golang.org, and index.crates.io with downloads
	// from static.crates.io. Go has no min-age: it counts from the first
	// time this fresh node saw each module (ADR 0011 as amended).
	extraRepos := `  - name: go
    format: go
    type: proxy
    policy: [osv-malicious]
  - name: cargo
    format: cargo
    type: proxy
    policy: [osv-malicious, min-age]
`
	cfg := fmt.Sprintf(configTemplate, "https://registry.npmjs.org", "https://pypi.org", config.DefaultOSVURL, "", digest, extraRepos)
	// The first sync downloads each ecosystem's full export (hundreds of MB).
	n := boot(t, cfg, 20*time.Minute)
	npmRegistry := n.url + "/repository/npm"

	t.Run("npm install express app", func(t *testing.T) {
		dir := t.TempDir()
		b, err := os.ReadFile(filepath.Join(root, "test", "e2e", "npm-app", "package.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), b, 0o600); err != nil { //nolint:gosec // Test temp path.
			t.Fatal(err)
		}
		out, err := npmRun(t, npm, dir, npmRegistry, token, "install")
		if err != nil {
			t.Fatalf("npm install: %v\n%s", err, out)
		}
		if npmVersion(t, dir, "express") == "" {
			t.Errorf("express not installed\n%s", out)
		}
	})

	t.Run("uv pip install fastapi project", func(t *testing.T) {
		target := t.TempDir()
		out, err := uvRun(t, uv, filepath.Join(root, "test", "e2e", "uv-app"), "pip", "install", "--no-cache",
			"--python", python, "--target", target, "--index-url", withToken(t, n.url+"/repository/pypi/simple/", token), "-r", "pyproject.toml")
		if err != nil {
			t.Fatalf("uv pip install: %v\n%s", err, out)
		}
		for _, pkg := range []string{"fastapi", "requests", "pydantic"} {
			if !exists(filepath.Join(target, pkg)) {
				t.Errorf("%s not installed\n%s", pkg, out)
			}
		}
	})

	goBin := testutil.LookClient(t, "go")
	tls := tlsFront(t, n.url)

	t.Run("go get and build a real module graph", func(t *testing.T) {
		g := newGoEnv(t, goBin, tls, "sum.golang.org", token)
		dir := goModule(t, "github.com/spf13/cobra")
		if out, err := g.run(t, dir, "get", "github.com/spf13/cobra@v1.8.1"); err != nil {
			t.Fatalf("go get: %v\n%s", err, out)
		}
		if out, err := g.run(t, dir, "build", "-o", filepath.Join(t.TempDir(), "app"), "."); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		if !n.served(t, "go:github.com/spf13/pflag@v1.0.5") {
			t.Errorf("no serve event for cobra's dependency github.com/spf13/pflag v1.0.5")
		}
		if n.accessLine(t, func(p string) bool { return strings.HasPrefix(p, "/repository/go/sumdb/sum.golang.org/lookup/") }) == nil {
			t.Errorf("no sum.golang.org lookup through stowhouse in the access log")
		}
	})

	t.Run("cargo fetch a real crate graph", func(t *testing.T) {
		c := newCargoEnv(t, tls, token)
		dir := cargoProject(t, `serde_json = "=1.0.128"`)
		if out, err := c.run(t, dir, "generate-lockfile"); err != nil {
			t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
		}
		if out, err := c.run(t, dir, "fetch"); err != nil {
			t.Fatalf("cargo fetch: %v\n%s", err, out)
		}
		if !lockHas(t, dir, "serde_json", "1.0.128") || !n.served(t, "cargo:serde_json@1.0.128") {
			t.Errorf("serde_json 1.0.128 was not resolved and served through stowhouse")
		}
	})

	t.Run("npm refuses a live MAL- package", func(t *testing.T) {
		name, id := liveMaliciousNPM(t)
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "private": true})
		out, err := npmRun(t, npm, dir, npmRegistry, token, "install", name)
		if err == nil {
			t.Fatalf("npm installed %s (%s)\n%s", name, id, out)
		}
		for _, l := range n.audit(t) {
			if strings.HasPrefix(l.Coords, "npm:"+name+"@") && l.Decision != "allow" &&
				l.Rule == "osv-malicious" && strings.Contains(l.Reason, "MAL-") {
				t.Logf("audit: %s %s by rule %q: %s", l.Coords, l.Decision, l.Rule, l.Reason)
				return
			}
		}
		t.Errorf("audit log has no osv-malicious refusal of %s (%s)", name, id)
	})

	n.stop(t)
}

// liveMaliciousNPM picks a package from the recorded MAL- advisories whose
// packument registry.npmjs.org still serves (npm usually replaces a
// malicious package with a "-security" placeholder version, which the
// advisory's range still covers).
func liveMaliciousNPM(t *testing.T) (name, id string) {
	t.Helper()
	var tried []string
	for _, rec := range fakeupstream.RecordedOSV(t, "npm") {
		var adv struct {
			ID       string `json:"id"`
			Affected []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"affected"`
		}
		if err := json.Unmarshal(rec, &adv); err != nil || !strings.HasPrefix(adv.ID, "MAL-") || len(adv.Affected) == 0 {
			continue
		}
		pkg := adv.Affected[0].Package.Name
		code, _, err := get(t.Context(), "https://registry.npmjs.org/"+strings.Replace(pkg, "/", "%2f", 1))
		if err == nil && code == http.StatusOK {
			return pkg, adv.ID
		}
		tried = append(tried, fmt.Sprintf("%s: status %d, error %v", pkg, code, err))
	}
	t.Fatalf("registry.npmjs.org served none of the recorded MAL- npm packages; if they are gone, record a current one under internal/osv/testdata/recorded/npm\n%s",
		strings.Join(tried, "\n"))
	return "", ""
}

func newLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }
