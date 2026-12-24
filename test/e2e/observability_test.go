//go:build e2e

package e2e

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestObservability runs the server with log.level debug, profiling on and
// an upstream that is told the trace (ADR 0117). It installs a package with
// npm through a second repository that is not, asks with curl as a CI job
// with a trace would, and takes a support bundle of the running server.
func TestObservability(t *testing.T) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the support bundle reads the node's database", dsnEnv)
	}
	npm, curl := testutil.LookClient(t, "npm"), testutil.LookClient(t, "curl")
	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "left-lib", "1.2.0", nil, time.Now().Add(-1000*time.Hour))
	target, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var traces []string
	front := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		mu.Lock()
		traces = append(traces, r.In.Header.Get("Traceparent"))
		mu.Unlock()
		r.SetURL(target)
		r.Out.Host = r.In.Host
	}})
	defer front.Close()
	token, digest := newToken(t)
	profiles := freeAddr(t)
	n := boot(t, fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
log: {level: debug}
profiling: {listen: %q}
metrics: {require_token: true}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata: {type: postgres, postgres: {dsn_env: `+nodeDSNEnv+`, schema: %%[3]s}}
repositories:
  - {name: traced, format: npm, type: proxy, upstream: {url: %q, forward_traceparent: true}}
  - {name: plain, format: npm, type: proxy, upstream: {url: %q}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %s, repositories: ["*"], scopes: [read]}
`, profiles, front.URL, front.URL, digest), 60*time.Second)

	const trace = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parent = "00-" + trace + "-00f067aa0ba902b7-01"
	ask := func(repo string, args ...string) string {
		t.Helper()
		args = append([]string{"-sS", "-i", "--noproxy", "*", "-H", "Authorization: Bearer " + token, "-H", "traceparent: " + parent}, args...)
		out, err := exec.CommandContext(t.Context(), curl, append(args, n.url+"/repository/"+repo+"/left-lib")...).CombinedOutput() //nolint:gosec // Test client.
		if err != nil || !strings.HasPrefix(string(out), "HTTP/1.1 200") {
			t.Fatalf("curl %s: %v\n%.500s", repo, err, out)
		}
		return strings.ToLower(string(out))
	}
	if out := ask("traced", "-H", "X-Request-Id: build-42"); !strings.Contains(out, "x-request-id: build-42\r\n") {
		t.Errorf("the client's request ID is not answered:\n%.500s", out)
	}
	if out := ask("plain", "-H", "X-Request-Id: not one!"); !strings.Contains(out, "x-request-id: ") || strings.Contains(out, "not one!") {
		t.Errorf("a malformed request ID is answered:\n%.500s", out)
	}
	mu.Lock()
	if len(traces) != 2 || traces[0] != parent || traces[1] != "" {
		t.Errorf("the upstream got the traces %q, want one from the repository that forwards it only", traces)
	}
	mu.Unlock()
	line := n.accessLine(t, func(p string) bool { return p == "/repository/traced/left-lib" })
	if line == nil || line["request_id"] != "build-42" || line["trace_id"] != trace {
		t.Errorf("access line %v", line)
	}
	if up := n.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
		return l["msg"] == "upstream request" && l["repo"] == "traced"
	}); up == nil || up["level"] != "DEBUG" || up["request_id"] != "build-42" {
		t.Errorf("upstream request line %v", up)
	}

	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0"})
	if out, err := npmRun(t, npm, dir, n.url+"/repository/plain", token, "install", "left-lib"); err != nil {
		t.Fatalf("npm install: %v\n%s", err, out)
	}

	if code, body, err := get(t.Context(), "http://"+profiles+"/debug/pprof/goroutine?debug=1"); err != nil || code != http.StatusOK || !strings.Contains(body, "goroutine profile") {
		t.Errorf("the profile = %d %.100s, %v", code, body, err)
	}
	if code, _, err := get(t.Context(), n.url+"/debug/pprof/"); err != nil || code != http.StatusNotFound {
		t.Errorf("profiles on the main listener = %d, %v", code, err)
	}

	bundle := filepath.Join(t.TempDir(), "support.zip")
	cmd := exec.CommandContext(t.Context(), buildStowhouse(t), "support-bundle", "-config", n.cfgPath, "-out", bundle, "-server", n.url, "-metrics-token-env", "E2E_METRICS_TOKEN") //nolint:gosec // Test binary.
	cmd.Env = append(os.Environ(), nodeDSNEnv+"="+dsn, "E2E_METRICS_TOKEN="+token)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "left out") {
		t.Fatalf("support-bundle: %v\n%s", err, out)
	}
	z, err := zip.OpenReader(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = z.Close() }()
	want := map[string]string{"manifest.json": `"included": true`, "config.yaml": "name: traced", "schema.json": `"state": "up_to_date"`,
		"jobs.json": `"blob_gc_state"`, "metrics.txt": "stowhouse_build_info{"}
	for _, f := range z.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want[f.Name]) {
			t.Errorf("%s lacks %q", f.Name, want[f.Name])
		}
		delete(want, f.Name)
		for _, secret := range []string{token, digest, dsn} {
			if bytes.Contains(b, []byte(secret)) {
				t.Errorf("%s holds a secret", f.Name)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("the bundle lacks %v", want)
	}
	if strings.Contains(n.logs.String(), token) {
		t.Error("the token is in the debug log")
	}
}
