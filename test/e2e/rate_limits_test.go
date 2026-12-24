//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// rateLimitsConfig limits "ci" to one request a second, "stuck" and an
// address without credentials to one in 100 s, and "publisher" not at all.
// %[1]s to %[3]s are the sha256 of their tokens.
const rateLimitsConfig = `version: 1
file_definitions_enabled: true
server:
  listen: "127.0.0.1:0"
  shutdown_drain_delay: 0s
  rate_limits:
    per_principal: {requests_per_second: 1, burst: 1}
    anonymous: {requests_per_second: 0.01, burst: 1}
    overrides:
      - {principals: [publisher], unlimited: true}
      - {principals: ["stu*"], requests_per_second: 0.01, burst: 1}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-int, format: npm, type: hosted, anonymous_read: true}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: ["*"], scopes: [read, write]}
    - {name: ci, sha256: %[2]s, repositories: ["*"]}
    - {name: stuck, sha256: %[3]s, repositories: ["*"]}
`

// TestRateLimits: npm waits out a 429 and installs, and shows stowhouse's
// message when it gives up; crane reads the refusal as TOOMANYREQUESTS; who
// is limited does not slow the others, and probes and metrics are never
// refused (ADR 0128).
func TestRateLimits(t *testing.T) {
	t.Parallel()
	npm, crane := testutil.LookClient(t, "npm"), testutil.LookClient(t, "crane")
	publisher, publisherDigest := newToken(t)
	ci, ciDigest := newToken(t)
	stuck, stuckDigest := newToken(t)
	n := boot(t, fmt.Sprintf(rateLimitsConfig, publisherDigest, ciDigest, stuckDigest), 60*time.Second)
	registry := n.url + "/repository/npm-int"

	get := func(path, token string) (int, string, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		// Not believed, as the test is no trusted proxy.
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", time.Now().UnixNano()%250))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header.Get("Retry-After"), string(b)
	}
	limited := func(kind string) (v int) {
		t.Helper()
		_, _, metrics := get("/metrics", "")
		prefix := fmt.Sprintf("stowhouse_rate_limited_requests_total{repo=\"npm-int\",kind=%q} ", kind)
		for l := range strings.Lines(metrics) {
			if s, ok := strings.CutPrefix(l, prefix); ok {
				if _, err := fmt.Sscan(s, &v); err != nil {
					t.Fatal(err)
				}
			}
		}
		return v
	}

	const pkg = "e2e-limited"
	if out, err := npmRun(t, npm, npmHostedPackage(t, pkg, "1.0.0"), registry, publisher, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}

	// The metadata and the tarball are two requests, one more than the burst.
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{pkg: "1.0.0"}})
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".npmrc"), []byte(strings.TrimPrefix(registry, "http:")+"/:_authToken="+ci+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), npm, "install", "--registry", registry+"/", "--cache", filepath.Join(home, "cache"), //nolint:gosec // Test runs the npm found on PATH.
		"--no-audit", "--no-fund", "--no-update-notifier", // npmRun without its --fetch-retries 0
		"--fetch-retries", "5", "--fetch-retry-factor", "1", "--fetch-retry-mintimeout", "1100")
	cmd.Dir, cmd.Env = dir, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("npm install past the limit: %v\n%s", err, out)
	}
	if limited("principal") == 0 {
		t.Error("npm install met no refusal, so it did not have to wait")
	}

	for i, want := range []string{"1.0.0", "E429"} {
		out, err := npmRun(t, npm, t.TempDir(), registry, stuck, "view", pkg, "version")
		if (err != nil) != (i > 0) || !strings.Contains(out, want) {
			t.Errorf("npm view %d: %v\n%s", i+1, err, out)
		}
		if i > 0 && !strings.Contains(out, `too many requests: the limit of "stuck" is reached; retry in `) {
			t.Errorf("npm does not show why:\n%s", out)
		}
	}
	if n.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
		return l["msg"] == "http request" && l["status"] == float64(http.StatusTooManyRequests) && l["principal"] == "stuck"
	}) == nil {
		t.Error("the access log does not name the token that was refused")
	}

	c := newOCIClients(t, n, stuck)
	if out, err := c.run(crane, "manifest", "--insecure", c.ref("app")+":1.0"); err == nil || !strings.Contains(out, "TOOMANYREQUESTS") {
		t.Errorf("crane past the limit: %v\n%s", err, out)
	}

	if code, _, body := get("/repository/npm-int/"+pkg, ""); code != http.StatusOK {
		t.Errorf("first request without credentials: %d %s", code, body)
	}
	if code, retry, body := get("/repository/npm-int/"+pkg, ""); code != http.StatusTooManyRequests || !regexp.MustCompile(`^(9\d|100)$`).MatchString(retry) {
		t.Errorf("second request without credentials: %d, Retry-After %q, %s", code, retry, body)
	}
	for range 20 {
		for path, token := range map[string]string{"/repository/npm-int/" + pkg: publisher, "/healthz": "", "/readyz": stuck, "/metrics": stuck} {
			if code, _, body := get(path, token); code != http.StatusOK {
				t.Fatalf("%s: %d %s", path, code, body)
			}
		}
	}
	if got := limited("anonymous"); got != 1 {
		t.Errorf("%d anonymous requests counted as refused, want 1", got)
	}
}
