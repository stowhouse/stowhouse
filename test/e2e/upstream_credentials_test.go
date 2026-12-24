//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// credentialsConfig is a node without repositories, with a directory of
// upstream credentials (ADR 0088). %[1]s is the public URL, %[2]s the
// token's SHA-256, %[3]q the directory; the doubled verbs are boot's.
const credentialsConfig = `version: 1
server: {listen: "127.0.0.1:0", base_url: %[1]q, shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ops, sha256: %[2]s, repositories: ["*"], scopes: [read, admin]}
ui: {enabled: true, local_users: {enabled: true}}
runtime_repositories: {enabled: true, poll_interval: 1s, allow_private_upstreams: true}
upstream_credentials: {dir: %[3]q, check_interval: 1s}
`

// secretVolume replaces the content of dir as the kubelet does a Secret
// volume's: a new directory, and ..data renamed onto a link to it.
func secretVolume(t *testing.T, dir string, version int, files map[string]string) {
	t.Helper()
	name := fmt.Sprintf("..v%d", version)
	if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
		t.Fatal(err)
	}
	for f, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name, f), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(filepath.Join(dir, f)); err != nil {
			if err := os.Symlink(filepath.Join("..data", f), filepath.Join(dir, f)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(name, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, fmt.Sprintf("..v%d", version-1))); err != nil {
		t.Fatal(err)
	}
}

// TestUpstreamCredentials adds a credential to a running node, and a
// repository that reaches a private npm registry with it: npm installs
// through it. Then the registry's password is changed and the credential
// after it, without a restart, and npm installs what is not cached. An
// admin cannot send the credential to a registry of their own, and neither
// password is in any answer or log.
func TestUpstreamCredentials(t *testing.T) {
	npm := testutil.LookClient(t, "npm")
	const user, first, second = "svc-stowhouse", "e2e-first-passw0rd", "e2e-second-passw0rd"
	packages := fakeupstream.NewNPM(t)
	old := time.Now().Add(-1000 * time.Hour)
	for _, p := range []string{"cred-one", "cred-two"} {
		packages.Add(t, p, "1.0.0", nil, old)
	}

	var mu sync.Mutex
	password, refused, stolen := first, 0, 0
	var private http.Handler
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		mu.Lock()
		good := ok && u == user && p == password
		if !good {
			refused++
		}
		mu.Unlock()
		if !good {
			w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
			http.Error(w, "who are you?", http.StatusUnauthorized)
			return
		}
		private.ServeHTTP(w, r)
	}))
	defer registry.Close()
	private = behindTLS(t, packages.URL, map[string]string{"/": registry.URL})
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		stolen++
	}))
	defer elsewhere.Close()
	host, err := url.Parse(registry.URL)
	if err != nil {
		t.Fatal(err)
	}
	file := func(password string) map[string]string {
		return map[string]string{"npm-corp.yaml": fmt.Sprintf("hosts: [%q]\nusername: %s\npassword: %s\n", host.Host, user, password)}
	}

	dir := t.TempDir()
	token, digest := newToken(t)
	n := bootAt(t, func(baseURL string) string { return fmt.Sprintf(credentialsConfig, baseURL, digest, dir) }, 60*time.Second)

	answers := ""
	api := func(method, path string, body any) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, n.url+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		answers += string(b)
		return resp.StatusCode, string(b)
	}
	repo := func(name, upstream string) map[string]any {
		return map[string]any{"name": name, "format": "npm", "type": "proxy", "upstream": map[string]any{
			"url": upstream, "metadata_ttl": "1s", "max_stale": "0s", "credentials": map[string]any{"name": "npm-corp"}}}
	}
	install := func(pkg string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0"})
		out, err := npmRun(t, npm, dir, n.url+"/repository/npm-corp", token, "install", pkg)
		if err == nil && npmVersion(t, dir, pkg) != "1.0.0" {
			t.Fatalf("npm install %s installed nothing:\n%s", pkg, out)
		}
		return out, err
	}

	if code, body := api(http.MethodPost, "/api/v1/repositories", repo("npm-corp", registry.URL)); code != http.StatusBadRequest || !strings.Contains(body, "upstream.credentials.name") {
		t.Fatalf("a repository naming a credential that is not there: %d %s", code, body)
	}
	secretVolume(t, dir, 1, file(first))
	if code, body := api(http.MethodPost, "/api/v1/repositories", repo("mine", elsewhere.URL)); code != http.StatusBadRequest || !strings.Contains(body, "may not be sent to") {
		t.Errorf("the credential for another registry: %d %s", code, body)
	}
	if code, body := api(http.MethodPost, "/api/v1/repositories", repo("npm-corp", registry.URL)); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	if out, err := install("cred-one"); err != nil {
		t.Fatalf("npm install: %v\n%s\n%s", err, out, n.logs.String())
	}

	// The registry's password changes first: what is not cached fails
	// until the credential follows.
	mu.Lock()
	password = second
	mu.Unlock()
	if out, err := install("cred-two"); err == nil {
		t.Fatalf("npm install with the old password worked:\n%s", out)
	}
	secretVolume(t, dir, 2, file(second))
	for start := time.Now(); ; time.Sleep(500 * time.Millisecond) {
		out, err := install("cred-two")
		if err == nil {
			break
		}
		if time.Since(start) > 60*time.Second {
			t.Fatalf("npm install after the rotation: %v\n%s\n%s", err, out, n.logs.String())
		}
	}

	if code, body := api(http.MethodGet, "/api/v1/upstream-credentials", nil); code != http.StatusOK || !strings.Contains(body, host.Host) || !strings.Contains(body, `"npm-corp"`) {
		t.Errorf("list: %d %s", code, body)
	}
	for _, path := range []string{"/api/v1/repositories/npm-corp", "/api/v1/settings", "/api/v1/audit", "/api/v1/export/repositories", "/api/v1/repositories/npm-corp/history"} {
		if code, body := api(http.MethodGet, path, nil); code != http.StatusOK {
			t.Errorf("GET %s: %d %s", path, code, body)
		}
	}
	n.stop(t)
	logs := n.logs.String()
	if !strings.Contains(logs, "upstream credentials loaded") {
		t.Errorf("no log line about the credentials:\n%s", logs)
	}
	for _, p := range []string{first, second} {
		if strings.Contains(answers, p) || strings.Contains(logs, p) {
			t.Error("a password is in an API answer or the log")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if refused == 0 || stolen != 0 {
		t.Errorf("%d requests refused by the registry (want some), %d sent elsewhere (want none)", refused, stolen)
	}
}
