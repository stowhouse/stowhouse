package server

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Test tokens. tokenCI may read every repository and the metrics endpoint;
// tokenNPM only the npm repository.
const (
	tokenCI  = "stw_server_test_ci_token_0123456789abcdefghijklmn" //nolint:gosec // Test token.
	tokenNPM = "stw_server_test_npm_token_0123456789abcdefghijklm" //nolint:gosec // Test token.
)

// closedAuth is an auth block with anonymous read off and the test tokens,
// and metrics behind a token.
func closedAuth() string {
	return `auth:
  tokens:
    - {name: ci, sha256: ` + auth.Hash(tokenCI) + `, repositories: ["*"]}
    - {name: npm-reader, sha256: ` + auth.Hash(tokenNPM) + `, repositories: [npm]}
metrics: {require_token: true}
`
}

func bearer(tok string) []string { return []string{"Authorization", "Bearer " + tok} }

// TestServeAuth boots a closed node and checks which routes need a token,
// the status codes and challenge, the principal in the audit log and
// store, the failure metric, and that no token reaches the logs.
func TestServeAuth(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.configWith(t, "public", closedAuth()), store))
	r.waitReady(t)

	for _, tc := range []struct {
		name, path string
		hdr        []string
		want       int
	}{
		{"healthz needs nothing", "/healthz", nil, 200},
		{"version needs nothing", "/version", nil, 200},
		{"readyz needs nothing", "/readyz", nil, 200},
		{"metrics without token", "/metrics", nil, 401},
		{"metrics with a repository token", "/metrics", bearer(tokenNPM), 403},
		{"metrics with the wildcard token", "/metrics", bearer(tokenCI), 200},
		{"npm without token", "/repository/npm/is-number", nil, 401},
		{"npm with a wrong token", "/repository/npm/is-number", bearer("stw_wrong"), 401},
		{"npm with npm token", "/repository/npm/is-number", bearer(tokenNPM), 200},
		{"npm tarball with npm token", "/repository/npm/is-number/-/is-number-7.0.0.tgz", bearer(tokenNPM), 200},
		{"pypi with npm token", "/repository/pypi/simple/six/", bearer(tokenNPM), 403},
		{"pypi with basic auth", "/repository/pypi/simple/six/", []string{"Authorization", basicAuth("__token__", tokenCI)}, 200},
		{"pypi file with raw token", "/repository/pypi/files/six/1.16.0/six-1.16.0-py2.py3-none-any.whl", []string{"Authorization", tokenCI}, 200},
	} {
		code, body := r.get(t, tc.path, tc.hdr...)
		if code != tc.want {
			t.Errorf("%s: GET %s = %d, want %d\n%.300s", tc.name, tc.path, code, tc.want, body)
		}
	}

	code, hdr := rawGet(t, r.url+"/repository/npm/is-number")
	if code != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") != `Basic realm="stowhouse"` {
		t.Errorf("401 = %d, WWW-Authenticate %q", code, hdr.Get("WWW-Authenticate"))
	}

	var serveLine map[string]any
	for _, l := range r.audit.Lines(t) {
		if l["action"] == "serve" && l["coords"] == "npm:is-number@7.0.0" {
			serveLine = l
		}
	}
	if serveLine == nil || serveLine["principal"] != "npm-reader" {
		t.Errorf("audit serve line for is-number: %v; want principal npm-reader", serveLine)
	}

	code, body := r.get(t, "/metrics", bearer(tokenCI)...)
	for _, want := range []string{
		`stowhouse_auth_failures_total{repo="npm",reason="missing"}`,
		`stowhouse_auth_failures_total{repo="npm",reason="invalid"} 1`,
		`stowhouse_auth_failures_total{repo="pypi",reason="forbidden"} 1`,
		`stowhouse_auth_failures_total{repo="",reason="forbidden"} 1`,
	} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}

	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.ListAudit(t.Context(), meta.AuditFilter{})
	found := false
	for _, e := range rows {
		if e.Action == meta.ActionServe && e.Coordinates.Name == "six" && e.Principal == "ci" {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit row with principal ci among %d rows", len(rows))
	}
	for _, out := range []string{r.logs.String(), r.audit.String()} {
		for _, tok := range []string{tokenCI, tokenNPM, "stw_wrong"} {
			if strings.Contains(out, tok) {
				t.Errorf("a token reached the logs:\n%s", out)
			}
		}
	}
}

// TestServeAnonymousPrincipal checks an open node records "anonymous".
func TestServeAnonymousPrincipal(t *testing.T) {
	w := newWorld(t)
	r := start(t, fakeOptions(w.config(t, "public"), newFakeStore()))
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/npm/is-number/-/is-number-7.0.0.tgz"); code != 200 {
		t.Fatalf("anonymous tarball: %d", code)
	}
	if code, _ := r.get(t, "/repository/npm/is-number", bearer("stw_wrong")...); code != 401 {
		t.Errorf("wrong token on an open node: %d, want 401", code)
	}
	for _, l := range r.audit.Lines(t) {
		if l["action"] == "serve" && l["principal"] != auth.Anonymous {
			t.Errorf("serve line principal %v, want anonymous", l["principal"])
		}
	}
}

func basicAuth(user, pass string) string {
	req, _ := http.NewRequest(http.MethodGet, "http://x/", nil) //nolint:noctx // Only builds a header.
	req.SetBasicAuth(user, pass)
	return req.Header.Get("Authorization")
}

// rawGet returns the status and headers of an unauthenticated GET.
func rawGet(t *testing.T, u string) (int, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode, resp.Header
}

// clientRun runs a package client with a private home, no user or site
// configuration and no proxy variables.
func clientRun(t *testing.T, dir, name string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // Test runs the client found on PATH.
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "NO_COLOR=1",
		"UV_CACHE_DIR=" + filepath.Join(home, "uv-cache"), "UV_NO_CONFIG=1", "UV_PYTHON_DOWNLOADS=never", "UV_NO_PROGRESS=1",
		"PIP_CONFIG_FILE=" + os.DevNull, "PIP_NO_INPUT=1", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PYTHONNOUSERSITE=1",
	}
	cmd.Env = append(cmd.Env, testutil.LoaderEnv()...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// withCredentials returns rawURL with user:token as its user info, the way
// pip and uv take index credentials.
func withCredentials(t *testing.T, rawURL, user, token string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, token)
	return u.String()
}

// TestAuthClients runs the real npm, uv and pip against a closed node:
// each fails with no token and installs with one, configured the way the
// operations guide documents (npm _authToken; a user:token index URL).
func TestAuthClients(t *testing.T) {
	w := newWorld(t)
	r := start(t, fakeOptions(w.configWith(t, "public", closedAuth()), newFakeStore()))
	r.waitReady(t)
	npmRegistry := r.url + "/repository/npm/"
	pypiIndex := r.url + "/repository/pypi/simple/"

	t.Run("npm", func(t *testing.T) {
		npm := testutil.LookClient(t, "npm")
		install := func(t *testing.T, npmrc string) (string, string, error) {
			t.Helper()
			dir := t.TempDir()
			userconfig := filepath.Join(t.TempDir(), ".npmrc")
			if err := os.WriteFile(userconfig, []byte(npmrc), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := clientRun(t, dir, npm, "install", "is-number@7.0.0", "--registry", npmRegistry,
				"--userconfig", userconfig, "--cache", filepath.Join(t.TempDir(), "cache"),
				"--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", "--fetch-retries", "0")
			return dir, out, err
		}
		if _, out, err := install(t, ""); err == nil || !strings.Contains(out, "401") {
			t.Fatalf("npm install without a token: err %v, want a 401 failure\n%s", err, out)
		}
		host := strings.TrimPrefix(npmRegistry, "http:")
		dir, out, err := install(t, host+":_authToken="+tokenNPM+"\n")
		if err != nil {
			t.Fatalf("npm install with _authToken: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "node_modules", "is-number", "package.json")); err != nil {
			t.Errorf("is-number not installed\n%s", out)
		}
		if strings.Contains(out, tokenNPM) {
			t.Error("npm printed the token")
		}
	})

	t.Run("uv", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		python := testutil.LookClient(t, "python3")
		run := func(index string) (string, string, error) {
			target := t.TempDir()
			out, err := clientRun(t, t.TempDir(), uv, "pip", "install", "--no-cache", "--python", python,
				"--target", target, "--index-url", index, "six==1.16.0")
			return target, out, err
		}
		if _, out, err := run(pypiIndex); err == nil || !strings.Contains(out, "401") {
			t.Fatalf("uv without credentials: err %v, want a 401 failure\n%s", err, out)
		}
		target, out, err := run(withCredentials(t, pypiIndex, "__token__", tokenCI))
		if err != nil {
			t.Fatalf("uv with credentials: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(target, "six-1.16.0.dist-info")); err != nil {
			t.Errorf("six not installed\n%s", out)
		}
	})

	t.Run("pip", func(t *testing.T) {
		python := testutil.LookClient(t, "python3")
		venv := filepath.Join(t.TempDir(), "venv")
		if out, err := clientRun(t, t.TempDir(), python, "-m", "venv", venv); err != nil {
			t.Fatalf("python3 -m venv: %v\n%s", err, out)
		}
		pip := filepath.Join(venv, "bin", "pip")
		run := func(index string) (string, string, error) {
			dest := t.TempDir()
			out, err := clientRun(t, t.TempDir(), pip, "download", "--no-cache-dir", "--only-binary", ":all:",
				"-d", dest, "--index-url", index, "six==1.16.0")
			return dest, out, err
		}
		// pip turns the 401 into "no matching distribution" (with
		// PIP_NO_INPUT it does not prompt), so only the failure is checked.
		if _, out, err := run(pypiIndex); err == nil {
			t.Fatalf("pip without credentials succeeded\n%s", out)
		}
		dest, out, err := run(withCredentials(t, pypiIndex, "token", tokenCI))
		if err != nil {
			t.Fatalf("pip with credentials: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(dest, "six-1.16.0-py2.py3-none-any.whl")); err != nil {
			t.Errorf("six not downloaded\n%s", out)
		}
	})
}
