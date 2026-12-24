//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// pypiHostedConfig is a node with one hosted PyPI repository and two
// tokens: "publisher" may only write to it (write does not imply read),
// "installer" may only read it. %[1]s and %[2]s are their sha256s; the
// doubled verbs are boot's.
const pypiHostedConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: pyhosted, format: pypi, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [pyhosted], scopes: [write]}
    - {name: installer, sha256: %[2]s, repositories: [pyhosted], scopes: [read]}
`

// writeProject writes a minimal uv_build project: package name, version,
// dependencies.
func writeProject(t *testing.T, name, version string, deps ...string) string {
	t.Helper()
	dir := t.TempDir()
	mod := strings.ReplaceAll(name, "-", "_")
	quoted := make([]string, len(deps))
	for i, d := range deps {
		quoted[i] = fmt.Sprintf("%q", d)
	}
	// uv builds a uv_build project itself, without downloading the backend,
	// when its own version is in the range.
	pyproject := fmt.Sprintf(`[project]
name = %q
version = %q
description = "stowhouse hosted e2e"
requires-python = ">=3.8"
dependencies = [%s]

[build-system]
requires = ["uv_build>=0.7.19,<2"]
build-backend = "uv_build"
`, name, version, strings.Join(quoted, ", "))
	files := map[string]string{
		"pyproject.toml":              pyproject,
		"src/" + mod + "/__init__.py": "VALUE = " + fmt.Sprintf("%q", name+" "+version) + "\n",
		"README.md":                   "e2e\n",
	}
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestHostedPyPI publishes a wheel and an sdist of two projects with
// uv publish to a hosted repository, then installs them with uv and pip
// from clean environments through its simple index.
func TestHostedPyPI(t *testing.T) {
	t.Parallel()
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")

	pubToken, pubDigest := newToken(t)
	readToken, readDigest := newToken(t)
	n := boot(t, fmt.Sprintf(pypiHostedConfig, pubDigest, readDigest), 60*time.Second)
	repo := n.url + "/repository/pyhosted"
	publishURL := repo + "/legacy/"

	lib := writeProject(t, "stw-hosted-lib", "0.1.0")
	app := writeProject(t, "stw-hosted-app", "1.0.0", "stw-hosted-lib>=0.1")
	for _, dir := range []string{lib, app} {
		if out, err := uvRun(t, uv, dir, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build %s: %v\n%s", dir, err, out)
		}
	}
	dists := func(dir string) []string {
		var m []string
		for _, pat := range []string{"*.whl", "*.tar.gz"} {
			got, err := filepath.Glob(filepath.Join(dir, "dist", pat))
			if err != nil || len(got) != 1 {
				t.Fatalf("dist of %s: %v %v", dir, got, err)
			}
			m = append(m, got...)
		}
		return m
	}

	t.Run("publish without a token is refused", func(t *testing.T) {
		out, err := uvRun(t, uv, lib, append([]string{"publish", "--publish-url", publishURL, "--no-cache"}, dists(lib)...)...)
		if err == nil {
			t.Fatalf("uv publish without a token succeeded\n%s", out)
		}
	})

	t.Run("publish with a read token is refused", func(t *testing.T) {
		out, err := uvRun(t, uv, lib, append([]string{"publish", "--publish-url", publishURL, "--no-cache",
			"--token", readToken}, dists(lib)...)...)
		if err == nil || !strings.Contains(out, "403") {
			t.Fatalf("uv publish with a read token: err %v, want a 403 failure\n%s", err, out)
		}
	})

	t.Run("uv publish", func(t *testing.T) {
		for _, dir := range []string{lib, app} {
			out, err := uvRun(t, uv, dir, append([]string{"publish", "--publish-url", publishURL, "--no-cache",
				"--username", "__token__", "--password", pubToken}, dists(dir)...)...)
			if err != nil {
				t.Fatalf("uv publish %s: %v\n%s", dir, err, out)
			}
		}
		var published []string
		for _, l := range n.audit(t) {
			if l.Action == "hosted_publish" && l.Repo == "pyhosted" {
				if l.Principal != "publisher" {
					t.Errorf("publish audit principal %q", l.Principal)
				}
				published = append(published, l.Coords)
			}
		}
		if len(published) != 4 {
			t.Errorf("publish audit events %v, want 4", published)
		}
	})

	t.Run("republish is refused", func(t *testing.T) {
		out, err := uvRun(t, uv, lib, append([]string{"publish", "--publish-url", publishURL, "--no-cache",
			"--token", pubToken}, dists(lib)...)...)
		if err == nil || !strings.Contains(out, "409") {
			t.Fatalf("uv republish: err %v, want a 409 failure\n%s", err, out)
		}
	})

	index := withToken(t, repo+"/simple/", readToken)

	t.Run("publisher cannot read", func(t *testing.T) {
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", t.TempDir(), "--index-url", withToken(t, repo+"/simple/", pubToken), "stw-hosted-app")
		if err == nil || !strings.Contains(out, "403") {
			t.Fatalf("uv pip install with the publish token: err %v, want a 403 failure\n%s", err, out)
		}
	})

	t.Run("uv pip install", func(t *testing.T) {
		target := t.TempDir()
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", target, "--index-url", index, "stw-hosted-app")
		if err != nil {
			t.Fatalf("uv pip install: %v\n%s", err, out)
		}
		for _, d := range []string{"stw_hosted_app-1.0.0.dist-info", "stw_hosted_lib-0.1.0.dist-info", "stw_hosted_lib/__init__.py"} {
			if !exists(filepath.Join(target, d)) {
				t.Errorf("%s not installed\n%s", d, out)
			}
		}
	})

	t.Run("uv pip install sdist", func(t *testing.T) {
		target := t.TempDir()
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--no-binary", "stw-hosted-lib",
			"--target", target, "--index-url", index, "stw-hosted-lib==0.1.0")
		if err != nil {
			t.Fatalf("uv pip install --no-binary: %v\n%s", err, out)
		}
		if !exists(filepath.Join(target, "stw_hosted_lib-0.1.0.dist-info")) {
			t.Errorf("sdist not built and installed\n%s", out)
		}
	})

	t.Run("pip install", func(t *testing.T) {
		venv := filepath.Join(t.TempDir(), "venv")
		if out, err := uvRun(t, python, t.TempDir(), "-m", "venv", venv); err != nil {
			t.Fatalf("python3 -m venv: %v\n%s", err, out)
		}
		pip := filepath.Join(venv, "bin", "pip")
		out, err := pipRun(t, pip, "install", "--no-cache-dir", "--only-binary", ":all:", "--index-url", index, "stw-hosted-app")
		if err != nil {
			t.Fatalf("pip install: %v\n%s", err, out)
		}
		got, err := pipRun(t, filepath.Join(venv, "bin", "python"), "-c", "import stw_hosted_app, stw_hosted_lib; print(stw_hosted_app.VALUE, '|', stw_hosted_lib.VALUE)")
		if err != nil || strings.TrimSpace(got) != "stw-hosted-app 1.0.0 | stw-hosted-lib 0.1.0" {
			t.Errorf("import after pip install: %v %q\n%s", err, got, out)
		}
	})

	// The JSON API (ADR 0104) of what uv published, and uv again, which
	// installs the file by the URL and the SHA-256 the document gives.
	t.Run("JSON API", func(t *testing.T) {
		code, body, err := get(t.Context(), withToken(t, repo+"/pypi/stw-hosted-app/json", readToken))
		if err != nil || code != http.StatusOK {
			t.Fatalf("JSON API: %d %v\n%s", code, err, body)
		}
		var doc struct {
			Info struct {
				Version, Summary string
				RequiresDist     []string `json:"requires_dist"`
			}
			Releases map[string]json.RawMessage
			URLs     []struct {
				URL         string
				PackageType string
				Digests     map[string]string
			}
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("%v\n%s", err, body)
		}
		if i := doc.Info; i.Version != "1.0.0" || i.Summary != "stowhouse hosted e2e" || len(i.RequiresDist) != 1 ||
			len(doc.Releases) != 1 || len(doc.URLs) != 2 || doc.URLs[0].PackageType != "bdist_wheel" {
			t.Fatalf("JSON API document:\n%s", body)
		}
		target := t.TempDir()
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--no-deps", "--python", python, "--target", target,
			"stw-hosted-app @ "+withToken(t, doc.URLs[0].URL, readToken)+"#sha256="+doc.URLs[0].Digests["sha256"])
		if err != nil || !exists(filepath.Join(target, "stw_hosted_app-1.0.0.dist-info")) {
			t.Fatalf("uv pip install of the document's file: %v\n%s", err, out)
		}
	})

	t.Run("served downloads are audited", func(t *testing.T) {
		served := map[string]bool{}
		for _, l := range n.audit(t) {
			if l.Action == "serve" && l.Principal == "installer" {
				served[l.Coords] = true
			}
		}
		if !served["pypi:stw-hosted-lib@0.1.0"] || !served["pypi:stw-hosted-app@1.0.0"] {
			t.Errorf("serve audit events: %v", served)
		}
	})
}

// pipRun runs pip (or the venv's python) with no user configuration, no
// prompts and no version check.
func pipRun(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // Test runs the pip of its venv.
	cmd.Dir = home
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"PIP_CONFIG_FILE=" + os.DevNull,
		"PIP_NO_INPUT=1",
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"PYTHONNOUSERSITE=1",
	}, testutil.LoaderEnv()...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
