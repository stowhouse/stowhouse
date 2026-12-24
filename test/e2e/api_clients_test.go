//go:build e2e

package e2e

import (
	"crypto/sha1" //nolint:gosec // What git names a file by.
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// apiClientsConfig is a node with a hosted repository for each language's
// package, readable without credentials, which the go command does not send
// over http. %[1]s is the sha256 of an admin's token and %[2]s the node's own
// URL; the doubled verbs are boot's.
const apiClientsConfig = `version: 1
file_definitions_enabled: true
runtime_repositories: {enabled: true}
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[2]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: hosted}
  - {name: pypi, format: pypi, type: hosted}
  - {name: go, format: go, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: e2e, sha256: %[1]s, repositories: ["*"], scopes: [read, write, admin]}
ui: {enabled: true, local_users: {enabled: true}}
`

// apiClientsWant is what the program of each language prints.
const apiClientsWant = `create 201 made npm
replace 200 true
stale 412 stale
missing 404 not_found
get 200 made hosted
export 200 true
delete 204
search name @stowhouse/stowhouse-client github.com/stowhouse/stowhouse/clients/go stowhouse-client
search -name stowhouse-client github.com/stowhouse/stowhouse/clients/go @stowhouse/stowhouse-client
bad sort 400 sort
versions @stowhouse/stowhouse-client 1
versions github.com/stowhouse/stowhouse/clients/go 1
sbom true @stowhouse/stowhouse-client 0.17.0
`

// builtClient returns the one file of clients/dist that matches pattern.
// Without the files, or with files of another OpenAPI document, the test is
// skipped, or fails with testutil.RequireClientsEnv.
func builtClient(t *testing.T, pattern string) string {
	t.Helper()
	missing := func(format string, args ...any) {
		t.Helper()
		if os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}
	spec, err := os.ReadFile("../../internal/api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	built, err := os.ReadFile("../../clients/dist/.openapi-hash")
	if err != nil {
		missing("no API clients in clients/dist (make tools-clients clients): %v", err)
	}
	sum := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(spec), spec)) //nolint:gosec // git hash-object, as clients/build.sh.
	if strings.TrimSpace(string(built)) != hex.EncodeToString(sum[:]) {
		missing("clients/dist was built from another internal/api/openapi.yaml: run make clients")
	}
	found, err := filepath.Glob("../../clients/dist/" + pattern)
	if err != nil || len(found) != 1 {
		t.Fatalf("clients/dist/%s: %v, %v", pattern, found, err)
	}
	p, err := filepath.Abs(found[0])
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAPIClients publishes the generated API clients (ADR 0095) to a node's
// own hosted repositories, takes them from there with each language's tool
// and runs one program written with each against the node: the same calls,
// the same answers. What the clients themselves depend on comes from where
// `make clients` left it, so that nothing is downloaded.
func TestAPIClients(t *testing.T) {
	t.Parallel()
	goZip, tarball, wheel := builtClient(t, "stowhouse-client-go_*.zip"), builtClient(t, "stowhouse-stowhouse-client-*.tgz"), builtClient(t, "stowhouse_client-*.whl")
	npm, uv, node := testutil.LookClient(t, "npm"), testutil.LookClient(t, "uv"), testutil.LookClient(t, "node")
	goBin, curl := testutil.LookClient(t, "go"), testutil.LookClient(t, "curl")
	clients, err := filepath.Abs("../../clients")
	if err != nil {
		t.Fatal(err)
	}
	programs, err := filepath.Abs("testdata/api-clients")
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(goZip), "stowhouse-client-go_"), ".zip")
	token, sum := newToken(t)
	n := bootAt(t, func(baseURL string) string { return fmt.Sprintf(apiClientsConfig, sum, baseURL) }, 60*time.Second)

	run := func(t *testing.T, dir string, env []string, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // The test's own arguments.
		cmd.Dir = dir
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "STOWHOUSE_URL=" + n.url, "STOWHOUSE_TOKEN=" + token,
			"NPM_VERSION=" + version}, env...)
		cmd.Env = append(cmd.Env, testutil.LoaderEnv()...)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %q: %v\n%s%s", filepath.Base(name), args, err, out, stderr.String())
		}
		return string(out)
	}
	program := func(t *testing.T, dir, name string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(programs, name)) //nolint:gosec // The test's own file.
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil { //nolint:gosec // As above.
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, got string) {
		t.Helper()
		if got != apiClientsWant {
			t.Errorf("the program printed\n%s\nwant\n%s", got, apiClientsWant)
		}
	}

	// As docs/api-clients.md says to publish them.
	const module = "github.com/stowhouse/stowhouse/clients/go"
	registry := n.url + "/repository/npm"
	if out, err := npmRun(t, npm, t.TempDir(), registry, token, "publish", tarball, "--tag", "latest"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	if out, err := uvRun(t, uv, t.TempDir(), "publish", "--publish-url", n.url+"/repository/pypi/legacy/", "--username", "__token__", "--password", token, wheel); err != nil {
		t.Fatalf("uv publish: %v\n%s", err, out)
	}
	run(t, t.TempDir(), nil, curl, "-sS", "-f", "--max-time", "60", "-u", "e2e:"+token, "-T", goZip, n.url+"/repository/go/"+module+"/@v/v"+version+".zip")

	t.Run("Go", func(t *testing.T) {
		// The caches of whoever runs the test: `make clients` filled them.
		out, err := exec.CommandContext(t.Context(), goBin, "env", "GOMODCACHE", "GOCACHE").Output() //nolint:gosec // The go found on PATH.
		caches := strings.Fields(string(out))
		if err != nil || len(caches) != 2 {
			t.Fatalf("go env: %q, %v", out, err)
		}
		dir := t.TempDir()
		program(t, dir, "main.go")
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/program\n\ngo 1.26.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// The client from the node, its own dependencies from the module
		// cache, nothing from anywhere else.
		env := []string{"GOTOOLCHAIN=local", "GOFLAGS=-modcacherw", "GOWORK=off", "GOPATH=" + t.TempDir(), "GOSUMDB=off",
			"GOCACHE=" + caches[1], "GOPROXY=" + n.url + "/repository/go,file://" + caches[0] + "/cache/download,off"}
		run(t, dir, env, goBin, "get", module+"@v"+version)
		check(t, run(t, dir, env, goBin, "run", "."))
	})
	t.Run("TypeScript", func(t *testing.T) {
		dir := t.TempDir()
		program(t, dir, "main.ts")
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "program", "version": "1.0.0", "private": true, "type": "module"})
		if out, err := npmRun(t, npm, dir, registry, "", "pack", "@stowhouse/stowhouse-client"); err != nil {
			t.Fatalf("npm pack: %v\n%s", err, out)
		}
		pkg := filepath.Join(dir, "node_modules", "@stowhouse", "stowhouse-client")
		if err := os.MkdirAll(pkg, 0o700); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "tar", "-xzf", "stowhouse-stowhouse-client-"+version+".tgz", "--strip-components=1", "-C", pkg)
		if err := os.Symlink(filepath.Join(clients, "typescript", "node_modules", "openapi-fetch"), filepath.Join(dir, "node_modules", "openapi-fetch")); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, node, filepath.Join(clients, "typescript", "node_modules", "typescript", "bin", "tsc"),
			"--strict", "--noUncheckedIndexedAccess", "--module", "nodenext", "--target", "es2022", "--lib", "es2022,dom,dom.iterable", "main.ts")
		check(t, run(t, dir, nil, node, "main.js"))
	})
	t.Run("Python", func(t *testing.T) {
		dir := t.TempDir()
		program(t, dir, "main.py")
		// The virtual environment `make clients` made has what the client
		// imports.
		python := filepath.Join(clients, "python", ".venv", "bin", "python")
		lib := filepath.Join(dir, "lib")
		if out, err := uvRun(t, uv, dir, "pip", "install", "--python", python, "--target", lib, "--no-deps", "--prerelease", "allow",
			"--index-url", n.url+"/repository/pypi/simple/", "stowhouse-client"); err != nil {
			t.Fatalf("uv pip install: %v\n%s", err, out)
		}
		check(t, run(t, dir, []string{"PYTHONPATH=" + lib}, python, "main.py"))
	})
}
