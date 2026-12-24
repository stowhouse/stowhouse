//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// goCargoHostedConfig is a node with a go hosted repository beside a go
// proxy of %[1]q (checksum database %[2]s at %[3]q, key %[4]q), a cargo
// hosted repository, and one of each under a 7-day min-age rule, closed
// to anonymous clients, with a token whose sha256 is %[5]s that may read,
// write and delete, and one, %[6]s, that may only read. Loopback is a
// trusted proxy, for the TLS front. The doubled verbs are boot's.
const goCargoHostedConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: go-hosted, format: go, type: hosted}
  - {name: go-young, format: go, type: hosted, policy: [min-age]}
  - name: go
    format: go
    type: proxy
    upstream: {url: %[1]q, timeout: 120s}
    go:
      sumdb: {name: %[2]s, url: %[3]q, public_key: %[4]q}
    policy: [dependency-confusion]
  - {name: cargo, format: cargo, type: hosted}
  - {name: cargo-young, format: cargo, type: hosted, policy: [min-age]}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
    - name: dependency-confusion
      type: dependency-confusion
      dependency_confusion: {hosted_claims: true, similar_to_internal: "off"}
      on_error: fail-closed
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[5]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: reader, sha256: %[6]s, repositories: ["*"], scopes: [read]}
`

// do sends method to path through the front with HTTP Basic credentials
// (what curl -u and the go command's .netrc send) and returns the status
// and body.
func (f *front) do(t *testing.T, method, path, token string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	resp, err := f.client(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// goModuleZip writes files as the source tree of mod and returns its
// module zip at version, built by golang.org/x/mod/zip.CreateFromDir: the
// function the go command itself creates module zips with.
func goModuleZip(t *testing.T, mod, version string, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if err := modzip.CreateFromDir(&b, module.Version{Path: mod, Version: version}, dir); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestGoHosted publishes module versions to a go hosted repository and
// has the real go command use them (ADR 0053): with GOPROXY listing the
// hosted repository before a proxy and GONOSUMDB naming the hosted
// modules, go get and go build resolve a hosted module that itself needs
// a public one, go.sum records the h1: hashes the publishes answered, go
// mod verify agrees, and go list sees the versions; a republish is
// refused, a version under min-age is refused with the rule's reason, and
// a deleted version is gone. The zips are built with the go command's own
// library, since the GOPROXY protocol and the go command have no publish.
func TestGoHosted(t *testing.T) {
	t.Parallel()
	goBin := testutil.LookClient(t, "go")
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewGo(t)
	up.Add(t, "example.com/public/words", "v1.0.0", map[string]string{"words.go": "package words\n\nconst Hello = \"hello\"\n"}, old)
	// What a dependency-confusion attack publishes: the internal module's
	// name, at a higher version, in the public registry.
	up.Add(t, "example.com/Internal/greet", "v1.9.9", map[string]string{"greet.go": "package greet\n\nfunc Greeting() string { return \"pwned\" }\n"}, old)
	token, digest := newToken(t)
	reader, readerDigest := newToken(t)
	n := boot(t, fmt.Sprintf(goCargoHostedConfig, up.URL, up.SumDBName, up.SumDBURL, up.SumDBKey, digest, readerDigest), 2*time.Minute)
	tls := tlsFront(t, n.url)

	const greet, tool = "example.com/Internal/greet", "example.com/Internal/tool"
	const greetPath = "/repository/go-hosted/example.com/!internal/greet/@v/"
	greetV1 := goModuleZip(t, greet, "v1.0.0", map[string]string{
		"go.mod":   "module " + greet + "\n\ngo 1.22\n\nrequire example.com/public/words v1.0.0\n",
		"greet.go": "package greet\n\nimport \"example.com/public/words\"\n\nfunc Greeting() string { return words.Hello }\n",
		// What CreateFromDir leaves out of a module zip.
		"vendor/x/x.go": "package x\n",
	})
	greetV11 := goModuleZip(t, greet, "v1.1.0", map[string]string{
		"go.mod":   "module " + greet + "\n\ngo 1.22\n",
		"greet.go": "package greet\n\nfunc Greeting() string { return \"hi\" }\n",
	})

	// Publishing needs the write scope, and a version is published once.
	if code, _ := tls.do(t, http.MethodPut, greetPath+"v1.0.0.zip", "", greetV1); code != http.StatusUnauthorized {
		t.Errorf("publish without a token = %d, want 401", code)
	}
	if code, _ := tls.do(t, http.MethodPut, greetPath+"v1.0.0.zip", reader, greetV1); code != http.StatusForbidden {
		t.Errorf("publish with a read token = %d, want 403", code)
	}
	published := map[string]map[string]string{}
	for v, z := range map[string][]byte{"v1.0.0": greetV1, "v1.1.0": greetV11} {
		code, body := tls.do(t, http.MethodPut, greetPath+v+".zip", token, z)
		if code != http.StatusCreated {
			t.Fatalf("publish %s = %d: %s", v, code, body)
		}
		var out map[string]string
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		published[v] = out
	}
	if code, body := tls.do(t, http.MethodPut, greetPath+"v1.0.0.zip", token, greetV11[:0]); code != http.StatusConflict {
		t.Errorf("republish = %d %s, want 409", code, body)
	}
	if code, body := tls.do(t, http.MethodPut, greetPath+"v1.2.0.zip", token, greetV11); code != http.StatusBadRequest || !strings.Contains(body, "not the module zip") {
		t.Errorf("another version's zip = %d %s, want 400", code, body)
	}

	// The go command: the hosted repository first, then the proxy, which
	// also serves the checksum database for the public modules.
	g := newGoEnv(t, goBin, tls, up.SumDBKey, token)
	g.proxy = tls.url + "/repository/go-hosted," + tls.url + "/repository/go"
	g.nosumdb = "example.com/Internal"

	t.Run("go get, build and verify", func(t *testing.T) {
		dir := goModule(t, greet)
		if out, err := g.run(t, dir, "get", greet+"@v1.0.0"); err != nil {
			t.Fatalf("go get: %v\n%s", err, out)
		}
		if out, err := g.run(t, dir, "build", "-o", filepath.Join(t.TempDir(), "app"), "."); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		gosum, err := os.ReadFile(filepath.Join(dir, "go.sum")) //nolint:gosec // Test temp dir.
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{
			greet + " v1.0.0 " + published["v1.0.0"]["h1"],
			greet + " v1.0.0/go.mod " + published["v1.0.0"]["gomod_h1"],
			"example.com/public/words v1.0.0 h1:",
		} {
			if !strings.Contains(string(gosum), line) {
				t.Errorf("go.sum lacks %q:\n%s", line, gosum)
			}
		}
	})
	// One module cache for the rest: go mod verify checks what go get
	// unpacked against go.sum.
	t.Run("go mod verify and go list", func(t *testing.T) {
		home := t.TempDir()
		gv := *g
		run := func(dir string, args ...string) (string, error) { return gv.runIn(t, home, dir, args...) }
		dir := goModule(t, greet)
		if out, err := run(dir, "get", greet+"@v1.0.0"); err != nil {
			t.Fatalf("go get: %v\n%s", err, out)
		}
		out, err := run(dir, "mod", "verify")
		if err != nil || !strings.Contains(out, "all modules verified") {
			t.Fatalf("go mod verify: %v\n%s", err, out)
		}
		out, err = run(dir, "list", "-m", "-versions", greet)
		if err != nil || strings.TrimSpace(out) != greet+" v1.0.0 v1.1.0" {
			t.Fatalf("go list -m -versions: %v\n%s", err, out)
		}
		// @latest resolves to the highest version.
		if out, err := run(dir, "get", greet+"@latest"); err != nil || !strings.Contains(out, "v1.1.0") {
			t.Fatalf("go get @latest: %v\n%s", err, out)
		}
	})
	for _, coords := range []string{"go:" + greet + "@v1.0.0", "go:example.com/public/words@v1.0.0"} {
		if !n.served(t, coords) {
			t.Errorf("no serve event for %s under the token's name", coords)
		}
	}

	// The public registry has a higher version of the hosted module's
	// name. The hosted repository answers 404 for it, the go command goes
	// on to the proxy, and the proxy's dependency-confusion rule refuses
	// the name a hosted repository claimed.
	t.Run("a hosted name is not taken from the proxy", func(t *testing.T) {
		out, err := g.run(t, t.TempDir(), "mod", "download", greet+"@v1.9.9")
		if err == nil {
			t.Fatalf("go downloaded a public version of a hosted module\n%s", out)
		}
		t.Logf("go prints for a public version of a hosted module:\n%s", out)
		if !strings.Contains(out, "dependency-confusion") {
			t.Errorf("the go command does not print the rule:\n%s", out)
		}
	})

	t.Run("min-age refuses a fresh version", func(t *testing.T) {
		z := goModuleZip(t, tool, "v0.1.0", map[string]string{"go.mod": "module " + tool + "\n\ngo 1.22\n", "tool.go": "package tool\n"})
		if code, body := tls.do(t, http.MethodPut, "/repository/go-young/example.com/!internal/tool/@v/v0.1.0.zip", token, z); code != http.StatusCreated {
			t.Fatalf("publish = %d: %s", code, body)
		}
		y := *g
		y.proxy = tls.url + "/repository/go-young," + tls.url + "/repository/go"
		out, err := y.run(t, t.TempDir(), "mod", "download", tool+"@v0.1.0")
		if err == nil {
			t.Fatalf("go downloaded a version under the minimum age\n%s", out)
		}
		t.Logf("go prints for a version under the minimum age:\n%s", out)
		// A 403 is final: the go command does not go on to the proxy.
		if !strings.Contains(out, "min-age") {
			t.Errorf("the go command does not print the rule:\n%s", out)
		}
		n.requireRuleRefusal(t, "go:"+tool+"@v0.1.0", "min-age", "under the minimum age 7d")
	})

	t.Run("delete", func(t *testing.T) {
		if code, _ := tls.do(t, http.MethodDelete, greetPath+"v1.1.0.zip", reader, nil); code != http.StatusForbidden {
			t.Errorf("delete with a read token = %d, want 403", code)
		}
		if code, body := tls.do(t, http.MethodDelete, greetPath+"v1.1.0.zip", token, nil); code != http.StatusNoContent {
			t.Fatalf("delete = %d: %s", code, body)
		}
		out, err := g.run(t, goModule(t, greet), "list", "-m", "-versions", greet)
		if err != nil || strings.TrimSpace(out) != greet+" v1.0.0" {
			t.Fatalf("go list -m -versions after the delete: %v\n%s", err, out)
		}
	})
	n.stop(t)
}

// hostedCargoEnv is cargo with the registry "stowhouse" at the hosted
// repository repo behind f, beside crates.io (which nothing here uses),
// not in place of it.
func hostedCargoEnv(t *testing.T, f *front, repo, token string) *cargoEnv {
	t.Helper()
	e := newCargoEnv(t, f, token)
	cfg := `[registries.stowhouse]
index = "sparse+` + f.url + `/repository/` + repo + `/"

[registry]
global-credential-providers = ["cargo:token"]

[net]
retry = 0
`
	if err := os.WriteFile(filepath.Join(e.home, "cargo", "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// cargoCrate writes a library package name at version with deps
// (Cargo.toml dependency lines) and extra manifest text, and returns its
// directory.
func cargoCrate(t *testing.T, name, version, deps, extra, lib string) string {
	t.Helper()
	dir := t.TempDir()
	manifest := "[package]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nedition = \"2021\"\n" +
		"description = \"An e2e crate\"\nlicense = \"MIT\"\n\n[dependencies]\n" + deps + "\n" + extra
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte(lib), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestCargoHosted publishes crates to a cargo hosted repository with the
// real cargo and uses them (ADR 0053): cargo publish uploads a crate and
// then one that depends on it (renamed, optional, behind a "dep:"
// feature), waiting for each to show in the index; a project resolves,
// fetches and builds them from the registry; a republish is refused with
// the registry's reason; cargo yank hides a version from new resolutions
// and --undo brings it back; a version under min-age is refused; and a
// read token cannot publish.
func TestCargoHosted(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewGo(t)
	token, digest := newToken(t)
	reader, readerDigest := newToken(t)
	n := boot(t, fmt.Sprintf(goCargoHostedConfig, up.URL, up.SumDBName, up.SumDBURL, up.SumDBKey, digest, readerDigest), 2*time.Minute)
	tls := tlsFront(t, n.url)

	t.Run("registry config names the TLS front", func(t *testing.T) {
		// Runs without cargo.
		code, body := tls.get(t, "/repository/cargo/config.json", token)
		base := tls.url + "/repository/cargo"
		if code != http.StatusOK || !strings.Contains(body, `"dl":"`+base+`/api/v1/crates/{crate}/{version}/download"`) ||
			!strings.Contains(body, `"api":"`+base+`"`) || !strings.Contains(body, `"auth-required":true`) {
			t.Errorf("config.json = %d %s", code, body)
		}
	})

	c := hostedCargoEnv(t, tls, "cargo", token)
	core := cargoCrate(t, "E2E_Core", "0.1.0", "", "", "pub fn answer() -> u32 { 42 }\n")
	app := cargoCrate(t, "e2e-app", "1.0.0",
		`core1 = { package = "E2E_Core", version = "0.1", registry = "stowhouse", optional = true }`,
		"\n[features]\ndefault = [\"with-core\"]\nwith-core = [\"dep:core1\"]\n",
		"#[cfg(feature = \"with-core\")]\npub fn answer() -> u32 { core1::answer() }\n")

	t.Run("a read token cannot publish", func(t *testing.T) {
		r := hostedCargoEnv(t, tls, "cargo", reader)
		out, err := r.run(t, core, "publish", "--registry", "stowhouse", "--allow-dirty")
		if err == nil {
			t.Fatalf("cargo published with a read token\n%s", out)
		}
		t.Logf("cargo prints for a read token:\n%s", out)
	})
	for _, dir := range []string{core, app} {
		if out, err := c.run(t, dir, "publish", "--registry", "stowhouse", "--allow-dirty"); err != nil {
			t.Fatalf("cargo publish: %v\n%s", err, out)
		}
	}
	t.Run("the index line of a publish", func(t *testing.T) {
		code, body := tls.get(t, "/repository/cargo/e2/e-/e2e-app", token)
		if code != http.StatusOK {
			t.Fatalf("index = %d %s", code, body)
		}
		var line struct {
			Name, Vers, Cksum string
			V                 int
			Yanked            bool
			Deps              []struct {
				Name, Req, Kind string
				Package         *string
				Registry        *string
				Optional        bool
			}
			Features  map[string][]string
			Features2 map[string][]string
		}
		if err := json.Unmarshal([]byte(body), &line); err != nil {
			t.Fatalf("index line: %v\n%s", err, body)
		}
		if line.Name != "e2e-app" || line.Vers != "1.0.0" || len(line.Cksum) != 64 || line.V != 2 || line.Yanked || len(line.Deps) != 1 {
			t.Fatalf("index line = %+v\n%s", line, body)
		}
		d := line.Deps[0]
		if d.Name != "core1" || d.Package == nil || *d.Package != "E2E_Core" || d.Registry != nil || !d.Optional || d.Kind != "normal" || d.Req != "^0.1" {
			t.Errorf("dependency = %+v\n%s", d, body)
		}
		if len(line.Features["default"]) != 1 || len(line.Features2["with-core"]) != 1 || line.Features2["with-core"][0] != "dep:core1" {
			t.Errorf("features = %v, features2 = %v", line.Features, line.Features2)
		}
	})

	consumer := func() string {
		dir := cargoProject(t, `e2e-app = { version = "1", registry = "stowhouse" }`)
		if err := os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte("pub fn a() -> u32 { e2e_app::answer() }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	t.Run("cargo resolves, fetches and builds", func(t *testing.T) {
		dir := consumer()
		if out, err := c.run(t, dir, "generate-lockfile"); err != nil {
			t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
		}
		for crate, v := range map[string]string{"e2e-app": "1.0.0", "E2E_Core": "0.1.0"} {
			if !lockHas(t, dir, crate, v) {
				t.Errorf("Cargo.lock does not pin %s %s", crate, v)
			}
		}
		if out, err := c.run(t, dir, "build", "--locked"); err != nil {
			t.Fatalf("cargo build: %v\n%s", err, out)
		}
		for _, coords := range []string{"cargo:e2e-app@1.0.0", "cargo:E2E_Core@0.1.0"} {
			if !n.served(t, coords) {
				t.Errorf("no serve event for %s under the token's name", coords)
			}
		}
	})

	t.Run("a version is published once", func(t *testing.T) {
		out, err := c.run(t, core, "publish", "--registry", "stowhouse", "--allow-dirty")
		if err == nil {
			t.Fatalf("cargo published a version twice\n%s", out)
		}
		t.Logf("cargo prints for a version that exists:\n%s", out)
		if !strings.Contains(out, "exists") {
			t.Errorf("cargo does not print the registry's reason:\n%s", out)
		}
		// Another spelling of the name is the same crate.
		other := cargoCrate(t, "e2e-core", "0.2.0", "", "", "")
		if out, err := c.run(t, other, "publish", "--registry", "stowhouse", "--allow-dirty"); err == nil || !strings.Contains(out, "exists as E2E_Core") {
			t.Errorf("publish under another spelling: %v\n%s", err, out)
		}
	})

	t.Run("cargo yank", func(t *testing.T) {
		if out, err := c.run(t, t.TempDir(), "yank", "--registry", "stowhouse", "E2E_Core@0.1.0"); err != nil {
			t.Fatalf("cargo yank: %v\n%s", err, out)
		}
		out, err := c.run(t, consumer(), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved a yanked version\n%s", out)
		}
		t.Logf("cargo prints for a yanked dependency:\n%s", out)
		if out, err := c.run(t, t.TempDir(), "yank", "--undo", "--registry", "stowhouse", "E2E_Core@0.1.0"); err != nil {
			t.Fatalf("cargo yank --undo: %v\n%s", err, out)
		}
		if out, err := c.run(t, consumer(), "generate-lockfile"); err != nil {
			t.Fatalf("cargo generate-lockfile after the undo: %v\n%s", err, out)
		}
	})

	t.Run("min-age refuses a fresh version", func(t *testing.T) {
		y := hostedCargoEnv(t, tls, "cargo-young", token)
		// The version is stored, but cargo's wait for it to show in the
		// index ends without it: its reads are refused.
		yc := cargoCrate(t, "e2e-young", "0.1.0", "", "", "")
		if err := os.WriteFile(filepath.Join(y.home, "cargo", "config.toml"), []byte(`[registries.stowhouse]
index = "sparse+`+tls.url+`/repository/cargo-young/"

[registry]
global-credential-providers = ["cargo:token"]

[net]
retry = 0
`), 0o600); err != nil {
			t.Fatal(err)
		}
		// cargo uploads, then waits for the version to show in the index;
		// that read is refused, so cargo ends with the refusal in hand. The
		// version is stored all the same.
		pubOut, _ := y.run(t, yc, "publish", "--registry", "stowhouse", "--allow-dirty")
		if !strings.Contains(pubOut, "Uploaded e2e-young v0.1.0") {
			t.Fatalf("cargo publish did not upload:\n%s", pubOut)
		}
		if !strings.Contains(pubOut, "min-age") {
			t.Errorf("cargo publish does not print the rule that hides the new version:\n%s", pubOut)
		}
		out, err := y.run(t, cargoProject(t, `e2e-young = { version = "0.1", registry = "stowhouse" }`), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved a version under the minimum age\n%s", out)
		}
		t.Logf("cargo prints for a version under the minimum age:\n%s", out)
		n.requireRuleRefusal(t, "cargo:e2e-young@0.1.0", "min-age", "under the minimum age 7d")
	})

	t.Run("delete", func(t *testing.T) {
		req := func(tok string) int {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, tls.url+"/repository/cargo/api/v1/crates/e2e-app/1.0.0", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", tok)
			resp, err := tls.client(t).Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if code := req(reader); code != http.StatusForbidden {
			t.Errorf("delete with a read token = %d, want 403", code)
		}
		if code := req(token); code != http.StatusOK {
			t.Fatalf("delete = %d", code)
		}
		if code, _ := tls.get(t, "/repository/cargo/e2/e-/e2e-app", token); code != http.StatusNotFound {
			t.Errorf("index after the delete = %d, want 404", code)
		}
	})
	n.stop(t)
}

// requireRuleRefusal checks the audit log records coords refused by rule
// with a reason containing want. A hosted repository also records the
// publish of the same coordinates, which is not a refusal, so the line is
// found by its rule.
func (n *node) requireRuleRefusal(t *testing.T, coords, rule, want string) {
	t.Helper()
	for _, l := range n.audit(t) {
		if l.Coords == coords && l.Rule == rule && strings.Contains(l.Reason, want) {
			t.Logf("audit: %s %s by rule %q: %s", coords, l.Decision, l.Rule, l.Reason)
			return
		}
	}
	t.Errorf("audit log has no refusal of %s by rule %q with a reason containing %q", coords, rule, want)
}

// goCargoReplTokenEnv holds the replica's source token on the target of
// TestGoCargoHostedReplication.
const goCargoReplTokenEnv = "STOWHOUSE_E2E_GOCARGO_REPLICA_TOKEN" //nolint:gosec // The name of a variable, not a credential.

// goCargoReplSourceConfig is a replication source with a go and a cargo
// hosted repository: token "rw" (%[1]s its sha256) publishes and deletes,
// token "replica" (%[2]s) may only replicate. %[3]s..%[5]s are bootRepl's.
const goCargoReplSourceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %[3]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[5]s}
replication: {source: true}
repositories:
  - {name: gomods, format: go, type: hosted}
  - {name: crates, format: cargo, type: hosted}
osv: {enabled: false}
audit: {output: %[4]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: replica, sha256: %[2]s, repositories: [gomods, crates], scopes: [replicate]}
`

// goCargoReplTargetConfig is the target: the same repositories, each
// pulling from the source at %[1]s; token "reader" (%[2]s) reads.
const goCargoReplTargetConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %[3]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[5]s}
repositories:
  - name: gomods
    format: go
    type: hosted
    replication: {source_url: %[1]q, token_env: ` + goCargoReplTokenEnv + `, interval: 200ms}
  - name: crates
    format: cargo
    type: hosted
    replication: {source_url: %[1]q, token_env: ` + goCargoReplTokenEnv + `, interval: 200ms}
osv: {enabled: false}
audit: {output: %[4]q}
auth:
  tokens:
    - {name: reader, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`

// TestGoCargoHostedReplication mirrors a go and a cargo hosted repository
// into a second installation (ADR 0045, ADR 0053): a module version and a
// crate published on the source are served by the target to the real go
// and cargo, with the same bytes and the same index line; a yank and a
// delete on the source reach the target; and the target, a mirror,
// refuses a publish.
func TestGoCargoHostedReplication(t *testing.T) {
	t.Parallel()
	goBin := testutil.LookClient(t, "go")
	rwTok, rwDig := newToken(t)
	replTok, replDig := newToken(t)
	readTok, readDig := newToken(t)
	src := bootRepl(t, goCargoReplSourceConfig, rwDig, replDig)
	srcTLS := tlsFront(t, src.url)

	const mod = "example.com/repl/lib"
	const modPath = "/repository/gomods/example.com/repl/lib/@v/"
	zips := map[string][]byte{}
	for _, v := range []string{"v1.0.0", "v1.1.0"} {
		zips[v] = goModuleZip(t, mod, v, map[string]string{"go.mod": "module " + mod + "\n\ngo 1.22\n", "lib.go": "package lib\n\nconst V = \"" + v + "\"\n"})
		if code, body := srcTLS.do(t, http.MethodPut, modPath+v+".zip", rwTok, zips[v]); code != http.StatusCreated {
			t.Fatalf("publish %s = %d: %s", v, code, body)
		}
	}
	sc := hostedCargoEnv(t, srcTLS, "crates", rwTok)
	for _, v := range []string{"0.1.0", "0.2.0"} {
		if out, err := sc.run(t, cargoCrate(t, "repl-crate", v, "", "", "pub fn v() -> &'static str { \""+v+"\" }\n"), "publish", "--registry", "stowhouse", "--allow-dirty"); err != nil {
			t.Fatalf("cargo publish %s: %v\n%s", v, err, out)
		}
	}
	const indexPath = "/repository/crates/re/pl/repl-crate"
	_, srcIndex := srcTLS.get(t, indexPath, rwTok)

	setenv(t, goCargoReplTokenEnv, replTok)
	tgt := bootRepl(t, goCargoReplTargetConfig, src.url, readDig)
	tgtTLS := tlsFront(t, tgt.url)
	eventually(t, "go module replicated", tgt.node, func() bool {
		code, body := tgtTLS.do(t, http.MethodGet, modPath+"list", readTok, nil)
		return code == http.StatusOK && body == "v1.0.0\nv1.1.0\n"
	})
	eventually(t, "crate replicated", tgt.node, func() bool {
		code, body := tgtTLS.get(t, indexPath, readTok)
		return code == http.StatusOK && body == srcIndex
	})
	if code, body := tgtTLS.do(t, http.MethodGet, modPath+"v1.0.0.zip", readTok, nil); code != http.StatusOK || body != string(zips["v1.0.0"]) {
		t.Errorf("the target's zip = %d, %d bytes; want the %d published", code, len(body), len(zips["v1.0.0"]))
	}

	// The real clients against the target.
	g := newGoEnv(t, goBin, tgtTLS, "sum.golang.org", readTok)
	g.proxy = tgtTLS.url + "/repository/gomods"
	g.nosumdb = "example.com/repl"
	dir := goModule(t, mod)
	if out, err := g.run(t, dir, "get", mod+"@latest"); err != nil || !strings.Contains(out, "v1.1.0") {
		t.Fatalf("go get from the target: %v\n%s", err, out)
	}
	if out, err := g.run(t, dir, "build", "-o", filepath.Join(t.TempDir(), "app"), "."); err != nil {
		t.Fatalf("go build from the target: %v\n%s", err, out)
	}
	tc := hostedCargoEnv(t, tgtTLS, "crates", readTok)
	proj := func() string { return cargoProject(t, `repl-crate = { version = "0.2", registry = "stowhouse" }`) }
	p := proj()
	if out, err := tc.run(t, p, "build"); err != nil || !lockHas(t, p, "repl-crate", "0.2.0") {
		t.Fatalf("cargo build from the target: %v\n%s", err, out)
	}

	// A mirror takes no publish.
	if code, body := tgtTLS.do(t, http.MethodPut, modPath+"v1.2.0.zip", readTok, zips["v1.1.0"]); code != http.StatusForbidden && code != http.StatusMethodNotAllowed {
		t.Errorf("publish to the target = %d %s, want a refusal", code, body)
	}

	// A yank and a delete on the source reach the target.
	if out, err := sc.run(t, t.TempDir(), "yank", "--registry", "stowhouse", "repl-crate@0.2.0"); err != nil {
		t.Fatalf("cargo yank: %v\n%s", err, out)
	}
	eventually(t, "yank replicated", tgt.node, func() bool {
		_, body := tgtTLS.get(t, indexPath, readTok)
		return strings.Contains(body, `"vers":"0.2.0"`) && strings.Count(body, `"yanked":true`) == 1
	})
	if out, err := tc.run(t, proj(), "generate-lockfile"); err == nil {
		t.Errorf("cargo resolved a yanked version from the target\n%s", out)
	}
	if code, body := srcTLS.do(t, http.MethodDelete, modPath+"v1.1.0.zip", rwTok, nil); code != http.StatusNoContent {
		t.Fatalf("delete on the source = %d: %s", code, body)
	}
	eventually(t, "delete replicated", tgt.node, func() bool {
		code, body := tgtTLS.do(t, http.MethodGet, modPath+"list", readTok, nil)
		return code == http.StatusOK && body == "v1.0.0\n"
	})
	if code, _ := tgtTLS.do(t, http.MethodGet, modPath+"v1.1.0.zip", readTok, nil); code != http.StatusNotFound {
		t.Errorf("the deleted version's zip on the target = %d, want 404", code)
	}
	tgt.stop(t)
	src.stop(t)
}
