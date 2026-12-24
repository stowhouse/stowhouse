package cargo

import (
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// cargoClient is cargo run against a stowhouse repository with nothing of
// the developer's environment: a private HOME and CARGO_HOME whose
// config.toml replaces crates.io with the repository, so nothing reaches
// the public registry.
type cargoClient struct {
	cargo, rustc string
	home         string
	extra        []string // more environment (token, CA file)
}

// newCargoClient finds cargo (skipping, or failing with
// STOWHOUSE_REQUIRE_CLIENTS=1, when it is absent) and writes a CARGO_HOME
// whose registry "stowhouse" is the sparse index at indexURL, standing in
// for crates.io.
func newCargoClient(t *testing.T, indexURL string, extra ...string) *cargoClient {
	t.Helper()
	c := &cargoClient{cargo: toolchainBinary(t, "cargo"), rustc: toolchainBinary(t, "rustc"), home: t.TempDir(), extra: extra}
	cfg := `[registries.stowhouse]
index = "sparse+` + indexURL + `/"

[source.crates-io]
replace-with = "stowhouse"

[registry]
global-credential-providers = ["cargo:token"]

[net]
retry = 0
`
	if err := os.MkdirAll(filepath.Join(c.home, "cargo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.home, "cargo", "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// toolchainBinary returns the path of a Rust tool. Behind rustup's shims
// it is the real binary of the default toolchain (`rustup which`), so the
// tool runs without the rustup home a private HOME would hide.
func toolchainBinary(t *testing.T, name string) string {
	t.Helper()
	shim := testutil.LookClient(t, name)
	rustup, err := exec.LookPath("rustup")
	if err != nil {
		return shim
	}
	out, err := exec.CommandContext(t.Context(), rustup, "which", name).Output() //nolint:gosec // Test runs rustup found on PATH.
	if err != nil {
		return shim
	}
	return strings.TrimSpace(string(out))
}

func (c *cargoClient) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), c.cargo, args...) //nolint:gosec // Test runs cargo found on PATH.
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + filepath.Dir(c.cargo) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + c.home,
		"CARGO_HOME=" + filepath.Join(c.home, "cargo"),
		"RUSTC=" + c.rustc,
		"CARGO_TERM_COLOR=never",
		"CARGO_HTTP_TIMEOUT=60",
		"TMPDIR=" + c.home,
	}, c.extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// project writes a library package depending on deps (Cargo.toml lines
// such as `foo = "0.1"`) and returns its directory.
func project(t *testing.T, deps ...string) string {
	t.Helper()
	dir := t.TempDir()
	manifest := "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n" + strings.Join(deps, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "lib.rs"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestCargoClient runs the real cargo through a stowhouse repository:
// resolution around a refused version, downloads verified against the
// index checksums, a requirement only a refused version meets failing, a
// crate whose every version is refused failing with stowhouse's reason,
// and authentication with a token over TLS.
func TestCargoClient(t *testing.T) {
	token, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-30 * 24 * time.Hour)
	e := newEnv(t, envOptions{
		rules: []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{
			malVersions("stw-dep", "MAL-2099-10", "0.1.1"),
			malAll("stw_evil", "MAL-2099-11"),
		},
		auth: authenticator(t, token, true),
	})
	e.up.Add(t, "stw-dep", "0.1.0", nil, old)
	e.up.Add(t, "stw-dep", "0.1.1", nil, old)
	e.up.Add(t, "stw-top", "1.0.0", []fakeupstream.CargoDep{{Name: "stw-dep", Req: "^0.1"}}, old)
	e.up.Add(t, "stw_evil", "1.0.0", nil, old)
	c := newCargoClient(t, e.repoURL)

	t.Run("resolves around a refused version and fetches", func(t *testing.T) {
		dir := project(t, `stw-top = "1"`, `cfg-if = "=1.0.0"`)
		if out, err := c.run(t, dir, "generate-lockfile"); err != nil {
			t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
		}
		lock, err := os.ReadFile(filepath.Join(dir, "Cargo.lock")) //nolint:gosec // Test temp dir.
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"name = \"stw-dep\"\nversion = \"0.1.0\"", "name = \"cfg-if\"\nversion = \"1.0.0\""} {
			if !strings.Contains(string(lock), want) {
				t.Errorf("Cargo.lock lacks %q:\n%s", want, lock)
			}
		}
		if strings.Contains(string(lock), "0.1.1") {
			t.Errorf("Cargo.lock has the refused stw-dep 0.1.1:\n%s", lock)
		}
		if out, err := c.run(t, dir, "fetch"); err != nil {
			t.Fatalf("cargo fetch: %v\n%s", err, out)
		}
		for _, coords := range []string{"cargo:stw-dep@0.1.0", "cargo:stw-top@1.0.0", "cargo:cfg-if@1.0.0"} {
			if !auditHasServe(t, e, coords, "") {
				t.Errorf("no serve event for %s: %s", coords, e.audit.String())
			}
		}
	})

	t.Run("requirement only a refused version meets", func(t *testing.T) {
		out, err := c.run(t, project(t, `stw-dep = "=0.1.1"`), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved a refused version\n%s", out)
		}
		if !strings.Contains(out, "stw-dep") {
			t.Errorf("cargo output does not name the crate:\n%s", out)
		}
		t.Logf("cargo prints for a requirement only a refused version meets:\n%s", out)
	})

	t.Run("every version refused", func(t *testing.T) {
		out, err := c.run(t, project(t, `stw_evil = "1"`), "generate-lockfile")
		if err == nil {
			t.Fatalf("cargo resolved a crate whose every version is refused\n%s", out)
		}
		for _, want := range []string{"403", "every version of stw_evil is refused", "MAL-2099-11"} {
			if !strings.Contains(out, want) {
				t.Errorf("cargo output lacks %q:\n%s", want, out)
			}
		}
		t.Logf("cargo prints for a crate whose every version is refused:\n%s", out)
	})

	t.Run("token over TLS", func(t *testing.T) {
		// A repository that needs a token: its config.json says
		// auth-required, so cargo sends the token on every request.
		closed := newEnv(t, envOptions{auth: authenticator(t, token, false), tls: true})
		closed.up.Add(t, "stw-dep", "0.1.0", nil, old)
		closed.up.Add(t, "stw-top", "1.0.0", []fakeupstream.CargoDep{{Name: "stw-dep", Req: "^0.1"}}, old)
		certFile := filepath.Join(t.TempDir(), "cert.pem")
		if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: closed.srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}

		anon := newCargoClient(t, closed.repoURL, "CARGO_HTTP_CAINFO="+certFile)
		out, err := anon.run(t, project(t, `stw-top = "1"`), "generate-lockfile")
		if err == nil {
			t.Errorf("cargo resolved without a token\n%s", out)
		}
		t.Logf("cargo prints without a token:\n%s", out)

		withToken := newCargoClient(t, closed.repoURL, "CARGO_HTTP_CAINFO="+certFile, "CARGO_REGISTRIES_STOWHOUSE_TOKEN="+token)
		if out, err := withToken.run(t, project(t, `stw-top = "1"`), "fetch"); err != nil {
			t.Fatalf("cargo fetch with a token: %v\n%s", err, out)
		}
		for _, coords := range []string{"cargo:stw-dep@0.1.0", "cargo:stw-top@1.0.0"} {
			if !auditHasServe(t, closed, coords, "ci") {
				t.Errorf("no serve event for %s under the token's name: %s", coords, closed.audit.String())
			}
		}
	})
}
