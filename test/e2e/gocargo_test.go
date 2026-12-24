//go:build e2e

package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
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

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// The go command sends credentials (.netrc, GOAUTH) over https only, and
// a token-protected cargo registry is reached over https in production, so
// the go and cargo subtests reach the node through tlsFront: a
// TLS-terminating reverse proxy on loopback, as an ingress or load
// balancer is in front of a real deployment. The node trusts loopback as a
// proxy (configTemplate), so it builds cargo's download URL from the
// forwarded https scheme and host. The npm and uv subtests keep talking
// plain http to the node.

// front is a TLS-terminating reverse proxy in front of a node.
type front struct {
	// url is the proxy's https base URL.
	url string
	// host is its host:port, the .netrc machine name.
	host string
	// certFile is a PEM file holding its self-signed certificate, for
	// SSL_CERT_FILE (go) and CARGO_HTTP_CAINFO (cargo).
	certFile string
}

// tlsFront starts a TLS reverse proxy forwarding to the node at target,
// adding X-Forwarded-For, -Host and -Proto as an ingress does.
func tlsFront(t *testing.T, target string) *front {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.SetXForwarded()
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	srv := httptest.NewUnstartedServer(rp)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the go command's probes end handshakes early
	srv.StartTLS()
	t.Cleanup(srv.Close)
	certFile := filepath.Join(t.TempDir(), "front.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	fu, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &front{url: srv.URL, host: fu.Host, certFile: certFile}
}

// client returns an HTTP client that trusts the front's certificate.
func (f *front) client(t *testing.T) *http.Client {
	t.Helper()
	pemBytes, err := os.ReadFile(f.certFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("front certificate does not parse")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// get fetches path through the front with token as cargo sends it (the
// bare token in Authorization).
func (f *front) get(t *testing.T, path, token string) (int, string) {
	t.Helper()
	client := f.client(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", token)
	resp, err := client.Do(req)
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

// --- go -----------------------------------------------------------------

// goEnv is the go command configured as docs/operations.md tells users:
// GOPROXY is the repository with no fallback, GOSUMDB names the checksum
// database (read through the proxy), and the token is in a .netrc file.
type goEnv struct {
	bin     string
	proxy   string
	gosumdb string
	netrc   string // empty: no credentials
	cert    string
	// nosumdb is GONOSUMDB: the module prefixes not looked up in the
	// checksum database (a hosted repository's modules).
	nosumdb string
}

// newGoEnv returns the go command for repository "go" behind f, with a
// .netrc for f's host holding token (none when token is empty).
func newGoEnv(t *testing.T, bin string, f *front, gosumdb, token string) *goEnv {
	t.Helper()
	e := &goEnv{bin: bin, proxy: f.url + "/repository/go", gosumdb: gosumdb, cert: f.certFile}
	if token != "" {
		// The go command matches a .netrc machine against the host
		// including a port other than 443.
		e.netrc = filepath.Join(t.TempDir(), "netrc")
		if err := os.WriteFile(e.netrc, []byte("machine "+f.host+" login token password "+token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// run runs the go command in dir with a private GOPATH and caches, no
// go.env or GOFLAGS of the developer's, no toolchain download and no
// direct fallback, so every module and checksum comes through stowhouse.
func (e *goEnv) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	return e.runIn(t, t.TempDir(), dir, args...)
}

// runIn is run with home as the go command's HOME, module cache and build
// cache, for commands that must share them (go mod verify after go get).
func (e *goEnv) runIn(t *testing.T, home, dir string, args ...string) (string, error) {
	t.Helper()
	// Telemetry off, or the go command's detached telemetry child may
	// still be writing under HOME when the test removes it. The mode file
	// lives in os.UserConfigDir: Library/Application Support on macOS,
	// XDG_CONFIG_HOME elsewhere.
	for _, cfgDir := range []string{filepath.Join(home, "Library", "Application Support"), filepath.Join(home, ".config")} {
		modeDir := filepath.Join(cfgDir, "go", "telemetry")
		if err := os.MkdirAll(modeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modeDir, "mode"), []byte("off"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	netrc := filepath.Join(home, "no-netrc")
	if e.netrc != "" {
		netrc = e.netrc
	}
	cmd := exec.CommandContext(t.Context(), e.bin, args...) //nolint:gosec // Test runs the go command found on PATH.
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"TMPDIR=" + home,
		"GOENV=off",
		"GOFLAGS=-modcacherw",
		"GOPATH=" + filepath.Join(home, "gopath"),
		"GOMODCACHE=" + filepath.Join(home, "modcache"),
		"GOCACHE=" + goBuildCache(t),
		"GOTOOLCHAIN=local",
		"GOPROXY=" + e.proxy,
		"GOSUMDB=" + e.gosumdb,
		"GONOSUMDB=" + e.nosumdb, "GONOPROXY=", "GOPRIVATE=", "GOINSECURE=",
		"GOAUTH=netrc",
		"NETRC=" + netrc,
		"SSL_CERT_FILE=" + e.cert,
		"CGO_ENABLED=0",
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

var outerGoCache = sync.OnceValues(func() (string, error) {
	out, err := exec.Command("go", "env", "GOCACHE").Output()
	return strings.TrimSpace(string(out)), err
})

// goBuildCache is the build cache of the go command that runs the tests. It
// holds compiled packages, never modules: those are in GOMODCACHE, which is
// private, so every module still comes through stowhouse.
func goBuildCache(t *testing.T) string {
	t.Helper()
	c, err := outerGoCache()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// goModule writes a main module with main.go importing imports and
// returns its directory.
func goModule(t *testing.T, imports ...string) string {
	t.Helper()
	dir := t.TempDir()
	var src strings.Builder
	src.WriteString("package main\n\nimport (\n")
	for _, imp := range imports {
		src.WriteString("\t_ " + `"` + imp + `"` + "\n")
	}
	src.WriteString(")\n\nfunc main() {}\n")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/e2eapp\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// --- cargo --------------------------------------------------------------

// cargoEnv is cargo configured as docs/operations.md tells users: a
// registry "stowhouse" at the repository's sparse index replacing
// crates.io, with the cargo:token credential provider and the token in
// CARGO_REGISTRIES_STOWHOUSE_TOKEN.
type cargoEnv struct {
	cargo, rustc string
	home         string
	token        string
	cert         string
}

// newCargoEnv returns cargo for repository "cargo" behind f, sending token
// (none when empty).
func newCargoEnv(t *testing.T, f *front, token string) *cargoEnv {
	t.Helper()
	e := &cargoEnv{cargo: rustTool(t, "cargo"), rustc: rustTool(t, "rustc"), home: t.TempDir(), token: token, cert: f.certFile}
	cfg := `[registries.stowhouse]
index = "sparse+` + f.url + `/repository/cargo/"

[source.crates-io]
replace-with = "stowhouse"

[registry]
global-credential-providers = ["cargo:token"]

[net]
retry = 0
`
	if err := os.MkdirAll(filepath.Join(e.home, "cargo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.home, "cargo", "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// rustTool returns the path of a Rust tool, skipping (or failing with
// STOWHOUSE_REQUIRE_CLIENTS=1) when it is absent. Behind rustup's shims it
// is the default toolchain's real binary, which runs without the rustup
// home a private HOME hides.
func rustTool(t *testing.T, name string) string {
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

func (e *cargoEnv) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), e.cargo, args...) //nolint:gosec // Test runs cargo found on PATH.
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + filepath.Dir(e.cargo) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + e.home,
		"TMPDIR=" + e.home,
		"CARGO_HOME=" + filepath.Join(e.home, "cargo"),
		"RUSTC=" + e.rustc,
		"CARGO_TERM_COLOR=never",
		"CARGO_HTTP_TIMEOUT=120",
		"CARGO_HTTP_CAINFO=" + e.cert,
	}
	if e.token != "" {
		cmd.Env = append(cmd.Env, "CARGO_REGISTRIES_STOWHOUSE_TOKEN="+e.token)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// cargoProject writes a library package depending on deps (Cargo.toml
// lines such as `foo = "0.1"`) and returns its directory.
func cargoProject(t *testing.T, deps ...string) string {
	t.Helper()
	dir := t.TempDir()
	manifest := "[package]\nname = \"e2eapp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n" + strings.Join(deps, "\n") + "\n"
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

// lockHas reports whether dir's Cargo.lock pins crate at version.
func lockHas(t *testing.T, dir, crate, version string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "Cargo.lock")) //nolint:gosec // Test temp dir.
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(b), "name = \""+crate+"\"\nversion = \""+version+"\"")
}
