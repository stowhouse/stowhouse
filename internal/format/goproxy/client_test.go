package goproxy

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// goClient is a go command run against a stowhouse repository with
// nothing of the developer's environment: a private GOPATH, module and
// build cache, no go.env or GOFLAGS, no proxy fallback and no toolchain
// download.
type goClient struct {
	bin   string
	proxy string // GOPROXY
	vkey  string // GOSUMDB: the fake database's key; no URL, so it is read through GOPROXY
	home  string
	extra []string // more environment (NETRC, SSL_CERT_FILE)
}

// newGoClient finds the go command. It is never skipped: CI builds with
// Go, so the go command is always there.
func newGoClient(t *testing.T, proxy, vkey string, extra ...string) *goClient {
	t.Helper()
	bin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is not on PATH: %v", err)
	}
	home := t.TempDir()
	// Telemetry off, or the go command's detached telemetry child may
	// still be writing under HOME when the test removes it. The mode file
	// lives in os.UserConfigDir: Library/Application Support on macOS,
	// XDG_CONFIG_HOME (here HOME/.config) elsewhere.
	for _, cfgDir := range []string{filepath.Join(home, "Library", "Application Support"), filepath.Join(home, ".config")} {
		modeDir := filepath.Join(cfgDir, "go", "telemetry")
		if err := os.MkdirAll(modeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modeDir, "mode"), []byte("off"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &goClient{bin: bin, proxy: proxy, vkey: vkey, home: home, extra: extra}
}

func (c *goClient) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), c.bin, args...) //nolint:gosec // Test runs the go command found on PATH.
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + c.home,
		"GOENV=off",
		"GOFLAGS=-modcacherw",
		"GOPATH=" + filepath.Join(c.home, "gopath"),
		"GOMODCACHE=" + filepath.Join(c.home, "modcache"),
		"GOCACHE=" + filepath.Join(c.home, "gocache"),
		"GOTOOLCHAIN=local",
		"GOPROXY=" + c.proxy,
		"GOSUMDB=" + c.vkey,
		"GONOSUMDB=", "GONOPROXY=", "GOPRIVATE=", "GOINSECURE=",
		"CGO_ENABLED=0",
		"TMPDIR=" + c.home,
	}, c.extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// authenticator returns the authentication middleware for the test
// repository with one token, and anonymous read as given.
func authenticator(t *testing.T, token string, anonymous bool) func(http.Handler) http.Handler {
	t.Helper()
	cfg := &config.Config{
		Repositories: []config.Repository{{Name: testRepo, Format: config.FormatGo, Type: config.TypeProxy}},
		Auth: config.Auth{AnonymousRead: anonymous, Tokens: []config.Token{{
			Name: "ci", SHA256: auth.Hash(token), Repositories: []string{testRepo}, Scopes: []string{config.ScopeRead},
		}}},
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	return func(h http.Handler) http.Handler { return authn.Middleware(testRepo, h) }
}

// TestGoClient runs the real go command through a stowhouse repository:
// downloads verified through the proxied checksum database, a `go get`
// that resolves around a refused version, a refused version failing with
// the policy reason, and authentication.
//
// The go command sends credentials (.netrc, GOAUTH, or user info in
// GOPROXY) over https only, so the protocol subtests run over plain http
// with anonymous read on, and the token subtests run against a TLS
// listener with anonymous read off.
func TestGoClient(t *testing.T) {
	token, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	paths := &pathLog{}
	open := authenticator(t, token, true)
	e := newEnv(t, envOptions{
		rules:     []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{malVersions(toml, "MAL-2099-7", "v0.3.1")},
		wrap:      func(h http.Handler) http.Handler { return paths.wrap(open(h)) },
	})
	// Only the recorded zips are listed, so `go get` has something to pick.
	e.up.SetList(toml, "v0.1.0", "v0.2.0", "v0.3.1")
	c := newGoClient(t, e.repoURL, e.up.SumDBKey)

	t.Run("mod download", func(t *testing.T) {
		for _, m := range []string{toml + "@v0.2.0", xerrors + "@" + pseudo} {
			out, err := c.run(t, t.TempDir(), "mod", "download", "-json", m)
			if err != nil {
				t.Fatalf("go mod download %s: %v\n%s", m, err, out)
			}
			var got struct{ Sum, GoModSum, Zip string }
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatalf("decode %s: %v", out, err)
			}
			if !strings.HasPrefix(got.Sum, "h1:") || !strings.HasPrefix(got.GoModSum, "h1:") || got.Zip == "" {
				t.Errorf("go mod download %s = %s", m, out)
			}
		}
		if !auditHasServe(t, e, toml+"@v0.2.0") {
			t.Errorf("no serve event for the zip: %s", e.audit.String())
		}
		// The go command read the checksum database through stowhouse.
		if !slices.ContainsFunc(paths.list(), func(p string) bool { return strings.Contains(p, "/sumdb/"+e.up.SumDBName+"/lookup/") }) {
			t.Errorf("the go command did not read the checksum database through stowhouse: %v", paths.list())
		}
	})

	t.Run("get resolves around a refused version", func(t *testing.T) {
		dir := t.TempDir()
		if out, err := c.run(t, dir, "mod", "init", "example.com/m"); err != nil {
			t.Fatalf("go mod init: %v\n%s", err, out)
		}
		out, err := c.run(t, dir, "get", toml)
		if err != nil {
			t.Fatalf("go get: %v\n%s", err, out)
		}
		gomod, err := os.ReadFile(filepath.Join(dir, "go.mod")) //nolint:gosec // Test temp dir.
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(gomod), toml+" v0.2.0") {
			t.Errorf("go.mod does not require v0.2.0:\n%s\n%s", gomod, out)
		}
		gosum, err := os.ReadFile(filepath.Join(dir, "go.sum")) //nolint:gosec // Test temp dir.
		if err != nil || !strings.Contains(string(gosum), toml+" v0.2.0 h1:") {
			t.Errorf("go.sum = %s, %v", gosum, err)
		}
	})

	t.Run("refused version", func(t *testing.T) {
		out, err := c.run(t, t.TempDir(), "mod", "download", toml+"@v0.3.1")
		if err == nil {
			t.Fatalf("go downloaded a refused version\n%s", out)
		}
		// The go command prints the status and, for a text/plain body,
		// the body ("server response: ...") of a proxy's 403.
		for _, want := range []string{"403 Forbidden", "refused by stowhouse policy rule osv", "MAL-2099-7"} {
			if !strings.Contains(out, want) {
				t.Errorf("go output lacks %q:\n%s", want, out)
			}
		}
		t.Logf("go prints for a refused version:\n%s", out)
	})

	t.Run("token over https", func(t *testing.T) {
		tlsSrv := httptest.NewUnstartedServer(authenticator(t, token, false)(e.handler))
		tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0) // the go command's probes end handshakes early
		tlsSrv.StartTLS()
		t.Cleanup(tlsSrv.Close)
		dir := t.TempDir()
		certFile := filepath.Join(dir, "cert.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
		if err := os.WriteFile(certFile, pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(tlsSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		// The go command matches a .netrc machine against the URL's host
		// including any port (cmd/go/internal/auth), so a server on a port
		// other than 443 is "machine host:port".
		netrc := filepath.Join(dir, "netrc")
		if err := os.WriteFile(netrc, []byte("machine "+u.Host+" login token password "+token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// SSL_CERT_FILE makes the go command trust the test server's
		// certificate (honoured on every platform since Go 1.26).
		proxy := tlsSrv.URL + "/repository/" + testRepo

		anon := newGoClient(t, proxy, e.up.SumDBKey, "SSL_CERT_FILE="+certFile)
		out, err := anon.run(t, t.TempDir(), "mod", "download", toml+"@v0.1.0")
		if err == nil || !strings.Contains(out, "401 Unauthorized") {
			t.Errorf("download without a token: err %v, want a 401 failure\n%s", err, out)
		}

		withToken := newGoClient(t, proxy, e.up.SumDBKey, "SSL_CERT_FILE="+certFile, "NETRC="+netrc)
		out, err = withToken.run(t, t.TempDir(), "mod", "download", "-json", toml+"@v0.1.0")
		if err != nil {
			t.Fatalf("go mod download with a .netrc token: %v\n%s", err, out)
		}
		if !auditHasPrincipal(t, e, toml+"@v0.1.0", "ci") {
			t.Errorf("no serve event under the token's name: %s", e.audit.String())
		}
	})

	t.Run("without a token", func(t *testing.T) {
		closed := httptest.NewServer(authenticator(t, token, false)(e.handler))
		t.Cleanup(closed.Close)
		anon := newGoClient(t, closed.URL+"/repository/"+testRepo, e.up.SumDBKey)
		out, err := anon.run(t, t.TempDir(), "mod", "download", toml+"@v0.2.0")
		if err == nil || !strings.Contains(out, "401 Unauthorized") {
			t.Errorf("download without a token: err %v, want a 401 failure\n%s", err, out)
		}
	})
}

// pathLog records the paths of the requests a handler receives.
type pathLog struct {
	mu    sync.Mutex
	paths []string
}

func (l *pathLog) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.paths = append(l.paths, r.URL.Path)
		l.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func (l *pathLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.paths)
}

// auditHasServe reports whether the audit log has a serve event for mod@ver.
func auditHasServe(t *testing.T, e *env, modVer string) bool {
	t.Helper()
	return auditHasPrincipal(t, e, modVer, "")
}

// auditHasPrincipal reports whether the audit log has a serve event for
// mod@ver by principal (any, when empty).
func auditHasPrincipal(t *testing.T, e *env, modVer, principal string) bool {
	t.Helper()
	for _, l := range e.audit.Lines(t) {
		if l["action"] == "serve" && l["coords"] == "go:"+modVer && (principal == "" || l["principal"] == principal) {
			return true
		}
	}
	return false
}
