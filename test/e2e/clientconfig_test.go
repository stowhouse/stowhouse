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

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// clientConfigTemplate is a node with the admin API on (which needs the UI
// and so server.base_url, %[1]q) and one repository per format whose
// snippets TestClientConfigSnippets runs: hosted npm, PyPI, generic
// and NuGet ones and a cargo proxy of the fake registry at %[2]q. "imported" is a
// token with a backslash and a double quote, as one brought from another
// system may have; "admin" reads the snippets from the API. %[3]s and
// %[4]s are their sha256s, %[5]q the fake identity provider; the doubled
// verbs are boot's.
const clientConfigTemplate = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: pyhosted, format: pypi, type: hosted}
  - {name: files, format: generic, type: hosted}
  - {name: dotnet, format: nuget, type: hosted}
  - name: cargo
    format: cargo
    type: proxy
    upstream: {url: %[2]q, timeout: 120s, artifact_hosts: []}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: imported, sha256: %[3]s, repositories: ["*"], scopes: [read, write]}
    - {name: admin, sha256: %[4]s, repositories: ["*"], scopes: [read, admin]}
ui:
  enabled: true
  oidc:
    issuer: %[5]q
    client_id: stowhouse
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

// clientSnippets are the snippets of one repository as the admin API
// answers them, by id.
type clientSnippets struct {
	t       *testing.T
	url     string
	holder  string
	publish bool
	byID    map[string]struct{ Where, Text, Note string }
}

// fetchSnippets reads repo's client configuration from the admin API.
func fetchSnippets(t *testing.T, n *node, adminToken, repo string) *clientSnippets {
	t.Helper()
	code, body, err := haDo(t, http.MethodGet, n.url+"/api/v1/repositories/"+repo+"/client-config", adminToken, "")
	if err != nil || code != http.StatusOK {
		t.Fatalf("client-config of %s: %d %v\n%s", repo, code, err, body)
	}
	var cc struct {
		URL              string `json:"url"`
		Publishes        bool   `json:"publishes"`
		TokenEnv         string `json:"token_env"`
		TokenPlaceholder string `json:"token_placeholder"`
		Snippets         []struct{ ID, Where, Text, Note string }
	}
	if err := json.Unmarshal([]byte(body), &cc); err != nil {
		t.Fatalf("client-config of %s: %v\n%s", repo, err, body)
	}
	if cc.TokenEnv != "STOWHOUSE_TOKEN" || cc.TokenPlaceholder == "" {
		t.Fatalf("client-config of %s: token_env %q, token_placeholder %q", repo, cc.TokenEnv, cc.TokenPlaceholder)
	}
	if strings.Contains(body, "stw_") {
		t.Errorf("client-config of %s holds a token\n%s", repo, body)
	}
	s := &clientSnippets{t: t, url: cc.URL, holder: cc.TokenPlaceholder, publish: cc.Publishes, byID: map[string]struct{ Where, Text, Note string }{}}
	for _, x := range cc.Snippets {
		s.byID[x.ID] = struct{ Where, Text, Note string }{x.Where, x.Text, x.Note}
	}
	return s
}

// text is the snippet id as it is pasted, with typed standing where the
// token placeholder is.
func (s *clientSnippets) text(id, typed string) string {
	s.t.Helper()
	x, ok := s.byID[id]
	if !ok {
		s.t.Fatalf("no snippet %q in %v", id, s.byID)
	}
	return strings.ReplaceAll(x.Text, s.holder, typed)
}

// write pastes the snippet id into path, with typed for the placeholder.
func (s *clientSnippets) write(id, typed, path string) {
	s.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s.text(id, typed)), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// shRun runs script, a shell snippet (possibly with commands after it), with
// /bin/sh in dir, with home as HOME and the token only in STOWHOUSE_TOKEN.
func shRun(t *testing.T, dir, home, token, script string, env ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-ec", script) //nolint:gosec // The test runs the snippets the server answered.
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "NO_COLOR=1",
		"STOWHOUSE_TOKEN=" + token,
		"UV_CACHE_DIR=" + filepath.Join(home, "uv-cache"), "UV_NO_CONFIG=1", "UV_PYTHON_DOWNLOADS=never", "UV_NO_PROGRESS=1",
		"PYTHONNOUSERSITE=1",
	}, env...)
	cmd.Env = append(cmd.Env, testutil.LoaderEnv()...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestClientConfigSnippets runs the client configuration the admin API
// (and the CLI setup page) hands out, as it is pasted, with the real
// clients against a node: the files go where each snippet says, the shell
// snippets run in /bin/sh, and the token is the "imported" one, with a
// backslash and a double quote, typed the way each note says. Every step
// is then looked up in the audit log under that token's name.
func TestClientConfigSnippets(t *testing.T) {
	t.Parallel()
	// A backslash and a double quote are what a TOML string, a netrc file
	// and a shell would each read as something else.
	random, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	token := `imp\ort"ed-` + random
	if !auth.ValidToken(token) {
		t.Fatalf("%q is not a token the server takes", token)
	}
	// What the netrc and cargo notes say to type: a backslash before each
	// backslash and double quote.
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(token)
	adminToken, adminDigest := newToken(t)

	crates := fakeupstream.NewCargo(t)
	crates.Add(t, "e2e-dep", "0.1.0", nil, time.Now().Add(-30*24*time.Hour))
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(clientConfigTemplate, base, crates.URL, auth.Hash(token), adminDigest, idp.URL)
	}, 60*time.Second)

	// by reports whether the audit log has an event of action on repo for
	// coords under the imported token's name.
	by := func(action, repo, coords string) bool {
		for _, l := range n.audit(t) {
			if l.Action == action && l.Repo == repo && l.Coords == coords && l.Principal == "imported" {
				return true
			}
		}
		return false
	}

	t.Run("pypi", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		python := testutil.LookClient(t, "python3")
		s := fetchSnippets(t, n, adminToken, "pyhosted")
		if !s.publish {
			t.Fatal("pyhosted takes no publishes")
		}
		home := t.TempDir()
		proj := writeProject(t, "stw-setup-lib", "0.1.0")
		if out, err := uvRun(t, uv, proj, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		// uv publish with the token in UV_PUBLISH_PASSWORD, as pasted.
		if out, err := shRun(t, proj, home, token, s.text("uv-publish", "")); err != nil {
			t.Fatalf("uv publish snippet: %v\n%s\n%s", err, s.text("uv-publish", ""), out)
		}
		if !by("hosted_publish", "pyhosted", "pypi:stw-setup-lib@0.1.0") {
			t.Error("no publish event under the imported token's name")
		}

		// The index URL carries no credentials: pip and uv read the token
		// from ~/.netrc, where a backslash stands before each backslash and
		// double quote of it.
		s.write("netrc", escaped, filepath.Join(home, ".netrc"))
		s.write("pip-conf", "", filepath.Join(home, ".config", "pip", "pip.conf"))
		target := t.TempDir()
		install := s.text("uv", "") + `uv pip install --no-cache --python "$PY" --target "$TARGET" stw-setup-lib==0.1.0` + "\n"
		if out, err := shRun(t, t.TempDir(), home, "", install, "PY="+python, "TARGET="+target); err != nil {
			t.Fatalf("uv pip install with the uv and netrc snippets: %v\n%s\n%s", err, install, out)
		}
		if !exists(filepath.Join(target, "stw_setup_lib-0.1.0.dist-info")) {
			t.Error("uv installed nothing")
		}

		venv := filepath.Join(t.TempDir(), "venv")
		if out, err := uvRun(t, python, t.TempDir(), "-m", "venv", venv); err != nil {
			t.Fatalf("python3 -m venv: %v\n%s", err, out)
		}
		pipInstall := `"$PIP" install --no-input --no-cache-dir --disable-pip-version-check --retries 0 --only-binary :all: stw-setup-lib==0.1.0` + "\n"
		if out, err := shRun(t, t.TempDir(), home, "", pipInstall, "PIP="+filepath.Join(venv, "bin", "pip")); err != nil {
			t.Fatalf("pip install with the pip.conf and netrc snippets: %v\n%s", err, out)
		}
		serves := 0
		for _, l := range n.audit(t) {
			if l.Action == "serve" && l.Repo == "pyhosted" && l.Coords == "pypi:stw-setup-lib@0.1.0" && l.Principal == "imported" {
				serves++
			}
		}
		if serves < 2 {
			t.Errorf("%d serve events under the imported token's name, want one for uv and one for pip", serves)
		}
	})

	t.Run("cargo", func(t *testing.T) {
		cargo, rustc := rustTool(t, "cargo"), rustTool(t, "rustc")
		s := fetchSnippets(t, n, adminToken, "cargo")
		home := t.TempDir()
		s.write("cargo-config", "", filepath.Join(home, ".cargo", "config.toml"))
		// The token in credentials.toml is a TOML string: escaped.
		s.write("cargo-credentials", escaped, filepath.Join(home, ".cargo", "credentials.toml"))
		dir := cargoProject(t, `e2e-dep = "=0.1.0"`)
		script := `"$CARGO" generate-lockfile && "$CARGO" fetch` + "\n"
		out, err := shRun(t, dir, home, "", script, "CARGO="+cargo, "RUSTC="+rustc,
			"CARGO_HOME="+filepath.Join(home, ".cargo"), "CARGO_TERM_COLOR=never", "CARGO_HTTP_TIMEOUT=120", "CARGO_NET_RETRY=0")
		if err != nil {
			t.Fatalf("cargo with the config and credentials snippets: %v\n%s", err, out)
		}
		if !lockHas(t, dir, "e2e-dep", "0.1.0") || !by("serve", "cargo", "cargo:e2e-dep@0.1.0") {
			t.Errorf("e2e-dep 0.1.0 not locked, or not served under the imported token's name\n%s", out)
		}
	})

	t.Run("generic", func(t *testing.T) {
		testutil.LookClient(t, "curl")
		testutil.LookClient(t, "sha256sum")
		s := fetchSnippets(t, n, adminToken, "files")
		home, dir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello from the snippet\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// The reader replaces <path>/<file> and <file>.
		fill := strings.NewReplacer("<path>/<file>", "docs/hello.txt", "<file>", "hello.txt")
		put := fill.Replace(s.text("curl-put", ""))
		if out, err := shRun(t, dir, home, token, put); err != nil {
			t.Fatalf("upload snippet: %v\n%s\n%s", err, put, out)
		}
		down := t.TempDir()
		get := fill.Replace(s.text("curl-get", ""))
		if out, err := shRun(t, down, home, token, get); err != nil {
			t.Fatalf("download snippet: %v\n%s\n%s", err, get, out)
		}
		if b, err := os.ReadFile(filepath.Join(down, "hello.txt")); err != nil || string(b) != "hello from the snippet\n" { //nolint:gosec // Test temp dir.
			t.Errorf("downloaded %q, %v", b, err)
		}
		// The token is on no command line: it reaches curl through a pipe.
		for _, text := range []string{put, get} {
			if strings.Contains(text, `-H "Authorization`) || !strings.Contains(text, "-H @-") {
				t.Errorf("the snippet puts the token in curl's arguments\n%s", text)
			}
		}
		// Without the token the same download is refused.
		if out, err := shRun(t, t.TempDir(), home, "wrong", get); err == nil {
			t.Errorf("download with a wrong token succeeded\n%s", out)
		}
	})

	t.Run("npm", func(t *testing.T) {
		testutil.LookClient(t, "npm")
		s := fetchSnippets(t, n, adminToken, "npmhosted")
		home, dir := t.TempDir(), t.TempDir()
		// .npmrc beside package.json; npm expands ${STOWHOUSE_TOKEN}.
		s.write("npmrc", "", filepath.Join(dir, ".npmrc"))
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "stw-setup-pkg", "version": "1.0.0"})
		flags := " --cache " + filepath.Join(home, "cache") + " --no-update-notifier --fetch-retries 0"
		publish := strings.TrimSuffix(s.text("npm-publish", ""), "\n") + flags + "\n"
		if out, err := shRun(t, dir, home, token, publish); err != nil {
			t.Fatalf("npm publish snippet: %v\n%s\n%s", err, publish, out)
		}
		if !by("hosted_publish", "npmhosted", "npm:stw-setup-pkg@1.0.0") {
			t.Error("no publish event under the imported token's name")
		}
		out, err := shRun(t, dir, home, token, "npm view stw-setup-pkg version"+flags+"\n")
		if err != nil || !strings.Contains(out, "1.0.0") {
			t.Errorf("npm view with the .npmrc snippet: %v\n%s", err, out)
		}
	})

	t.Run("nuget", func(t *testing.T) {
		dotnet := newDotnetCLI(t)
		s := fetchSnippets(t, n, adminToken, "dotnet")
		dir := dotnet.write("lib.csproj", project("<PackageId>Setup.Lib</PackageId><Version>1.0.0</Version>"))
		// nuget.config beside the project; NuGet expands %STOWHOUSE_TOKEN%.
		s.write("nuget-config", "", filepath.Join(dir, "nuget.config"))
		publish := strings.Replace(s.text("nuget-push", ""), "'<package>.<version>.nupkg'", "bin/Release/Setup.Lib.1.0.0.nupkg", 1)
		if out, err := shRun(t, dir, dotnet.home, token, publish, dotnet.env...); err != nil {
			t.Fatalf("dotnet nuget push snippet: %v\n%s\n%s", err, publish, out)
		}
		if !by("hosted_publish", "dotnet", "nuget:setup.lib@1.0.0") {
			t.Error("no publish event under the imported token's name")
		}
		app := dotnet.write("app.csproj", project("", "Setup.Lib 1.0.0"))
		s.write("nuget-config", "", filepath.Join(app, "nuget.config"))
		if out, err := dotnet.run(app, token, "restore"); err != nil {
			t.Errorf("dotnet restore with the nuget.config snippet: %v\n%s", err, out)
		}
	})
}
