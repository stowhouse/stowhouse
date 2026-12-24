//go:build e2e

package e2e

import (
	"bufio"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// npmLoginConfig is a node with a group of a hosted npm repository and a
// proxy, and the web UI. Formatted as uiConfigTemplate, with %[5]q the
// proxy's upstream.
const npmLoginConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: npmproxy, format: npm, type: proxy, upstream: {url: %[5]q, artifact_hosts: []}}
  - {name: npmall, format: npm, type: group, group: {members: [npmhosted, npmproxy], writable_member: npmhosted}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ops, sha256: %[4]s, repositories: ["*"]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
runtime_repositories: {enabled: true, poll_interval: 1s}
`

// npmHome is an npm that keeps its .npmrc between runs, as a person's does.
type npmHome struct{ npm, home, registry string }

func (h npmHome) cmd(t *testing.T, dir string, args ...string) *exec.Cmd {
	t.Helper()
	args = append(args, "--registry", h.registry+"/", "--cache", filepath.Join(h.home, "cache"), "--userconfig", h.npmrc(),
		"--ignore-scripts", "--no-fund", "--no-update-notifier", "--fetch-retries", "0", "--loglevel", "http")
	cmd := exec.CommandContext(t.Context(), h.npm, args...) //nolint:gosec // Test runs the npm found on PATH.
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + h.home, "TMPDIR=" + h.home, "NO_COLOR=1"}
	return cmd
}

func (h npmHome) npmrc() string { return filepath.Join(h.home, ".npmrc") }

func (h npmHome) run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	out, err := h.cmd(t, dir, args...).CombinedOutput()
	return string(out), err
}

var loginURL = regexp.MustCompile(`https?://\S+/ui/npm-login\?id=\S+`)

// login runs npm login, lets decide act on the URL it prints and returns
// npm's output once it ends.
func (h npmHome) login(t *testing.T, decide func(u *url.URL)) (string, error) {
	t.Helper()
	cmd := h.cmd(t, h.home, "login")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	decided := false
	for sc := bufio.NewScanner(out); sc.Scan(); {
		all.WriteString(sc.Text() + "\n")
		if m := loginURL.FindString(sc.Text()); m != "" && !decided {
			decided = true
			u, err := url.Parse(m)
			if err != nil {
				t.Fatal(err)
			}
			decide(u)
		}
	}
	err = cmd.Wait()
	if !decided {
		t.Fatalf("npm login printed no URL: %v\n%s", err, all.String())
	}
	return all.String(), err
}

// TestNPMLoginAndAudit is the exit test of ADR 0069 with the real npm:
// log in through one replica, approve on another, publish and install with
// the token, audit, log out, and be refused.
func TestNPMLoginAndAudit(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	up := fakeupstream.NewNPM(t)
	up.Add(t, "vuln-lib", "1.0.0", nil, time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC))
	up.Advise("vuln-lib", map[string]any{"id": 4242, "url": "https://github.com/advisories/GHSA-e2e", "title": "vuln-lib is vulnerable",
		"severity": "critical", "vulnerable_versions": "<1.0.1", "cwe": []string{}, "cvss": map[string]any{"score": 9.8, "vectorString": nil}})
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	_, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(npmLoginConfig, baseURL, idp.URL, idp.ClientID, digest, up.URL)
	})
	alice := signInUI(t, idp, b, "alice", "stowhouse-admins")
	h := npmHome{npm: npm, home: t.TempDir(), registry: a.url + "/repository/npmall"}

	decide := func(decision string) func(*url.URL) {
		return func(u *url.URL) {
			if p := alice.do(t, http.MethodGet, u.RequestURI(), "", "", nil); p.code != http.StatusOK || !strings.Contains(p.body, "<code>npmall</code>") {
				t.Errorf("approval page = %d\n%s", p.code, p.body)
			}
			p := alice.postForm(t, u.Path, url.Values{"csrf": {alice.csrf}, "id": {u.Query().Get("id")}, "decision": {decision}, "publish": {"true"}})
			if p.code != http.StatusOK {
				t.Errorf("%s = %d\n%s", decision, p.code, p.body)
			}
		}
	}

	if out, err := h.login(t, decide("deny")); err == nil || !strings.Contains(out, "The login was denied") || strings.Contains(strings.ToLower(out), "password") {
		t.Errorf("a denied npm login: %v\n%s", err, out)
	}
	if out, err := h.login(t, decide("approve")); err != nil {
		t.Fatalf("npm login: %v\n%s", err, out)
	}
	rc, err := os.ReadFile(h.npmrc())
	if err != nil || !strings.Contains(string(rc), ":_authToken=stw_") {
		t.Fatalf(".npmrc has no token: %v", err)
	}
	if out, err := h.run(t, h.home, "whoami"); err != nil || !strings.Contains(out, "npm-login-") {
		t.Errorf("npm whoami: %v\n%s", err, out)
	}

	const private = "@e2e/secret-name"
	if out, err := h.run(t, npmHostedPackage(t, private, "1.0.0"), "publish"); err != nil {
		t.Fatalf("npm publish with the token of npm login: %v\n%s", err, out)
	}
	project := t.TempDir()
	writeJSON(t, filepath.Join(project, "package.json"), map[string]any{"name": "e2e-private-project", "version": "1.0.0", "private": true,
		"dependencies": map[string]string{private: "1.0.0", "vuln-lib": "1.0.0"}})
	if out, err := h.run(t, project, "install"); err != nil || !strings.Contains(out, "1 critical severity vulnerability") {
		t.Errorf("npm install: %v\n%s", err, out)
	}
	out, err := h.run(t, project, "audit")
	if err == nil || !strings.Contains(out, "vuln-lib is vulnerable") || !strings.Contains(out, "1 package was not audited") {
		t.Errorf("npm audit: %v, want the advisory and the notice\n%s", err, out)
	}
	if got := up.Audited(); !slices.Equal(got, []string{"vuln-lib"}) {
		t.Errorf("the upstream was asked about %q, want vuln-lib alone", got)
	}

	// pnpm asks in the older form. yarn 1 does too, but always at the public
	// registry, whatever its configuration says.
	if pnpm, err := exec.LookPath("pnpm"); err == nil {
		t.Run("the older audit", func(t *testing.T) { pnpmAudit(t, pnpm, h, project) })
		if got := up.Audited(); !slices.Equal(got, []string{"vuln-lib"}) {
			t.Errorf("the upstream was asked about %q, want vuln-lib alone", got)
		}
	}

	if out, err := h.run(t, h.home, "logout"); err != nil {
		t.Fatalf("npm logout: %v\n%s", err, out)
	}
	if rest, _ := os.ReadFile(h.npmrc()); strings.Contains(string(rest), "_authToken") {
		t.Errorf("npm logout left the token in .npmrc")
	}
	if out, err := h.run(t, h.home, "whoami"); err == nil {
		t.Errorf("npm whoami after logout succeeded:\n%s", out)
	}
	// With the old token put back, both replicas refuse it.
	if err := os.WriteFile(h.npmrc(), rc, 0o600); err != nil { //nolint:gosec // G703: a path in t.TempDir.
		t.Fatal(err)
	}
	if out, err := h.run(t, h.home, "whoami"); err == nil || !strings.Contains(out, "401") {
		t.Errorf("npm whoami with the revoked token: %v\n%s", err, out)
	}
	_, token, _ := strings.Cut(strings.TrimSpace(string(rc)), "_authToken=")
	waitStatus(t, []*node{a, b}, "/repository/npmall/-/whoami", token, http.StatusUnauthorized, "the token is revoked")

	out, _ = h.run(t, h.home, "login", "--auth-type=legacy")
	if strings.Contains(out, "Logged in") {
		t.Errorf("a password login succeeded:\n%s", out)
	}
}

// pnpmAudit runs pnpm's audit in a project like npm's.
func pnpmAudit(t *testing.T, pnpm string, h npmHome, project string) {
	dir := t.TempDir()
	b, err := os.ReadFile(filepath.Join(project, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), b, 0o600); err != nil { //nolint:gosec // G703: as above.
		t.Fatal(err)
	}
	rc, err := os.ReadFile(h.npmrc())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".npmrc"), append(rc, []byte("\nregistry="+h.registry+"/\n")...), 0o600); err != nil { //nolint:gosec // G703: as above.
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), pnpm, args...) //nolint:gosec // The pnpm on PATH.
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "NO_COLOR=1", "CI=1"}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("install", "--ignore-scripts", "--no-frozen-lockfile"); err != nil {
		t.Fatalf("pnpm install: %v\n%s", err, out)
	}
	if out, err := run("audit"); err == nil || !strings.Contains(out, "vuln-lib is vulnerable") || !strings.Contains(out, ">=1.0.1") {
		t.Errorf("pnpm audit: %v, want the advisory and its patched version\n%s", err, out)
	}
}
