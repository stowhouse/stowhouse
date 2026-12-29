//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// policyExplainConfig is a node with an npm and a PyPI proxy, and a group
// over the first, that refuse a denied package and versions under a week
// old, and the admin API. The verbs are osvVulnerabilityConfig's.
const policyExplainConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: %[2]q, artifact_hosts: []}, policy: [denied, min-age, trial]}
  - {name: npm-all, format: npm, type: group, group: {members: [npm]}}
  - {name: pypi, format: pypi, type: proxy, upstream: {url: %[3]q, artifact_hosts: []}, policy: [denied, min-age]}
policy:
  rules:
    - name: denied
      type: package-list
      package_list: {deny: [{ecosystem: npm, packages: [e2e-denied], reason: SEC-7}]}
    - {name: min-age, type: min-age, min_age: 7d}
    - name: trial
      type: package-list
      dry_run: true
      package_list: {deny: [{ecosystem: npm, packages: [e2e-watched]}]}
osv: {enabled: false}
runtime_repositories: {enabled: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[4]s, repositories: ["*"], scopes: [read]}
    - {name: admin, sha256: %[5]s, repositories: ["*"], scopes: [read, admin]}
ui:
  enabled: true
  oidc:
    issuer: %[6]q
    client_id: stowhouse
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

// explained is what `stowhouse policy explain -json` prints.
type explained struct {
	Summary map[string]int
	Results []explainedVersion
	Skipped []struct{ Name, Reason string }
}

type explainedVersion struct {
	Coordinates, Outcome, Rule, Reason string
	Approvals                          []string
	DryRunFindings                     []string `json:"dry_run_findings"`
}

// evaluateOne asks n's policy API about one version of repo, letting it
// fetch metadata.
func evaluateOne(t *testing.T, n *node, token, repo, coords string) explainedVersion {
	t.Helper()
	body, err := json.Marshal(map[string]any{"repo": repo, "coordinates": []string{coords}, "fetch": true})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, n.url+"/api/v1/policy/evaluate", bytes.NewReader(body))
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
	var out explained
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK || len(out.Results) != 1 {
		t.Fatalf("evaluate %s of %s = %d, %+v, %v", coords, repo, resp.StatusCode, out, err)
	}
	return out.Results[0]
}

// TestPolicyExplain writes lockfiles with real npm and uv against the
// upstreams, as a project that does not use stowhouse yet has them, asks
// the CLI about them, and then has the clients install them through the
// node: what it calls refused fails the install with the same reason, and
// once an approval makes it say allowed, npm ci works. Asking leaves
// nothing in the audit log.
func TestPolicyExplain(t *testing.T) {
	t.Parallel()
	npm, uv := testutil.LookClient(t, "npm"), testutil.LookClient(t, "uv")
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "e2e-lib", "1.0.0", nil, old)
	reg.Add(t, "e2e-watched", "1.0.0", nil, old)
	reg.Add(t, "e2e-denied", "1.0.0", nil, old)
	reg.Add(t, "e2e-app", "1.0.0", map[string]string{"e2e-lib": "^1.0.0", "e2e-watched": "^1.0.0", "e2e-denied": "^1.0.0"}, old)
	idx := fakeupstream.NewPyPI(t)
	idx.Add(t, "e2e-core", "1.0.0", nil, old)
	idx.Add(t, "e2e-fresh", "1.0.0", nil, time.Now())
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, sum := newToken(t)
	admin, adminSum := newToken(t)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(policyExplainConfig, base, reg.URL, idx.URL, sum, adminSum, idp.URL)
	}, 60*time.Second)
	host := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u.Host
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := buildStowhouse(t)
	explain := func(want int, args ...string) explained {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"policy", "explain", "-url", n.url, "-token-file", tokenFile, "-json"}, args...)...) //nolint:gosec // Test binary.
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		code := 0
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != want {
			t.Fatalf("policy explain %q: exit %d, want %d\n%s%s", args, code, want, out, stderr.String())
		}
		var rep explained
		if err := json.Unmarshal(out, &rep); err != nil {
			t.Fatalf("policy explain %q: %v\n%s", args, err, out)
		}
		return rep
	}
	outcomes := func(r explained) []string {
		var out []string
		for _, x := range r.Results {
			out = append(out, x.Coordinates+" "+x.Outcome)
		}
		slices.Sort(out)
		return out
	}

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "here"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "here", "package.json"), map[string]any{"name": "here", "version": "1.0.0"})
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "project", "version": "1.0.0", "private": true,
		"dependencies": map[string]string{"e2e-app": "1.0.0", "here": "file:here"}})
	if out, err := npmRun(t, npm, dir, reg.URL, "", "install", "--package-lock-only"); err != nil {
		t.Fatalf("npm install --package-lock-only: %v\n%s", err, out)
	}
	lock := filepath.Join(dir, "package-lock.json")
	args := []string{"-repo", "npm-all", "-registry", host(reg.URL), "-lockfile", lock}

	explain(5, args...) // Nothing is cached yet, and nothing was fetched.
	rep := explain(4, append(args, "-fetch")...)
	want := []string{"npm:e2e-app@1.0.0 allowed", "npm:e2e-denied@1.0.0 refused", "npm:e2e-lib@1.0.0 allowed", "npm:e2e-watched@1.0.0 allowed"}
	if got := outcomes(rep); !slices.Equal(got, want) {
		t.Errorf("explained %q, want %q", got, want)
	}
	if len(rep.Skipped) == 0 || !slices.ContainsFunc(rep.Skipped, func(s struct{ Name, Reason string }) bool { return strings.HasSuffix(s.Name, "here") }) {
		t.Errorf("the local dependency is not reported as skipped: %+v", rep.Skipped)
	}
	reason := ""
	for _, x := range rep.Results {
		if x.Outcome == "refused" {
			reason = x.Reason
			if x.Rule != "denied" || !strings.Contains(reason, "SEC-7") {
				t.Errorf("refused %+v", x)
			}
		}
		if x.Coordinates == "npm:e2e-watched@1.0.0" && !slices.Equal(x.DryRunFindings, []string{"trial"}) {
			t.Errorf("the dry-run finding is not shown: %+v", x)
		}
	}
	for _, l := range n.audit(t) {
		if strings.Contains(l.Coords, "e2e-") {
			t.Errorf("asking was audited: %+v", l)
		}
	}
	for _, p := range reg.Requests() {
		if strings.HasSuffix(p, ".tgz") {
			t.Errorf("a tarball was fetched before any install: %s", p)
		}
	}

	ci := func() (string, error) {
		return npmRun(t, npm, dir, n.url+"/repository/npm-all", token, "ci", "--replace-registry-host=always")
	}
	if out, err := ci(); err == nil {
		t.Errorf("npm ci installed the refused version:\n%s", out)
	}
	n.requireRefusal(t, "npm:e2e-denied@1.0.0", "denied", reason)

	if code, body, err := haDo(t, http.MethodPost, n.url+"/api/v1/approvals", admin, `{"id":"sec-9","repository":"npm","package":"e2e-denied",
		"versions":["1.0.0"],"rules":["denied"],"reason":"reviewed","expires_in":"1d"}`); err != nil || code != http.StatusCreated {
		t.Fatalf("add the approval = %d %s %v", code, body, err)
	}
	rep = explain(0, args...)
	if i := slices.IndexFunc(rep.Results, func(x explainedVersion) bool { return slices.Equal(x.Approvals, []string{"sec-9"}) }); i < 0 || rep.Results[i].Coordinates != "npm:e2e-denied@1.0.0" {
		t.Errorf("the approval is not shown: %+v", rep.Results)
	}
	if out, err := ci(); err != nil || npmVersion(t, dir, "e2e-denied") != "1.0.0" {
		t.Errorf("npm ci of what is allowed: %v\n%s", err, out)
	}

	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "pyproject.toml"), []byte(`[project]
name = "project"
version = "0.1.0"
requires-python = ">=3.9"
dependencies = ["e2e-core==1.0.0", "e2e-fresh==1.0.0"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := uvRun(t, uv, project, "lock", "--default-index", idx.URL+"/simple/"); err != nil {
		t.Fatalf("uv lock: %v\n%s", err, out)
	}
	rep = explain(4, "-repo", "pypi", "-registry", host(idx.URL), "-fetch", "-lockfile", filepath.Join(project, "uv.lock"))
	if got, want := outcomes(rep), []string{"pypi:e2e-core@1.0.0 allowed", "pypi:e2e-fresh@1.0.0 refused"}; !slices.Equal(got, want) {
		t.Errorf("uv.lock explained as %q, want %q", got, want)
	}
	if len(rep.Skipped) != 1 || rep.Skipped[0].Name != "project" {
		t.Errorf("the project itself is not reported as skipped: %+v", rep.Skipped)
	}
}
