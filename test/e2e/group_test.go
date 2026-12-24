//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// groupConfig is a node with an npm and a PyPI group, each of a hosted
// member (writable) and a proxy of a fake public registry, and two
// tokens: "publisher" may read and write the groups and the hosted
// members, "installer" may only read the groups (and so every member
// through them). %[1]q and %[2]q are the fake npm registry and PyPI index,
// %[3]s and %[4]s the tokens' sha256s; the doubled verbs are boot's.
const groupConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: npmpublic, format: npm, type: proxy, upstream: {url: %[1]q, timeout: 120s}}
  - {name: npmall, format: npm, type: group, group: {members: [npmhosted, npmpublic], writable_member: npmhosted, exclusive: ["e2e-grp-excl*"]}}
  - {name: pyhosted, format: pypi, type: hosted}
  - {name: pypublic, format: pypi, type: proxy, upstream: {url: %[2]q, timeout: 120s, artifact_hosts: []}}
  - {name: pyall, format: pypi, type: group, group: {members: [pyhosted, pypublic], writable_member: pyhosted, exclusive: ["stw-grp-excl*"]}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[3]s, repositories: [npmall, npmhosted, pyall, pyhosted], scopes: [read, write, delete]}
    - {name: installer, sha256: %[4]s, repositories: [npmall, pyall], scopes: [read]}
`

// TestGroups publishes an internal package through each group's URL with
// the real client, then installs it together with a proxied public
// package from that one URL. The public registries also offer a higher
// version of each internal name; the group must never show or serve it.
func TestGroups(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)

	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "e2e-grp-public", "1.0.0", nil, old)
	reg.Add(t, "e2e-grp-internal", "9.9.9", nil, old)  // dependency confusion bait
	reg.Add(t, "e2e-grp-exclusive", "1.0.0", nil, old) // exclusive to hosted members
	idx := fakeupstream.NewPyPI(t)
	idx.Add(t, "e2e-grp-public", "1.0.0", nil, old)
	idx.Add(t, "stw-grp-internal", "9.9.9", nil, old)  // dependency confusion bait
	idx.Add(t, "stw-grp-exclusive", "1.0.0", nil, old) // exclusive to hosted members

	pubToken, pubDigest := newToken(t)
	instToken, instDigest := newToken(t)
	n := boot(t, fmt.Sprintf(groupConfig, reg.URL, idx.URL, pubDigest, instDigest), 60*time.Second)

	t.Run("npm", func(t *testing.T) {
		registry := n.url + "/repository/npmall"
		if out, err := npmRun(t, npm, npmHostedPackage(t, "e2e-grp-internal", "1.0.0"), registry, pubToken, "publish"); err != nil {
			t.Fatalf("npm publish through the group: %v\n%s", err, out)
		}
		if out, err := npmRun(t, npm, npmHostedPackage(t, "e2e-grp-internal", "1.0.1"), registry, instToken, "publish"); err == nil {
			t.Errorf("npm publish with a read-only token succeeded:\n%s", out)
		}
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "consumer", "version": "1.0.0", "private": true,
			"dependencies": map[string]any{"e2e-grp-internal": "*", "e2e-grp-public": "^1.0.0"},
		})
		if out, err := npmRun(t, npm, dir, registry, instToken, "install"); err != nil {
			t.Fatalf("npm install from the group: %v\n%s", err, out)
		}
		if got := npmVersion(t, dir, "e2e-grp-internal"); got != "1.0.0" {
			t.Errorf("e2e-grp-internal %q installed, want the internal 1.0.0 (never the public 9.9.9)", got)
		}
		if got := npmVersion(t, dir, "e2e-grp-public"); got != "1.0.0" {
			t.Errorf("e2e-grp-public %q installed, want 1.0.0", got)
		}
		lock, err := os.ReadFile(filepath.Join(dir, "package-lock.json")) //nolint:gosec // Test path.
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(lock), "/repository/npmhosted/") || strings.Contains(string(lock), "/repository/npmpublic/") ||
			!strings.Contains(string(lock), "/repository/npmall/e2e-grp-internal/-/e2e-grp-internal-1.0.0.tgz") {
			t.Errorf("lockfile does not resolve through the group:\n%s", lock)
		}

		// Every internal version unpublished: the name stays internal, so
		// an install fails rather than take the public 9.9.9. A name
		// matching the group's exclusive patterns never reaches the proxy.
		if out, err := npmRun(t, npm, t.TempDir(), registry, pubToken, "unpublish", "e2e-grp-internal", "--force"); err != nil {
			t.Fatalf("npm unpublish through the group: %v\n%s", err, out)
		}
		for _, pkg := range []string{"e2e-grp-internal", "e2e-grp-exclusive"} {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
				"name": "consumer", "version": "1.0.0", "private": true, "dependencies": map[string]any{pkg: "*"},
			})
			if out, err := npmRun(t, npm, dir, registry, instToken, "install"); err == nil {
				t.Errorf("npm install %s from the group succeeded, want a failure:\n%s", pkg, out)
			}
			if exists(filepath.Join(dir, "node_modules", pkg)) {
				t.Errorf("%s was installed through the group", pkg)
			}
		}
	})

	t.Run("pypi", func(t *testing.T) {
		group := n.url + "/repository/pyall"
		proj := writeProject(t, "stw-grp-internal", "0.1.0")
		if out, err := uvRun(t, uv, proj, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		dists, err := filepath.Glob(filepath.Join(proj, "dist", "stw_grp_internal-0.1.0*"))
		if err != nil || len(dists) != 2 {
			t.Fatalf("dists %v %v", dists, err)
		}
		out, err := uvRun(t, uv, proj, append([]string{"publish", "--publish-url", group + "/legacy/", "--no-cache",
			"--username", "__token__", "--password", pubToken}, dists...)...)
		if err != nil {
			t.Fatalf("uv publish through the group: %v\n%s", err, out)
		}
		target := t.TempDir()
		out, err = uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
			"--target", target, "--index-url", withToken(t, group+"/simple/", instToken), "stw-grp-internal", "e2e-grp-public")
		if err != nil {
			t.Fatalf("uv pip install from the group: %v\n%s", err, out)
		}
		for _, d := range []string{"stw_grp_internal-0.1.0.dist-info", "e2e_grp_public-1.0.0.dist-info"} {
			if !exists(filepath.Join(target, d)) {
				t.Errorf("%s not installed\n%s", d, out)
			}
		}
		if exists(filepath.Join(target, "stw_grp_internal-9.9.9.dist-info")) {
			t.Error("the public stw-grp-internal 9.9.9 was installed through the group")
		}

		// Every internal file deleted: the name stays internal, so an
		// install fails rather than take the public 9.9.9. A name matching
		// the group's exclusive patterns never reaches the proxy.
		for _, d := range dists {
			deleteWithToken(t, group+"/files/stw-grp-internal/0.1.0/"+filepath.Base(d), pubToken)
		}
		for _, proj := range []string{"stw-grp-internal", "stw-grp-exclusive"} {
			target := t.TempDir()
			out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
				"--target", target, "--index-url", withToken(t, group+"/simple/", instToken), proj)
			if err == nil {
				t.Errorf("uv pip install %s from the group succeeded, want a failure:\n%s", proj, out)
			}
		}
	})

	t.Run("audit", func(t *testing.T) {
		var published int
		for _, l := range n.audit(t) {
			if l.Action == "hosted_publish" && l.Principal == "publisher" && (l.Repo == "npmhosted" || l.Repo == "pyhosted") {
				published++
			}
		}
		if published != 3 {
			t.Errorf("%d publishes recorded on the hosted members, want 3 (one npm, two PyPI files)", published)
		}
	})
}

// deleteWithToken sends DELETE to u with token as the Basic password, as
// PyPI clients authenticate, and wants 204.
func deleteWithToken(t *testing.T, u, token string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("__token__", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE %s = %d %s", u, resp.StatusCode, b)
	}
}
