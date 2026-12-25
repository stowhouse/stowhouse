//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The ansible-core the test installs, and the day after which nothing it
// depends on is taken: both older than the two weeks of ADR 0006.
const (
	ansibleCoreVersion      = "2.22.1"
	ansibleCoreExcludeNewer = "2026-12-10T00:00:00Z"
	// requireAnsibleEnv, set to "1", fails the test where it would skip
	// for want of the client.
	requireAnsibleEnv = "STOWHOUSE_REQUIRE_ANSIBLE"
)

// ansibleConfig is a node with a proxy of a Galaxy server, a hosted
// repository and a group of both. %[1]s is the Galaxy server's URL, %[2]s
// and %[3]s the sha256 of a token that may write and of one that may only
// read. The doubled verbs are boot's.
const ansibleConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: galaxy
    format: ansible
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-evil, no-old]
  - {name: collections-int, format: ansible, type: hosted}
  - name: collections
    format: ansible
    type: group
    group: {members: [collections-int, galaxy], writable_member: collections-int}
policy:
  rules:
    - name: no-evil
      type: package-list
      package_list: {deny: [{ecosystem: ansible, packages: ["evil.*"], reason: not here}]}
    - name: no-old
      type: package-list
      package_list: {deny: [{ecosystem: ansible, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

var (
	ansibleVenvOnce sync.Once
	ansibleGalaxy   string
	ansibleVenvErr  error
)

// ansibleClient returns the ansible-galaxy of a venv with ansible-core,
// installed once for the test binary. Without uv, or without the package
// index, the test is skipped, or failed under requireAnsibleEnv.
func ansibleClient(t *testing.T) string {
	t.Helper()
	missing := func(format string, args ...any) {
		t.Helper()
		if os.Getenv(requireAnsibleEnv) == "1" || os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}
	uv, err := exec.LookPath("uv")
	if err != nil {
		missing("uv is not on PATH, so ansible-core cannot be installed")
	}
	ansibleVenvOnce.Do(func() {
		venv := filepath.Join(stowhouseBuildDir, "ansible-venv")
		for _, args := range [][]string{
			{"venv", "--quiet", venv},
			{"pip", "install", "--quiet", "--python", filepath.Join(venv, "bin", "python"), "--exclude-newer", ansibleCoreExcludeNewer, "ansible-core==" + ansibleCoreVersion},
		} {
			cmd := exec.CommandContext(t.Context(), uv, args...) //nolint:gosec // Test runs the uv found on PATH.
			cmd.Env = append(os.Environ(), "UV_NO_PROGRESS=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				ansibleVenvErr = fmt.Errorf("uv %s: %w\n%s", strings.Join(args, " "), err, out)
				return
			}
		}
		ansibleGalaxy = filepath.Join(venv, "bin", "ansible-galaxy")
	})
	if ansibleVenvErr != nil {
		missing("ansible-core could not be installed: %v", ansibleVenvErr)
	}
	return ansibleGalaxy
}

// ansibleCLI runs ansible-galaxy against a repository of a node, with a
// home, a configuration and a collections directory of its own.
type ansibleCLI struct {
	t    *testing.T
	bin  string
	home string
	env  []string
}

// newAnsibleCLI writes the ansible.cfg the client setup page shows: one
// Galaxy server, the repository, with a stowhouse token.
func newAnsibleCLI(t *testing.T, n *node, repo, token string) *ansibleCLI {
	t.Helper()
	home := t.TempDir()
	cfg := "[galaxy]\nserver_list = stowhouse\n\n[galaxy_server.stowhouse]\nurl = " + n.url + "/repository/" + repo + "/\ntoken = " + token + "\n"
	if err := os.WriteFile(filepath.Join(home, "ansible.cfg"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := ansibleClient(t)
	return &ansibleCLI{t: t, bin: bin, home: home, env: append([]string{
		"HOME=" + home, "PATH=" + filepath.Dir(bin) + string(os.PathListSeparator) + os.Getenv("PATH"), "TMPDIR=" + home,
		"ANSIBLE_CONFIG=" + filepath.Join(home, "ansible.cfg"), "ANSIBLE_NOCOLOR=1", "PYTHONNOUSERSITE=1", "LC_ALL=C.UTF-8",
	}, testutil.LoaderEnv()...)}
}

// run runs ansible-galaxy collection with args in the home.
func (c *ansibleCLI) run(args ...string) (string, error) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), c.bin, append([]string{"collection"}, args...)...) //nolint:gosec // Test runs the client under test.
	cmd.Dir, cmd.Env = c.home, c.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (c *ansibleCLI) must(args ...string) string {
	c.t.Helper()
	out, err := c.run(args...)
	if err != nil {
		c.t.Fatalf("ansible-galaxy collection %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// installed returns the version of a collection installed below dir, or "".
func (c *ansibleCLI) installed(dir, namespace, name string) string {
	c.t.Helper()
	b, err := os.ReadFile(filepath.Join(c.home, dir, "ansible_collections", namespace, name, "MANIFEST.json"))
	if err != nil {
		return ""
	}
	var m struct {
		Info struct {
			Version string `json:"version"`
		} `json:"collection_info"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		c.t.Fatal(err)
	}
	return m.Info.Version
}

// TestExitAnsibleProxy installs collections through a proxy of a Galaxy
// server with ansible-galaxy: the highest release, its dependency, and
// nothing that policy refuses.
func TestExitAnsibleProxy(t *testing.T) {
	t.Parallel()
	ansibleClient(t)
	galaxy := fakeupstream.NewGalaxy(t)
	galaxy.SetPageSize(2)
	for _, v := range []string{"0.9.0", "1.0.0", "1.1.0", "1.2.0", "2.0.0-beta.1"} {
		galaxy.Add(t, "acme", "web", v, map[string]any{"dependencies": map[string]any{"acme.base": ">=1.0.0"}})
	}
	galaxy.Add(t, "acme", "base", "0.5.0", nil)
	galaxy.Add(t, "acme", "base", "1.4.0", nil)
	galaxy.Add(t, "evil", "web", "1.0.0", nil)

	_, writeSum := newToken(t)
	token, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(ansibleConfig, galaxy.URL, writeSum, readSum), 60*time.Second)
	c := newAnsibleCLI(t, n, "galaxy", token)

	c.must("install", "acme.web", "-p", "cols")
	if got := c.installed("cols", "acme", "web"); got != "1.2.0" {
		t.Errorf("installed acme.web %q, want 1.2.0", got)
	}
	if got := c.installed("cols", "acme", "base"); got != "1.4.0" {
		t.Errorf("installed the dependency acme.base %q, want 1.4.0", got)
	}
	if b, err := os.ReadFile(filepath.Join(c.home, "cols", "ansible_collections", "acme", "web", "README.md")); err != nil || !strings.Contains(string(b), "acme.web 1.2.0") {
		t.Errorf("README.md of the installed collection: %q, %v", b, err)
	}
	if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
		return l.Action == "serve" && l.Coords == "ansible:acme.web@1.2.0" && l.Principal == "reader"
	}) {
		t.Error("audit log lacks the serve of acme.web 1.2.0")
	}
	// A pre-release when it is asked for.
	c.must("install", "acme.web:==2.0.0-beta.1", "-p", "pre")
	if got := c.installed("pre", "acme", "web"); got != "2.0.0-beta.1" {
		t.Errorf("installed acme.web %q, want 2.0.0-beta.1", got)
	}
	// A version policy refuses is not listed, so the client finds none.
	if out, err := c.run("install", "acme.web:==0.9.0", "-p", "old"); err == nil || c.installed("old", "acme", "web") != "" {
		t.Errorf("installed a version policy refuses:\n%s", out)
	}
	n.requireRefusal(t, "ansible:acme.web@0.9.0", "no-old", "too old")
	if out, err := c.run("install", "evil.web", "-p", "evil"); err == nil || c.installed("evil", "evil", "web") != "" {
		t.Errorf("installed a collection policy refuses:\n%s", out)
	}
	n.requireRefusal(t, "ansible:evil.web@1.0.0", "no-evil", "not here")
	// Without a token nothing is read.
	if out, err := newAnsibleCLI(t, n, "galaxy", "stw_"+strings.Repeat("0", 40)).run("install", "acme.web", "-p", "anon"); err == nil {
		t.Errorf("installed with a token nobody has:\n%s", out)
	}
	// A second client with nothing cached is served with the upstream's
	// tarballs gone from it.
	asked := len(galaxy.Requests())
	c2 := newAnsibleCLI(t, n, "galaxy", token)
	c2.must("install", "acme.web:==1.2.0", "-p", "cols")
	for _, req := range galaxy.Requests()[asked:] {
		if strings.HasSuffix(req, ".tar.gz") {
			t.Errorf("a cached tarball was fetched again: %s", req)
		}
	}
	// download writes the tarballs, which are the upstream's.
	c2.must("download", "acme.base:==1.4.0", "-p", "dl")
	if b, err := os.ReadFile(filepath.Join(c2.home, "dl", "acme-base-1.4.0.tar.gz")); err != nil || len(b) == 0 {
		t.Errorf("downloaded tarball: %d bytes, %v", len(b), err)
	}
}

// TestExitAnsibleHostedAndGroup builds a collection with ansible-galaxy,
// publishes it through the group to the hosted repository and installs it
// and a public one through the group, where the internal name comes
// before the public collection of the same name.
func TestExitAnsibleHostedAndGroup(t *testing.T) {
	t.Parallel()
	ansibleClient(t)
	galaxy := fakeupstream.NewGalaxy(t)
	galaxy.Add(t, "corp", "tools", "9.9.9", nil) // The public collection of the internal name.
	galaxy.Add(t, "acme", "base", "1.4.0", nil)

	writer, writeSum := newToken(t)
	reader, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(ansibleConfig, galaxy.URL, writeSum, readSum), 60*time.Second)

	pub := newAnsibleCLI(t, n, "collections", writer)
	pub.must("init", "corp.tools", "--init-path", "src")
	src := filepath.Join(pub.home, "src", "corp", "tools")
	yml, err := os.ReadFile(filepath.Join(src, "galaxy.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// The skeleton's version is 1.0.0 and its licence GPL-2.0-or-later; it
	// gets a dependency that the proxy has.
	yml = bytes.Replace(yml, []byte("dependencies: {}"), []byte("dependencies: {\"acme.base\": \">=1.0.0\"}"), 1)
	if !bytes.Contains(yml, []byte("acme.base")) {
		t.Fatalf("galaxy.yml of the skeleton has no dependencies line:\n%s", yml)
	}
	err = os.WriteFile(filepath.Join(src, "galaxy.yml"), yml, 0o600) //nolint:gosec // A path in the test's own directory.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "meta", "runtime.yml"), []byte("---\nrequires_ansible: '>=2.15.0'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pub.must("build", filepath.Join("src", "corp", "tools"), "--output-path", "dist")
	tarball := filepath.Join("dist", "corp-tools-1.0.0.tar.gz")

	// A reader may not publish; the publisher may, once.
	if out, err := newAnsibleCLI(t, n, "collections", reader).run("publish", filepath.Join(pub.home, tarball)); err == nil {
		t.Fatalf("a reader published:\n%s", out)
	}
	out := pub.must("publish", tarball)
	if !strings.Contains(out, "Collection has been successfully published and imported") {
		t.Errorf("publish did not wait for the import:\n%s", out)
	}
	if out, err := pub.run("publish", tarball); err == nil || !strings.Contains(out, "already exists") {
		t.Errorf("published the same version twice: %v\n%s", err, out)
	}
	if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
		return l.Action == "hosted_publish" && l.Coords == "ansible:corp.tools@1.0.0" && l.Principal == "publisher" && l.Repo == "collections-int"
	}) {
		t.Error("audit log lacks the publish of corp.tools 1.0.0")
	}

	// Through the group: the internal collection, not the public 9.9.9,
	// and its dependency from the proxy.
	c := newAnsibleCLI(t, n, "collections", reader)
	c.must("install", "corp.tools", "-p", "cols")
	if got := c.installed("cols", "corp", "tools"); got != "1.0.0" {
		t.Errorf("installed corp.tools %q through the group, want the internal 1.0.0", got)
	}
	if got := c.installed("cols", "acme", "base"); got != "1.4.0" {
		t.Errorf("installed the dependency acme.base %q through the group, want 1.4.0", got)
	}
	if out, err := c.run("install", "corp.tools:==9.9.9", "-p", "public"); err == nil || c.installed("public", "corp", "tools") != "" {
		t.Errorf("installed the public collection of an internal name:\n%s", out)
	}
	for _, req := range galaxy.Requests() {
		if strings.Contains(req, "/corp/tools") {
			t.Errorf("the upstream was asked about an internal name: %s", req)
		}
	}
	// verify compares what is installed with the repository's tarball.
	c.must("verify", "corp.tools", "-p", "cols")
}
