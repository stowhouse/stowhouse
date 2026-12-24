//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// artifactCLIConfig has a generic repository, a group of it, a Maven staging
// and prod repository and one whose rule refuses what has no known licence.
// "ci" may read, write and delete them, "viewer" may ask the admin API. %[1]s and %[2]s are their sha256s, %[3]s the
// node's own URL; the doubled verbs are boot's.
const artifactCLIConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[3]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: files, format: generic, type: hosted}
  - {name: all-files, format: generic, type: group, group: {members: [files], writable_member: files}}
  - {name: mvn-staging, format: maven, type: hosted}
  - {name: mvn-prod, format: maven, type: hosted, hosted: {deployment: read_only}}
  - {name: mvn-strict, format: maven, type: hosted, policy: [no-mit]}
policy:
  rules:
    - {name: no-mit, type: licence, licence: {deny: [MIT], on_unknown: deny}}
osv: {enabled: false}
audit: {output: %%[2]q}
ui: {enabled: true, local_users: {enabled: true}}
auth:
  tokens:
    - {name: ci, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: viewer, sha256: %[2]s, repositories: ["*"], scopes: [read, viewer]}
`

// TestArtifactCLI drives the stowhouse binary's client (ADR 0106) against a
// booted server: it puts a tree, lists and finds it, gets it back the same,
// promotes a version, is told why another is refused, and deletes.
func TestArtifactCLI(t *testing.T) {
	t.Parallel()
	ciTok, ciDigest := newToken(t)
	viewTok, viewDigest := newToken(t)
	n := bootAt(t, func(baseURL string) string { return fmt.Sprintf(artifactCLIConfig, ciDigest, viewDigest, baseURL) }, 60*time.Second)
	bin := buildStowhouse(t)
	dir := t.TempDir()
	stow := func(t *testing.T, token string, want int, args ...string) (stdout, stderr string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, append([]string{"artifact"}, args...)...) //nolint:gosec // The binary under test.
		cmd.Dir = dir
		// Nothing but these: the client needs no server configuration.
		cmd.Env = []string{"STOWHOUSE_URL=" + n.url, "STOWHOUSE_TOKEN=" + token}
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Fatalf("stowhouse artifact %s: exit %d, want %d\n%s%s", strings.Join(args, " "), got, want, out.String(), errOut.String())
		}
		return out.String(), errOut.String()
	}
	contains := func(t *testing.T, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("no %q in:\n%s", w, got)
			}
		}
	}
	read := func(root string) map[string]string {
		out := map[string]string{}
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p) //nolint:gosec // A file of the test.
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = string(b)
			return err
		})
		return out
	}

	want := map[string]string{"app.tar.gz": strings.Repeat("app\x00", 1<<19), "empty": "", "docs/a+b[1].txt": "a", "docs/deep/er/x%2fy.txt": "x", "docs/näme.txt": "n"}
	for i := range 40 {
		want[fmt.Sprintf("many/%02d.bin", i)] = strings.Repeat(fmt.Sprint(i), 1000)
	}
	for name, content := range want {
		p := filepath.Join(dir, "dist", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stow(t, ciTok, 0, "put", "-dry-run", "dist/", "files/rel/1.0/")
	_, stderr := stow(t, ciTok, 1, "ls", "files/rel/1.0/")
	contains(t, stderr, "404")
	out, _ := stow(t, ciTok, 0, "put", "-parallel", "8", "dist/", "files/rel/1.0/")
	contains(t, out, fmt.Sprintf("%d uploaded\n", len(want)))
	out, _ = stow(t, ciTok, 0, "put", "dist/", "all-files/rel/1.0/")
	contains(t, out, fmt.Sprintf("%d unchanged\n", len(want)))

	out, _ = stow(t, ciTok, 0, "ls", "files/rel/1.0/")
	contains(t, out, "files/rel/1.0/app.tar.gz\n", "files/rel/1.0/docs/\n")
	out, _ = stow(t, ciTok, 0, "ls", "-json", "-recursive", "files")
	var listed struct {
		Files []struct{ Path, SHA256 string }
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed.Files) != len(want) {
		t.Errorf("%d files listed, want %d: %v", len(listed.Files), len(want), err)
	}
	out, _ = stow(t, viewTok, 0, "search", "rel/1.0/app.tar.gz", "-format", "generic", "-repo", "files")
	contains(t, out, "files/rel/1.0/app.tar.gz")
	_, stderr = stow(t, ciTok, 1, "search", "app*")
	contains(t, stderr, "403")

	stow(t, ciTok, 0, "get", "-out", "back", "files/rel/1.0/")
	if got := read(filepath.Join(dir, "back")); !maps.Equal(got, want) {
		t.Errorf("%d files came back, not the %d sent or not the same", len(got), len(want))
	}
	out, _ = stow(t, ciTok, 0, "get", "-out", "back", "all-files/rel/1.0/")
	contains(t, out, fmt.Sprintf("%d unchanged\n", len(want)))
	stow(t, ciTok, 0, "get", "-out", "some", "files/rel/**/0?.bin", "files/rel/1.0/empty")
	if got := read(filepath.Join(dir, "some")); len(got) != 11 || got["1.0/many/07.bin"] != want["many/07.bin"] {
		t.Errorf("a pattern and a file brought %d files", len(got))
	}

	// Another format: published by its client, read and promoted with this.
	for _, v := range []string{"1.0", "1.1"} {
		mavenDeploy(t, n.url+"/repository/mvn-staging", ciTok, "tool", v, map[string][]byte{"tool-" + v + ".pom": hostedPOM("tool", v, "pom")})
	}
	_, stderr = stow(t, ciTok, 1, "put", "dist/empty", "mvn-staging/x/")
	contains(t, stderr, "mvn deploy")
	out, _ = stow(t, ciTok, 0, "promote", "-from", "mvn-staging", "-to", "mvn-prod", "e2e.hosted:tool@1.0")
	contains(t, out, "promoted e2e.hosted:tool@1.0 from mvn-staging to mvn-prod")
	_, stderr = stow(t, ciTok, 1, "promote", "-from", "mvn-staging", "-to", "mvn-strict", "e2e.hosted:tool@1.1")
	contains(t, stderr, "422", "refused by policy rule no-mit")
	stow(t, viewTok, 0, "get", "-out", "poms", "mvn-prod/**/*.pom")
	if got := read(filepath.Join(dir, "poms")); got["e2e/hosted/tool/1.0/tool-1.0.pom"] != string(hostedPOM("tool", "1.0", "pom")) || len(got) != 1 {
		t.Errorf("prod gave %v", got)
	}

	_, stderr = stow(t, ciTok, 2, "rm", "files/rel/1.0/many/")
	contains(t, stderr, "-recursive")
	out, _ = stow(t, ciTok, 0, "rm", "-recursive", "files/rel/1.0/many/", "-dry-run")
	contains(t, out, "40 planned")
	_, stderr = stow(t, viewTok, 1, "rm", "files/rel/1.0/app.tar.gz")
	contains(t, stderr, "403")
	out, _ = stow(t, ciTok, 0, "rm", "-recursive", "files/rel/1.0/many/")
	contains(t, out, "40 deleted")
	if code, body := basicGet(t, n.url+"/repository/files/rel/1.0/app.tar.gz", ciTok); code != http.StatusOK || !strings.HasPrefix(want["app.tar.gz"], body) || body == "" {
		t.Errorf("a file beside the deleted folder: %d", code)
	}
	if code, _ := basicGet(t, n.url+"/repository/files/rel/1.0/many/00.bin", ciTok); code != http.StatusNotFound {
		t.Errorf("a deleted file: %d", code)
	}
}
