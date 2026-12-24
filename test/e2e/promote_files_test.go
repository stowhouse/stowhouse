//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// promoteFilesConfig has a staging and a prod repository, which takes
// promotions only and nothing below drafts/, and one with a small quota.
const promoteFilesConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: staging, format: generic, type: hosted}
  - {name: prod, format: generic, type: hosted, hosted: {deployment: read_only}, policy: [no-drafts]}
  - {name: small, format: generic, type: hosted, quota: {max_bytes: 25}}
policy:
  rules:
    - {name: no-drafts, type: licence, stages: [promote], packages: ["drafts/**"], licence: {deny: [MIT], on_unknown: deny}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: copier, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
`

// TestPromoteFiles copies and moves files between generic repositories of a
// booted server with the stowhouse binary's client: a file under a new name,
// a folder, a folder two clients move at once, one a rule refuses and one
// that a quota stops part way.
func TestPromoteFiles(t *testing.T) {
	t.Parallel()
	ci, ciSum := newToken(t)
	copier, copierSum := newToken(t)
	n := boot(t, fmt.Sprintf(promoteFilesConfig, ciSum, copierSum), 60*time.Second)
	bin := buildStowhouse(t)
	dir := t.TempDir()
	start := func(token string, args ...string) (*exec.Cmd, *bytes.Buffer) {
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"artifact"}, args...)...) //nolint:gosec // The binary under test.
		cmd.Dir = dir
		cmd.Env = []string{"STOWHOUSE_URL=" + n.url, "STOWHOUSE_TOKEN=" + token}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, &out
	}
	stow := func(token string, want int, args ...string) string {
		t.Helper()
		cmd, out := start(token, args...)
		var exit *exec.ExitError
		if err := cmd.Wait(); err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Fatalf("stowhouse artifact %s: exit %d, want %d\n%s", strings.Join(args, " "), got, want, out)
		}
		return out.String()
	}
	put := func(paths ...string) {
		t.Helper()
		for _, p := range paths {
			local := filepath.Join(dir, "local")
			if err := os.WriteFile(local, []byte("bytes of "+p), 0o600); err != nil {
				t.Fatal(err)
			}
			stow(ci, 0, "put", local, "staging/"+p)
		}
	}
	// holds checks that repo has paths and nothing else, with their bytes;
	// from maps a path to the one it was uploaded at.
	holds := func(repo string, from map[string]string) {
		t.Helper()
		var listed struct{ Files []struct{ Path string } }
		if len(from) == 0 {
			stow(ci, 0, "ls", "-recursive", repo)
		} else if err := json.Unmarshal([]byte(stow(ci, 0, "ls", "-json", "-recursive", repo)), &listed); err != nil || len(listed.Files) != len(from) {
			t.Errorf("%s holds %+v, want %v (%v)", repo, listed.Files, from, err)
		}
		for path, was := range from {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+"/repository/"+repo+"/"+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+ci)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(b) != "bytes of "+was {
				t.Errorf("%s/%s = %d %q, %v", repo, path, resp.StatusCode, b, err)
			}
		}
	}
	contains := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("no %q in:\n%s", w, out)
			}
		}
	}

	put("rc/app.tgz", "rc/docs/a.txt", "rc/docs/b.txt", "drafts/x", "keep")
	// Another path, and again: a copy that is there already.
	args := []string{"promote", "-files", "-from", "staging", "-to", "prod", "-to-path", "v1/app-1.0.tgz", "rc/app.tgz"}
	contains(stow(copier, 0, args...), "promoted staging/rc/app.tgz to prod/v1/app-1.0.tgz")
	contains(stow(copier, 0, args...), "unchanged staging/rc/app.tgz")
	contains(stow(copier, 1, "promote", "-files", "-move", "-from", "staging", "-to", "prod", "rc/docs/"), "403")
	contains(stow(ci, 1, "promote", "-files", "-from", "staging", "-to", "prod", "drafts/"), "422", "no-drafts")
	// What a rule does not see at the source's path it sees at the target's.
	contains(stow(ci, 1, "promote", "-files", "-from", "staging", "-to", "prod", "-to-path", "drafts/keep", "keep"), "422", "no-drafts")

	// Two clients move one folder: every file arrives once.
	var many []string
	for i := range 30 {
		many = append(many, fmt.Sprintf("many/%02d", i))
	}
	put(many...)
	var wg sync.WaitGroup
	for range 2 {
		cmd, _ := start(ci, "promote", "-files", "-move", "-from", "staging", "-to", "prod", "many/")
		wg.Go(func() { _ = cmd.Wait() }) // One may find a file gone, and stop.
	}
	wg.Wait()
	// Whatever is left, if both stopped, goes now.
	cmd, _ := start(ci, "promote", "-files", "-move", "-from", "staging", "-to", "prod", "many/")
	_ = cmd.Wait()
	stow(ci, 0, "promote", "-files", "-move", "-from", "staging", "-to", "prod", "-to-path", "v1/docs/", "rc/docs/")
	inProd := map[string]string{"v1/app-1.0.tgz": "rc/app.tgz", "v1/docs/a.txt": "rc/docs/a.txt", "v1/docs/b.txt": "rc/docs/b.txt"}
	for _, p := range many {
		inProd[p] = p
	}
	holds("prod", inProd)
	holds("staging", map[string]string{"rc/app.tgz": "rc/app.tgz", "drafts/x": "drafts/x", "keep": "keep"})

	// The quota has room for one of two files. The rest stays, and goes
	// where there is room.
	put("q/1234567", "q/7654321")
	contains(stow(ci, 1, "promote", "-files", "-move", "-from", "staging", "-to", "small", "q/"), "moved staging/q/1234567 to small/q/1234567", "promoted in part, 1 of 2 files", "409")
	holds("small", map[string]string{"q/1234567": "q/1234567"})
	stow(ci, 0, "rm", "small/q/1234567")
	contains(stow(ci, 0, "promote", "-files", "-move", "-from", "staging", "-to", "small", "q/"), "moved staging/q/7654321")
	holds("small", map[string]string{"q/7654321": "q/7654321"})

	audited, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	contains(string(audited), `"promoted generic:v1/app-1.0.tgz from staging"`, `"promoted generic:rc/app.tgz to prod"`, `"promote_refuse"`)
}
