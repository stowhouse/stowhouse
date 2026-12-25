//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// requireGitLFSEnv, set to "1", fails the test where it would skip for
// want of git or git-lfs.
const requireGitLFSEnv = "STOWHOUSE_REQUIRE_GITLFS"

// gitlfsConfig is a node with a gitlfs repository. %[1]s and %[2]s are the
// sha256 of a token that may write and of one that may only read. The
// doubled verbs are boot's.
const gitlfsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: lfs, format: gitlfs, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`

// gitlfsUser is one person's git: a home of their own, with git-lfs
// installed in its configuration and their token in a credential store.
type gitlfsUser struct {
	t    *testing.T
	home string
	env  []string
}

func gitlfsNewUser(t *testing.T, n *node, name, token string) *gitlfsUser {
	t.Helper()
	home := t.TempDir()
	u := &gitlfsUser{t: t, home: home, env: []string{
		"HOME=" + home, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + home,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"),
		"GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1",
		"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + name + "@example.com",
		"GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + name + "@example.com",
	}}
	// The token is the password; any user name does.
	at, err := url.Parse(n.url)
	if err != nil {
		t.Fatal(err)
	}
	at.User = url.UserPassword("git", token)
	creds := filepath.Join(home, "credentials")
	if err := os.WriteFile(creds, []byte(at.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u.git(home, "config", "--global", "credential.helper", "store --file "+creds)
	u.git(home, "config", "--global", "init.defaultBranch", "main")
	u.git(home, "lfs", "install", "--skip-repo")
	return u
}

// run runs git in dir and returns what it printed.
func (u *gitlfsUser) run(dir string, args ...string) (string, error) {
	u.t.Helper()
	cmd := exec.CommandContext(u.t.Context(), "git", args...) //nolint:gosec // Test runs the client under test.
	cmd.Dir, cmd.Env = dir, u.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (u *gitlfsUser) git(dir string, args ...string) string {
	u.t.Helper()
	out, err := u.run(dir, args...)
	if err != nil {
		u.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// TestExitGitLFS pushes the large files of a Git repository to a gitlfs
// repository with git-lfs, pulls them into a fresh clone as another
// person, and locks and unlocks a file.
func TestExitGitLFS(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"git", "git-lfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv(requireGitLFSEnv) == "1" {
				t.Fatalf("%s is not on PATH", tool)
			}
			t.Skipf("%s is not on PATH", tool)
		}
	}
	writer, writeSum := newToken(t)
	reader, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(gitlfsConfig, writeSum, readSum), 60*time.Second)
	// What the client setup page says to put in .lfsconfig.
	endpoint := n.url + "/repository/lfs/acme/app"

	ada := gitlfsNewUser(t, n, "ada", writer)
	origin := filepath.Join(t.TempDir(), "origin.git")
	ada.git(ada.home, "init", "--bare", origin)
	work := filepath.Join(ada.home, "work")
	ada.git(ada.home, "init", work)
	ada.git(work, "config", "-f", ".lfsconfig", "lfs.url", endpoint)
	ada.git(work, "lfs", "track", "*.psd")
	hero := bytes.Repeat([]byte("hero pixels "), 200_000) // 2.4 MB
	villain := []byte("villain pixels")
	for name, data := range map[string][]byte{"art/hero.psd": hero, "art/villain.psd": villain, "README.md": []byte("# app\n")} {
		p := filepath.Join(work, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ada.git(work, "add", ".")
	ada.git(work, "commit", "-m", "Add the art")
	ada.git(work, "remote", "add", "origin", origin)
	// Git holds pointers; the content goes to stowhouse.
	if out := ada.git(work, "show", "HEAD:art/hero.psd"); !strings.Contains(out, "oid sha256:"+hfSHA256(hero)) {
		t.Fatalf("git holds no pointer for art/hero.psd:\n%.200s", out)
	}
	ada.git(work, "lfs", "push", "--all", "origin")
	ada.git(work, "push", "origin", "main")

	for _, data := range [][]byte{hero, villain} {
		oid := hfSHA256(data)
		if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
			return l.Action == "hosted_publish" && l.Coords == "gitlfs:acme/app@"+oid && l.Principal == "publisher"
		}) {
			t.Errorf("audit log lacks the publish of object %s", oid)
		}
	}
	// A second push sends nothing: the batch answers that it is all there.
	if out := ada.git(work, "lfs", "push", "--all", "origin"); strings.Contains(out, "error") {
		t.Errorf("second push:\n%s", out)
	}

	// Another person, who may only read, clones and pulls.
	bob := gitlfsNewUser(t, n, "bob", reader)
	clone := filepath.Join(bob.home, "clone")
	bob.git(bob.home, "clone", origin, clone)
	if got, err := os.ReadFile(filepath.Join(clone, "art", "hero.psd")); err != nil || !bytes.HasPrefix(got, []byte("version https://git-lfs")) {
		t.Fatalf("before the pull art/hero.psd is no pointer: %.80q, %v", got, err)
	}
	bob.git(clone, "lfs", "pull")
	for name, data := range map[string][]byte{"art/hero.psd": hero, "art/villain.psd": villain} {
		if got, err := os.ReadFile(filepath.Join(clone, filepath.FromSlash(name))); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s after the pull: %d bytes, %v; want %d", name, len(got), err, len(data))
		}
	}
	if out := bob.git(clone, "lfs", "fsck"); !strings.Contains(out, "Git LFS fsck OK") {
		t.Errorf("git lfs fsck:\n%s", out)
	}
	// The reader pushes nothing and locks nothing.
	if err := os.WriteFile(filepath.Join(clone, "art", "extra.psd"), []byte("extra"), 0o644); err != nil {
		t.Fatal(err)
	}
	bob.git(clone, "add", ".")
	bob.git(clone, "commit", "-m", "Add more art")
	if out, err := bob.run(clone, "lfs", "push", "--all", "origin"); err == nil {
		t.Errorf("a push by a token that only reads succeeded:\n%s", out)
	}
	if out, err := bob.run(clone, "lfs", "lock", "art/hero.psd"); err == nil {
		t.Errorf("a lock by a token that only reads succeeded:\n%s", out)
	}
	resp, err := http.Get(endpoint + "/objects/" + hfSHA256([]byte("extra"))) //nolint:noctx // Test.
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET of an object without credentials = %d", resp.StatusCode)
	}

	// Locks.
	if out := ada.git(work, "lfs", "lock", "art/hero.psd"); !strings.Contains(out, "Locked art/hero.psd") {
		t.Errorf("git lfs lock:\n%s", out)
	}
	if out := ada.git(work, "lfs", "locks"); !strings.Contains(out, "art/hero.psd") || !strings.Contains(out, "publisher") {
		t.Errorf("git lfs locks:\n%s", out)
	}
	if out := ada.git(work, "lfs", "locks", "--verify"); !strings.Contains(out, "O art/hero.psd") {
		t.Errorf("git lfs locks --verify:\n%s", out)
	}
	if out := bob.git(clone, "lfs", "locks"); !strings.Contains(out, "art/hero.psd") {
		t.Errorf("the reader's git lfs locks:\n%s", out)
	}
	if out, err := ada.run(work, "lfs", "lock", "art/hero.psd"); err == nil {
		t.Errorf("a second lock of the path succeeded:\n%s", out)
	}
	if out := ada.git(work, "lfs", "unlock", "art/hero.psd"); !strings.Contains(out, "Unlocked art/hero.psd") {
		t.Errorf("git lfs unlock:\n%s", out)
	}
	if out := ada.git(work, "lfs", "locks"); strings.Contains(out, "art/hero.psd") {
		t.Errorf("git lfs locks after the unlock:\n%s", out)
	}
}
