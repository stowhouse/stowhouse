//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// localUsersConfig is a node with local users only, formatted as
// repositoryRolesConfig: %[1]q base URL, %[2]s a token's sha256.
const localUsersConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ops, sha256: %[2]s, repositories: ["*"], scopes: [read, admin]}
ui: {enabled: true, local_users: {enabled: true}}
runtime_repositories: {enabled: true, poll_interval: 1s}
`

// TestUserManagement is a registry nobody can sign in to: the command line
// creates the first admin, who signs in, has to choose a password, and
// creates a second user on the Users page. That user's token works with curl
// until the user is deleted, on both replicas, and the first admin, now the
// last, can be removed neither in the UI nor from the command line.
func TestUserManagement(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the command line needs the servers' database", dsnEnv)
	}
	curl := testutil.LookClient(t, "curl")
	ops, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string { return fmt.Sprintf(localUsersConfig, baseURL, digest) })
	bin := buildStowhouse(t)
	const first, chosen, second = "first one-time password", "a password root chose", "second one-time password"
	admin := func(want int, stdin string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"admin", args[0], "-config", a.cfgPath}, args[1:]...)...) //nolint:gosec // Test binary.
		cmd.Env = append(os.Environ(), nodeDSNEnv+"="+dsn)
		cmd.Stdin = strings.NewReader(stdin)
		out, _ := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); code != want {
			t.Fatalf("stowhouse admin %s: exit %d, want %d\n%s", args[0], code, want, out)
		}
		return string(out)
	}
	newBrowser := func(n *node) *browser {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
	}
	// submit posts form with the CSRF token of the page at from.
	submit := func(br *browser, from, to string, form url.Values) page {
		t.Helper()
		m := csrfField.FindStringSubmatch(br.do(t, http.MethodGet, from, "", "", nil).body)
		if m == nil {
			t.Fatalf("no form at %s", from)
		}
		form.Set("csrf", m[1])
		return br.postForm(t, to, form)
	}
	signIn := func(br *browser, user, password string) page {
		return submit(br, "/ui/auth/local", "/ui/auth/local", url.Values{"username": {user}, "password": {password}})
	}

	admin(0, first+"\n", "create", "-role", "admin", "-password-file", "-", "root")
	root := newBrowser(b)
	if p := signIn(root, "root", first); p.path != "/ui/auth/password" {
		t.Fatalf("first sign-in ended at %d %s, want the password change\n%s", p.code, p.path, p.body)
	}
	if p := root.do(t, http.MethodGet, "/api/v1/users", "", "", nil); p.code != http.StatusForbidden {
		t.Errorf("the API before the password change = %d, want 403", p.code)
	}
	submit(root, "/ui/auth/password", "/ui/auth/password", url.Values{"current_password": {first}, "new_password": {chosen}, "confirm_password": {chosen}})
	if p := root.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusOK || !strings.Contains(p.body, "root") {
		t.Fatalf("the Users page after the password change = %d %s\n%s", p.code, p.path, p.body)
	}

	p := submit(root, "/ui/users/new", "/ui/users/new", url.Values{"username": {"lee"}, "role": {"admin"}, "password": {second}, "confirm_password": {second}})
	if p.code != http.StatusOK || !strings.Contains(p.body, "User created.") || strings.Contains(p.body, second) {
		t.Fatalf("create lee = %d %s\n%s", p.code, p.path, p.body)
	}
	leePath := p.path
	const leeChosen = "a password lee chose"
	lee := newBrowser(a)
	signIn(lee, "lee", second)
	submit(lee, "/ui/auth/password", "/ui/auth/password", url.Values{"current_password": {second}, "new_password": {leeChosen}, "confirm_password": {leeChosen}})
	r := lee.do(t, http.MethodPost, "/api/v1/tokens", "application/json", `{"name": "lee-ci", "repositories": ["files"], "scopes": ["read", "write"]}`,
		map[string]string{"X-CSRF-Token": lee.apiCSRF(t)})
	_, rest, _ := strings.Cut(r.body, `"token":"`)
	token, _, _ := strings.Cut(rest, `"`)
	if r.code != http.StatusCreated || token == "" {
		t.Fatalf("mint = %d\n%s", r.code, r.body)
	}
	upload := func(n *node, name string) string {
		cmd := exec.CommandContext(t.Context(), curl, "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-H", "@-", //nolint:gosec // Test client.
			"-X", "PUT", "--data-binary", "hello", n.url+"/repository/files/"+name)
		cmd.Stdin = strings.NewReader("Authorization: Bearer " + token + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("curl: %v\n%s", err, out)
		}
		return string(out)
	}
	waitStatus(t, []*node{a, b}, "/repository/files/none.txt", token, http.StatusNotFound, "lee's token is known")
	if code := upload(a, "one.txt"); code != "201" && code != "200" {
		t.Fatalf("upload with lee's token = %s", code)
	}

	if p := submit(root, leePath+"/delete", leePath+"/delete", url.Values{}); !strings.Contains(p.body, "User deleted.") {
		t.Fatalf("delete lee = %d %s\n%s", p.code, p.path, p.body)
	}
	if p := lee.do(t, http.MethodGet, "/api/v1/me", "", "", nil); p.code != http.StatusUnauthorized {
		t.Errorf("lee's session on the other replica = %d, want 401", p.code)
	}
	waitStatus(t, []*node{a, b}, "/repository/files/one.txt", token, http.StatusUnauthorized, "a deleted user's token is refused")
	if code := upload(a, "two.txt"); code != "401" {
		t.Errorf("upload with the deleted user's token = %s, want 401", code)
	}
	if p := signIn(newBrowser(a), "lee", leeChosen); p.code != http.StatusUnauthorized {
		t.Errorf("sign-in of the deleted user = %d", p.code)
	}
	if out := admin(1, second, "create", "-role", "viewer", "-password-file", "-", "Lee"); !strings.Contains(out, "never reused") {
		t.Errorf("reusing the name: %s", out)
	}

	if out := admin(1, "", "disable", "root"); !strings.Contains(out, "last enabled admin") {
		t.Errorf("disable of the last admin: %s", out)
	}
	if code, body := bearer(t, http.MethodDelete, b.url+"/api/v1/users/1", ops, ""); code != http.StatusConflict || !strings.Contains(body, "last_admin") {
		t.Errorf("DELETE of the last admin = %d %s", code, body)
	}
	if p := root.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusOK {
		t.Errorf("root after the refusals = %d", p.code)
	}

	// A break-glass reset ends root's session and starts over.
	admin(0, first, "reset-password", "-password-file", "-", "root")
	if p := root.do(t, http.MethodGet, "/api/v1/me", "", "", nil); p.code != http.StatusUnauthorized {
		t.Errorf("root's session after the reset = %d, want 401", p.code)
	}
	if p := signIn(newBrowser(b), "root", first); p.path != "/ui/auth/password" {
		t.Errorf("sign-in after the reset ended at %d %s", p.code, p.path)
	}

	for _, n := range []*node{a, b} {
		log, err := os.ReadFile(n.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{first, chosen, second, leeChosen, token, "argon2id"} {
			if strings.Contains(string(log), s) || strings.Contains(n.logs.String(), s) {
				t.Errorf("%q is in a log", s)
			}
		}
	}
}
