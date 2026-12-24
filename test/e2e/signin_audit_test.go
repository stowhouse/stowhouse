//go:build e2e

package e2e

import (
	"encoding/json"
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

// signInAuditConfig is a node with local users and single sign-on: %[1]q
// base URL, %[2]s a token's sha256, %[3]q the issuer, %[4]s its client; the
// doubled verbs as in localUsersConfig.
const signInAuditConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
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
ui:
  enabled: true
  local_users: {enabled: true}
  oidc:
    issuer: %[3]q
    client_id: %[4]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
`

// TestSignInAudit signs in and out, fails and is locked out, with a password
// and through a fake provider, on two replicas (ADR 0085). The audit log of
// one of them, read through the API, has each event, and nothing that was
// typed; what was only counted is in a replica's audit output once it stops.
func TestSignInAudit(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the command line needs the servers' database", dsnEnv)
	}
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	ops, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(signInAuditConfig, baseURL, digest, idp.URL, idp.ClientID)
	})
	const first, chosen, wrong, typed = "first one-time password", "a password root chose", "not the password", "Hunter2-in-the-wrong-box"
	cmd := exec.CommandContext(t.Context(), buildStowhouse(t), "admin", "create", "-config", a.cfgPath, "-role", "admin", "-password-file", "-", "root") //nolint:gosec // Test binary.
	cmd.Env = append(os.Environ(), nodeDSNEnv+"="+dsn)
	cmd.Stdin = strings.NewReader(first)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("create root: %v\n%s", err, out)
	}
	newBrowser := func(n *node) *browser {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
	}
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
		t.Helper()
		return submit(br, "/ui/auth/local", "/ui/auth/local", url.Values{"username": {user}, "password": {password}})
	}

	root := newBrowser(b)
	signIn(root, "root", first)
	submit(root, "/ui/auth/password", "/ui/auth/password", url.Values{"current_password": {first}, "new_password": {chosen}, "confirm_password": {chosen}})
	if p := submit(root, "/ui/", "/ui/auth/logout", url.Values{}); p.path != "/ui/auth/signed-out" {
		t.Fatalf("sign-out ended at %d %s", p.code, p.path)
	}

	// Locked on one replica, locked on both.
	guess := newBrowser(a)
	unknown := signIn(guess, typed, wrong)
	for range 5 {
		// Both pages have a form with the same field of the browser.
		if p := signIn(guess, "root", wrong); p.code != http.StatusUnauthorized || p.code != unknown.code ||
			csrfField.ReplaceAllString(p.body, "") != csrfField.ReplaceAllString(unknown.body, "") {
			t.Errorf("wrong password = %d, or another page than an unknown user's", p.code)
		}
	}
	if p := signIn(newBrowser(b), "root", chosen); p.code != http.StatusUnauthorized {
		t.Errorf("the right password of a locked account = %d", p.code)
	}

	ada := signInUI(t, idp, a, "ada-sub", "stowhouse-viewers")
	submit(ada, "/ui/", "/ui/auth/logout", url.Values{})
	idp.SetDeny("access_denied")
	if p := newBrowser(a).do(t, http.MethodGet, "/ui/auth/login", "", "", nil); p.code != http.StatusForbidden {
		t.Errorf("denied single sign-on = %d", p.code)
	}

	want := []string{
		"user_sign_in local:root local:root: local sign-in, role admin",
		"user_password_change local:root local:root: changed own password; other sessions ended",
		"user_sign_out local:root local:root: signed out",
		"user_sign_in_refuse unknown anonymous: local sign-in: unknown user",
		"user_sign_in_refuse local:root anonymous: local sign-in: wrong password",
		"user_lockout local:root anonymous: local sign-in: locked for 2s after 5 wrong passwords in a row",
		"user_sign_in_refuse local:root anonymous: local sign-in: locked",
		"user_sign_in 2 ada-sub: single sign-on, role viewer",
		"user_sign_out 2 ada-sub: signed out",
		"user_sign_in_refuse unknown anonymous: single sign-on: the identity provider refused (access_denied)",
	}
	var body string
	missing := func() (out []string) {
		var code int
		code, body = bearer(t, http.MethodGet, b.url+"/api/v1/audit?limit=100", ops, "")
		var page struct {
			Events []struct{ Action, Package, Principal, Reason, Client_IP string } `json:"events"` //nolint:revive,staticcheck // The API's name.
		}
		if err := json.Unmarshal([]byte(body), &page); err != nil || code != http.StatusOK {
			t.Fatalf("audit = %d %v\n%s", code, err, body)
		}
		got := map[string]bool{}
		for _, e := range page.Events {
			if e.Client_IP == "127.0.0.1" {
				got[e.Action+" "+e.Package+" "+e.Principal+": "+e.Reason] = true
			}
		}
		for _, w := range want {
			if !got[w] {
				out = append(out, w)
			}
		}
		return out
	}
	// The rows are written shortly after the answers.
	for deadline := time.Now().Add(10 * time.Second); len(missing()) > 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the audit log lacks\n%s\nin\n%s", strings.Join(missing(), "\n"), body)
		}
	}

	a.stop(t)
	b.stop(t)
	counted := false
	for _, n := range []*node{a, b} {
		for _, l := range n.audit(t) {
			counted = counted || l.Action == "user_sign_in_refuse" && l.Coords == "user:local:root" &&
				strings.HasPrefix(l.Reason, "local sign-in: wrong password: 4 more since ")
		}
		log, err := os.ReadFile(n.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{first, chosen, wrong, typed} {
			if strings.Contains(string(log), s) || strings.Contains(n.logs.String(), s) || strings.Contains(body, s) {
				t.Errorf("%q is in a log", s)
			}
		}
	}
	if !counted {
		t.Error("the four wrong passwords after the first are in no audit line after the stop")
	}
}
