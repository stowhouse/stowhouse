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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// ldapConfig is a node with local users and an LDAP directory, reached by
// StartTLS: %[1]q base URL, %[2]s a token's sha256, %[3]q the directory,
// %[4]q its CA file, %[5]q the file with the service account's password; the
// doubled verbs as in localUsersConfig.
const ldapConfig = `version: 1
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
  ldap:
    urls: [%[3]q]
    ca_file: %[4]q
    bind_dn: "` + ldapService + `"
    bind_password_file: %[5]q
    user_base_dn: "dc=example,dc=com"
    group_base_dn: "ou=groups,dc=example,dc=com"
    admin_groups: ["CN=Admins,OU=Groups,DC=example,DC=com"]
    viewer_groups: ["CN=Viewers,OU=Groups,DC=example,DC=com"]
`

const ldapService = "cn=stowhouse,ou=services,dc=example,dc=com"

// TestLDAPSignIn signs in through the directory's form on two replicas (ADR
// 0087): the role follows the groups at each sign-in, somebody who lost every
// group is disabled everywhere, a wrong password looks like an unknown user,
// and with the directory down a local admin still gets in.
func TestLDAPSignIn(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the command line needs the servers' database", dsnEnv)
	}
	dir := testutil.NewLDAPDirectory(t, false)
	const servicePass, adaDN, adaPass, adaID = "service account secret", "uid=ada,ou=people,dc=example,dc=com", "adas directory passphrase", "0b9c6e1c-7d0e-4c86-9f0e-3a1f1f3d2a10"
	member := func(group string) { // Ada's only group
		es := []testutil.LDAPEntry{{DN: ldapService, Password: servicePass},
			{DN: adaDN, Password: adaPass, Attrs: map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"ada"}, "cn": {"Ada L"}, "entryUUID": {adaID}}}}
		for _, g := range []string{"admins", "viewers", "others"} {
			e := testutil.LDAPEntry{DN: "cn=" + g + ",ou=groups,dc=example,dc=com", Attrs: map[string][]string{"cn": {g}}}
			if g == group {
				e.Attrs["member"] = []string{adaDN}
			}
			es = append(es, e)
		}
		dir.SetEntries(es...)
	}
	member("admins")
	passFile := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(passFile, []byte(servicePass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(ldapConfig, baseURL, digest, dir.URL, dir.CAFile, passFile)
	})
	const rootPass = "first one-time password"
	cmd := exec.CommandContext(t.Context(), buildStowhouse(t), "admin", "create", "-config", a.cfgPath, "-role", "admin", "-password-file", "-", "root") //nolint:gosec // Test binary.
	cmd.Env = append(os.Environ(), nodeDSNEnv+"="+dsn)
	cmd.Stdin = strings.NewReader(rootPass)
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
	signIn := func(br *browser, form, user, password string) page {
		t.Helper()
		m := csrfField.FindStringSubmatch(br.do(t, http.MethodGet, form, "", "", nil).body)
		if m == nil {
			t.Fatalf("no form at %s", form)
		}
		return br.postForm(t, form, url.Values{"csrf": {m[1]}, "username": {user}, "password": {password}})
	}
	const ldapForm, localForm = "/ui/auth/ldap", "/ui/auth/local"

	ada := newBrowser(a)
	if p := ada.do(t, http.MethodGet, "/ui/", "", "", nil); p.path != ldapForm || !strings.Contains(p.body, `href="`+localForm+`"`) {
		t.Fatalf("somebody not signed in is led to %s (%d), want the directory's form with a link to the local one", p.path, p.code)
	}
	if p := signIn(ada, ldapForm, "ada", adaPass); p.code != http.StatusOK || p.path != "/ui/" {
		t.Fatalf("sign-in ended at %d %s\n%s", p.code, p.path, p.body)
	}
	if p := ada.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusOK || !strings.Contains(p.body, "Ada L") || !strings.Contains(p.body, ">LDAP<") {
		t.Errorf("the users page for an admin of the directory = %d\n%s", p.code, p.body)
	}

	guess := newBrowser(b)
	unknown := signIn(guess, ldapForm, "nobody", "a wrong password")
	wrong := signIn(guess, ldapForm, "ada", "a wrong password")
	if unknown.code != http.StatusUnauthorized || wrong.code != unknown.code ||
		csrfField.ReplaceAllString(wrong.body, "") != csrfField.ReplaceAllString(unknown.body, "") {
		t.Errorf("wrong password = %d, unknown user = %d, or the pages differ", wrong.code, unknown.code)
	}

	member("viewers")
	viewer := newBrowser(b)
	if p := signIn(viewer, ldapForm, "ada", adaPass); p.path != "/ui/" {
		t.Fatalf("a viewer's sign-in ended at %d %s", p.code, p.path)
	}
	if p := ada.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusForbidden {
		t.Errorf("the users page in the session from before the change = %d, want 403", p.code)
	}
	member("others")
	if p := signIn(newBrowser(a), ldapForm, "ada", adaPass); p.code != http.StatusForbidden {
		t.Errorf("sign-in without a group = %d", p.code)
	}
	if p := viewer.do(t, http.MethodGet, "/ui/repositories", "", "", nil); p.path != ldapForm {
		t.Errorf("the disabled user's session on the other replica = %d %s", p.code, p.path)
	}

	dir.Stop()
	root := newBrowser(a)
	if p := signIn(root, ldapForm, "ada", adaPass); p.code != http.StatusServiceUnavailable || !strings.Contains(p.body, `href="`+localForm+`"`) {
		t.Errorf("sign-in with the directory down = %d\n%s", p.code, p.body)
	}
	if p := signIn(root, localForm, "root", rootPass); p.path != "/ui/auth/password" {
		t.Errorf("the local admin's sign-in ended at %d %s", p.code, p.path)
	}

	for _, bind := range dir.Binds() {
		if !bind.TLS || bind.Password == rootPass {
			t.Errorf("a password in the clear, or the local admin's, reached the directory as %s", bind.DN)
		}
	}
	want := []string{
		"user_sign_in 2 " + adaID + ": directory sign-in, role admin",
		"user_sign_in 2 " + adaID + ": directory sign-in, role viewer",
		"user_sign_in_refuse unknown anonymous: directory sign-in: unknown user",
		"user_sign_in_refuse 2 anonymous: directory sign-in: wrong password",
		"user_sign_in_refuse 2 " + adaID + ": directory sign-in: no role",
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		code, body := bearer(t, http.MethodGet, b.url+"/api/v1/audit?limit=100", ops, "")
		var log struct {
			Events []struct{ Action, Package, Principal, Reason string } `json:"events"`
		}
		if err := json.Unmarshal([]byte(body), &log); err != nil || code != http.StatusOK {
			t.Fatalf("audit = %d %v\n%s", code, err, body)
		}
		got := map[string]bool{}
		for _, e := range log.Events {
			got[e.Action+" "+e.Package+" "+e.Principal+": "+e.Reason] = true
		}
		var missing []string
		for _, w := range want {
			if !got[w] {
				missing = append(missing, w)
			}
		}
		if len(missing) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the audit log lacks\n%s\nin\n%s", strings.Join(missing, "\n"), body)
		}
	}
}
