//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

const partnerSecretEnv = "STOWHOUSE_E2E_PARTNER_SECRET" //nolint:gosec // A variable's name.

// ssoProvidersConfig is a node with two identity providers: %[1]q base URL,
// %[2]s a token's sha256, %[3]q and %[4]q the issuers; the doubled verbs as in
// localUsersConfig.
const ssoProvidersConfig = `version: 1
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
  repository_roles: {enabled: true}
  tokens:
    - {name: ops, sha256: %[2]s, repositories: ["*"], scopes: [read, admin]}
ui:
  enabled: true
  oidc:
    display_name: Staff
    issuer: %[3]q
    client_id: stowhouse
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [admins]
  oidc_providers:
    - name: partner
      display_name: Partner Ltd
      issuer: %[4]q
      client_id: stowhouse
      client_secret_env: ` + partnerSecretEnv + `
      viewer_groups: [stowhouse]
`

// TestSSOProviders signs people of two identity providers in on two replicas
// (ADR 0114): they choose one, the same subject and the same group name at
// each are two people and two groups, and an answer to a sign-in with one is
// refused at the callback of the other.
func TestSSOProviders(t *testing.T) {
	const partnerSecret = "the partner's client secret"
	t.Setenv(partnerSecretEnv, partnerSecret)
	staff := testutil.NewOIDCProvider(t, oidcSecret, false)
	partner := testutil.NewOIDCProvider(t, partnerSecret, false)
	ops, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(ssoProvidersConfig, baseURL, digest, staff.URL, partner.URL)
	})
	newBrowser := func(n *node) *browser {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
	}
	const withStaff, withPartner = "/ui/auth/login?provider=default", "/ui/auth/login?provider=partner"

	// Not signed in: a page to choose from, not either provider.
	br := newBrowser(a)
	p := br.do(t, http.MethodGet, "/ui/", "", "", nil)
	if p.code != http.StatusOK || p.path != "/ui/auth/login" || !strings.Contains(p.body, `href="`+withStaff+`">Sign in with Staff<`) ||
		!strings.Contains(p.body, `href="`+withPartner+`">Sign in with Partner Ltd<`) {
		t.Fatalf("somebody not signed in gets %d %s\n%s", p.code, p.path, p.body)
	}

	staff.SetPerson("1", map[string]any{"name": "Ada Staff", "groups": []string{"admins"}})
	if p = br.do(t, http.MethodGet, withStaff, "", "", nil); p.path != "/ui/" {
		t.Fatalf("sign-in with Staff ended at %d %s\n%s", p.code, p.path, p.body)
	}
	// "admins" is no group of the partner's here, though it may name one so.
	partner.SetPerson("1", map[string]any{"name": "Bo Partner", "groups": []string{"admins"}})
	if p = newBrowser(a).do(t, http.MethodGet, withPartner, "", "", nil); p.code != http.StatusForbidden {
		t.Errorf("the partner's admins = %d %s", p.code, p.path)
	}
	// A binding is on one provider's group.
	code, body := bearer(t, http.MethodPost, a.url+"/api/v1/role-bindings", ops,
		fmt.Sprintf(`{"repository":"files","role":"reader","claim_value":"team","issuer":%q}`, partner.URL))
	if code != http.StatusCreated {
		t.Fatalf("create the binding = %d %s", code, body)
	}
	staff.SetPerson("2", map[string]any{"groups": []string{"team"}})
	partner.SetPerson("2", map[string]any{"name": "Bo Partner", "groups": []string{"team"}})
	if p = newBrowser(b).do(t, http.MethodGet, withStaff, "", "", nil); p.code != http.StatusForbidden {
		t.Errorf("a group of the same name at Staff = %d %s", p.code, p.path)
	}
	bo := newBrowser(b)
	if p = bo.do(t, http.MethodGet, withPartner, "", "", nil); p.path != "/ui/" {
		t.Fatalf("sign-in with the partner ended at %d %s\n%s", p.code, p.path, p.body)
	}
	if p = bo.do(t, http.MethodGet, "/ui/repositories", "", "", nil); p.code != http.StatusOK || !strings.Contains(p.body, "files") {
		t.Errorf("the bound repository = %d", p.code)
	}
	partner.SetPerson("1", map[string]any{"name": "Cy Partner", "groups": []string{"stowhouse"}})
	if p = newBrowser(b).do(t, http.MethodGet, withPartner, "", "", nil); p.path != "/ui/" {
		t.Fatalf("a viewer's sign-in with the partner ended at %d %s", p.code, p.path)
	}
	if p = br.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusOK || !strings.Contains(p.body, "Ada Staff") || !strings.Contains(p.body, "Cy Partner") {
		t.Errorf("the users page for the Staff admin = %d\n%s", p.code, p.body)
	}

	// Mix-up: what the partner answers, sent to the callback of ui.oidc.
	calls := staff.TokenCalls()
	mixed := newBrowser(a)
	mixed.client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.Path, "/ui/auth/callback/") {
			req.URL.Path = "/ui/auth/callback"
		}
		return nil
	}
	if p = mixed.do(t, http.MethodGet, withPartner, "", "", nil); p.code != http.StatusBadRequest || p.path != "/ui/auth/callback" || staff.TokenCalls() != calls {
		t.Errorf("the partner's answer at the other callback = %d %s, %d codes sent on", p.code, p.path, staff.TokenCalls()-calls)
	}

	want := []string{
		"user_sign_in 1: single sign-on, role admin",
		"user_sign_in sso:partner:1: single sign-on (partner), role viewer",
		"user_sign_in sso:partner:2: single sign-on (partner), role none",
		"user_sign_in_refuse sso:partner:1: single sign-on (partner): no role",
		"user_sign_in_refuse 2: single sign-on: no role",
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		code, body := bearer(t, http.MethodGet, b.url+"/api/v1/audit?"+url.Values{"limit": {"100"}}.Encode(), ops, "")
		var log struct {
			Events []struct{ Action, Principal, Reason string } `json:"events"`
		}
		if err := json.Unmarshal([]byte(body), &log); err != nil || code != http.StatusOK {
			t.Fatalf("audit = %d %v\n%s", code, err, body)
		}
		got := map[string]bool{}
		for _, e := range log.Events {
			got[e.Action+" "+e.Principal+": "+e.Reason] = true
		}
		missing := ""
		for _, w := range want {
			if !got[w] {
				missing += w + "\n"
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the audit log lacks\n%sin\n%s", missing, body)
		}
	}
}
