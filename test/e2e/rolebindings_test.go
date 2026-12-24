//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// selfServiceMinting is whether someone who is no admin may mint a token of
// their own (ADR 0063 section 5). Set it to true when that is merged: it
// turns on the token half of TestRepositoryRoles.
const selfServiceMinting = true

// repositoryRolesConfig is a node with two hosted npm repositories, roles
// on repositories on and nothing readable without a role. Formatted as
// uiConfigTemplate: %[1]q base URL, %[2]q issuer, %[3]s client ID, %[4]s
// the sha256 of a token the configuration needs and the test does not use.
const repositoryRolesConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: team-npm, format: npm, type: hosted}
  - {name: other-npm, format: npm, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  repository_roles: {enabled: true}
  tokens:
    - {name: ops, sha256: %[4]s, repositories: ["*"]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
runtime_repositories: {enabled: true, poll_interval: 1s}
`

// TestRepositoryRoles is the exit test of ADR 0063's slice 6, on two
// replicas: someone in no global group cannot sign in until an admin binds
// a group of theirs to publisher on one repository. They then sign in, mint
// a token, publish there with npm and are refused on another repository.
// Removing the binding ends their session and the token's rights on both
// replicas.
func TestRepositoryRoles(t *testing.T) {
	t.Parallel()
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	_, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(repositoryRolesConfig, baseURL, idp.URL, idp.ClientID, digest)
	})
	admin := signInUI(t, idp, a, "alice", "stowhouse-admins")
	write := map[string]string{"X-CSRF-Token": admin.csrf}

	// signIn signs pat in to b and returns the browser with the page the
	// sign-in ended at. The start page itself may be refused to role none.
	signIn := func() (*browser, page) {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		br := &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: b.url}
		idp.SetPerson("pat", map[string]any{"name": "pat", "groups": []string{"team-payments", "everyone"}})
		return br, br.do(t, http.MethodGet, "/ui/", "", "", nil)
	}
	me := func(br *browser) int { return br.do(t, http.MethodGet, "/api/v1/me", "", "", nil).code }

	if br, p := signIn(); p.code != http.StatusForbidden || me(br) != http.StatusUnauthorized {
		t.Fatalf("sign-in with no binding ended at %d %s:\n%s", p.code, p.path, p.body)
	}

	r := admin.do(t, http.MethodPost, "/api/v1/role-bindings", "application/json",
		`{"repository": "team-npm", "role": "publisher", "claim_value": "team-payments"}`, write)
	var binding struct {
		ID     int64 `json:"id"`
		Grants bool  `json:"grants"`
	}
	if err := json.Unmarshal([]byte(r.body), &binding); err != nil || r.code != http.StatusCreated || !binding.Grants {
		t.Fatalf("create binding = %d %v\n%s", r.code, err, r.body)
	}

	pat, _ := signIn()
	csrf := pat.apiCSRF(t)
	if r := pat.do(t, http.MethodGet, "/api/v1/me", "", "", nil); !strings.Contains(r.body, `"role":"none"`) {
		t.Errorf("me = %s, want role none", r.body)
	}
	for _, path := range []string{"/api/v1/role-bindings", "/api/v1/users"} {
		if r := pat.do(t, http.MethodGet, path, "", "", nil); r.code != http.StatusForbidden {
			t.Errorf("GET %s as a publisher = %d, want 403", path, r.code)
		}
	}

	var token, npm string
	const name = "@e2e/payments"
	t.Run("a publisher mints a token and publishes to the bound repository alone", func(t *testing.T) {
		if !selfServiceMinting {
			t.Skip("self-service minting is not merged: set selfServiceMinting")
		}
		npm = testutil.LookClient(t, "npm")
		mint := func(tokenName, repo string) page {
			return pat.do(t, http.MethodPost, "/api/v1/tokens", "application/json",
				fmt.Sprintf(`{"name": %q, "repositories": [%q], "scopes": ["read", "write"]}`, tokenName, repo), map[string]string{"X-CSRF-Token": csrf})
		}
		if r := mint("pat-other", "other-npm"); r.code != http.StatusBadRequest && r.code != http.StatusForbidden {
			t.Errorf("mint for an unbound repository = %d\n%s", r.code, r.body)
		}
		r := mint("pat-laptop", "team-npm")
		var minted struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal([]byte(r.body), &minted); err != nil || r.code != http.StatusCreated || minted.Token == "" {
			t.Fatalf("mint = %d %v\n%s", r.code, err, r.body)
		}
		token = minted.Token
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), b.url+"/repository/team-npm", token, "publish"); err != nil {
			t.Fatalf("npm publish: %v\n%s", err, out)
		}
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), b.url+"/repository/other-npm", token, "publish"); err == nil || !strings.Contains(out, "403") {
			t.Errorf("npm publish to another repository: %v, want a 403\n%s", err, out)
		}
		waitStatus(t, []*node{a, b}, "/repository/team-npm/@e2e%2fpayments", token, http.StatusOK, "the publisher reads what they published")
	})

	if r := admin.do(t, http.MethodDelete, fmt.Sprintf("/api/v1/role-bindings/%d", binding.ID), "application/json", "", write); r.code != http.StatusNoContent {
		t.Fatalf("delete binding = %d\n%s", r.code, r.body)
	}
	// The session ends at the next request, on the replica that did not
	// make the change too, and a new sign-in is refused.
	if code := me(pat); code != http.StatusUnauthorized {
		t.Errorf("me after the binding is gone = %d, want 401", code)
	}
	if _, p := signIn(); p.code != http.StatusForbidden {
		t.Errorf("sign-in after the binding is gone ended at %d %s", p.code, p.path)
	}
	t.Run("the token lost its rights on both replicas", func(t *testing.T) {
		if token == "" {
			t.Skip("no token was minted")
		}
		refused := []int{http.StatusUnauthorized, http.StatusForbidden}
		for _, n := range []*node{a, b} {
			deadline := time.Now().Add(20 * time.Second)
			for {
				code, body, err := tokenGet(t, n.url+"/repository/team-npm/@e2e%2fpayments", token)
				if err == nil && slices.Contains(refused, code) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s still answers the token %d %v\n%s", n.url, code, err, body)
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.1.0"), b.url+"/repository/team-npm", token, "publish"); err == nil {
			t.Errorf("npm publish after the binding is gone succeeded:\n%s", out)
		}
	})

	// Audit rows are stored in batches shortly after the writes.
	deadline := time.Now().Add(20 * time.Second)
	for {
		r = admin.do(t, http.MethodGet, "/api/v1/audit?package=team-npm", "", "", nil)
		if strings.Contains(r.body, "role_binding_create") && strings.Contains(r.body, "role_binding_delete") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the audit log of team-npm lacks a binding event: %d\n%s", r.code, r.body)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
