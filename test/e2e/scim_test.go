//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// scimConfig is a node with a hosted generic repository, roles on
// repositories, and SCIM on for the users of the test identity provider,
// whose subject (the sub claim) the client sends as externalId. Formatted as
// repositoryRolesConfig: %[1]q base URL, %[2]q issuer, %[3]s client ID, then
// the sha256 of the provisioning, the admin and the publishing token.
const scimConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: team-files, format: generic, type: hosted}
  - {name: other-files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  repository_roles: {enabled: true}
  tokens:
    - {name: scim-idp, sha256: %[4]s, repositories: ["*"], scopes: [scim]}
    - {name: ops, sha256: %[5]s, repositories: ["*"], scopes: [admin]}
    - {name: ci, sha256: %[6]s, repositories: ["*"], scopes: [read, write]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
scim:
  enabled: true
  clients:
    - {name: idp, token: scim-idp, issuer: %[2]q, subject_attribute: externalId}
runtime_repositories: {enabled: true, poll_interval: 1s}
`

// bearerDo sends a request with a bearer token and returns the status and
// the body.
func bearerDo(t *testing.T, method, target, token, contentType, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// TestSCIMProvisioning is the exit test of ADR 0141, on two replicas: an
// identity provider provisions a person and a group over SCIM, an admin
// binds the group to reader on a repository, the person signs in through
// the same provider and is the provisioned user, makes a token and reads a
// file; the provider deactivates them, and their session and their token
// are refused on both replicas.
func TestSCIMProvisioning(t *testing.T) {
	t.Parallel()
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	scimToken, scimDigest := newToken(t)
	adminToken, adminDigest := newToken(t)
	ciToken, ciDigest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(scimConfig, baseURL, idp.URL, idp.ClientID, scimDigest, adminDigest, ciDigest)
	})
	const file = "/repository/team-files/docs/readme.txt"
	if code, body := bearerDo(t, http.MethodPut, a.url+file, ciToken, "text/plain", "hello"); code/100 != 2 {
		t.Fatalf("upload = %d\n%s", code, body)
	}

	scim := func(n *node, method, path, body string, want int) map[string]any {
		t.Helper()
		code, out := bearerDo(t, method, n.url+"/scim/v2"+path, scimToken, "application/scim+json", body)
		if code != want {
			t.Fatalf("SCIM %s %s = %d, want %d\n%s", method, path, code, want, out)
		}
		var doc map[string]any
		if out != "" {
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("SCIM %s %s: %v\n%s", method, path, err, out)
			}
		}
		return doc
	}
	const patchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`

	// The admin token is no provisioning token.
	if code, body := bearerDo(t, http.MethodGet, a.url+"/scim/v2/Users", adminToken, "", ""); code != http.StatusForbidden {
		t.Fatalf("SCIM with an admin token = %d, want 403\n%s", code, body)
	}

	user := scim(a, http.MethodPost, "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"pat@example.com",
		"externalId":"pat","name":{"givenName":"Pat","familyName":"Lee"},"emails":[{"value":"pat@example.com","type":"work","primary":true}],
		"password":"never-stored-never-stored","active":true}`, http.StatusCreated)
	patID, _ := user["id"].(string)
	group := scim(b, http.MethodPost, "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"payments",
		"externalId":"00g-payments","members":[{"value":"`+patID+`"}]}`, http.StatusCreated)
	groupID, _ := group["id"].(string)
	if patID == "" || groupID == "" {
		t.Fatalf("created user %v and group %v", user, group)
	}
	if got := scim(b, http.MethodGet, `/Users?filter=externalId%20eq%20%22pat%22`, "", http.StatusOK); got["totalResults"] != float64(1) {
		t.Fatalf("the other replica does not find the user: %v", got)
	}

	signIn := func(n *node) (*browser, page) {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		br := &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
		idp.SetPerson("pat", map[string]any{"name": "Pat Lee", "groups": []string{"everyone"}})
		return br, br.do(t, http.MethodGet, "/ui/", "", "", nil)
	}
	me := func(br *browser) (int, string) {
		r := br.do(t, http.MethodGet, "/api/v1/me", "", "", nil)
		return r.code, r.body
	}
	// Provisioned and in a group that gives nothing yet: refused, and not
	// disabled for trying.
	if _, p := signIn(b); p.code != http.StatusForbidden {
		t.Fatalf("sign-in before the group is bound ended at %d %s", p.code, p.path)
	}
	if got := scim(a, http.MethodGet, "/Users/"+patID, "", http.StatusOK); got["active"] != true {
		t.Fatalf("the user after a refused sign-in: %v", got)
	}

	if code, body := bearerDo(t, http.MethodPost, a.url+"/api/v1/role-bindings", adminToken, "application/json",
		`{"repository":"team-files","role":"reader","group_id":`+groupID+`}`); code != http.StatusCreated {
		t.Fatalf("bind the group = %d\n%s", code, body)
	}
	pat, _ := signIn(b)
	code, body := me(pat)
	if code != http.StatusOK || !strings.Contains(body, `"user_id":`+patID+",") && !strings.Contains(body, `"user_id":`+patID+"}") || !strings.Contains(body, `"role":"none"`) {
		t.Fatalf("me = %d, want the provisioned user %s with role none\n%s", code, patID, body)
	}
	// One row: the admin API lists the person once, as provisioned.
	if code, body := bearerDo(t, http.MethodGet, a.url+"/api/v1/users", adminToken, "", ""); code != http.StatusOK ||
		strings.Count(body, `"subject":"pat"`) != 1 || !strings.Contains(body, `"provisioned_by":"idp"`) {
		t.Fatalf("users = %d\n%s", code, body)
	}

	mint := func(br *browser, name string) string {
		r := br.do(t, http.MethodPost, "/api/v1/tokens", "application/json",
			fmt.Sprintf(`{"name": %q, "repositories": ["team-files"], "scopes": ["read"]}`, name), map[string]string{"X-CSRF-Token": br.apiCSRF(t)})
		var minted struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal([]byte(r.body), &minted); err != nil || r.code != http.StatusCreated || minted.Token == "" {
			t.Fatalf("mint = %d %v\n%s", r.code, err, r.body)
		}
		return minted.Token
	}
	token := mint(pat, "pat-laptop")
	waitStatus(t, []*node{a, b}, file, token, http.StatusOK, "the personal token of a provisioned person")
	if code, _, err := tokenGet(t, a.url+"/repository/other-files/docs/readme.txt", token); err != nil || code == http.StatusOK {
		t.Errorf("read of a repository the group is not bound to = %d %v", code, err)
	}

	// The identity provider deactivates the person.
	if got := scim(a, http.MethodPatch, "/Users/"+patID, patchHead+`[{"op":"Replace","path":"active","value":"False"}]}`, http.StatusOK); got["active"] != false {
		t.Fatalf("deactivated: %v", got)
	}
	for _, n := range []*node{a, b} {
		br := &browser{client: pat.client, base: n.url}
		if code, body := me(br); code != http.StatusUnauthorized {
			t.Errorf("%s: the session after the deactivation = %d, want 401 at the next request\n%s", n.url, code, body)
		}
	}
	waitStatus(t, []*node{a, b}, file, token, http.StatusUnauthorized, "the token of a deactivated person")
	if _, p := signIn(a); p.code != http.StatusForbidden {
		t.Errorf("sign-in while deactivated ended at %d %s", p.code, p.path)
	}

	// Activated again: a new sign-in works, the old token stays revoked.
	scim(b, http.MethodPatch, "/Users/"+patID, patchHead+`[{"op":"replace","value":{"active":true}}]}`, http.StatusOK)
	pat, p := signIn(a)
	if code, body := me(pat); code != http.StatusOK {
		t.Fatalf("sign-in after the activation ended at %d %s; me = %d\n%s", p.code, p.path, code, body)
	}
	if code, _, err := tokenGet(t, a.url+file, token); err != nil || code != http.StatusUnauthorized {
		t.Errorf("the old token after the activation = %d %v, want 401", code, err)
	}
	token = mint(pat, "pat-laptop-2")
	waitStatus(t, []*node{a, b}, file, token, http.StatusOK, "a new token")

	// Out of the group at the provider: nothing at the next request.
	scim(a, http.MethodPatch, "/Groups/"+groupID, patchHead+`[{"op":"remove","path":"members[value eq \"`+patID+`\"]"}]}`, http.StatusNoContent)
	for _, n := range []*node{a, b} {
		if code, _ := me(&browser{client: pat.client, base: n.url}); code != http.StatusUnauthorized {
			t.Errorf("%s: the session after leaving the group = %d, want 401", n.url, code)
		}
	}
	refused := []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound}
	for _, n := range []*node{a, b} {
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			code, body, err := tokenGet(t, n.url+file, token)
			if err == nil && slices.Contains(refused, code) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s still answers the token of somebody out of the group %d %v\n%s", n.url, code, err, body)
			}
		}
	}

	// An admin cannot change the provisioned group, only bind it.
	if code, body := bearerDo(t, http.MethodPut, a.url+"/api/v1/user-groups/"+groupID+"/members/"+patID, adminToken, "", ""); code != http.StatusConflict {
		t.Errorf("an admin adds a member to a provisioned group = %d, want 409\n%s", code, body)
	}

	// Deleted at the provider: gone for the client, kept for the audit log.
	scim(b, http.MethodDelete, "/Users/"+patID, "", http.StatusNoContent)
	scim(a, http.MethodGet, "/Users/"+patID, "", http.StatusNotFound)
	if code, body := bearerDo(t, http.MethodGet, a.url+"/api/v1/users/"+patID, adminToken, "", ""); code != http.StatusOK || !strings.Contains(body, `"deleted_at"`) {
		t.Errorf("the deleted user by id = %d\n%s", code, body)
	}

	// Audit rows are stored in batches shortly after the writes.
	want := []string{"user_provision", "user_group_create", "user_group_member_add", "user_disable", "token_revoke", "user_enable", "user_group_member_remove", "user_delete"}
	deadline := time.Now().Add(20 * time.Second)
	for {
		var got []string
		for _, n := range []*node{a, b} {
			for _, l := range n.audit(t) {
				if l.Principal == "scim:idp" {
					got = append(got, l.Action)
				}
			}
		}
		missing := slices.DeleteFunc(slices.Clone(want), func(a string) bool { return slices.Contains(got, a) })
		if len(missing) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the audit log has no %v by scim:idp; it has %v", missing, got)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, n := range []*node{a, b} {
		if logs := n.logs.String(); strings.Contains(logs, scimToken) || strings.Contains(logs, "never-stored") {
			t.Errorf("%s: a secret reached the log", n.url)
		}
	}
}
