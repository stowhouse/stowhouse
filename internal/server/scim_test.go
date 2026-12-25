package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	tokenSCIM       = "stw_scim-okta"    //nolint:gosec // Test token.
	tokenSCIMOther  = "stw_scim-partner" //nolint:gosec // Test token.
	tokenSCIMOrphan = "stw_scim-orphan"  //nolint:gosec // Test token.
	tokenSCIMAdmin  = "stw_scim-admin"   //nolint:gosec // Test token.
	tokenSCIMWriter = "stw_scim-writer"  //nolint:gosec // Test token.
)

// scimConfig is a node with SCIM on for two identity providers. %[1]q the
// blob directory, %[2]s and %[3]s the issuers, then the token digests.
const scimConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: "http://127.0.0.1"}
storage:
  blob: {type: fs, fs: {path: %[1]q}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_SERVER_TEST_DSN}}
osv: {enabled: false}
repositories:
  - {name: files, format: generic, type: hosted}
  - {name: other, format: generic, type: hosted}
runtime_repositories: {enabled: true, poll_interval: 1s}
auth:
  repository_roles: {enabled: true}
  tokens:
    - {name: scim-okta, sha256: %[4]s, repositories: ["*"], scopes: [scim]}
    - {name: scim-partner, sha256: %[5]s, repositories: ["*"], scopes: [scim]}
    - {name: scim-orphan, sha256: %[6]s, repositories: ["*"], scopes: [scim]}
    - {name: scim-admin, sha256: %[7]s, repositories: ["*"], scopes: [admin]}
    - {name: scim-writer, sha256: %[8]s, repositories: ["*"], scopes: [read, write]}
ui:
  enabled: true
  oidc:
    issuer: %[2]s
    client_id: stowhouse
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [admins]
    viewer_groups: [viewers]
  oidc_providers:
    - {name: partner, issuer: %[3]s, client_id: stowhouse, client_secret_env: ` + oidcSecretEnv + `_PARTNER, viewer_groups: [partners]}
scim:
  enabled: true
  clients:
    - {name: okta, token: scim-okta, issuer: %[2]s, subject_attribute: externalId}
    - {name: partner, token: scim-partner, issuer: %[3]s, subject_attribute: userName}
`

// scimWorld is one or two servers on one store, with SCIM on, and the
// identity provider the client "okta" provisions for.
type scimWorld struct {
	a, b  *running
	idp   *testutil.OIDCProvider
	store *fakeStore
	cfg   *config.Config
}

func startSCIM(t *testing.T, replicas int) *scimWorld {
	t.Helper()
	t.Setenv(oidcSecretEnv, "server-test-secret")
	t.Setenv(oidcSecretEnv+"_PARTNER", "server-test-secret")
	w := &scimWorld{idp: testutil.NewOIDCProvider(t, "server-test-secret", false), store: newFakeStore()}
	partner := testutil.NewOIDCProvider(t, "server-test-secret", false)
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(scimConfig, t.TempDir(), w.idp.URL, partner.URL, auth.Hash(tokenSCIM),
		auth.Hash(tokenSCIMOther), auth.Hash(tokenSCIMOrphan), auth.Hash(tokenSCIMAdmin), auth.Hash(tokenSCIMWriter))))
	if err != nil {
		t.Fatal(err)
	}
	lnA := listen(t)
	cfg.Server.BaseURL = "http://" + lnA.Addr().String()
	w.cfg = cfg
	w.a = startOn(t, lnA, fakeOptions(cfg, w.store))
	w.b = w.a
	if replicas > 1 {
		w.b = startOn(t, listen(t), fakeOptions(cfg, w.store))
		w.b.waitReady(t)
	}
	w.a.waitReady(t)
	return w
}

// scimReply is the answer to a SCIM request.
type scimReply struct {
	code   int
	header http.Header
	raw    string
	doc    map[string]any
}

// str returns the string at the path of keys in the answer, "" if there is
// none.
func (r scimReply) str(keys ...string) string {
	var v any = r.doc
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	s, _ := v.(string)
	return s
}

// ids returns the id of each resource of a list answer.
func (r scimReply) ids() []string {
	out := []string{}
	list, _ := r.doc["Resources"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		id, _ := m["id"].(string)
		out = append(out, id)
	}
	return out
}

// members returns the value of each member of a Group answer, sorted.
func (r scimReply) members() []string {
	out := []string{}
	list, _ := r.doc["members"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		v, _ := m["value"].(string)
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// scimDo sends a SCIM request with token ("" for none) to r. Every answer
// with a body must be application/scim+json, and an error must be the
// protocol's Error message with the status in it.
func scimDo(t *testing.T, r *running, token, method, path, body string, hdr ...string) scimReply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url+config.SCIMPath+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := scimReply{code: resp.StatusCode, header: resp.Header, raw: string(b)}
	if len(b) == 0 {
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("%s %s = %d with no body", method, path, resp.StatusCode)
		}
		return out
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/scim+json" {
		t.Errorf("%s %s = %d with Content-Type %q\n%s", method, path, resp.StatusCode, ct, b)
		return out
	}
	if err := json.Unmarshal(b, &out.doc); err != nil {
		t.Fatalf("%s %s = %d, not JSON: %v\n%s", method, path, resp.StatusCode, err, b)
	}
	if resp.StatusCode >= 400 {
		schemas, _ := out.doc["schemas"].([]any)
		if len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || out.str("status") != strconv.Itoa(resp.StatusCode) || out.str("detail") == "" {
			t.Errorf("%s %s = %d, not a SCIM error: %s", method, path, resp.StatusCode, b)
		}
	}
	for _, secret := range []string{"password", "hunter2", "sha256", "stw_", "csrf"} {
		if strings.Contains(strings.ToLower(out.raw), secret) && !strings.Contains(path, "ServiceProviderConfig") && !strings.Contains(path, "Schemas") {
			t.Errorf("%s %s answered with %q in it:\n%s", method, path, secret, b)
		}
	}
	return out
}

// want fails the test unless the answer has the status and, for an error,
// the scimType.
func (r scimReply) want(t *testing.T, what string, code int, scimType string) scimReply {
	t.Helper()
	if r.code != code || r.str("scimType") != scimType {
		t.Fatalf("%s = %d %q, want %d %q\n%s", what, r.code, r.str("scimType"), code, scimType, r.raw)
	}
	return r
}

func scimUser(userName, externalID string) string {
	return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q,"externalId":%q,
		"name":{"givenName":"Pat","familyName":"Lee"},"emails":[{"primary":true,"value":%q,"type":"work"}],
		"displayName":"Pat Lee","locale":"en-US","groups":[],"password":"hunter2-hunter2-hunter2","active":true}`, userName, externalID, userName)
}

const scimPatchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`

// adminAPI sends an admin API request with the admin token.
func (w *scimWorld) adminAPI(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	return w.a.send(t, method, path, body, append(bearer(tokenSCIMAdmin), "Content-Type", "application/json")...)
}

func TestSCIMOffByDefault(t *testing.T) {
	r := startRateLimited(t, 100, "admin-a")
	for _, path := range []string{"/scim/v2/Users", "/scim/v2/ServiceProviderConfig", "/scim/v2/"} {
		if code, body := r.get(t, path, bearer("stw_admin-a")...); code != http.StatusNotFound {
			t.Errorf("GET %s with scim off = %d\n%s", path, code, body)
		}
	}
}

// TestSCIMAuth checks who the endpoint lets in: the token of a client and
// no other, on every route.
func TestSCIMAuth(t *testing.T) {
	w := startSCIM(t, 1)
	routes := []struct{ method, path string }{
		{"GET", "/ServiceProviderConfig"}, {"GET", "/ResourceTypes"}, {"GET", "/ResourceTypes/User"}, {"GET", "/Schemas"},
		{"GET", "/Schemas/urn:ietf:params:scim:schemas:core:2.0:User"}, {"GET", "/Users"}, {"POST", "/Users"}, {"GET", "/Users/1"},
		{"PUT", "/Users/1"}, {"PATCH", "/Users/1"}, {"DELETE", "/Users/1"}, {"GET", "/Groups"}, {"POST", "/Groups"}, {"GET", "/Groups/1"},
		{"PUT", "/Groups/1"}, {"PATCH", "/Groups/1"}, {"DELETE", "/Groups/1"}, {"POST", "/Bulk"}, {"GET", "/Me"}, {"POST", "/.search"},
	}
	for _, rt := range routes {
		body := ""
		if rt.method != "GET" && rt.method != "DELETE" {
			body = scimUser("mallory@example.com", "mallory")
		}
		what := rt.method + " " + rt.path
		if r := scimDo(t, w.a, "", rt.method, rt.path, body).want(t, what+" without a token", http.StatusUnauthorized, ""); !strings.HasPrefix(r.header.Get("WWW-Authenticate"), "Bearer ") {
			t.Errorf("%s without a token: WWW-Authenticate %q", what, r.header.Get("WWW-Authenticate"))
		}
		// An admin may do anything on the admin API and nothing here; so
		// with a token that reads and writes packages, and with a token
		// that has the scope and that no client names.
		for _, tok := range []string{tokenSCIMAdmin, tokenSCIMWriter, tokenSCIMOrphan} {
			scimDo(t, w.a, tok, rt.method, rt.path, body).want(t, what+" with "+tok, http.StatusForbidden, "")
		}
	}
	scimDo(t, w.a, "stw_nobody", "GET", "/Users", "").want(t, "an unknown token", http.StatusUnauthorized, "")
	if us, _ := w.store.ListUsers(t.Context(), 0, 10); len(us) != 0 {
		t.Errorf("refused requests left users: %+v", us)
	}

	// The scope gives nothing else: not the admin API, not a repository,
	// not the metrics.
	for _, path := range []string{"/api/v1/users", "/api/v1/tokens", "/api/v1/repositories", "/repository/files/a.txt", "/api/v1/me"} {
		if code, body := w.a.get(t, path, bearer(tokenSCIM)...); code != http.StatusForbidden && code != http.StatusUnauthorized && code != http.StatusNotFound {
			t.Errorf("GET %s with a provisioning token = %d\n%s", path, code, body)
		} else if strings.Contains(body, `"users"`) || strings.Contains(body, `"tokens"`) {
			t.Errorf("GET %s with a provisioning token answered a list:\n%s", path, body)
		}
	}
	if code, body := w.a.send(t, http.MethodPut, "/repository/files/a.txt", "x", bearer(tokenSCIM)...); code < 400 {
		t.Errorf("PUT to a repository with a provisioning token = %d\n%s", code, body)
	}
	// No token the admin API makes for a person can have the scope, and
	// none can mix it with another.
	for _, body := range []string{`{"name":"svc-mixed","repositories":["*"],"scopes":["scim","read"]}`,
		`{"name":"svc-limited","repositories":["files"],"scopes":["scim"]}`} {
		if code, out := w.adminAPI(t, http.MethodPost, "/api/v1/tokens", body); code != http.StatusBadRequest {
			t.Errorf("create token %s = %d\n%s", body, code, out)
		}
	}
	// A service token with the scope alone can be made, and is a client's
	// only once scim.clients names it.
	code, out := w.adminAPI(t, http.MethodPost, "/api/v1/tokens", `{"name":"svc-scim","repositories":["*"],"scopes":["scim"]}`)
	var minted struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(out), &minted); err != nil || code != http.StatusCreated || minted.Token == "" {
		t.Fatalf("create a provisioning service token = %d %v", code, err)
	}
	scimDo(t, w.a, minted.Token, "GET", "/Users", "").want(t, "a provisioning token no client names", http.StatusForbidden, "")
	// An admin who is signed in cannot make themselves one: a person's
	// token never has the scope.
	w.idp.SetPerson("alice", map[string]any{"name": "Alice", "groups": []string{"admins"}})
	signedIn, cookie := w.signIn(t, w.a)
	if signedIn != http.StatusSeeOther || cookie == nil {
		t.Fatalf("an admin's sign-in = %d", signedIn)
	}
	var me struct {
		Role      string `json:"role"`
		CSRFToken string `json:"csrf_token"`
	}
	_, body := withCookie(t, w.a, cookie, http.MethodGet, "/api/v1/me", "")
	if err := json.Unmarshal([]byte(body), &me); err != nil || me.Role != "admin" {
		t.Fatalf("me = %s", body)
	}
	for _, req := range []string{`{"name":"alice-scim","repositories":["*"],"scopes":["scim"]}`, `{"name":"alice-scim","repositories":["*"],"scopes":["admin","scim"]}`} {
		code, out := withCookie(t, w.a, cookie, http.MethodPost, "/api/v1/tokens", req, "Content-Type", "application/json", session.CSRFHeader, me.CSRFToken, "Origin", w.cfg.Server.BaseURL)
		if code != http.StatusBadRequest && code != http.StatusForbidden || strings.Contains(out, `"token":"stw_`) {
			t.Errorf("a signed-in admin makes a token %s = %d\n%s", req, code, out)
		}
	}
	if code, out := withCookie(t, w.a, cookie, http.MethodPost, "/api/v1/tokens", `{"name":"alice-read","repositories":["*"],"scopes":["read"]}`,
		"Content-Type", "application/json", session.CSRFHeader, me.CSRFToken, "Origin", w.cfg.Server.BaseURL); code != http.StatusCreated {
		t.Errorf("a signed-in admin makes an ordinary token = %d\n%s", code, out)
	}
	if !strings.Contains(w.a.logs.String(), "scim: refused") {
		t.Errorf("no log line for the refusals")
	}
}

func TestSCIMDiscovery(t *testing.T) {
	w := startSCIM(t, 1)
	get := func(path string) scimReply {
		return scimDo(t, w.a, tokenSCIM, "GET", path, "").want(t, path, http.StatusOK, "")
	}
	spc := get("/ServiceProviderConfig")
	for feature, want := range map[string]bool{"patch": true, "bulk": false, "filter": true, "changePassword": false, "sort": false, "etag": false} {
		if got, _ := spc.doc[feature].(map[string]any)["supported"].(bool); got != want {
			t.Errorf("ServiceProviderConfig %s.supported = %v, want %v", feature, got, want)
		}
	}
	if n, _ := spc.doc["filter"].(map[string]any)["maxResults"].(float64); n != 200 {
		t.Errorf("filter.maxResults = %v", n)
	}
	if got := get("/ResourceTypes").ids(); !slices.Equal(got, []string{"User", "Group"}) {
		t.Errorf("ResourceTypes = %v", got)
	}
	if r := get("/ResourceTypes/Group"); r.str("endpoint") != "/Groups" || r.str("schema") != "urn:ietf:params:scim:schemas:core:2.0:Group" {
		t.Errorf("ResourceTypes/Group = %s", r.raw)
	}
	if got := get("/Schemas").ids(); !slices.Equal(got, []string{"urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:core:2.0:Group"}) {
		t.Errorf("Schemas = %v", got)
	}
	if r := get("/Schemas/urn:ietf:params:scim:schemas:core:2.0:User"); r.str("name") != "User" || !strings.Contains(r.raw, "externalId") ||
		!strings.HasPrefix(r.str("meta", "location"), w.a.url+"/scim/v2/Schemas/") {
		t.Errorf("Schemas/User = %s", r.raw)
	}
	for _, path := range []string{"/ResourceTypes/Device", "/Schemas/urn:example", "/Nothing", "/Bulk", "/Me", "/.search", "/Users/.search", ""} {
		scimDo(t, w.a, tokenSCIM, "GET", path, "").want(t, "GET "+path, http.StatusNotFound, "")
	}
	scimDo(t, w.a, tokenSCIM, "POST", "/Bulk", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[]}`).want(t, "POST /Bulk", http.StatusNotFound, "")
	// A method a resource does not have.
	for _, rt := range [][2]string{{"DELETE", "/Users"}, {"PUT", "/Groups"}, {"POST", "/Users/1"}, {"POST", "/ServiceProviderConfig"}} {
		if r := scimDo(t, w.a, tokenSCIM, rt[0], rt[1], ""); r.code != http.StatusNotFound && r.code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d", rt[0], rt[1], r.code)
		}
	}
}

// TestSCIMUsers drives every Users operation over HTTP.
func TestSCIMUsers(t *testing.T) {
	w := startSCIM(t, 1)
	ctx := t.Context()
	do := func(method, path, body string) scimReply { return scimDo(t, w.a, tokenSCIM, method, path, body) }

	created := do("POST", "/Users", scimUser("Pat@Example.com", "00u-pat")).want(t, "create", http.StatusCreated, "")
	id := created.str("id")
	if created.str("userName") != "Pat@Example.com" || created.str("externalId") != "00u-pat" || created.doc["active"] != true ||
		created.str("name", "familyName") != "Lee" || created.str("displayName") != "Pat Lee" || created.str("meta", "resourceType") != "User" ||
		created.str("meta", "location") != w.a.url+"/scim/v2/Users/"+id || created.header.Get("Location") != created.str("meta", "location") {
		t.Fatalf("created = %s\nLocation %q", created.raw, created.header.Get("Location"))
	}
	if _, has := created.doc["groups"]; has || strings.Contains(created.raw, "locale") {
		t.Errorf("attributes this server does not keep came back: %s", created.raw)
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	u, err := w.store.GetUser(ctx, n)
	if err != nil {
		t.Fatal(err)
	}
	// The row is the one a sign-in through the identity provider finds, and
	// it has no password and no role.
	if u.Kind != meta.UserSSO || u.Issuer != w.idp.URL || u.Subject != "00u-pat" || u.Role != meta.UserRoleNone || u.PasswordHash != "" ||
		u.ProvisionedBy != "okta" || u.Disabled() || u.Email != "Pat@Example.com" || u.Username != "" {
		t.Fatalf("user row = %+v", u)
	}

	t.Run("create refuses", func(t *testing.T) {
		do("POST", "/Users", scimUser("pat2@example.com", "00u-pat")).want(t, "the same externalId", http.StatusConflict, "uniqueness")
		do("POST", "/Users", scimUser("PAT@example.com", "00u-other")).want(t, "the same userName in another case", http.StatusConflict, "uniqueness")
		do("POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"x@example.com"}`).
			want(t, "without the attribute that is the subject", http.StatusBadRequest, "invalidValue")
		do("POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"x"}`).want(t, "without a userName", http.StatusBadRequest, "invalidValue")
		do("POST", "/Users", `{"userName":7,"externalId":"x"}`).want(t, "a userName that is no string", http.StatusBadRequest, "invalidValue")
		do("POST", "/Users", `{"userName":"x","externalId":"x","active":"perhaps"}`).want(t, "active that is no boolean", http.StatusBadRequest, "invalidValue")
		do("POST", "/Users", `{"userName":"a\u0000b","externalId":"x"}`).want(t, "a control character", http.StatusBadRequest, "invalidValue")
		do("POST", "/Users", `{"userName":"`+strings.Repeat("a", 300)+`","externalId":"x"}`).want(t, "a long userName", http.StatusBadRequest, "invalidValue")
		do("POST", "/Users", `{"userName":`).want(t, "malformed JSON", http.StatusBadRequest, "invalidSyntax")
		do("POST", "/Users", `[]`).want(t, "a list", http.StatusBadRequest, "invalidSyntax")
		do("POST", "/Users", `{"userName":"x","externalId":"x"} {}`).want(t, "two documents", http.StatusBadRequest, "invalidSyntax")
		scimDo(t, w.a, tokenSCIM, "POST", "/Users", scimUser("x@example.com", "x"), "Content-Type", "text/plain").want(t, "text/plain", http.StatusUnsupportedMediaType, "")
		big := `{"userName":"x","externalId":"x","title":"` + strings.Repeat("a", 1<<20) + `"}`
		do("POST", "/Users", big).want(t, "a body over the limit", http.StatusRequestEntityTooLarge, "")
		if us, _ := w.store.ListUsers(ctx, 0, 10); len(us) != 1 {
			t.Errorf("refused creates left users: %d", len(us))
		}
	})
	// application/json is taken as well.
	second := scimDo(t, w.a, tokenSCIM, "POST", "/Users", `{"userName":"sam@example.com","externalId":"00u-sam","active":"False"}`, "Content-Type", "application/json; charset=utf-8").
		want(t, "create inactive", http.StatusCreated, "")
	if second.doc["active"] != false {
		t.Errorf("created with active False = %s", second.raw)
	}
	sam := second.str("id")

	t.Run("get", func(t *testing.T) {
		if r := do("GET", "/Users/"+id, "").want(t, "get", http.StatusOK, ""); r.str("userName") != "Pat@Example.com" || r.str("emails") != "" || !strings.Contains(r.raw, `"value":"Pat@Example.com"`) {
			t.Errorf("get = %s", r.raw)
		}
		if r := do("GET", "/Users/"+id+"?attributes=userName", "").want(t, "get attributes", http.StatusOK, ""); r.str("userName") == "" || r.str("displayName") != "" || r.str("id") != id {
			t.Errorf("get with attributes = %s", r.raw)
		}
		for _, bad := range []string{"999999", "0", "-1", "abc", "1e3", "007", "99999999999999999999999"} {
			do("GET", "/Users/"+bad, "").want(t, "get "+bad, http.StatusNotFound, "")
		}
	})

	t.Run("list and filter", func(t *testing.T) {
		all := do("GET", "/Users", "").want(t, "list", http.StatusOK, "")
		if all.doc["totalResults"] != float64(2) || all.doc["startIndex"] != float64(1) || all.doc["itemsPerPage"] != float64(2) || !slices.Equal(all.ids(), []string{id, sam}) {
			t.Errorf("list = %s", all.raw)
		}
		for filter, want := range map[string][]string{
			`userName eq "pat@example.com"`:                                            {id},
			`userName eq "PAT@EXAMPLE.COM"`:                                            {id},
			`externalId eq "00u-sam"`:                                                  {sam},
			`externalId eq "00U-SAM"`:                                                  {},
			`userName eq "nobody@example.com"`:                                         {},
			`userName eq "pat@example.com" and externalId eq "00u-pat"`:                {id},
			`userName eq "pat@example.com" and externalId eq "00u-sam"`:                {},
			`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "sam@example.com"`: {sam},
			`id eq "` + id + `"`:                                                       {id},
			`id eq "nope"`:                                                             {},
			`userName eq ""`:                                                           {},
		} {
			r := do("GET", "/Users?filter="+url.QueryEscape(filter), "").want(t, filter, http.StatusOK, "")
			if !slices.Equal(r.ids(), want) || r.doc["totalResults"] != float64(len(want)) {
				t.Errorf("filter %s = %v (total %v), want %v", filter, r.ids(), r.doc["totalResults"], want)
			}
		}
		for _, filter := range []string{`userName co "pat"`, `userName eq "a" or userName eq "b"`, `displayName eq "Pat Lee"`, `not (userName eq "a")`,
			`emails[type eq "work"]`, `userName pr`, `userName eq`, `(`, `userName eq "a" and`, strings.Repeat("a", 5000)} {
			do("GET", "/Users?filter="+url.QueryEscape(filter), "").want(t, "filter "+filter[:min(len(filter), 30)], http.StatusBadRequest, "invalidFilter")
		}
		for query, want := range map[string][]string{"startIndex=2": {sam}, "startIndex=1&count=1": {id}, "count=0": {}, "startIndex=0&count=5": {id, sam},
			"startIndex=-3": {id, sam}, "startIndex=3": {}, "count=-1": {}, "count=100000": {id, sam}, "sortBy=userName&sortOrder=descending": {id, sam}} {
			r := do("GET", "/Users?"+query, "").want(t, query, http.StatusOK, "")
			if !slices.Equal(r.ids(), want) || r.doc["totalResults"] != float64(2) {
				t.Errorf("list %s = %v (total %v), want %v", query, r.ids(), r.doc["totalResults"], want)
			}
		}
		do("GET", "/Users?count=many", "").want(t, "count=many", http.StatusBadRequest, "invalidValue")
		if r := do("GET", "/Users?attributes=userName&count=1", ""); !strings.Contains(r.raw, `"userName"`) || strings.Contains(r.raw, `"displayName"`) {
			t.Errorf("list with attributes = %s", r.raw)
		}
	})

	t.Run("replace", func(t *testing.T) {
		r := do("PUT", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"`+id+`","userName":"pat.lee@example.com",
			"externalId":"00u-pat","name":{"givenName":"Patricia","familyName":"Lee"},"emails":[{"value":"home@example.com","type":"home"},
			{"value":"pat.lee@example.com","type":"work"}],"active":true}`).want(t, "replace", http.StatusOK, "")
		if r.str("userName") != "pat.lee@example.com" || r.str("displayName") != "Patricia Lee" || r.str("name", "givenName") != "Patricia" || !strings.Contains(r.raw, `"value":"pat.lee@example.com"`) {
			t.Errorf("replaced = %s", r.raw)
		}
		do("PUT", "/Users/"+id, scimUser("pat.lee@example.com", "00u-changed")).want(t, "changing the subject", http.StatusBadRequest, "mutability")
		do("PUT", "/Users/"+id, scimUser("sam@example.com", "00u-pat")).want(t, "taking another's userName", http.StatusConflict, "uniqueness")
		do("PUT", "/Users/999999", scimUser("x@example.com", "x")).want(t, "replace nobody", http.StatusNotFound, "")
		if u, _ := w.store.GetUser(ctx, n); u.Subject != "00u-pat" || u.DisplayName != "Patricia Lee" || u.Email != "pat.lee@example.com" || u.Role != meta.UserRoleNone {
			t.Errorf("user row after the replace = %+v", u)
		}
	})

	t.Run("patch", func(t *testing.T) {
		active := func() bool { u, _ := w.store.GetUser(ctx, n); return !u.Disabled() }
		for _, step := range []struct {
			name, ops string
			active    bool
		}{
			{"Okta deactivates", `[{"op":"replace","value":{"active":false}}]`, false},
			{"Okta activates", `[{"op":"replace","value":{"active":true}}]`, true},
			{"Entra deactivates", `[{"op":"Replace","path":"active","value":"False"}]`, false},
			{"Entra changes a disabled user and leaves them disabled", `[{"op":"Replace","path":"name.givenName","value":"Pat"},{"op":"Add","path":"displayName","value":"Pat L."}]`, false},
			{"Entra activates", `[{"op":"Replace","path":"active","value":"True"}]`, true},
			{"Entra replaces the work email", `[{"op":"Replace","path":"emails[type eq \"work\"].value","value":"p@example.com"}]`, true},
			{"a password is ignored", `[{"op":"replace","value":{"password":"hunter2-hunter2-hunter2"}}]`, true},
		} {
			r := do("PATCH", "/Users/"+id, scimPatchHead+step.ops+"}").want(t, step.name, http.StatusOK, "")
			if r.doc["active"] != step.active || active() != step.active {
				t.Fatalf("%s: active = %v, the row's %v\n%s", step.name, r.doc["active"], active(), r.raw)
			}
		}
		if u, _ := w.store.GetUser(ctx, n); u.DisplayName != "Pat L." || u.Email != "p@example.com" || u.PasswordHash != "" || u.Kind != meta.UserSSO {
			t.Errorf("user row after the patches = %+v", u)
		}
		do("PATCH", "/Users/"+id, scimPatchHead+`[{"op":"replace","path":"externalId","value":"00u-new"}]}`).want(t, "patching the subject", http.StatusBadRequest, "mutability")
		do("PATCH", "/Users/"+id, scimPatchHead+`[{"op":"remove","path":"userName"}]}`).want(t, "removing the userName", http.StatusBadRequest, "invalidValue")
		do("PATCH", "/Users/"+id, scimPatchHead+`[{"op":"replace","path":"emails[","value":"x"}]}`).want(t, "a bad path", http.StatusBadRequest, "invalidPath")
		do("PATCH", "/Users/"+id, scimPatchHead+`[{"op":"remove"}]}`).want(t, "remove without a path", http.StatusBadRequest, "noTarget")
		do("PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":false}}]}`).want(t, "no PatchOp schema", http.StatusBadRequest, "invalidSyntax")
		do("PATCH", "/Users/999999", scimPatchHead+`[{"op":"replace","value":{"active":false}}]}`).want(t, "patch nobody", http.StatusNotFound, "")
		if !active() {
			t.Errorf("a refused patch deactivated the user")
		}
	})

	t.Run("users this client did not provision are not there", func(t *testing.T) {
		signedIn, err := w.store.UpsertSSOUser(ctx, meta.User{Issuer: w.idp.URL, Subject: "walk-in", Role: meta.UserRoleViewer}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		local, err := w.store.CreateLocalUser(ctx, meta.User{Kind: meta.UserLocal, Username: "root", Role: meta.UserRoleAdmin, PasswordHash: "$argon2id$x", CreatedAt: time.Now()}) //nolint:gosec // No password: a marker that must stay.
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range []int64{signedIn.ID, local.ID} {
			p := "/Users/" + strconv.FormatInt(other, 10)
			do("GET", p, "").want(t, "get", http.StatusNotFound, "")
			do("PUT", p, scimUser("root", "root")).want(t, "replace", http.StatusNotFound, "")
			do("PATCH", p, scimPatchHead+`[{"op":"replace","value":{"active":false}}]}`).want(t, "patch", http.StatusNotFound, "")
			do("DELETE", p, "").want(t, "delete", http.StatusNotFound, "")
			if u, _ := w.store.GetUser(ctx, other); u.Disabled() || u.Deleted() || u.ProvisionedBy != "" {
				t.Errorf("user %d was changed: %+v", other, u)
			}
		}
		// The other client sees none of okta's users, and its own are of its
		// issuer, by the attribute its configuration names.
		scimDo(t, w.a, tokenSCIMOther, "GET", "/Users/"+id, "").want(t, "another client's get", http.StatusNotFound, "")
		scimDo(t, w.a, tokenSCIMOther, "DELETE", "/Users/"+id, "").want(t, "another client's delete", http.StatusNotFound, "")
		if r := scimDo(t, w.a, tokenSCIMOther, "GET", "/Users", ""); r.doc["totalResults"] != float64(0) {
			t.Errorf("another client's list = %s", r.raw)
		}
		theirs := scimDo(t, w.a, tokenSCIMOther, "POST", "/Users", `{"userName":"pat.lee@example.com"}`).want(t, "the other client's create", http.StatusCreated, "")
		tn, _ := strconv.ParseInt(theirs.str("id"), 10, 64)
		if u, _ := w.store.GetUser(ctx, tn); u.Issuer == w.idp.URL || u.Subject != "pat.lee@example.com" || u.ProvisionedBy != "partner" {
			t.Errorf("the other client's user = %+v", u)
		}
		do("GET", "/Users/"+theirs.str("id"), "").want(t, "get the other client's user", http.StatusNotFound, "")
		// Somebody who signed in before is adopted with the row they have.
		adopted := do("POST", "/Users", scimUser("walk-in@example.com", "walk-in")).want(t, "adopt", http.StatusCreated, "")
		if adopted.str("id") != strconv.FormatInt(signedIn.ID, 10) {
			t.Errorf("adopting made user %s, want %d", adopted.str("id"), signedIn.ID)
		}
		if u, _ := w.store.GetUser(ctx, signedIn.ID); u.Role != meta.UserRoleViewer || u.ProvisionedBy != "okta" {
			t.Errorf("adopted user = %+v", u)
		}
	})

	t.Run("delete", func(t *testing.T) {
		do("DELETE", "/Users/"+id, "").want(t, "delete", http.StatusNoContent, "")
		do("GET", "/Users/"+id, "").want(t, "get after delete", http.StatusNotFound, "")
		do("DELETE", "/Users/"+id, "").want(t, "delete again", http.StatusNotFound, "")
		if r := do("GET", "/Users?filter="+url.QueryEscape(`externalId eq "00u-pat"`), ""); r.doc["totalResults"] != float64(0) {
			t.Errorf("a deleted user is listed: %s", r.raw)
		}
		u, _ := w.store.GetUser(ctx, n)
		if !u.Deleted() || !u.Disabled() || u.ProvisionedBy != "" {
			t.Errorf("deleted user row = %+v", u)
		}
		// Provisioned again, the row comes back with nothing it had.
		again := do("POST", "/Users", scimUser("pat@example.com", "00u-pat")).want(t, "create again", http.StatusCreated, "")
		if u, _ := w.store.GetUser(ctx, n); again.str("id") != id || u.Deleted() || u.Disabled() || u.Role != meta.UserRoleNone {
			t.Errorf("provisioned again = %s, row %+v", again.raw, u)
		}
	})

	audit := w.a.audit.String()
	for _, want := range []string{`"user_provision"`, `"user_provision_update"`, `"user_disable"`, `"user_enable"`, `"user_delete"`, `"scim:okta"`, `"scim:partner"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("the audit log has no %s", want)
		}
	}
	if strings.Contains(audit, "hunter2") || strings.Contains(w.a.logs.String(), "hunter2") {
		t.Errorf("a password reached the logs")
	}
	if code, body := w.a.get(t, "/metrics"); code != http.StatusOK || !strings.Contains(body, `stowhouse_scim_requests_total{client="okta",resource="Users",operation="create",status="201"}`) ||
		!strings.Contains(body, `stowhouse_scim_requests_total{client="okta",resource="Users",operation="patch",status="400"}`) {
		t.Errorf("metrics = %d, without the SCIM counters:\n%s", code, grepLines(body, "stowhouse_scim"))
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// provision creates a user through SCIM and returns their id.
func (w *scimWorld) provision(t *testing.T, token, userName, externalID string) string {
	t.Helper()
	return scimDo(t, w.a, token, "POST", "/Users", scimUser(userName, externalID)).want(t, "provision "+userName, http.StatusCreated, "").str("id")
}

func scimMembers(ids ...string) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf(`{"value":%q,"display":"somebody"}`, id)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// TestSCIMGroups drives every Groups operation over HTTP, and checks that
// a provisioned group is the client's to change and nobody else's, and a
// group made by hand nobody's but an admin's.
func TestSCIMGroups(t *testing.T) {
	w := startSCIM(t, 1)
	ctx := t.Context()
	do := func(method, path, body string) scimReply { return scimDo(t, w.a, tokenSCIM, method, path, body) }
	u1, u2, u3 := w.provision(t, tokenSCIM, "u1@example.com", "u1"), w.provision(t, tokenSCIM, "u2@example.com", "u2"), w.provision(t, tokenSCIM, "u3@example.com", "u3")
	theirs := w.provision(t, tokenSCIMOther, "p1@example.com", "p1")
	walkIn, err := w.store.UpsertSSOUser(ctx, meta.User{Issuer: w.idp.URL, Subject: "walk-in", Role: meta.UserRoleViewer}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// A group an admin made, with a member.
	code, body := w.adminAPI(t, http.MethodPost, "/api/v1/user-groups", `{"name":"by-hand","external_id":"hand-1"}`)
	var byHand struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &byHand); err != nil || code != http.StatusCreated {
		t.Fatalf("create a group by hand = %d %v\n%s", code, err, body)
	}
	hand := strconv.FormatInt(byHand.ID, 10)
	if code, body := w.adminAPI(t, http.MethodPut, "/api/v1/user-groups/"+hand+"/members/"+u1, ""); code/100 != 2 {
		t.Fatalf("add a member by hand = %d\n%s", code, body)
	}

	created := do("POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"payments","externalId":"00g-pay","members":`+scimMembers(u1, u2)+`}`).
		want(t, "create", http.StatusCreated, "")
	gid := created.str("id")
	if created.str("displayName") != "payments" || created.str("externalId") != "00g-pay" || !slices.Equal(created.members(), []string{u1, u2}) ||
		created.str("meta", "location") != w.a.url+"/scim/v2/Groups/"+gid || created.header.Get("Location") != created.str("meta", "location") ||
		!strings.Contains(created.raw, `"$ref":"`+w.a.url+`/scim/v2/Users/`+u1+`"`) {
		t.Fatalf("created = %s", created.raw)
	}
	empty := do("POST", "/Groups", `{"displayName":"empty"}`).want(t, "create without members", http.StatusCreated, "").str("id")

	t.Run("create refuses", func(t *testing.T) {
		do("POST", "/Groups", `{"displayName":"payments"}`).want(t, "a name in use", http.StatusConflict, "uniqueness")
		do("POST", "/Groups", `{"displayName":"payments-2","externalId":"00g-pay"}`).want(t, "an externalId in use", http.StatusConflict, "uniqueness")
		// A group made by hand is never taken over, by name or by external ID.
		do("POST", "/Groups", `{"displayName":"by-hand"}`).want(t, "the name of a group made by hand", http.StatusConflict, "uniqueness")
		do("POST", "/Groups", `{"displayName":"by-hand-2","externalId":"hand-1"}`).want(t, "the externalId of a group made by hand", http.StatusConflict, "uniqueness")
		do("POST", "/Groups", `{"externalId":"x"}`).want(t, "no displayName", http.StatusBadRequest, "invalidValue")
		do("POST", "/Groups", `{"displayName":" padded "}`).want(t, "a padded displayName", http.StatusBadRequest, "invalidValue")
		do("POST", "/Groups", `{"displayName":"x","members":"all"}`).want(t, "members of no list", http.StatusBadRequest, "invalidValue")
		for what, member := range map[string]string{"nobody": "999999", "another client's user": theirs, "somebody not provisioned": strconv.FormatInt(walkIn.ID, 10),
			"an id of another system": "2819c223-7f76-453a-919d-413861904646"} {
			do("POST", "/Groups", `{"displayName":"refused","members":`+scimMembers(u1, member)+`}`).want(t, "a member that is "+what, http.StatusBadRequest, "invalidValue")
		}
		// A refused create leaves no group behind.
		if r := do("GET", "/Groups?filter="+url.QueryEscape(`displayName eq "refused"`), ""); r.doc["totalResults"] != float64(0) {
			t.Errorf("a refused create left a group: %s", r.raw)
		}
		do("POST", "/Groups", `{"displayName":"refused"}`).want(t, "the name is free after the refusals", http.StatusCreated, "")
	})

	t.Run("get, list and filter", func(t *testing.T) {
		if r := do("GET", "/Groups/"+gid, "").want(t, "get", http.StatusOK, ""); !slices.Equal(r.members(), []string{u1, u2}) || r.str("meta", "resourceType") != "Group" {
			t.Errorf("get = %s", r.raw)
		}
		if r := do("GET", "/Groups/"+gid+"?excludedAttributes=members", "").want(t, "get without members", http.StatusOK, ""); strings.Contains(r.raw, "members") || r.str("displayName") != "payments" {
			t.Errorf("get with excludedAttributes=members = %s", r.raw)
		}
		if r := do("GET", "/Groups/"+empty, "").want(t, "get an empty group", http.StatusOK, ""); !strings.Contains(r.raw, `"members":[]`) {
			t.Errorf("an empty group = %s", r.raw)
		}
		all := do("GET", "/Groups?excludedAttributes=members", "").want(t, "list", http.StatusOK, "")
		if all.doc["totalResults"] != float64(3) || slices.Contains(all.ids(), hand) || strings.Contains(all.raw, "members") {
			t.Errorf("list = %s", all.raw)
		}
		for filter, want := range map[string][]string{
			`displayName eq "payments"`:                                   {gid},
			`displayName eq "by-hand"`:                                    {},
			`externalId eq "00g-pay"`:                                     {gid},
			`externalId eq "hand-1"`:                                      {},
			`members.value eq "` + u1 + `"`:                               {gid},
			`members[value eq "` + u2 + `"]`:                              {gid},
			`members.value eq "` + u3 + `"`:                               {},
			`members.value eq "not-an-id"`:                                {},
			`displayName eq "payments" and members.value eq "` + u3 + `"`: {},
			`displayName eq "empty" and externalId eq "00g-pay"`:          {},
			`id eq "` + gid + `"`:                                         {gid},
			`id eq "` + hand + `"`:                                        {},
		} {
			r := do("GET", "/Groups?filter="+url.QueryEscape(filter), "").want(t, filter, http.StatusOK, "")
			if !slices.Equal(r.ids(), want) || r.doc["totalResults"] != float64(len(want)) {
				t.Errorf("filter %s = %v (total %v), want %v", filter, r.ids(), r.doc["totalResults"], want)
			}
		}
		for _, filter := range []string{`displayName sw "pay"`, `members.display eq "x"`, `members[value eq "1" and type eq "User"]`, `displayName eq "a" or displayName eq "b"`, `displayName`} {
			do("GET", "/Groups?filter="+url.QueryEscape(filter), "").want(t, "filter "+filter, http.StatusBadRequest, "invalidFilter")
		}
		if r := do("GET", "/Groups?startIndex=2&count=1&excludedAttributes=members", "").want(t, "page", http.StatusOK, ""); len(r.ids()) != 1 || r.doc["totalResults"] != float64(3) || r.doc["startIndex"] != float64(2) {
			t.Errorf("page = %s", r.raw)
		}
	})

	members := func() []string { return do("GET", "/Groups/"+gid, "").want(t, "get", http.StatusOK, "").members() }
	t.Run("patch", func(t *testing.T) {
		for _, step := range []struct {
			name, ops string
			want      []string
		}{
			{"Okta adds a member", `[{"op":"add","path":"members","value":` + scimMembers(u3) + `}]`, []string{u1, u2, u3}},
			{"Okta adds a member again", `[{"op":"add","path":"members","value":` + scimMembers(u3) + `}]`, []string{u1, u2, u3}},
			{"Okta removes a member", `[{"op":"remove","path":"members[value eq \"` + u1 + `\"]"}]`, []string{u2, u3}},
			{"Okta removes somebody who is no member", `[{"op":"remove","path":"members[value eq \"` + u1 + `\"]"}]`, []string{u2, u3}},
			{"Entra adds a member", `[{"op":"Add","path":"members","value":[{"$ref":null,"value":"` + u1 + `"}]}]`, []string{u1, u2, u3}},
			{"Entra removes members", `[{"op":"Remove","path":"members","value":[{"$ref":null,"value":"` + u2 + `"},{"value":"` + u3 + `"}]}]`, []string{u1}},
			{"Okta replaces the members", `[{"op":"replace","path":"members","value":` + scimMembers(u2, u3) + `}]`, []string{u2, u3}},
			{"Okta renames", `[{"op":"replace","value":{"id":"` + gid + `","displayName":"payments-team"}}]`, []string{u2, u3}},
			{"every member removed", `[{"op":"remove","path":"members"}]`, []string{}},
			{"add and rename at once", `[{"op":"Replace","path":"displayName","value":"payments"},{"op":"Add","path":"members","value":` + scimMembers(u1, u2) + `}]`, []string{u1, u2}},
		} {
			do("PATCH", "/Groups/"+gid, scimPatchHead+step.ops+"}").want(t, step.name, http.StatusNoContent, "")
			if got := members(); !slices.Equal(got, step.want) {
				t.Fatalf("%s: members = %v, want %v", step.name, got, step.want)
			}
		}
		if r := do("PATCH", "/Groups/"+gid+"?attributes=displayName", scimPatchHead+`[{"op":"replace","path":"externalId","value":"00g-pay-2"}]}`).
			want(t, "patch that asks for attributes", http.StatusOK, ""); r.str("displayName") != "payments" || strings.Contains(r.raw, "members") {
			t.Errorf("patch with attributes = %s", r.raw)
		}
		for what, tc := range map[string]struct{ ops, scimType string }{
			"a member that is nobody":     {`[{"op":"add","path":"members","value":` + scimMembers("999999") + `}]`, "invalidValue"},
			"another client's user":       {`[{"op":"add","path":"members","value":` + scimMembers(theirs) + `}]`, "invalidValue"},
			"somebody not provisioned":    {`[{"op":"add","path":"members","value":` + scimMembers(strconv.FormatInt(walkIn.ID, 10)) + `}]`, "invalidValue"},
			"one good member and one bad": {`[{"op":"add","path":"members","value":` + scimMembers(u3, "999999") + `}]`, "invalidValue"},
			"a replace with a bad member": {`[{"op":"replace","path":"members","value":` + scimMembers("999999") + `}]`, "invalidValue"},
			"a remove by another filter":  {`[{"op":"remove","path":"members[display eq \"x\"]"}]`, "invalidPath"},
			"the displayName removed":     {`[{"op":"remove","path":"displayName"}]`, "invalidValue"},
			"an empty displayName":        {`[{"op":"replace","path":"displayName","value":""}]`, "invalidValue"},
		} {
			do("PATCH", "/Groups/"+gid, scimPatchHead+tc.ops+"}").want(t, what, http.StatusBadRequest, tc.scimType)
		}
		do("PATCH", "/Groups/"+gid, scimPatchHead+`[{"op":"replace","path":"displayName","value":"by-hand"}]}`).want(t, "renaming to a group made by hand", http.StatusConflict, "uniqueness")
		if got := members(); !slices.Equal(got, []string{u1, u2}) {
			t.Errorf("refused patches changed the members: %v", got)
		}
	})

	t.Run("replace", func(t *testing.T) {
		r := do("PUT", "/Groups/"+gid, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"payments","externalId":"00g-pay","members":`+scimMembers(u3)+`}`).
			want(t, "replace", http.StatusOK, "")
		if !slices.Equal(r.members(), []string{u3}) || r.str("externalId") != "00g-pay" {
			t.Errorf("replaced = %s", r.raw)
		}
		do("PUT", "/Groups/"+gid, `{"displayName":"payments","members":`+scimMembers(theirs)+`}`).want(t, "replace with another client's user", http.StatusBadRequest, "invalidValue")
		if r := do("PUT", "/Groups/"+gid, `{"displayName":"payments","externalId":"00g-pay"}`).want(t, "replace without members", http.StatusOK, ""); len(r.members()) != 0 {
			t.Errorf("replace without members = %s", r.raw)
		}
		do("PATCH", "/Groups/"+gid, scimPatchHead+`[{"op":"add","path":"members","value":`+scimMembers(u1, u2)+`}]}`).want(t, "members back", http.StatusNoContent, "")
	})

	t.Run("a group made by hand is not there for a client", func(t *testing.T) {
		do("GET", "/Groups/"+hand, "").want(t, "get", http.StatusNotFound, "")
		do("PUT", "/Groups/"+hand, `{"displayName":"taken"}`).want(t, "replace", http.StatusNotFound, "")
		do("PATCH", "/Groups/"+hand, scimPatchHead+`[{"op":"remove","path":"members"}]}`).want(t, "patch", http.StatusNotFound, "")
		do("DELETE", "/Groups/"+hand, "").want(t, "delete", http.StatusNotFound, "")
		g, err := w.store.GetUserGroup(ctx, byHand.ID)
		if err != nil || g.Name != "by-hand" || g.Members != 1 || g.ManagedBy != "" {
			t.Errorf("the group made by hand = %+v, %v", g, err)
		}
		// Nor is another client's group, or this client's for another.
		for _, p := range []string{"/Groups/" + gid, "/Groups/" + gid + "?excludedAttributes=members"} {
			scimDo(t, w.a, tokenSCIMOther, "GET", p, "").want(t, "another client's get", http.StatusNotFound, "")
		}
		scimDo(t, w.a, tokenSCIMOther, "PATCH", "/Groups/"+gid, scimPatchHead+`[{"op":"add","path":"members","value":`+scimMembers(theirs)+`}]}`).want(t, "another client's patch", http.StatusNotFound, "")
		scimDo(t, w.a, tokenSCIMOther, "DELETE", "/Groups/"+gid, "").want(t, "another client's delete", http.StatusNotFound, "")
		if r := scimDo(t, w.a, tokenSCIMOther, "GET", "/Groups", ""); r.doc["totalResults"] != float64(0) {
			t.Errorf("another client's list = %s", r.raw)
		}
	})

	t.Run("an admin reads a provisioned group, binds it and changes nothing else", func(t *testing.T) {
		if code, body := w.adminAPI(t, http.MethodGet, "/api/v1/user-groups/"+gid, ""); code != http.StatusOK || !strings.Contains(body, `"managed_by":"okta"`) {
			t.Errorf("admin get = %d\n%s", code, body)
		}
		if code, body := w.adminAPI(t, http.MethodGet, "/api/v1/user-groups/"+hand, ""); code != http.StatusOK || strings.Contains(body, "managed_by") {
			t.Errorf("admin get of a group made by hand = %d\n%s", code, body)
		}
		for what, req := range map[string][3]string{
			"rename":          {http.MethodPut, "/api/v1/user-groups/" + gid, `{"name":"mine-now"}`},
			"add a mapping":   {http.MethodPut, "/api/v1/user-groups/" + gid, `{"name":"payments","mappings":[{"claim_value":"everyone"}]}`},
			"add a member":    {http.MethodPut, "/api/v1/user-groups/" + gid + "/members/" + u3, ""},
			"remove a member": {http.MethodDelete, "/api/v1/user-groups/" + gid + "/members/" + u1, ""},
			"delete":          {http.MethodDelete, "/api/v1/user-groups/" + gid, ""},
		} {
			if code, body := w.adminAPI(t, req[0], req[1], req[2]); code != http.StatusConflict || !strings.Contains(body, `"read_only"`) {
				t.Errorf("admin %s of a provisioned group = %d, want 409 read_only\n%s", what, code, body)
			}
		}
		if got := members(); !slices.Equal(got, []string{u1, u2}) {
			t.Errorf("members after the admin's refused changes = %v", got)
		}
		if code, body := w.adminAPI(t, http.MethodPost, "/api/v1/role-bindings", `{"repository":"files","role":"reader","group_id":`+gid+`}`); code != http.StatusCreated {
			t.Errorf("bind a provisioned group = %d\n%s", code, body)
		}
		// A global role is never a binding: no group, provisioned or not,
		// can be bound to admin.
		for _, role := range []string{"admin", "viewer"} {
			if code, body := w.adminAPI(t, http.MethodPost, "/api/v1/role-bindings", `{"repository":"files","role":"`+role+`","group_id":`+gid+`}`); code != http.StatusBadRequest {
				t.Errorf("bind a group to %s = %d\n%s", role, code, body)
			}
		}
		// The web UI shows who manages it.
		g, _ := w.store.GetUserGroup(ctx, mustID(t, gid))
		if g.ManagedBy != "okta" || g.CreatedBy != "scim:okta" || len(g.Mappings) != 0 {
			t.Errorf("group row = %+v", g)
		}
	})

	t.Run("delete", func(t *testing.T) {
		do("DELETE", "/Groups/"+gid, "").want(t, "delete", http.StatusNoContent, "")
		do("GET", "/Groups/"+gid, "").want(t, "get after delete", http.StatusNotFound, "")
		do("DELETE", "/Groups/"+gid, "").want(t, "delete again", http.StatusNotFound, "")
		if code, body := w.adminAPI(t, http.MethodGet, "/api/v1/role-bindings", ""); code != http.StatusOK || strings.Contains(body, `"group_id":`+gid) {
			t.Errorf("role bindings after the group went = %d\n%s", code, body)
		}
		// The users stay.
		do("GET", "/Users/"+u1, "").want(t, "a member after the delete", http.StatusOK, "")
	})

	audit := w.a.audit.String()
	for _, want := range []string{`"user_group_create"`, `"user_group_update"`, `"user_group_member_add"`, `"user_group_member_remove"`, `"user_group_delete"`, `"scim:okta"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("the audit log has no %s", want)
		}
	}
}

func mustID(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// signIn signs the identity provider's current person in at r, and
// returns the status the callback answered and the session cookie, nil
// for a refused sign-in.
func (w *scimWorld) signIn(t *testing.T, r *running) (int, *http.Cookie) {
	t.Helper()
	resp := send(t, http.MethodGet, r.url+session.LoginPath+"?provider="+config.DefaultOIDCProvider, "", nil)
	login := respCookie(resp, "stowhouse-login")
	if resp.code != http.StatusFound || login == nil {
		t.Fatalf("login = %d to %q", resp.code, resp.header.Get("Location"))
	}
	resp = send(t, http.MethodGet, resp.header.Get("Location"), "", nil)
	cb, err := url.Parse(resp.header.Get("Location"))
	if err != nil || cb.Path == "" {
		t.Fatalf("the provider redirected to %q", resp.header.Get("Location"))
	}
	resp = send(t, http.MethodGet, r.url+cb.RequestURI(), "", nil, login)
	return resp.code, respCookie(resp, session.InsecureCookieName)
}

// withCookie sends a request with a session cookie and returns the status
// and the body.
func withCookie(t *testing.T, r *running, c *http.Cookie, method, path, body string, hdr ...string) (int, string) {
	t.Helper()
	return r.send(t, method, path, body, append(hdr, "Cookie", c.Name+"="+c.Value)...)
}

// scimEventually polls f until it is true, for the replica that learns of a
// token by polling.
func scimEventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("not within 20s: %s", what)
}

// TestSCIMEndToEnd is the life of a provisioned person on two replicas: an
// identity provider provisions them and a group, an admin binds the group
// to a repository, the person signs in through the same provider and is
// the user that was provisioned, makes a token and reads a file; the
// provider then deactivates them, and their session and their token are
// refused.
func TestSCIMEndToEnd(t *testing.T) {
	w := startSCIM(t, 2)
	ctx := t.Context()
	const file = "/repository/files/docs/readme.txt"
	if code, body := w.a.send(t, http.MethodPut, file, "hello", bearer(tokenSCIMWriter)...); code/100 != 2 {
		t.Fatalf("upload = %d\n%s", code, body)
	}

	pat := w.provision(t, tokenSCIM, "pat@example.com", "pat-sub")
	patID := mustID(t, pat)
	group := scimDo(t, w.b, tokenSCIM, "POST", "/Groups", `{"displayName":"payments","externalId":"00g-pay","members":`+scimMembers(pat)+`}`).
		want(t, "create the group on the other replica", http.StatusCreated, "").str("id")
	// A group named as the admin group of the configuration is a group of
	// users and no more: it makes nobody an admin.
	scimDo(t, w.a, tokenSCIM, "POST", "/Groups", `{"displayName":"admins","members":`+scimMembers(pat)+`}`).want(t, "a group called admins", http.StatusCreated, "")

	w.idp.SetPerson("pat-sub", map[string]any{"name": "Pat Lee", "email": "pat@example.com", "groups": []string{"everyone"}})
	// Provisioned, in a group, and the group gives nothing yet: the person
	// may not sign in, and is not disabled for trying.
	if code, c := w.signIn(t, w.b); code != http.StatusForbidden || c != nil {
		t.Fatalf("sign-in before any binding = %d, cookie %v", code, c)
	}
	if u, _ := w.store.GetUser(ctx, patID); u.Disabled() || u.Role != meta.UserRoleNone {
		t.Fatalf("the user after a refused sign-in = %+v", u)
	}

	if code, body := w.adminAPI(t, http.MethodPost, "/api/v1/role-bindings", `{"repository":"files","role":"reader","group_id":`+group+`}`); code != http.StatusCreated {
		t.Fatalf("bind the group = %d\n%s", code, body)
	}
	code, cookie := w.signIn(t, w.b)
	if code != http.StatusSeeOther || cookie == nil {
		t.Fatalf("sign-in with the group bound = %d, cookie %v\n%s", code, cookie, w.b.logs.String())
	}
	// The person who signed in is the user that was provisioned: one row.
	var me struct {
		UserID    int64  `json:"user_id"`
		Role      string `json:"role"`
		CSRFToken string `json:"csrf_token"`
	}
	code, body := withCookie(t, w.a, cookie, http.MethodGet, "/api/v1/me", "")
	if err := json.Unmarshal([]byte(body), &me); err != nil || code != http.StatusOK || me.UserID != patID || me.Role != "none" {
		t.Fatalf("me = %d %v, want user %d with role none\n%s", code, err, patID, body)
	}
	if us, _ := w.store.ListUsers(ctx, 0, 10); len(us) != 1 || us[0].ProvisionedBy != "okta" || us[0].LastSignInAt.IsZero() {
		t.Fatalf("users = %+v, want the one provisioned user, signed in", us)
	}
	for _, path := range []string{"/api/v1/users", "/api/v1/user-groups", "/api/v1/role-bindings"} {
		if code, body := withCookie(t, w.a, cookie, http.MethodGet, path, ""); code != http.StatusForbidden {
			t.Errorf("GET %s as the provisioned person = %d, want 403\n%s", path, code, body)
		}
	}

	mint := func(c *http.Cookie, csrf, name string) (int, string) {
		code, body := withCookie(t, w.a, c, http.MethodPost, "/api/v1/tokens", `{"name":"`+name+`","repositories":["files"],"scopes":["read"]}`,
			"Content-Type", "application/json", session.CSRFHeader, csrf, "Origin", w.cfg.Server.BaseURL)
		var minted struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal([]byte(body), &minted)
		if minted.Token == "" {
			t.Logf("mint %s = %d %s", name, code, body)
		}
		return code, minted.Token
	}
	code, token := mint(cookie, me.CSRFToken, "pat-laptop")
	if code != http.StatusCreated || token == "" {
		t.Fatalf("mint a personal token = %d", code)
	}
	read := func(r *running, tok string) int { code, _ := r.get(t, file, bearer(tok)...); return code }
	if code := read(w.a, token); code != http.StatusOK {
		t.Fatalf("read with the personal token = %d", code)
	}
	scimEventually(t, "the other replica knows the token", func() bool { return read(w.b, token) == http.StatusOK })
	if code, _ := w.a.get(t, "/repository/other/docs/readme.txt", bearer(token)...); code == http.StatusOK {
		t.Errorf("read of a repository the group is not bound to = %d", code)
	}

	// The identity provider deactivates the person, as Entra ID writes it.
	scimDo(t, w.a, tokenSCIM, "PATCH", "/Users/"+pat, scimPatchHead+`[{"op":"Replace","path":"active","value":"False"}]}`).want(t, "deactivate", http.StatusOK, "")
	for _, r := range []*running{w.a, w.b} {
		if code, body := withCookie(t, r, cookie, http.MethodGet, "/api/v1/me", ""); code != http.StatusUnauthorized {
			t.Errorf("the session after the deactivation = %d, want 401 at the next request on every replica\n%s", code, body)
		}
	}
	if code := read(w.a, token); code != http.StatusUnauthorized {
		t.Errorf("the personal token after the deactivation = %d, want 401", code)
	}
	scimEventually(t, "the other replica refuses the token", func() bool { return read(w.b, token) == http.StatusUnauthorized })
	if code, c := w.signIn(t, w.b); code != http.StatusForbidden || c != nil {
		t.Errorf("sign-in while deactivated = %d, cookie %v", code, c)
	}
	if u, _ := w.store.GetUser(ctx, patID); !u.Disabled() {
		t.Errorf("the user after the deactivation = %+v", u)
	}

	// Activated again, the person signs in afresh; what they had is gone.
	scimDo(t, w.b, tokenSCIM, "PATCH", "/Users/"+pat, scimPatchHead+`[{"op":"replace","value":{"active":true}}]}`).want(t, "activate", http.StatusOK, "")
	if code, _ := withCookie(t, w.a, cookie, http.MethodGet, "/api/v1/me", ""); code != http.StatusUnauthorized {
		t.Errorf("the old session after the activation = %d", code)
	}
	if code := read(w.a, token); code != http.StatusUnauthorized {
		t.Errorf("the old token after the activation = %d", code)
	}
	code, cookie = w.signIn(t, w.a)
	if code != http.StatusSeeOther || cookie == nil {
		t.Fatalf("sign-in after the activation = %d", code)
	}
	code, body = withCookie(t, w.b, cookie, http.MethodGet, "/api/v1/me", "")
	if err := json.Unmarshal([]byte(body), &me); err != nil || code != http.StatusOK || me.UserID != patID || me.Role != "none" {
		t.Fatalf("me after the activation = %d %v\n%s", code, err, body)
	}
	code, token = mint(cookie, me.CSRFToken, "pat-laptop-2")
	if code != http.StatusCreated || read(w.a, token) != http.StatusOK {
		t.Fatalf("mint and read after the activation = %d", code)
	}

	// Out of the group, the person has nothing at their next request.
	scimDo(t, w.a, tokenSCIM, "PATCH", "/Groups/"+group, scimPatchHead+`[{"op":"remove","path":"members[value eq \"`+pat+`\"]"}]}`).want(t, "leave the group", http.StatusNoContent, "")
	if code := read(w.a, token); code == http.StatusOK {
		t.Errorf("read after leaving the group = %d", code)
	}
	for _, r := range []*running{w.a, w.b} {
		if code, _ := withCookie(t, r, cookie, http.MethodGet, "/api/v1/me", ""); code != http.StatusUnauthorized {
			t.Errorf("the session after leaving the only group that gave anything = %d, want 401", code)
		}
	}
	scimEventually(t, "the other replica refuses the token of somebody out of the group", func() bool { return read(w.b, token) != http.StatusOK })

	// Deleted at the identity provider: gone for the client, kept for the
	// audit log, and no sign-in.
	scimDo(t, w.a, tokenSCIM, "PATCH", "/Groups/"+group, scimPatchHead+`[{"op":"add","path":"members","value":`+scimMembers(pat)+`}]}`).want(t, "join again", http.StatusNoContent, "")
	if code := read(w.a, token); code != http.StatusOK {
		t.Errorf("read after joining the group again = %d", code)
	}
	scimDo(t, w.a, tokenSCIM, "DELETE", "/Users/"+pat, "").want(t, "delete", http.StatusNoContent, "")
	if code := read(w.a, token); code != http.StatusUnauthorized {
		t.Errorf("the token after the delete = %d, want 401", code)
	}
	if code, c := w.signIn(t, w.a); code != http.StatusForbidden || c != nil {
		t.Errorf("sign-in after the delete = %d, cookie %v", code, c)
	}
	if u, _ := w.store.GetUser(ctx, patID); !u.Deleted() || !u.Disabled() {
		t.Errorf("the user after the delete = %+v", u)
	}
	if r := scimDo(t, w.a, tokenSCIM, "GET", "/Groups/"+group, ""); len(r.members()) != 0 {
		t.Errorf("the group after its member was deleted = %s", r.raw)
	}

	audit := w.a.audit.String() + w.b.audit.String()
	for _, want := range []string{`"user_provision"`, `"user_disable"`, `"token_revoke"`, `"user_enable"`, `"user_delete"`, `"scim:okta"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("the audit log has no %s", want)
		}
	}
	if strings.Contains(audit, token) || strings.Contains(w.a.logs.String()+w.b.logs.String(), tokenSCIM) {
		t.Errorf("a token reached the logs")
	}
}

// TestSCIMRateLimit checks that wrong tokens at the endpoint spend the
// failure budget of every other one, and are then answered 429 in the
// protocol's shape.
func TestSCIMRateLimit(t *testing.T) {
	w := startSCIM(t, 1)
	for i := 0; i < 3*auth.DefaultFailureBurst; i++ {
		r := scimDo(t, w.a, "stw_guess-"+strconv.Itoa(i), "GET", "/Users", "")
		if r.code == http.StatusTooManyRequests {
			if r.header.Get("Retry-After") == "" {
				t.Errorf("429 without Retry-After")
			}
			// The limit holds for a right token from the same address too.
			scimDo(t, w.a, "stw_guess-again", "GET", "/Users", "").want(t, "after the limit", http.StatusTooManyRequests, "")
			return
		}
		if r.code != http.StatusUnauthorized {
			t.Fatalf("a wrong token = %d\n%s", r.code, r.raw)
		}
	}
	t.Fatalf("no 429 after %d wrong tokens", 3*auth.DefaultFailureBurst)
}
