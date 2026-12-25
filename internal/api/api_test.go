package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	secretEnv = "STOWHOUSE_API_TEST_OIDC_SECRET" //nolint:gosec // The name of a variable, not a secret.
	secret    = "api-test-secret"
	// tokenAdmin has scopes read and admin; tokenRead only read.
	tokenAdmin = "stw_api_test_admin_token_0123456789abcdefghijklmn" //nolint:gosec // Test token.
	tokenRead  = "stw_api_test_read_token_0123456789abcdefghijklmno" //nolint:gosec // Test token.
	// tokenViewer has only the viewer scope: the admin API's reads.
	tokenViewer = "stw_api_test_viewer_token_0123456789abcdefghijklm" //nolint:gosec // Test token.
	// publicUpstream is a public address literal, so the write-time
	// address check needs no DNS.
	publicUpstream = "https://93.184.215.14/"
	hostile        = "\"><script>alert('x')</script>é "
)

// fileRepos is the repositories: block of the test configuration file.
const fileRepos = `repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org/", artifact_hosts: []}
    policy: [week]
`

// baseConfig is the test configuration without its repositories: block.
func baseConfig(t *testing.T, baseURL, issuer string, ui bool) string {
	t.Helper()
	return fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %q}
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_API_TEST_DSN, schema: public}
osv: {enabled: true, url: "http://127.0.0.1:1", ecosystems: [npm, PyPI]}
audit: {output: stderr}
auth:
  anonymous_read: false
  agent_runs: {enabled: true}
  tokens:
    - {name: automation, sha256: %s, repositories: ["*"], scopes: [read, admin]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: dashboards, sha256: %s, repositories: ["*"], scopes: [viewer]}
policy:
  rules:
    - {name: week, type: min-age, min_age: 7d}
runtime_repositories: {enabled: true, poll_interval: 1h}
query: {enabled: true}
replication: {source: true, serve_config: true}
ui:
  enabled: %v
  oidc:
    issuer: %q
    client_id: stowhouse
    client_secret_env: %s
    admin_groups: [admins]
    viewer_groups: [viewers]
`, baseURL, filepath.Join(t.TempDir(), "blobs"), auth.Hash(tokenAdmin), auth.Hash(tokenRead), auth.Hash(tokenViewer), ui, issuer, secretEnv)
}

// env is a running Server behind httptest with the fake identity provider
// and an in-memory store.
type env struct {
	url   string
	store *testutil.Store
	idp   *testutil.OIDCProvider
	srv   *server.Server
	// ui is whether the admin API is on; every response to it is held
	// to the OpenAPI document (checkContract).
	ui bool
	// auditLog holds the audit log lines.
	auditLog *lockedBuffer
}

// lockedBuffer is a bytes.Buffer safe for concurrent writers.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func newEnv(t *testing.T, ui bool) *env {
	t.Helper()
	return newEnvWith(t, ui, "")
}

// newEnvWith is newEnv with more top-level configuration appended.
func newEnvWith(t *testing.T, ui bool, more string) *env {
	t.Helper()
	return newEnvEdit(t, ui, func(c string) string { return c + more })
}

// newEnvEdit is newEnv with the configuration file edited by edit.
func newEnvEdit(t *testing.T, ui bool, edit func(string) string) *env {
	t.Helper()
	return newEnvStore(t, ui, edit, func(s *testutil.Store) meta.Store { return s })
}

// newEnvStore is newEnvEdit with the store the server uses made by wrap.
func newEnvStore(t *testing.T, ui bool, edit func(string) string, wrap func(*testutil.Store) meta.Store) *env {
	t.Helper()
	t.Setenv(secretEnv, secret)
	e := &env{store: testutil.NewStore(), idp: testutil.NewOIDCProvider(t, secret, false), ui: ui, auditLog: &lockedBuffer{}}
	ts := httptest.NewUnstartedServer(nil)
	e.url = "http://" + ts.Listener.Addr().String()
	cfg, err := config.Parse(strings.NewReader(edit(baseConfig(t, e.url, e.idp.URL, ui) + fileRepos)))
	if err != nil {
		t.Fatal(err)
	}
	e.srv, err = server.New(t.Context(), server.Options{
		Config: cfg, Version: "test", AuditOutput: e.auditLog,
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return wrap(e.store), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = e.srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		_ = e.srv.Close(context.Background())
	})
	return e
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// signIn signs in through the fake provider as subject in group and
// returns the session cookie and its CSRF token.
func (e *env) signIn(t *testing.T, subject, group string) (*http.Cookie, string) {
	t.Helper()
	e.idp.SetPerson(subject, map[string]any{"groups": []string{group}})
	resp := e.do(t, http.MethodGet, session.LoginPath, nil, nil)
	login := cookie(resp, "stowhouse-login")
	resp = e.doURL(t, http.MethodGet, resp.Header.Get("Location"), nil, nil)
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || login == nil {
		t.Fatalf("sign-in did not reach the callback: %v", err)
	}
	resp = e.do(t, http.MethodGet, cb.RequestURI(), nil, nil, login)
	sc := cookie(resp, session.InsecureCookieName)
	if resp.StatusCode != http.StatusSeeOther || sc == nil {
		t.Fatalf("callback = %d, no session cookie", resp.StatusCode)
	}
	var me struct {
		Role      string `json:"role"`
		CSRFToken string `json:"csrf_token"`
	}
	if r := e.do(t, http.MethodGet, "/api/v1/me", nil, nil, sc); r.StatusCode != http.StatusOK || decode(t, r, &me) != nil || me.Role == "" {
		t.Fatalf("me after sign-in = %d %+v", r.StatusCode, me)
	}
	return sc, me.CSRFToken
}

func cookie(resp *reply, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// do sends a request to path; body is JSON-encoded unless it is a string.
func (e *env) do(t *testing.T, method, path string, hdr map[string]string, body any, cookies ...*http.Cookie) *reply {
	t.Helper()
	return e.doURL(t, method, e.url+path, hdr, body, cookies...)
}

func (e *env) doURL(t *testing.T, method, target string, hdr map[string]string, body any, cookies ...*http.Cookie) *reply {
	t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
			continue
		}
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := &reply{StatusCode: resp.StatusCode, Header: resp.Header, Body: b, cookies: resp.Cookies()}
	if e.ui {
		e.checkContract(t, method, target, out)
	}
	return out
}

// reply is a response read in full.
type reply struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	cookies    []*http.Cookie
}

func (r *reply) Cookies() []*http.Cookie { return r.cookies }

func decode(t *testing.T, resp *reply, v any) error {
	t.Helper()
	return json.Unmarshal(resp.Body, v)
}

func body(resp *reply) string { return string(resp.Body) }

func admin() map[string]string { return map[string]string{"Authorization": "Bearer " + tokenAdmin} }

func with(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// expect checks a response's status and, for an error, its field; every
// API response is no-store.
func expect(t *testing.T, what string, resp *reply, status int, field string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Errorf("%s: %d, want %d: %s", what, resp.StatusCode, status, body(resp))
		return
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("%s: Cache-Control %q", what, cc)
	}
	if status < 400 {
		return
	}
	var e struct {
		Error string `json:"error"`
		Field string `json:"field"`
	}
	if err := decode(t, resp, &e); err != nil || e.Error == "" || e.Field != field {
		t.Errorf("%s: error body %q (%v), want field %q", what, body(resp), err, field)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("%s: Content-Type %q", what, ct)
	}
}

func npm2(upstream string) map[string]any {
	return map[string]any{"name": "npm2", "format": "npm", "type": "proxy", "upstream": map[string]any{"url": upstream}}
}

func TestAPINotMountedWithUIOff(t *testing.T) {
	e := newEnv(t, false)
	for _, p := range []string{"/api/v1/me", "/api/v1/repositories"} {
		if r := e.do(t, http.MethodGet, p, admin(), nil); r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s with the UI off = %d, want 404", p, r.StatusCode)
		}
	}
	if e.srv.API() != nil {
		t.Error("API() is not nil with the UI off")
	}
}

func TestAuthentication(t *testing.T) {
	e := newEnv(t, true)
	adminCookie, adminCSRF := e.signIn(t, "alice", "admins")
	viewerCookie, _ := e.signIn(t, "victor", "viewers")

	r := e.do(t, http.MethodGet, "/api/v1/me", nil, nil)
	expect(t, "anonymous", r, http.StatusUnauthorized, "")
	if !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Bearer ") {
		t.Errorf("401 challenge %q", r.Header.Get("WWW-Authenticate"))
	}
	expect(t, "wrong token", e.do(t, http.MethodGet, "/api/v1/me", map[string]string{"Authorization": "Bearer stw_nope"}, nil), http.StatusUnauthorized, "")
	expect(t, "token without the admin scope", e.do(t, http.MethodGet, "/api/v1/repositories", map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
	expect(t, "token without the admin scope writes", e.do(t, http.MethodPost, "/api/v1/repositories", map[string]string{"Authorization": "Bearer " + tokenRead}, npm2(publicUpstream)), http.StatusForbidden, "")
	for _, p := range []string{"/api/v1/rules", "/api/v1/rules/week", "/api/v1/changes"} {
		expect(t, "token without the admin scope GET "+p, e.do(t, http.MethodGet, p, map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
	}
	expect(t, "token without the admin scope creates a rule", e.do(t, http.MethodPost, "/api/v1/rules", map[string]string{"Authorization": "Bearer " + tokenRead}, ageRule("72h")), http.StatusForbidden, "")
	expect(t, "anonymous unknown path", e.do(t, http.MethodGet, "/api/v1/nope", nil, nil), http.StatusUnauthorized, "")
	expect(t, "unknown path", e.do(t, http.MethodGet, "/api/v1/nope", admin(), nil), http.StatusNotFound, "")

	type me struct {
		Principal, Role, Auth string
		CanWrite              bool   `json:"can_write"`
		CSRFToken             string `json:"csrf_token"`
	}
	for _, tc := range []struct {
		name    string
		hdr     map[string]string
		cookies []*http.Cookie
		want    me
	}{
		{"admin session", nil, []*http.Cookie{adminCookie}, me{"alice", "admin", "session", true, adminCSRF}},
		{"viewer session", nil, []*http.Cookie{viewerCookie}, me{"victor", "viewer", "session", false, ""}},
		{"admin token", admin(), nil, me{"automation", "admin", "token", true, ""}},
		{"token wins over cookie", admin(), []*http.Cookie{viewerCookie}, me{"automation", "admin", "token", true, ""}},
	} {
		r := e.do(t, http.MethodGet, "/api/v1/me", tc.hdr, nil, tc.cookies...)
		expect(t, tc.name, r, http.StatusOK, "")
		var got me
		if err := decode(t, r, &got); err != nil {
			t.Fatal(err)
		}
		if tc.want.Role == "viewer" {
			got.CSRFToken = "" // present, but random
		}
		if got != tc.want {
			t.Errorf("%s: me = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestRepositoryLifecycle drives create, read, replace, delete, history
// and export with the admin token, which needs no CSRF token.
func TestRepositoryLifecycle(t *testing.T) {
	e := newEnv(t, true)
	h := with(admin(), "Origin", "https://elsewhere.example") // bearer requests skip the origin check

	var list struct {
		Repositories []struct {
			Name, Source string
			Version      int64
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/repositories", h, nil)
	if expect(t, "list", r, http.StatusOK, ""); decode(t, r, &list) != nil || len(list.Repositories) != 1 || list.Repositories[0].Source != "file" {
		t.Fatalf("list = %s", body(r))
	}
	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm", h, nil)
	if expect(t, "get file repository", r, http.StatusOK, ""); r.Header.Get("ETag") != "" {
		t.Errorf("file repository has ETag %q", r.Header.Get("ETag"))
	}

	r = e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream))
	expect(t, "create", r, http.StatusCreated, "")
	tag := r.Header.Get("ETag")
	var created struct {
		Name, Source string
		Version      int64
		CreatedBy    string `json:"created_by"`
	}
	if err := decode(t, r, &created); err != nil || created.Source != "runtime" || created.CreatedBy != "automation" ||
		tag != `"`+strconv.FormatInt(created.Version, 10)+`"` || r.Header.Get("Location") != "/api/v1/repositories/npm2" {
		t.Fatalf("create = %s, ETag %q, Location %q (%v)", body(r), tag, r.Header.Get("Location"), err)
	}
	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm2", h, nil)
	if expect(t, "get", r, http.StatusOK, ""); r.Header.Get("ETag") != tag {
		t.Errorf("GET ETag %q, want %q", r.Header.Get("ETag"), tag)
	}
	var effective struct{ Config json.RawMessage }
	if err := decode(t, r, &effective); err != nil {
		t.Fatal(err)
	}

	expect(t, "create again", e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream)), http.StatusConflict, "")
	fileName := npm2(publicUpstream)
	fileName["name"] = "npm"
	expect(t, "create over a file repository", e.do(t, http.MethodPost, "/api/v1/repositories", h, fileName), http.StatusBadRequest, "name")
	expect(t, "loopback upstream", e.do(t, http.MethodPost, "/api/v1/repositories", h, func() map[string]any {
		s := npm2("http://127.0.0.1:8080/")
		s["name"] = "npm3"
		return s
	}()), http.StatusBadRequest, "upstream.url")
	expect(t, "metadata address upstream", e.do(t, http.MethodPost, "/api/v1/repositories", h, func() map[string]any {
		s := npm2("http://169.254.169.254/")
		s["name"] = "npm3"
		return s
	}()), http.StatusBadRequest, "upstream.url")
	expect(t, "unknown field", e.do(t, http.MethodPost, "/api/v1/repositories", h,
		`{"name":"npm3","format":"npm","type":"proxy","upstream":{"url":"`+publicUpstream+`"},"bogus":1}`), http.StatusBadRequest, "")
	expect(t, "invalid JSON", e.do(t, http.MethodPost, "/api/v1/repositories", h, `{"name":`), http.StatusBadRequest, "")
	expect(t, "bad name", e.do(t, http.MethodPost, "/api/v1/repositories", h, func() map[string]any {
		s := npm2(publicUpstream)
		s["name"] = "Bad Name"
		return s
	}()), http.StatusBadRequest, "name")
	expect(t, "not JSON", e.do(t, http.MethodPost, "/api/v1/repositories", with(h, "Content-Type", "text/plain"), "x"), http.StatusUnsupportedMediaType, "")
	expect(t, "body over 64 KiB", e.do(t, http.MethodPost, "/api/v1/repositories", h,
		`{"name":"`+strings.Repeat("a", api.MaxBodyBytes)+`"}`), http.StatusRequestEntityTooLarge, "")

	update := npm2(publicUpstream)
	update["policy"] = []string{}
	update["upstream"] = map[string]any{"url": publicUpstream, "timeout": "45s"}
	expect(t, "update without If-Match", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", h, update), http.StatusPreconditionRequired, "If-Match")
	expect(t, "update with If-Match *", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", "*"), update), http.StatusPreconditionRequired, "If-Match")
	expect(t, "update with a malformed If-Match", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", `W/"x"`), update), http.StatusBadRequest, "If-Match")
	stale := `"` + strconv.FormatInt(created.Version+1000, 10) + `"`
	expect(t, "update with a stale If-Match", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", stale), update), http.StatusPreconditionFailed, "If-Match")
	renamed := npm2(publicUpstream)
	renamed["name"] = "other"
	expect(t, "update renaming", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", tag), renamed), http.StatusBadRequest, "name")
	expect(t, "update of a file repository", e.do(t, http.MethodPut, "/api/v1/repositories/npm", with(h, "If-Match", `"1"`), update), http.StatusConflict, "")
	expect(t, "update of a missing repository", e.do(t, http.MethodPut, "/api/v1/repositories/missing", with(h, "If-Match", `"1"`), func() map[string]any {
		s := npm2(publicUpstream)
		delete(s, "name")
		return s
	}()), http.StatusNotFound, "")
	r = e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", tag), update)
	expect(t, "update", r, http.StatusOK, "")
	newTag := r.Header.Get("ETag")
	if newTag == "" || newTag == tag {
		t.Fatalf("update ETag %q after %q", newTag, tag)
	}
	other := npm2(publicUpstream)
	other["policy"] = []string{"week"}
	expect(t, "update with the old version", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", tag), other), http.StatusPreconditionFailed, "If-Match")
	// The same update retried with the old version was applied already:
	// 200 with the current ETag, and no new version.
	r = e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", tag), update)
	expect(t, "update retried with the old version", r, http.StatusOK, "")
	if got := r.Header.Get("ETag"); got != newTag {
		t.Errorf("retried update ETag %q, want %q", got, newTag)
	}

	// Export round-trips through the file's own parser and validation.
	r = e.do(t, http.MethodGet, "/api/v1/export/repositories", h, nil)
	expect(t, "export", r, http.StatusOK, "")
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Errorf("export Content-Type %q", ct)
	}
	if cd := r.Header.Get("Content-Disposition"); cd != `attachment; filename="repositories.yaml"` {
		t.Errorf("export Content-Disposition %q", cd)
	}
	exported := body(r)
	cfg, err := config.Parse(strings.NewReader(strings.Replace(baseConfig(t, e.url, e.idp.URL, true), "runtime_repositories: {enabled: true, poll_interval: 1h}\n", "", 1) + exported))
	if err != nil {
		t.Fatalf("exported YAML does not load as configuration: %v\n%s", err, exported)
	}
	got, ok := cfg.Repository("npm2")
	if !ok {
		t.Fatalf("export lacks npm2:\n%s", exported)
	}
	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm2", h, nil)
	if err := decode(t, r, &effective); err != nil {
		t.Fatal(err)
	}
	want, err := config.ParseRepositoryJSON(effective.Config)
	if err != nil {
		t.Fatal(err)
	}
	if gj, _ := config.MarshalRepositoryJSON(got); !bytes.Equal(gj, mustJSON(t, want)) {
		t.Errorf("exported repository\n%s\nis not the effective one\n%s", gj, mustJSON(t, want))
	}
	if got.Upstream.Timeout.Std() != 45*time.Second {
		t.Errorf("exported timeout %v, want the updated 45s", got.Upstream.Timeout)
	}

	expect(t, "delete without If-Match", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", h, nil), http.StatusPreconditionRequired, "If-Match")
	expect(t, "delete with a stale If-Match", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(h, "If-Match", tag), nil), http.StatusPreconditionFailed, "If-Match")
	expect(t, "delete of a file repository", e.do(t, http.MethodDelete, "/api/v1/repositories/npm", with(h, "If-Match", `"1"`), nil), http.StatusConflict, "")
	expect(t, "delete", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(h, "If-Match", strings.Trim(newTag, `"`)), nil), http.StatusNoContent, "")
	expect(t, "get after delete", e.do(t, http.MethodGet, "/api/v1/repositories/npm2", h, nil), http.StatusNotFound, "")
	expect(t, "delete again", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(h, "If-Match", newTag), nil), http.StatusNotFound, "")

	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm2/history", h, nil)
	expect(t, "history", r, http.StatusOK, "")
	var hist struct {
		Changes []struct{ Action, Actor string }
	}
	if err := decode(t, r, &hist); err != nil || len(hist.Changes) != 3 || hist.Changes[0].Action != meta.ChangeDelete ||
		hist.Changes[2].Action != meta.ChangeCreate || hist.Changes[0].Actor != "automation" {
		t.Errorf("history = %s", body(r))
	}
	expect(t, "history of a file repository", e.do(t, http.MethodGet, "/api/v1/repositories/npm/history", h, nil), http.StatusOK, "")
	expect(t, "history of nothing", e.do(t, http.MethodGet, "/api/v1/repositories/never/history", h, nil), http.StatusNotFound, "")
	expect(t, "history limit", e.do(t, http.MethodGet, "/api/v1/repositories/npm2/history?limit=x", h, nil), http.StatusBadRequest, "limit")
}

func mustJSON(t *testing.T, r config.Repository) []byte {
	t.Helper()
	b, err := config.MarshalRepositoryJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestViewerAndCSRF checks a viewer may read but not write or export, and
// that cookie writes need the CSRF token and this site's origin while
// bearer writes do not.
func TestViewerAndCSRF(t *testing.T) {
	e := newEnv(t, true)
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	adminC, adminCSRF := e.signIn(t, "alice", "admins")
	same := map[string]string{"Origin": e.url, session.CSRFHeader: viewerCSRF}

	for _, p := range []string{"/api/v1/repositories", "/api/v1/repositories/npm", "/api/v1/repositories/npm/packages",
		"/api/v1/repositories/npm/versions?package=x", "/api/v1/repositories/npm/history", "/api/v1/audit", "/api/v1/osv",
		"/api/v1/rules", "/api/v1/rules/week", "/api/v1/rules/week/history", "/api/v1/changes"} {
		expect(t, "viewer GET "+p, e.do(t, http.MethodGet, p, nil, nil, viewer), http.StatusOK, "")
	}
	expect(t, "viewer export", e.do(t, http.MethodGet, "/api/v1/export/repositories", nil, nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer export rules", e.do(t, http.MethodGet, "/api/v1/export/rules", nil, nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer create rule", e.do(t, http.MethodPost, "/api/v1/rules", same, ageRule("72h"), viewer), http.StatusForbidden, "")
	expect(t, "viewer update rule", e.do(t, http.MethodPut, "/api/v1/rules/age", with(same, "If-Match", `"1"`), ageRule("72h"), viewer), http.StatusForbidden, "")
	expect(t, "viewer delete rule", e.do(t, http.MethodDelete, "/api/v1/rules/age", with(same, "If-Match", `"1"`), nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer delete rule without If-Match", e.do(t, http.MethodDelete, "/api/v1/rules/age", same, nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer restore repository", e.do(t, http.MethodPost, "/api/v1/repositories/npm2/history/1/restore", same, nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer restore rule", e.do(t, http.MethodPost, "/api/v1/rules/age/history/1/restore", with(same, "If-Match", `"1"`), nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer create", e.do(t, http.MethodPost, "/api/v1/repositories", same, npm2(publicUpstream), viewer), http.StatusForbidden, "")
	expect(t, "viewer update", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(same, "If-Match", `"1"`), npm2(publicUpstream), viewer), http.StatusForbidden, "")
	expect(t, "viewer delete", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(same, "If-Match", `"1"`), nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer delete without If-Match", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", same, nil, viewer), http.StatusForbidden, "")

	good := map[string]string{"Origin": e.url, session.CSRFHeader: adminCSRF}
	for _, tc := range []struct {
		name string
		hdr  map[string]string
	}{
		{"no CSRF token", map[string]string{"Origin": e.url}},
		{"wrong CSRF token", with(good, session.CSRFHeader, adminCSRF+"x")},
		{"another session's CSRF token", with(good, session.CSRFHeader, viewerCSRF)},
		{"cross-site origin", with(good, "Origin", "https://evil.example")},
		{"no origin or referer", with(good, "Origin", "")},
		{"cross-site referer", with(good, "Origin", "", "Referer", "https://evil.example/x")},
	} {
		expect(t, "admin cookie create, "+tc.name, e.do(t, http.MethodPost, "/api/v1/repositories", tc.hdr, npm2(publicUpstream), adminC), http.StatusForbidden, "")
	}
	if list, _ := e.srv.Admin().List(t.Context()); len(list) != 1 {
		t.Fatalf("a refused request created a repository: %+v", list)
	}
	expect(t, "admin cookie create with token and same-site referer", e.do(t, http.MethodPost, "/api/v1/repositories",
		with(good, "Origin", "", "Referer", e.url+"/ui/"), npm2(publicUpstream), adminC), http.StatusCreated, "")
	r := e.do(t, http.MethodGet, "/api/v1/repositories/npm2", nil, nil, adminC)
	expect(t, "admin cookie get", r, http.StatusOK, "")
	expect(t, "admin cookie delete without CSRF", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2",
		map[string]string{"Origin": e.url, "If-Match": r.Header.Get("ETag")}, nil, adminC), http.StatusForbidden, "")
	expect(t, "admin cookie delete", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2",
		with(good, "If-Match", r.Header.Get("ETag")), nil, adminC), http.StatusNoContent, "")
	expect(t, "export as admin session", e.do(t, http.MethodGet, "/api/v1/export/repositories", nil, nil, adminC), http.StatusOK, "")
}

func putArtifact(t *testing.T, s *testutil.Store, repo, name, version string, created time.Time) {
	t.Helper()
	file := strings.ReplaceAll(name, "/", "-") + "-" + version + ".tgz"
	if err := s.PutArtifact(t.Context(), meta.Artifact{
		ArtifactKey: meta.ArtifactKey{Repo: repo, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, Filename: file},
		Digest:      blob.Sum([]byte(repo + name + version)), Size: 10, UpstreamURL: "https://registry.npmjs.org/" + file, CreatedAt: created,
		Pin: testutil.PinBlob(t, s, blob.Sum([]byte(repo+name+version))),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPackagesAndVersions(t *testing.T) {
	e := newEnv(t, true)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	names := []string{hostile, "@scope/pkg", "a", "b", "c"} // byte order
	for i, n := range names {
		putArtifact(t, e.store, "npm", n, "1.0.0", t0.Add(time.Duration(i)*time.Minute))
	}
	putArtifact(t, e.store, "npm", hostile, "2.0.0", t0.Add(time.Hour))
	putArtifact(t, e.store, "elsewhere", "zzz", "1.0.0", t0)
	for _, ev := range []meta.AuditEvent{
		{Time: t0.Add(2 * time.Hour), Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: hostile, Version: "1.0.0"}, Decision: "allow"},
		{Time: t0.Add(3 * time.Hour), Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: hostile, Version: "3.0.0"}, Decision: "deny", Rule: "osv", Reason: "MAL-1 <b>bad</b>"},
		{Time: t0.Add(4 * time.Hour), Repo: "npm", Action: meta.ActionServe, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: hostile, Version: "1.0.0"}},
	} {
		e.store.SeedAudit(ev) // AppendAudit refuses the name.
	}
	h := admin()

	type page struct {
		Packages  []string `json:"packages"`
		NextAfter string   `json:"next_after"`
	}
	get := func(q string) page {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/repositories/npm/packages"+q, h, nil)
		expect(t, "packages"+q, r, http.StatusOK, "")
		var p page
		if err := decode(t, r, &p); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(body(r), "<script>") {
			t.Errorf("packages%s: raw markup in JSON: %s", q, body(r))
		}
		return p
	}
	var walked []string
	q := "?limit=2"
	for range 10 {
		p := get(q)
		walked = append(walked, p.Packages...)
		if p.NextAfter == "" {
			break
		}
		q = "?limit=2&after=" + url.QueryEscape(p.NextAfter)
	}
	if !slices.Equal(walked, names) {
		t.Errorf("paging by 2 walked %q, want %q", walked, names)
	}
	if p := get("?limit=5"); !slices.Equal(p.Packages, names) || p.NextAfter != "" {
		t.Errorf("a page exactly the size of the list = %+v; want all, no next", p)
	}
	if p := get("?limit=4"); len(p.Packages) != 4 || p.NextAfter != names[3] {
		t.Errorf("limit=4 = %+v", p)
	}
	if p := get(""); !slices.Equal(p.Packages, names) {
		t.Errorf("default page = %+v", p)
	}
	if p := get("?after=c"); len(p.Packages) != 0 || p.Packages == nil {
		t.Errorf("after the last = %+v; want an empty list", p)
	}
	if p := get("?prefix=" + url.QueryEscape(hostile[:5])); !slices.Equal(p.Packages, []string{hostile}) {
		t.Errorf("hostile prefix = %+v", p)
	}
	if p := get("?limit=500"); len(p.Packages) != len(names) {
		t.Errorf("limit=500 = %+v", p)
	}
	for _, bad := range []string{"0", "501", "-1", "x"} {
		expect(t, "limit="+bad, e.do(t, http.MethodGet, "/api/v1/repositories/npm/packages?limit="+bad, h, nil), http.StatusBadRequest, "limit")
	}
	expect(t, "packages of a missing repository", e.do(t, http.MethodGet, "/api/v1/repositories/elsewhere/packages", h, nil), http.StatusNotFound, "")

	r := e.do(t, http.MethodGet, "/api/v1/repositories/npm/versions?package="+url.QueryEscape(hostile), h, nil)
	expect(t, "versions", r, http.StatusOK, "")
	if strings.Contains(body(r), "<script>") || strings.Contains(body(r), "<b>") {
		t.Errorf("raw markup in JSON: %s", body(r))
	}
	var pv struct {
		Package  string
		Versions []struct {
			Version  string
			Files    []struct{ Filename, Digest string }
			Decision *struct{ Decision, Reason, Package string }
		}
		Decisions []struct{ Version string }
	}
	if err := decode(t, r, &pv); err != nil {
		t.Fatal(err)
	}
	if pv.Package != hostile || len(pv.Versions) != 3 || len(pv.Decisions) != 2 {
		t.Fatalf("versions = %s", body(r))
	}
	// Newest activity first: 3.0.0 (refused, never cached), then 1.0.0
	// (decided after 2.0.0 was cached), then 2.0.0.
	v := pv.Versions
	if v[0].Version != "3.0.0" || len(v[0].Files) != 0 || v[0].Decision == nil || v[0].Decision.Reason != "MAL-1 <b>bad</b>" ||
		v[1].Version != "1.0.0" || len(v[1].Files) != 1 || v[1].Decision == nil || v[1].Decision.Package != hostile ||
		v[2].Version != "2.0.0" || v[2].Decision != nil || !strings.HasPrefix(v[2].Files[0].Digest, "sha256:") {
		t.Errorf("versions = %+v", v)
	}
	expect(t, "versions without package", e.do(t, http.MethodGet, "/api/v1/repositories/npm/versions", h, nil), http.StatusBadRequest, "package")
	expect(t, "versions of a missing repository", e.do(t, http.MethodGet, "/api/v1/repositories/missing/versions?package=a", h, nil), http.StatusNotFound, "")
	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm/versions?package=never-seen", h, nil)
	if expect(t, "versions of an unknown package", r, http.StatusOK, ""); decode(t, r, &pv) != nil || len(pv.Versions) != 0 {
		t.Errorf("unknown package = %s", body(r))
	}
}

func TestAuditAndOSV(t *testing.T) {
	e := newEnv(t, true)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var ids []int64
	for i := range 7 {
		dec := "allow"
		if i%2 == 1 {
			dec = "deny"
		}
		id, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: t0.Add(time.Duration(i) * time.Minute), Repo: "npm",
			Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: fmt.Sprintf("p%d", i%3), Version: "1.0.0"}, Decision: dec})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	h := admin()
	type page struct {
		Events []struct {
			ID       int64
			Package  string
			Decision string
		}
		NextBefore int64 `json:"next_before"`
	}
	get := func(q string) page {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/audit"+q, h, nil)
		expect(t, "audit"+q, r, http.StatusOK, "")
		var p page
		if err := decode(t, r, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var walked []int64
	q := "?limit=3"
	for range 10 {
		p := get(q)
		for _, ev := range p.Events {
			walked = append(walked, ev.ID)
		}
		if p.NextBefore == 0 {
			break
		}
		q = "?limit=3&before=" + strconv.FormatInt(p.NextBefore, 10)
	}
	want := slices.Clone(ids)
	slices.Reverse(want)
	if !slices.Equal(walked, want) {
		t.Errorf("audit pages walked %v, want %v", walked, want)
	}
	if p := get("?limit=7"); len(p.Events) != 7 || p.NextBefore != 0 {
		t.Errorf("a page exactly the size of the log: %+v", p)
	}
	if p := get("?decision=deny"); len(p.Events) != 3 {
		t.Errorf("deny filter: %+v", p)
	}
	if p := get("?package=p0&repo=npm"); len(p.Events) != 3 || p.Events[0].ID != ids[6] {
		t.Errorf("package filter: %+v", p)
	}
	if p := get("?repo=pypi"); len(p.Events) != 0 {
		t.Errorf("other repo: %+v", p)
	}
	for _, bad := range []string{"before=0", "before=-3", "before=x", "limit=0", "limit=9999"} {
		field, _, _ := strings.Cut(bad, "=")
		expect(t, "audit "+bad, e.do(t, http.MethodGet, "/api/v1/audit?"+bad, h, nil), http.StatusBadRequest, field)
	}

	if err := e.store.ReplaceMalicious(t.Context(), "npm", []meta.MaliciousRecord{{Ecosystem: "npm", Name: "x", ID: "MAL-1"}},
		meta.FeedState{Ecosystem: "npm", LastAttempt: t0, LastSuccess: t0}); err != nil {
		t.Fatal(err)
	}
	r := e.do(t, http.MethodGet, "/api/v1/osv", h, nil)
	expect(t, "osv", r, http.StatusOK, "")
	var osv struct {
		Enabled bool
		Feeds   []struct {
			Ecosystem   string
			Records     int
			LastSuccess *time.Time `json:"last_success"`
		}
	}
	if err := decode(t, r, &osv); err != nil || !osv.Enabled || len(osv.Feeds) != 2 ||
		osv.Feeds[0].Ecosystem != "npm" || osv.Feeds[0].Records != 1 || osv.Feeds[0].LastSuccess == nil ||
		osv.Feeds[1].Ecosystem != "PyPI" || osv.Feeds[1].LastSuccess != nil {
		t.Errorf("osv = %s", body(r))
	}
}

// TestAuthorize pins the one authorization rule.
func TestAuthorize(t *testing.T) {
	for _, tc := range []struct {
		id   session.Identity
		a    api.Action
		want bool
	}{
		{session.Identity{Principal: "a", Role: "admin"}, api.ActionWrite, true},
		{session.Identity{Principal: "a", Role: "admin"}, api.ActionExport, true},
		{session.Identity{Principal: "v", Role: "viewer"}, api.ActionRead, true},
		{session.Identity{Principal: "v", Role: "viewer"}, api.ActionWrite, false},
		{session.Identity{Principal: "v", Role: "viewer"}, api.ActionExport, false},
		{session.Identity{Principal: "x", Role: "superuser"}, api.ActionRead, false},
		{session.Identity{Role: "admin"}, api.ActionRead, false},
	} {
		if got := api.Authorize(tc.id, tc.a) == nil; got != tc.want {
			t.Errorf("Authorize(%+v, %v) = %v, want %v", tc.id, tc.a, got, tc.want)
		}
	}
}

// TestRepositoryNamedExport checks the export lives outside
// /api/v1/repositories/, so a repository may be named "export".
func TestRepositoryNamedExport(t *testing.T) {
	e := newEnv(t, true)
	spec := npm2(publicUpstream)
	spec["name"] = "export"
	expect(t, "create export", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec), http.StatusCreated, "")
	r := e.do(t, http.MethodGet, "/api/v1/repositories/export", admin(), nil)
	var got struct{ Name, Source string }
	if expect(t, "get export", r, http.StatusOK, ""); decode(t, r, &got) != nil || got.Name != "export" || got.Source != "runtime" {
		t.Errorf("GET /api/v1/repositories/export = %s", body(r))
	}
	r = e.do(t, http.MethodGet, "/api/v1/export/repositories", admin(), nil)
	if expect(t, "export", r, http.StatusOK, ""); !strings.Contains(body(r), "name: export") {
		t.Errorf("export = %s", body(r))
	}
}
