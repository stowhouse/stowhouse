package promote_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	secretEnv = "STOWHOUSE_PROMOTE_TEST_OIDC_SECRET" //nolint:gosec // The name of a variable, not a secret.
	secret    = "promote-test-secret"
	tokenCI   = "stw_promote_server_test_ci_0123456789abcdefghijk" //nolint:gosec // Test token.
)

// serverEnv is a whole server with the web UI on, promotions mounted
// beside the admin API, behind httptest.
type serverEnv struct {
	url   string
	store *testutil.Store
	idp   *testutil.OIDCProvider
}

func newServerEnv(t *testing.T) *serverEnv {
	t.Helper()
	t.Setenv(secretEnv, secret)
	e := &serverEnv{store: testutil.NewStore(), idp: testutil.NewOIDCProvider(t, secret, false)}
	ts := httptest.NewUnstartedServer(nil)
	e.url = "http://" + ts.Listener.Addr().String()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %q}
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_PROMOTE_TEST_DSN, schema: public}
audit: {output: stderr}
auth:
  tokens:
    - {name: ci, sha256: %s, repositories: [staging, prod], scopes: [read, write]}
  repository_roles: {enabled: true}
policy:
  rules:
    - {name: week, type: min-age, min_age: 7d}
repositories:
  - {name: staging, format: npm, type: hosted}
  - {name: prod, format: npm, type: hosted, hosted: {deployment: read_only}, policy: [week]}
ui:
  enabled: true
  oidc:
    issuer: %q
    client_id: stowhouse
    client_secret_env: %s
    admin_groups: [admins]
    viewer_groups: [viewers]
`, e.url, filepath.Join(t.TempDir(), "blobs"), auth.Hash(tokenCI), e.idp.URL, secretEnv)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(t.Context(), server.Options{
		Config: cfg, Version: "test", AuditOutput: io.Discard,
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return e.store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if srv.Promotions() == nil {
		t.Fatal("no promotion service")
	}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close(context.Background())
	})
	return e
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type resp struct {
	status  int
	body    string
	cookies []*http.Cookie
	header  http.Header
}

func (e *serverEnv) do(t *testing.T, method, target string, hdr map[string]string, body string, cookies ...*http.Cookie) resp {
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = e.url + target
	}
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{status: res.StatusCode, body: string(b), cookies: res.Cookies(), header: res.Header}
}

func find(cs []*http.Cookie, name string) *http.Cookie {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// signIn signs in as subject in group and returns the session cookie and
// its CSRF token.
func (e *serverEnv) signIn(t *testing.T, subject, group string) (*http.Cookie, string) {
	t.Helper()
	e.idp.SetPerson(subject, map[string]any{"groups": []string{group}})
	r := e.do(t, http.MethodGet, session.LoginPath, nil, "")
	login := find(r.cookies, "stowhouse-login")
	r = e.do(t, http.MethodGet, r.header.Get("Location"), nil, "")
	cb, err := url.Parse(r.header.Get("Location"))
	if err != nil || login == nil {
		t.Fatalf("sign-in did not reach the callback: %v", err)
	}
	r = e.do(t, http.MethodGet, cb.RequestURI(), nil, "", login)
	sc := find(r.cookies, session.InsecureCookieName)
	if sc == nil {
		t.Fatalf("callback = %d, no session cookie", r.status)
	}
	var me struct {
		CSRFToken string `json:"csrf_token"`
	}
	r = e.do(t, http.MethodGet, "/api/v1/me", nil, "", sc)
	if err := json.Unmarshal([]byte(r.body), &me); err != nil || me.CSRFToken == "" {
		t.Fatalf("me = %d %s", r.status, r.body)
	}
	return sc, me.CSRFToken
}

func (e *serverEnv) publish(t *testing.T, repo, name, version string, at time.Time) {
	t.Helper()
	path := name + "/-/" + name + "-" + version + ".tgz"
	sum := sha1.Sum([]byte(path)) //nolint:gosec // See the import.
	s512 := sha512.Sum512([]byte(path))
	if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: repo, Name: name,
		Version: &meta.HostedVersion{Version: version}, Actor: "ci", Time: at,
		Files: []meta.HostedFile{{Path: path, Digest: blob.Sum([]byte(path)), Size: int64(len(path)), SHA1: sum[:], SHA512: s512[:],
			Pin: testutil.PinBlob(t, e.store, blob.Sum([]byte(path)))}}}); err != nil {
		t.Fatal(err)
	}
}

// TestServerPromotions drives promote.Path through a whole server: with
// a repository token, and with web UI sessions (an admin promotes, a
// viewer only lists, every cookie write needs its CSRF token).
func TestServerPromotions(t *testing.T) {
	e := newServerEnv(t)
	e.publish(t, "staging", "old", "1.0.0", time.Now().Add(-30*24*time.Hour))
	e.publish(t, "staging", "young", "1.0.0", time.Now())
	e.publish(t, "staging", "viewer", "1.0.0", time.Now().Add(-30*24*time.Hour))
	jsonHdr := func(kv ...string) map[string]string {
		h := map[string]string{"Content-Type": "application/json"}
		for i := 0; i+1 < len(kv); i += 2 {
			h[kv[i]] = kv[i+1]
		}
		return h
	}
	body := func(pkg string) string {
		return `{"from":"staging","to":"prod","package":"` + pkg + `","version":"1.0.0"}`
	}

	// A CI token that may read staging and write prod promotes into the
	// read-only prod; prod's min-age refuses a version published now.
	if r := e.do(t, http.MethodPost, promote.Path, jsonHdr("Authorization", "Bearer "+tokenCI), body("old")); r.status != http.StatusCreated {
		t.Fatalf("token promote = %d %s", r.status, r.body)
	}
	r := e.do(t, http.MethodPost, promote.Path, jsonHdr("Authorization", "Bearer "+tokenCI), body("young"))
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, `"rule":"week"`) || !strings.Contains(r.body, `"stage":"promote"`) {
		t.Errorf("young = %d %s", r.status, r.body)
	}
	// A client cannot publish to prod itself.
	if r := e.do(t, http.MethodPut, "/repository/prod/young", jsonHdr("Authorization", "Bearer "+tokenCI), `{}`); r.status != http.StatusMethodNotAllowed {
		t.Errorf("direct publish to read-only prod = %d %s", r.status, r.body)
	}

	// No credentials and no session.
	if r := e.do(t, http.MethodPost, promote.Path, jsonHdr(), body("viewer")); r.status != http.StatusUnauthorized {
		t.Errorf("anonymous = %d %s", r.status, r.body)
	}

	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	adminC, adminCSRF := e.signIn(t, "alice", "admins")
	origin := "Origin"
	if r := e.do(t, http.MethodPost, promote.Path, jsonHdr(origin, e.url, session.CSRFHeader, viewerCSRF), body("viewer"), viewer); r.status != http.StatusForbidden ||
		!strings.Contains(r.body, "may not promote") {
		t.Errorf("viewer promote = %d %s", r.status, r.body)
	}
	if r := e.do(t, http.MethodGet, promote.Path, nil, "", viewer); r.status != http.StatusOK || !strings.Contains(r.body, `"package":"old"`) {
		t.Errorf("viewer list = %d %s", r.status, r.body)
	}
	if r := e.do(t, http.MethodPost, promote.Path, jsonHdr(origin, e.url), body("viewer"), adminC); r.status != http.StatusForbidden ||
		!strings.Contains(r.body, "CSRF") {
		t.Errorf("admin without CSRF = %d %s", r.status, r.body)
	}
	r = e.do(t, http.MethodPost, promote.Path, jsonHdr(origin, e.url, session.CSRFHeader, adminCSRF), body("viewer"), adminC)
	if r.status != http.StatusCreated || !strings.Contains(r.body, `"promoted_by":"alice"`) {
		t.Errorf("admin promote = %d %s", r.status, r.body)
	}
	// Someone with no role on the registry (ADR 0063) promotes by their
	// roles on the two repositories and is listed promotions between
	// repositories they may read.
	bind := func(group, repo string, role meta.RepositoryRole) {
		if _, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.ClaimSubject(e.idp.URL, group),
			Source: meta.RepositoryInFile, Repository: repo, Role: role, CreatedAt: time.Now(), CreatedBy: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	bind("team", "staging", meta.RepositoryReader)
	bind("team", "prod", meta.RepositoryPublisher)
	bind("half", "prod", meta.RepositoryPublisher)
	bind("readers", "prod", meta.RepositoryReader)
	bind("readers", "staging", meta.RepositoryReader)
	move := `{"from":"staging","to":"prod","package":"viewer","version":"1.0.0","move":true}`
	missing := `{"from":"nowhere","to":"prod","package":"viewer","version":"1.0.0"}`
	for _, tt := range []struct {
		group, body string
		want        int
		listed      bool
	}{
		// Allowed, and then a conflict: prod holds it.
		{"team", body("viewer"), http.StatusConflict, true},
		{"team", move, http.StatusForbidden, true},
		{"half", body("viewer"), http.StatusForbidden, false},
		{"half", missing, http.StatusForbidden, false},
		{"readers", body("viewer"), http.StatusForbidden, true},
	} {
		c, csrf := e.signIn(t, "in-"+tt.group, tt.group)
		if r := e.do(t, http.MethodPost, promote.Path, jsonHdr(origin, e.url, session.CSRFHeader, csrf), tt.body, c); r.status != tt.want {
			t.Errorf("%s promotes %s = %d %s, want %d", tt.group, tt.body, r.status, r.body, tt.want)
		}
		if r := e.do(t, http.MethodPost, promote.Path, jsonHdr(origin, e.url), tt.body, c); r.status != http.StatusForbidden {
			t.Errorf("%s without CSRF = %d %s", tt.group, r.status, r.body)
		}
		r := e.do(t, http.MethodGet, promote.Path, nil, "", c)
		if r.status != http.StatusOK || strings.Contains(r.body, `"from":"staging"`) != tt.listed || strings.Contains(r.body, "next_before") {
			t.Errorf("%s lists %d %s, want promotions: %v", tt.group, r.status, r.body, tt.listed)
		}
	}
	// A session that ended is a 401.
	stale := &http.Cookie{Name: session.InsecureCookieName, Value: "not-a-session", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if r := e.do(t, http.MethodGet, promote.Path, nil, "", stale); r.status != http.StatusUnauthorized {
		t.Errorf("stale session = %d %s", r.status, r.body)
	}
	// The rest of /api/v1 is still the admin API: the token lacks the
	// admin scope there.
	if r := e.do(t, http.MethodGet, "/api/v1/repositories", map[string]string{"Authorization": "Bearer " + tokenCI}, ""); r.status != http.StatusForbidden {
		t.Errorf("admin API with the CI token = %d", r.status)
	}
}
