package session

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	clientSecret = "client-secret"
	tokReadAdmin = "stw_read_admin_token"
	tokRead      = "stw_read_only_token"
	tokViewer    = "stw_viewer_token"
)

// clock is a settable clock shared by a harness's replicas.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// harness is a fake provider and two replicas (Managers) sharing one store.
type harness struct {
	p        *testutil.OIDCProvider
	store    *testutil.Store
	clock    *clock
	cfg      *config.Config
	replicas [2]*Manager
	muxes    [2]*http.ServeMux
	logs     *bytes.Buffer
	logMu    *sync.Mutex
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func newHarness(t *testing.T, baseURL string) *harness {
	t.Helper()
	return newHarnessWith(t, baseURL, "")
}

// newHarnessWith is newHarness with uiExtra appended to the ui block (two
// spaces of indent).
func newHarnessWith(t *testing.T, baseURL, uiExtra string) *harness {
	t.Helper()
	h := &harness{p: testutil.NewOIDCProvider(t, clientSecret, true), store: testutil.NewStore(),
		clock: &clock{t: time.Now()}, logs: &bytes.Buffer{}, logMu: &sync.Mutex{}}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: %q}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
auth:
  tokens:
    - {name: automation, sha256: %s, repositories: ["*"], scopes: [read, admin]}
    - {name: reader, sha256: %s, repositories: ["*"]}
    - {name: dashboards, sha256: %s, repositories: ["*"], scopes: [viewer]}
ui:
  enabled: true
  session_ttl: 12h
  session_idle_timeout: 1h
  oidc:
    issuer: %q
    client_id: stowhouse
    admin_groups: [admins]
    viewer_groups: [viewers]
%s`, baseURL, auth.Hash(tokReadAdmin), auth.Hash(tokRead), auth.Hash(tokViewer), h.p.URL, uiExtra)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	log := slog.New(slog.NewTextHandler(lockedWriter{h.logMu, h.logs}, nil))
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := MFAKeyring(cfg.UI.LocalUsers, testMFAKey)
	if err != nil {
		t.Fatal(err)
	}
	for i := range h.replicas {
		oc, err := oidc.New(oidc.Options{Issuer: h.p.URL, ClientID: "stowhouse", ClientSecret: clientSecret,
			RedirectURI: RedirectURI(baseURL, config.DefaultOIDCProvider), HTTPClient: h.p.Client()})
		if err != nil {
			t.Fatal(err)
		}
		m, err := New(Options{Config: cfg, Store: h.store, OIDC: oc, Tokens: authn, Logger: log, Now: h.clock.now, MFAKeys: keys})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		m.Mount(func(p string, hd http.Handler) { mux.Handle(p, hd) })
		h.replicas[i], h.muxes[i] = m, mux
	}
	return h
}

func (h *harness) log() string {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	return h.logs.String()
}

// serve sends req to replica i.
func (h *harness) serve(i int, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.muxes[i].ServeHTTP(rec, req)
	return rec
}

func (h *harness) get(t *testing.T, i int, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return h.serve(i, req)
}

func cookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// begin starts a sign-in on replica 0 and follows the provider's approval,
// returning the callback path (with query) and the login cookie.
func (h *harness) begin(t *testing.T, ret string) (string, *http.Cookie) {
	t.Helper()
	target := LoginPath
	if ret != "" {
		target += "?return=" + url.QueryEscape(ret)
	}
	rec := h.get(t, 0, target)
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d: %s", rec.Code, rec.Body)
	}
	lc := cookie(t, rec, h.replicas[0].loginName)
	if lc == nil {
		t.Fatal("login set no login cookie")
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, rec.Header().Get("Location"), nil) //nolint:gosec // The fake provider of the test.
	hc := h.p.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req) //nolint:gosec // As above.
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound || loc.Path != CallbackPath {
		t.Fatalf("authorize = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.RequestURI(), lc
}

// signIn signs a person with the given claims in, starting on replica 0
// and finishing on replica 1, and returns the session cookie.
func (h *harness) signIn(t *testing.T, claims map[string]any) *http.Cookie {
	t.Helper()
	h.p.SetPerson("sub-1", claims)
	cb, lc := h.begin(t, "")
	rec := h.get(t, 1, cb, lc)
	sc := cookie(t, rec, h.replicas[1].cookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("callback = %d, cookie %v: %s", rec.Code, sc, rec.Body)
	}
	return sc
}

func (h *harness) identify(t *testing.T, i int, c *http.Cookie) (Identity, error) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ui/", nil)
	if c != nil {
		req.AddCookie(c)
	}
	return h.replicas[i].Identify(req)
}

// TestSignInAcrossReplicas starts a sign-in on one replica and finishes it
// on the other (they share only the store), and checks the cookie
// attributes ADR 0016 fixes and the identity both replicas resolve.
func TestSignInAcrossReplicas(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	h.p.SetPerson("sub-1", map[string]any{"name": "Alice", "email": "alice@example.com", "groups": []string{"x", "admins"}})
	cb, lc := h.begin(t, "/ui/repositories?page=2")
	if lc.Name != "__Host-stowhouse-login" || !lc.Secure || !lc.HttpOnly || lc.SameSite != http.SameSiteLaxMode ||
		lc.Path != "/" || lc.MaxAge != 600 || lc.Domain != "" {
		t.Errorf("login cookie = %+v", lc)
	}
	rec := h.get(t, 1, cb, lc)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/repositories?page=2" {
		t.Fatalf("callback = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	sc := cookie(t, rec, CookieName)
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" ||
		sc.Domain != "" || sc.MaxAge != int((12*time.Hour)/time.Second) || len(sc.Value) != 43 {
		t.Fatalf("session cookie = %+v", sc)
	}
	if c := cookie(t, rec, "__Host-stowhouse-login"); c == nil || c.MaxAge >= 0 {
		t.Errorf("the callback did not clear the login cookie: %+v", c)
	}
	for i := range h.replicas {
		id, err := h.identify(t, i, sc)
		if err != nil || id.Principal != "sub-1" || id.Role != oidc.RoleAdmin || id.Via != ViaSession ||
			id.Name != "Alice" || id.Email != "alice@example.com" || len(id.CSRFToken) != 43 {
			t.Errorf("replica %d: Identify = %+v, %v", i, id, err)
		}
	}
	if h.store.Sessions() != 1 {
		t.Errorf("%d sessions stored, want 1", h.store.Sessions())
	}
	// The store holds the hash, not the cookie value.
	if _, err := h.store.GetSession(t.Context(), sc.Value); err == nil {
		t.Error("session found by the raw cookie value")
	}
}

func TestInsecureLoopbackCookie(t *testing.T) {
	h := newHarness(t, "http://127.0.0.1:8080")
	sc := h.signIn(t, map[string]any{"groups": "viewers"}) //nolint:gosec // The cookie under test, read back, not set.
	if sc.Name != "stowhouse-session" || sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode {
		t.Errorf("loopback session cookie = %+v", sc)
	}
	if id, err := h.identify(t, 0, sc); err != nil || id.Role != oidc.RoleViewer {
		t.Errorf("Identify = %+v, %v", id, err)
	}
	// The __Host- name is not honoured on a loopback deployment, and vice versa.
	sc.Name = CookieName
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("cookie under the other name: %v", err)
	}
}

func TestRoleMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
		role   oidc.Role // "" = not authorised
	}{
		{"admin by array", map[string]any{"groups": []string{"viewers", "admins"}}, oidc.RoleAdmin},
		{"viewer by string", map[string]any{"groups": "viewers"}, oidc.RoleViewer},
		{"no groups", map[string]any{}, ""},
		{"other groups", map[string]any{"groups": []string{"staff"}}, ""},
		{"Entra overage", map[string]any{"_claim_names": map[string]any{"groups": "src1"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "https://stowhouse.example.com")
			h.p.SetPerson("sub-1", tc.claims)
			cb, lc := h.begin(t, "")
			rec := h.get(t, 1, cb, lc)
			if tc.role == "" {
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Not authorised") ||
					cookie(t, rec, CookieName) != nil || h.store.Sessions() != 0 {
					t.Fatalf("not authorised: %d, sessions %d: %s", rec.Code, h.store.Sessions(), rec.Body)
				}
				if rec.Header().Get("Content-Security-Policy") == "" {
					t.Error("the not-authorised page lacks the CSP header")
				}
				if _, over := tc.claims["_claim_names"]; over && !strings.Contains(h.log(), "groups_claim: roles") {
					t.Errorf("overage logged no warning naming the fix:\n%s", h.log())
				}
				return
			}
			id, err := h.identify(t, 0, cookie(t, rec, CookieName))
			if err != nil || id.Role != tc.role {
				t.Errorf("Identify = %+v, %v; want role %s", id, err, tc.role)
			}
		})
	}
}

// TestRolesClaim reads the role from an Entra-style "roles" claim.
func TestRolesClaim(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	h.cfg.UI.OIDC.GroupsClaim = "roles"
	for i := range h.replicas {
		h.replicas[i].sso[0].claim = "roles"
	}
	sc := h.signIn(t, map[string]any{"groups": "admins", "roles": []string{"viewers"}})
	if id, err := h.identify(t, 0, sc); err != nil || id.Role != oidc.RoleViewer {
		t.Errorf("Identify = %+v, %v; want viewer from roles", id, err)
	}
}

func TestLoginStateSingleUseAndExpiry(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	h.p.SetPerson("sub-1", map[string]any{"groups": "admins"})
	cb, lc := h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusSeeOther {
		t.Fatalf("first callback = %d", rec.Code)
	}
	if rec := h.get(t, 0, cb, lc); rec.Code != http.StatusBadRequest || h.store.Sessions() != 1 {
		t.Errorf("replayed callback = %d, sessions %d; want 400 and still 1", rec.Code, h.store.Sessions())
	}
	calls := h.p.TokenCalls()

	cb, lc = h.begin(t, "")
	h.clock.add(LoginStateTTL)
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusBadRequest || h.p.TokenCalls() != calls {
		t.Errorf("callback after 10 minutes = %d (token calls %d -> %d); want 400 without a code exchange",
			rec.Code, calls, h.p.TokenCalls())
	}
}

// TestCallbackBoundToBrowser refuses a callback that does not carry the
// login cookie of the sign-in it finishes (login CSRF).
func TestCallbackBoundToBrowser(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	h.p.SetPerson("sub-1", map[string]any{"groups": "admins"})
	cb, lc := h.begin(t, "")
	if rec := h.get(t, 1, cb); rec.Code != http.StatusBadRequest {
		t.Errorf("callback without the login cookie = %d, want 400", rec.Code)
	}
	_, other := h.begin(t, "")
	if rec := h.get(t, 1, cb, other); rec.Code != http.StatusBadRequest {
		t.Errorf("callback with another sign-in's cookie = %d, want 400", rec.Code)
	}
	// Neither attempt consumed the state: the right browser still finishes.
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusSeeOther {
		t.Errorf("callback with its own cookie = %d, want 303", rec.Code)
	}
	if h.store.Sessions() != 1 {
		t.Errorf("%d sessions, want 1", h.store.Sessions())
	}
}

func TestCallbackFailures(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	h.p.SetPerson("sub-1", map[string]any{"groups": "admins"})

	h.p.SetMutate(testutil.OIDCWrongNonce)
	cb, lc := h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusUnauthorized || h.store.Sessions() != 0 {
		t.Errorf("bad ID token = %d, sessions %d; want 401 and none", rec.Code, h.store.Sessions())
	}
	h.p.SetMutate(nil)

	// A token that is right in every claim but not signed by the issuer's
	// key makes no session (ADR 0016, amendment).
	h.p.SetIDTokenSigner(func(string) []byte { return []byte("not a signature") })
	cb, lc = h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusUnauthorized || h.store.Sessions() != 0 {
		t.Errorf("unsigned ID token = %d, sessions %d; want 401 and none", rec.Code, h.store.Sessions())
	}
	h.p.SetIDTokenSigner(nil)

	h.p.SetDeny("access_denied")
	cb, lc = h.begin(t, "")
	rec := h.get(t, 1, cb, lc)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "access_denied") || h.store.Sessions() != 0 {
		t.Errorf("provider refusal = %d, sessions %d: %s", rec.Code, h.store.Sessions(), rec.Body)
	}
	h.p.SetDeny("")

	// A provider error is quoted only as a short token: no markup.
	cb, lc = h.begin(t, "")
	u, _ := url.Parse(cb)
	q := u.Query()
	q.Del("code")
	q.Set("error", `<script>x</script>`)
	u.RawQuery = q.Encode()
	if rec := h.get(t, 1, u.RequestURI(), lc); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "<script>") {
		t.Errorf("hostile error = %d: %s", rec.Code, rec.Body)
	}
}

func TestOpenRedirectRejected(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	for _, ret := range []string{
		"https://evil.example.com/", "//evil.example.com/x", "/\\evil.example.com", "\\\\evil.example.com",
		"javascript:alert(1)", "/\t/evil.example.com", "/ui/ x", "evil", "", "/ui/#frag", "///evil",
		"/" + strings.Repeat("a", 2048),
	} {
		rec := h.get(t, 0, LoginPath+"?return="+url.QueryEscape(ret))
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Errorf("return %q: %d to %q, want 400", ret, rec.Code, rec.Header().Get("Location"))
		}
	}
	for _, ret := range []string{"/ui/", "/ui/repositories/npm?x=%2F%2Fevil", "/"} {
		if !ValidReturnPath(ret) {
			t.Errorf("ValidReturnPath(%q) = false", ret)
		}
	}
	// No return parameter means the UI's front page.
	h.p.SetPerson("sub-1", map[string]any{"groups": "admins"})
	cb, lc := h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Header().Get("Location") != DefaultReturn {
		t.Errorf("default return = %q", rec.Header().Get("Location"))
	}
}

func TestIdleAndAbsoluteExpiry(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	sc := h.signIn(t, map[string]any{"groups": "admins"})
	hash := hashOfCookie(t, sc)

	// Within a minute, a request does not write last-seen.
	h.clock.add(30 * time.Second)
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Fatal(err)
	}
	s, _ := h.store.GetSession(t.Context(), hash)
	first := s.LastSeen
	h.clock.add(time.Minute)
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Fatal(err)
	}
	if s, _ := h.store.GetSession(t.Context(), hash); !s.LastSeen.After(first) {
		t.Errorf("last seen not written after 90s: %v", s.LastSeen)
	}

	// Idle: no request for the idle timeout ends it on every replica, and
	// the row goes.
	h.clock.add(time.Hour)
	if _, err := h.identify(t, 1, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after an idle hour: %v, want ErrUnauthenticated", err)
	}
	if h.store.Sessions() != 0 {
		t.Errorf("idle session kept")
	}

	// Absolute: a session used every 30 minutes still ends at the TTL.
	sc = h.signIn(t, map[string]any{"groups": "admins"})
	for elapsed := time.Duration(0); elapsed < 12*time.Hour-30*time.Minute; elapsed += 30 * time.Minute {
		h.clock.add(30 * time.Minute)
		if _, err := h.identify(t, 0, sc); err != nil {
			t.Fatalf("at %s: %v", elapsed+30*time.Minute, err)
		}
	}
	h.clock.add(30 * time.Minute)
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("at the 12h TTL: %v, want ErrUnauthenticated", err)
	}
}

func hashOfCookie(t *testing.T, c *http.Cookie) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		t.Fatal(err)
	}
	return hashID(raw)
}

func TestLogout(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	sc := h.signIn(t, map[string]any{"groups": "viewers"})
	id, err := h.identify(t, 0, sc)
	if err != nil {
		t.Fatal(err)
	}
	post := func(form url.Values, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, LogoutPath, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.AddCookie(sc)
		return h.serve(1, req)
	}
	if rec := post(url.Values{CSRFField: {"wrong"}}, "https://stowhouse.example.com"); rec.Code != http.StatusForbidden || h.store.Sessions() != 1 {
		t.Fatalf("logout with a wrong CSRF token = %d, sessions %d", rec.Code, h.store.Sessions())
	}
	if rec := post(url.Values{CSRFField: {id.CSRFToken}}, "https://evil.example.com"); rec.Code != http.StatusForbidden || h.store.Sessions() != 1 {
		t.Fatalf("logout from another origin = %d, sessions %d", rec.Code, h.store.Sessions())
	}
	rec := post(url.Values{CSRFField: {id.CSRFToken}}, "https://stowhouse.example.com")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != SignedOutPath || h.store.Sessions() != 0 {
		t.Fatalf("logout = %d to %q, sessions %d", rec.Code, rec.Header().Get("Location"), h.store.Sessions())
	}
	if c := cookie(t, rec, CookieName); c == nil || c.MaxAge >= 0 {
		t.Errorf("logout did not clear the cookie: %+v", c)
	}
	// Signed out on every replica.
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after logout: %v", err)
	}
	if rec := h.get(t, 0, SignedOutPath); rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("signed-out page = %d", rec.Code)
	}
}

func TestCSRF(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	sc := h.signIn(t, map[string]any{"groups": "admins"})
	id, _ := h.identify(t, 0, sc)
	m := h.replicas[0]
	for _, tc := range []struct {
		name, method string
		hdr          map[string]string
		form         url.Values
		cookie       bool
		ok           bool
	}{
		{"GET needs nothing", http.MethodGet, nil, nil, true, true},
		{"HEAD needs nothing", http.MethodHead, nil, nil, true, true},
		{"POST header token and Origin", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Origin": "https://stowhouse.example.com"}, nil, true, true},
		{"origin case-insensitive", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Origin": "HTTPS://Stowhouse.Example.com"}, nil, true, true},
		{"PUT form token and Referer", http.MethodPut, map[string]string{"Referer": "https://stowhouse.example.com/ui/x"}, url.Values{CSRFField: {id.CSRFToken}}, true, true},
		{"DELETE wrong token", http.MethodDelete, map[string]string{CSRFHeader: "nope", "Origin": "https://stowhouse.example.com"}, nil, true, false},
		{"POST no token", http.MethodPost, map[string]string{"Origin": "https://stowhouse.example.com"}, nil, true, false},
		{"POST token, no Origin or Referer", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken}, nil, true, false},
		{"POST token, other origin", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Origin": "https://evil.example.com"}, nil, true, false},
		{"POST token, null origin", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Origin": "null"}, nil, true, false},
		{"POST token, other port", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Origin": "https://stowhouse.example.com:8443"}, nil, true, false},
		{"POST token, http origin", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Origin": "http://stowhouse.example.com"}, nil, true, false},
		{"POST token, Referer of another site", http.MethodPost, map[string]string{CSRFHeader: id.CSRFToken, "Referer": "https://stowhouse.example.com.evil.example/"}, nil, true, false},
		{"bearer token POST skips CSRF", http.MethodPost, map[string]string{"Authorization": "Bearer " + tokReadAdmin}, nil, false, true},
	} {
		var body *strings.Reader
		if tc.form != nil {
			body = strings.NewReader(tc.form.Encode())
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequestWithContext(t.Context(), tc.method, "/api/v1/repositories", body)
		if tc.form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range tc.hdr {
			req.Header.Set(k, v)
		}
		if tc.cookie {
			req.AddCookie(sc)
		}
		_, err := m.Check(httptest.NewRecorder(), req)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrCSRF)) {
			t.Errorf("%s: %v, want ok %t", tc.name, err, tc.ok)
		}
		if err != nil {
			if st, _ := Status(err); st != http.StatusForbidden {
				t.Errorf("%s: status %d, want 403", tc.name, st)
			}
		}
	}
}

func TestTokens(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	m := h.replicas[0]
	admin := Identity{Principal: "automation", Role: oidc.RoleAdmin, Via: ViaToken}
	viewer := Identity{Principal: "dashboards", Role: oidc.RoleViewer, Via: ViaToken}
	for _, tc := range []struct {
		authz  string
		status int
		want   Identity
	}{
		{"Bearer " + tokReadAdmin, http.StatusOK, admin},
		{"Bearer " + tokViewer, http.StatusOK, viewer},
		{"Bearer " + tokRead, http.StatusForbidden, Identity{}},
		{"Bearer stw_unknown", http.StatusUnauthorized, Identity{}},
		{"", http.StatusUnauthorized, Identity{}},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/me", nil)
		if tc.authz != "" {
			req.Header.Set("Authorization", tc.authz)
		}
		var got Identity
		var denied int
		rec := httptest.NewRecorder()
		m.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got, _ = IdentityFrom(r.Context())
			if auth.Principal(r.Context()) != got.Principal {
				t.Errorf("auth principal %q, identity %q", auth.Principal(r.Context()), got.Principal)
			}
		}), func(_ http.ResponseWriter, _ *http.Request, status int, _ error) { denied = status }).ServeHTTP(rec, req)
		switch {
		case tc.status == http.StatusOK && (denied != 0 || !reflect.DeepEqual(got, tc.want)):
			t.Errorf("%q: identity %+v, denied %d", tc.authz, got, denied)
		case tc.status != http.StatusOK && denied != tc.status:
			t.Errorf("%q: denied %d, want %d", tc.authz, denied, tc.status)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%q: Cache-Control %q", tc.authz, rec.Header().Get("Cache-Control"))
		}
	}
}

func TestGC(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	h.signIn(t, map[string]any{"groups": "admins"})
	h.begin(t, "") // a sign-in left unfinished
	g, err := NewGC(GCOptions{Store: h.store, Interval: time.Minute, IdleTimeout: time.Hour, Now: h.clock.now})
	if err != nil {
		t.Fatal(err)
	}
	if n, ran, err := g.CollectOnce(t.Context()); err != nil || !ran || n != 0 {
		t.Fatalf("fresh collection = %d, %t, %v; want nothing removed", n, ran, err)
	}
	h.clock.add(61 * time.Minute)
	if n, ran, err := g.CollectOnce(t.Context()); err != nil || !ran || n != 2 {
		t.Fatalf("collection after an idle hour = %d, %t, %v; want the session and the login state", n, ran, err)
	}
	if h.store.Sessions() != 0 {
		t.Error("idle session kept")
	}
}

// TestLoginRateLimited starts sign-ins, each of which writes a login
// state, until the limits answer 429: per client (a spoofed
// X-Forwarded-For from an untrusted peer does not make a new client), and
// overall across clients.
func TestLoginRateLimited(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	start := func(remote, xff string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, LoginPath, nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		return h.serve(0, req)
	}
	refused := func(rec *httptest.ResponseRecorder) bool {
		t.Helper()
		if rec.Code != http.StatusTooManyRequests {
			return false
		}
		if rec.Header().Get("Location") != "" || cookie(t, rec, h.replicas[0].loginName) != nil || rec.Header().Get("Retry-After") == "" {
			t.Errorf("429 with Location %q, a login cookie or no Retry-After", rec.Header().Get("Location"))
		}
		return true
	}
	for i := range loginClientBurst {
		if rec := start("192.0.2.1:1234", fmt.Sprintf("203.0.113.%d", i)); rec.Code != http.StatusFound {
			t.Fatalf("start %d = %d, want 302 within the burst", i+1, rec.Code)
		}
	}
	if rec := start("192.0.2.1:1234", "203.0.113.200"); !refused(rec) {
		t.Fatalf("start past the client's burst = %d, want 429", rec.Code)
	}
	if !strings.Contains(h.log(), "too many sign-ins") {
		t.Error("the refusal is not logged")
	}
	if rec := start("198.51.100.7:1234", ""); rec.Code != http.StatusFound {
		t.Errorf("another client = %d, want 302", rec.Code)
	}
	h.clock.add(loginClientRefill)
	if rec := start("192.0.2.1:1234", ""); rec.Code != http.StatusFound {
		t.Errorf("after a refill interval = %d, want 302", rec.Code)
	}

	// The overall limit holds across clients.
	h.replicas[0].loginGlobal = auth.NewClientLimiter(2, time.Minute, 1, h.clock.now)
	for i := range 2 {
		if rec := start(fmt.Sprintf("198.51.100.%d:1234", 10+i), ""); rec.Code != http.StatusFound {
			t.Fatalf("overall start %d = %d, want 302", i+1, rec.Code)
		}
	}
	if rec := start("198.51.100.20:1234", ""); !refused(rec) {
		t.Errorf("start past the overall limit = %d, want 429", rec.Code)
	}
}

// TestOIDCReLoginReplacesSession verifies that completing an OIDC sign-in
// while presenting an existing session cookie revokes the old session.
func TestOIDCReLoginReplacesSession(t *testing.T) {
	h := newHarness(t, "https://stowhouse.example.com")
	sc1 := h.signIn(t, map[string]any{"name": "Alice", "groups": []string{"admins"}})

	h.p.SetPerson("sub-2", map[string]any{"name": "Bob", "groups": []string{"viewers"}})
	cb, lc := h.begin(t, "")
	rec := h.get(t, 1, cb, lc, sc1)
	sc2 := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc2 == nil || sc2.Value == sc1.Value {
		t.Fatalf("re-login callback = %d, sc2 = %v", rec.Code, sc2)
	}
	if _, err := h.identify(t, 0, sc1); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old session after OIDC re-login: err = %v, want ErrUnauthenticated", err)
	}
	if id, err := h.identify(t, 0, sc2); err != nil || id.Principal != "sub-2" || id.Role != oidc.RoleViewer {
		t.Errorf("new session = %+v, %v", id, err)
	}
	if h.store.Sessions() != 1 {
		t.Errorf("%d sessions stored, want 1", h.store.Sessions())
	}
}
