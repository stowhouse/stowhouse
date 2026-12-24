package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const oidcSecretEnv = "STOWHOUSE_SERVER_TEST_OIDC_SECRET"

// uiConfig returns the world's configuration with the web UI on, signing
// in through p, at baseURL. The oidc block is parsed with the UI off (the
// base URL is only known once the listener exists) and switched on after,
// so its defaults are applied by the parser.
func (w *world) uiConfig(t *testing.T, p *testutil.OIDCProvider, baseURL string) *config.Config {
	t.Helper()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nui:\n  enabled: false\n  oidc:\n"+
		"    issuer: "+p.URL+"\n    client_id: stowhouse\n    client_secret_env: "+oidcSecretEnv+"\n"+
		"    admin_groups: [admins]\n    viewer_groups: [viewers]\n")
	cfg.UI.Enabled = true
	cfg.Server.BaseURL = baseURL
	return cfg
}

// startOn is start on a listener the caller opened, so that the caller can
// put its address in server.base_url first.
func startOn(t *testing.T, ln net.Listener, o Options) *running {
	t.Helper()
	r := &running{audit: &testutil.SyncBuffer{}, logs: &testutil.SyncBuffer{}, done: make(chan error, 1)}
	o.AuditOutput, o.Logger = r.audit, newJSONLogger(r.logs)
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	r.srv, r.url = srv, "http://"+ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() { _ = r.stop(t) })
	return r
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// noRedirect is a client that returns redirects instead of following them.
var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// reply is what send returns: the response without its (closed) body.
type reply struct {
	code    int
	header  http.Header
	cookies []*http.Cookie
}

func send(t *testing.T, method, target, body string, hdr map[string]string, cookies ...*http.Cookie) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return reply{code: resp.StatusCode, header: resp.Header, cookies: resp.Cookies()}
}

func respCookie(resp reply, name string) *http.Cookie {
	for _, c := range resp.cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// TestSignInAcrossReplicaServers signs in through the fake provider on two
// servers sharing one store, as two replicas behind one base URL: the
// sign-in starts on one and the provider's callback lands on the other,
// the session resolves on both, and signing out on one ends it on both.
func TestSignInAcrossReplicaServers(t *testing.T) {
	t.Setenv(oidcSecretEnv, "server-test-secret")
	w := newWorld(t)
	p := testutil.NewOIDCProvider(t, "server-test-secret", false)
	p.SetPerson("alice-sub", map[string]any{"name": "Alice", "groups": []string{"admins"}})
	store := newFakeStore()
	lnA, lnB := listen(t), listen(t)
	base := "http://" + lnA.Addr().String()
	cfg := w.uiConfig(t, p, base)
	a := startOn(t, lnA, fakeOptions(cfg, store))
	b := startOn(t, lnB, fakeOptions(cfg, store))
	a.waitReady(t)

	resp := send(t, http.MethodGet, a.url+session.LoginPath+"?return="+url.QueryEscape("/ui/repositories"), "", nil)
	login := respCookie(resp, "stowhouse-login")
	if resp.code != http.StatusFound || login == nil || !strings.HasPrefix(resp.header.Get("Location"), p.URL+"/authorize?") {
		t.Fatalf("login = %d to %q", resp.code, resp.header.Get("Location"))
	}
	resp = send(t, http.MethodGet, resp.header.Get("Location"), "", nil)
	cb, err := url.Parse(resp.header.Get("Location"))
	if err != nil || !strings.HasPrefix(cb.String(), base+session.CallbackPath+"?") {
		t.Fatalf("provider redirected to %q, want the callback under %s", resp.header.Get("Location"), base)
	}
	// The load balancer sends the callback to the other replica.
	resp = send(t, http.MethodGet, b.url+cb.RequestURI(), "", nil, login)
	sc := respCookie(resp, session.InsecureCookieName)
	if resp.code != http.StatusSeeOther || resp.header.Get("Location") != "/ui/repositories" || sc == nil {
		t.Fatalf("callback on the other replica = %d to %q, cookie %v\n%s", resp.code, resp.header.Get("Location"), sc, b.logs.String())
	}

	identify := func(r *running) (session.Identity, error) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+"/ui/", nil)
		req.AddCookie(sc)
		return r.srv.Sessions().Identify(req)
	}
	for _, r := range []*running{a, b} {
		if id, err := identify(r); err != nil || id.Principal != "alice-sub" || id.Role != oidc.RoleAdmin {
			t.Fatalf("Identify = %+v, %v", id, err)
		}
	}
	id, _ := identify(a)
	resp = send(t, http.MethodPost, a.url+session.LogoutPath, url.Values{session.CSRFField: {id.CSRFToken}}.Encode(),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": base}, sc)
	if resp.code != http.StatusSeeOther {
		t.Fatalf("logout = %d", resp.code)
	}
	if _, err := identify(b); !errors.Is(err, session.ErrUnauthenticated) {
		t.Errorf("after logout on the other replica: %v", err)
	}
}

// TestUIDisabledMountsNoSignIn checks the sign-in routes exist only with
// ui.enabled.
func TestUIDisabledMountsNoSignIn(t *testing.T) {
	w := newWorld(t)
	r := start(t, fakeOptions(w.config(t, "public"), newFakeStore()))
	r.waitReady(t)
	if r.srv.Sessions() != nil {
		t.Error("Sessions() is not nil with the UI off")
	}
	for _, path := range []string{session.LoginPath, session.CallbackPath, session.SignedOutPath} {
		if code, _ := r.get(t, path); code != http.StatusNotFound {
			t.Errorf("GET %s = %d with the UI off, want 404", path, code)
		}
	}
}

// TestUIRequiresClientSecret refuses to start the UI without the client
// secret, naming the variable.
func TestUIRequiresClientSecret(t *testing.T) {
	t.Setenv(oidcSecretEnv, "")
	w := newWorld(t)
	p := testutil.NewOIDCProvider(t, "x", false)
	cfg := w.uiConfig(t, p, "http://127.0.0.1:1")
	_, err := New(t.Context(), fakeOptions(cfg, newFakeStore()))
	if err == nil || !strings.Contains(err.Error(), oidcSecretEnv) {
		t.Fatalf("New without the secret: %v", err)
	}
	// Every provider needs its own.
	t.Setenv(oidcSecretEnv, "x")
	other := config.OIDCProvider{Name: "partner", OIDC: *cfg.UI.OIDC}
	other.Issuer, other.ClientSecretEnv = "https://partner.example", "STOWHOUSE_TEST_NOT_SET"
	cfg.UI.OIDCProviders = []config.OIDCProvider{other}
	if _, err = New(t.Context(), fakeOptions(cfg, newFakeStore())); err == nil || !strings.Contains(err.Error(), other.ClientSecretEnv) {
		t.Fatalf("New without the other provider's secret: %v", err)
	}
}
