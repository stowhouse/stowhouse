package session

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const partnerSecret = "partner-secret"

// providersHarness is a harness with the provider "partner" beside ui.oidc.
type providersHarness struct {
	*harness
	partner *testutil.OIDCProvider
	events  *testutil.SyncBuffer
}

// newProvidersHarness gives groups of one name another role at the partner:
// its "admins" are viewers.
func newProvidersHarness(t *testing.T) *providersHarness {
	t.Helper()
	const base = "https://stowhouse.example.com"
	partner := testutil.NewOIDCProvider(t, partnerSecret, true)
	events := &testutil.SyncBuffer{}
	rec, err := audit.New(audit.Options{Output: events})
	if err != nil {
		t.Fatal(err)
	}
	h := &providersHarness{partner: partner, events: events, harness: newHarnessWith(t, base, "")}
	h.cfg.UI.OIDC.DisplayName = "Staff"
	h.cfg.UI.OIDCProviders = []config.OIDCProvider{{Name: "partner", OIDC: config.OIDC{Issuer: partner.URL, DisplayName: "Partner <Ltd>",
		ClientID: "stowhouse", GroupsClaim: "groups", ViewerGroups: []string{"admins"}}}}
	client := func(p *testutil.OIDCProvider, secret, name string) *oidc.Client {
		c, err := oidc.New(oidc.Options{Issuer: p.URL, ClientID: "stowhouse", ClientSecret: secret,
			RedirectURI: RedirectURI(base, name), HTTPClient: p.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for i := range h.replicas {
		m, err := New(Options{Config: h.cfg, Store: h.store, Now: h.clock.now,
			Logger: slog.New(slog.NewTextHandler(lockedWriter{h.logMu, h.logs}, nil)),
			Audit:  rec,
			OIDC:   client(h.p, clientSecret, config.DefaultOIDCProvider), OIDCProviders: map[string]*oidc.Client{"partner": client(partner, partnerSecret, "partner")}})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		m.Mount(func(p string, hd http.Handler) { mux.Handle(p, hd) })
		h.replicas[i], h.muxes[i] = m, mux
	}
	return h
}

// start begins a sign-in with the provider name and returns the provider's
// answer to it: the callback, and the login cookie.
func (h *providersHarness) start(t *testing.T, name string) (*url.URL, *http.Cookie) {
	t.Helper()
	rec := h.get(t, 0, LoginPath+"?provider="+name)
	lc := cookie(t, rec, h.replicas[0].loginName)
	if rec.Code != http.StatusFound || lc == nil {
		t.Fatalf("login with %s = %d: %s", name, rec.Code, rec.Body)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, rec.Header().Get("Location"), nil) //nolint:gosec // The fake provider of the test.
	hc := h.p.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req) //nolint:gosec // As above.
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return cb, lc
}

// with returns the callback u with the query parameter k set to v.
func with(u *url.URL, k, v string) string {
	q := u.Query()
	q.Set(k, v)
	return u.Path + "?" + q.Encode()
}

// TestProviderChooser: with several providers LoginPath asks, keeps the return
// address, writes nothing, and names every other way in.
func TestProviderChooser(t *testing.T) {
	h := newProvidersHarness(t)
	rec := h.get(t, 0, LoginPath+"?return=%2Fui%2Ftokens")
	body := rec.Body.String()
	for _, want := range []string{
		`<a href="/ui/auth/login?provider=default&amp;return=%2Fui%2Ftokens">Sign in with Staff</a>`,
		`<a href="/ui/auth/login?provider=partner&amp;return=%2Fui%2Ftokens">Sign in with Partner &lt;Ltd&gt;</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s:\n%s", want, body)
		}
	}
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 0 || strings.Contains(body, LocalLoginPath) {
		t.Errorf("chooser = %d, cookies %v, or it names a way that is off", rec.Code, rec.Result().Cookies())
	}
	for query, want := range map[string]int{
		"?provider=other": http.StatusBadRequest, "?provider=": http.StatusBadRequest,
		"?provider=partner&return=https%3A%2F%2Fevil.example": http.StatusBadRequest,
	} {
		if rec := h.get(t, 0, LoginPath+query); rec.Code != want || rec.Header().Get("Location") != "" {
			t.Errorf("%s = %d to %q", query, rec.Code, rec.Header().Get("Location"))
		}
	}
	for name, p := range map[string]*testutil.OIDCProvider{"default": h.p, "partner": h.partner} {
		loc, _ := url.Parse(h.get(t, 0, LoginPath+"?provider="+name).Header().Get("Location"))
		if want := RedirectURI("https://stowhouse.example.com", name); !strings.HasPrefix(loc.String(), p.URL+"/authorize?") || loc.Query().Get("redirect_uri") != want {
			t.Errorf("sign-in with %s goes to %s, want redirect_uri %s", name, loc, want)
		}
	}
	m := h.replicas[0]
	m.local, m.directory = &localSignIn{}, &directorySignIn{}
	body = h.get(t, 0, LoginPath+"?method=sso").Body.String()
	if !strings.Contains(body, `href="/ui/auth/local"`) || !strings.Contains(body, `href="/ui/auth/ldap"`) {
		t.Errorf("the page lacks the other ways in:\n%s", body)
	}
	if l := m.ssoLinks(DefaultReturn); len(l) != 2 || l[1] != (Link{Href: LoginPath + "?provider=partner", Text: "Sign in with Partner <Ltd> instead"}) {
		t.Errorf("links on another way's page = %+v", l)
	}
}

// TestProvidersKeepPeopleApart: one subject at two providers is two users with
// two principals, and each provider's groups give what its own block says.
func TestProvidersKeepPeopleApart(t *testing.T) {
	h := newProvidersHarness(t)
	ids := map[string]Identity{}
	for name, p := range map[string]*testutil.OIDCProvider{"default": h.p, "partner": h.partner} {
		p.SetPerson("sub-1", map[string]any{"groups": []string{"admins"}})
		cb, lc := h.start(t, name)
		rec := h.get(t, 1, cb.RequestURI(), lc)
		id, err := h.identify(t, 0, cookie(t, rec, CookieName))
		if rec.Code != http.StatusSeeOther || err != nil {
			t.Fatalf("%s: callback = %d, %v: %s", name, rec.Code, err, rec.Body)
		}
		ids[name] = id
	}
	a, b := ids["default"], ids["partner"]
	if a.Principal != "sub-1" || a.Role != oidc.RoleAdmin || b.Principal != "sso:partner:sub-1" || b.Role != oidc.RoleViewer || a.UserID == b.UserID {
		t.Errorf("identities = %+v and %+v", a, b)
	}
	if u, err := h.store.GetSSOUser(t.Context(), h.partner.URL, "sub-1"); err != nil || u.ID != b.UserID {
		t.Errorf("the partner's user = %+v, %v", u, err)
	}

	// Losing every group at one provider does not touch the other's user.
	h.partner.SetPerson("sub-1", nil)
	cb, lc := h.start(t, "partner")
	if rec := h.get(t, 1, cb.RequestURI(), lc); rec.Code != http.StatusForbidden {
		t.Errorf("without a group = %d", rec.Code)
	}
	for _, x := range []struct {
		id       int64
		disabled bool
	}{{a.UserID, false}, {b.UserID, true}} {
		if u, err := h.store.GetUser(t.Context(), x.id); err != nil || u.Disabled() != x.disabled {
			t.Errorf("user %d = %+v, %v; want disabled %t", x.id, u, err, x.disabled)
		}
	}
	for _, want := range []string{`"sso:partner:sub-1"`, "single sign-on (partner), role viewer", "single sign-on, role admin", "single sign-on (partner): no role"} {
		if !strings.Contains(h.events.String(), want) {
			t.Errorf("the audit log lacks %s:\n%s", want, h.events.String())
		}
	}
}

// TestProviderMixUp: an answer to a sign-in started with one provider is not
// taken at another's callback, in either direction, and no code is sent.
func TestProviderMixUp(t *testing.T) {
	h := newProvidersHarness(t)
	for _, p := range []*testutil.OIDCProvider{h.p, h.partner} {
		p.SetPerson("sub-1", map[string]any{"groups": []string{"admins"}})
	}
	for from, to := range map[string]string{"default": "partner", "partner": "default"} {
		cb, lc := h.start(t, from)
		rec := h.get(t, 1, callbackPath(to)+"?"+cb.RawQuery, lc)
		if rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
			t.Errorf("%s's answer at the callback of %s = %d", from, to, rec.Code)
		}
	}
	if n := h.p.TokenCalls() + h.partner.TokenCalls(); n != 0 || h.store.Sessions() != 0 {
		t.Errorf("%d token requests, %d sessions; want none", n, h.store.Sessions())
	}
	if rec := h.get(t, 1, CallbackPath+"/other?code=x&state=y"); rec.Code != http.StatusNotFound {
		t.Errorf("the callback of no provider = %d", rec.Code)
	}
}

// TestResponseIssuer: the iss parameter of the answer (RFC 9207).
func TestResponseIssuer(t *testing.T) {
	h := newProvidersHarness(t)
	h.partner.SetPerson("sub-1", map[string]any{"groups": []string{"admins"}})
	serve := func(target func(*url.URL) string) *httptest.ResponseRecorder {
		cb, lc := h.start(t, "partner")
		return h.get(t, 1, target(cb), lc)
	}
	bare := func(u *url.URL) string { return u.RequestURI() }
	right := func(u *url.URL) string { return with(u, "iss", h.partner.URL) }
	wrong := func(u *url.URL) string { return with(u, "iss", h.p.URL) }
	for i, x := range []struct {
		target func(*url.URL) string
		want   int
	}{
		{right, http.StatusSeeOther},
		{wrong, http.StatusBadRequest},
		{func(u *url.URL) string { return right(u) + "&iss=" + url.QueryEscape(h.p.URL) }, http.StatusBadRequest},
		{func(u *url.URL) string { return wrong(u) + "&error=access_denied" }, http.StatusBadRequest},
	} {
		if rec := serve(x.target); rec.Code != x.want {
			t.Errorf("case %d = %d, want %d: %s", i, rec.Code, x.want, rec.Body)
		}
	}
	if n := h.partner.TokenCalls(); n != 1 {
		t.Errorf("%d token requests, want 1", n)
	}
	if !strings.Contains(h.events.String(), "single sign-on (partner): the answer is not from the issuer") {
		t.Errorf("not audited:\n%s", h.events.String())
	}

	// One that promises the parameter must send it, where there are several.
	h = newProvidersHarness(t)
	h.partner.SetPerson("sub-1", map[string]any{"groups": []string{"admins"}})
	h.partner.SetDiscovery(func(d map[string]any) { d["authorization_response_iss_parameter_supported"] = true })
	if rec := serve(bare); rec.Code != http.StatusBadRequest {
		t.Errorf("promised and missing = %d", rec.Code)
	}
	if rec := serve(right); rec.Code != http.StatusSeeOther {
		t.Errorf("promised and there = %d", rec.Code)
	}
	// With one provider there is nobody to mix it up with, and a server may be
	// set not to send it.
	if err := h.replicas[1].sso[1].client.CheckResponseIssuer(t.Context(), nil, false); err != nil {
		t.Errorf("the only provider: %v", err)
	}
}

// TestProvidersNew: New wants a relying party for each provider, and no more.
func TestProvidersNew(t *testing.T) {
	h := newProvidersHarness(t)
	def, partner := h.replicas[0].sso[0].client, h.replicas[0].sso[1].client
	for i, o := range []Options{
		{OIDC: def},
		{OIDC: def, OIDCProviders: map[string]*oidc.Client{"other": partner}},
		{OIDCProviders: map[string]*oidc.Client{"partner": partner}},
	} {
		o.Config, o.Store = h.cfg, h.store
		if _, err := New(o); err == nil {
			t.Errorf("case %d: accepted", i)
		}
	}
	// One provider in the list alone needs no choice.
	cfg := *h.cfg
	cfg.UI.OIDC = nil
	m, err := New(Options{Config: &cfg, Store: h.store, OIDCProviders: map[string]*oidc.Client{"partner": partner}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	m.serveLogin(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, LoginPath, nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), h.partner.URL) {
		t.Errorf("login = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// TestPrincipalOf: a long subject is cut alike at sign-in and at sign-out.
func TestPrincipalOf(t *testing.T) {
	h := newProvidersHarness(t)
	m, long := h.replicas[0], strings.Repeat("a", 300)
	p := m.sso[1]
	want := fmt.Sprintf("sso:partner:%s", long[:maxAuditSubject])
	l := liveSession{Session: meta.Session{Subject: p.prefix + long}, user: meta.User{Issuer: p.issuer}}
	if got := m.principalOf(l); got != want || p.principal(long) != want {
		t.Errorf("principals %q and %q, want %q", got, p.principal(long), want)
	}
}
