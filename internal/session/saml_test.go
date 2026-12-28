package session

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/saml"
	"github.com/stowhouse/stowhouse/internal/saml/samltest"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	samlBase      = "https://stowhouse.example.com"
	samlIDPEntity = "https://idp.example.com/saml"
)

// samlHarness is an identity provider of the test, "corp", and two replicas
// that share one store.
type samlHarness struct {
	*harness
	idp    *samltest.IDP
	events *testutil.SyncBuffer
	c      *config.SAMLProvider
}

// newSAMLHarness has "corp" beside ui.oidc, or alone. extra is appended to
// the provider's block.
func newSAMLHarness(t *testing.T, alone bool, extra string) *samlHarness {
	t.Helper()
	h := &samlHarness{events: &testutil.SyncBuffer{}, harness: &harness{store: testutil.NewStore(),
		clock: &clock{t: time.Now().Truncate(time.Second)}, logs: &bytes.Buffer{}, logMu: &sync.Mutex{}}}
	h.idp = samltest.NewIDP(samlIDPEntity, "https://idp.example.com/sso")
	h.idp.Now = h.clock.now
	h.p = testutil.NewOIDCProvider(t, clientSecret, true)
	oidcBlock := fmt.Sprintf("  oidc: {issuer: %q, client_id: stowhouse, admin_groups: [admins], display_name: Staff}\n", h.p.URL)
	if alone {
		oidcBlock = ""
	}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: %q}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
auth:
  anonymous_read: true
  repository_roles: {enabled: true}
ui:
  enabled: true
%s  saml_providers:
    - name: corp
      display_name: Corp <SAML>
      idp_entity_id: %s
      idp_metadata_file: /etc/stowhouse/idp.xml
      name_attribute: displayName
      email_attribute: email
      admin_groups: [stowhouse-admins]
      viewer_groups: [stowhouse-viewers]
%s`, samlBase, oidcBlock, samlIDPEntity, extra)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	h.cfg, h.c = cfg, &cfg.UI.SAMLProviders[0]
	rec, err := audit.New(audit.Options{Output: h.events})
	if err != nil {
		t.Fatal(err)
	}
	for i := range h.replicas {
		sp, err := saml.New(saml.Options{EntityID: h.c.ServiceEntityID(samlBase), ACSURL: h.c.ACSURL(samlBase), IDPEntityID: h.c.IDPEntityID,
			Metadata: h.idp.Metadata(), Skew: h.c.ClockSkew.Std(), Now: h.clock.now})
		if err != nil {
			t.Fatal(err)
		}
		o := Options{Config: cfg, Store: h.store, Now: h.clock.now, Audit: rec,
			Logger: slog.New(slog.NewTextHandler(lockedWriter{h.logMu, h.logs}, nil)), SAMLProviders: map[string]*saml.Provider{"corp": sp}}
		if !alone {
			if o.OIDC, err = oidc.New(oidc.Options{Issuer: h.p.URL, ClientID: "stowhouse", ClientSecret: clientSecret,
				RedirectURI: RedirectURI(samlBase, config.DefaultOIDCProvider), HTTPClient: h.p.Client()}); err != nil {
				t.Fatal(err)
			}
		}
		m, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		m.Mount(func(p string, hd http.Handler) { mux.Handle(p, hd) })
		h.replicas[i], h.muxes[i] = m, mux
	}
	return h
}

// start begins a sign-in with corp on replica 0 and returns the request the
// identity provider received and the cookie of the sign-in.
func (h *samlHarness) start(t *testing.T, query string) (samltest.Request, *http.Cookie) {
	t.Helper()
	rec := h.get(t, 0, LoginPath+"?provider=corp"+query)
	c := cookie(t, rec, samlCookie)
	if rec.Code != http.StatusFound || c == nil {
		t.Fatalf("login = %d, cookie %v: %s", rec.Code, c, rec.Body)
	}
	req, err := samltest.ParseRequest(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if req.RelayState != c.Value || req.ACS != h.c.ACSURL(samlBase) || req.Issuer != h.c.ServiceEntityID(samlBase) {
		t.Fatalf("request = %+v with cookie %q", req, c.Value)
	}
	return req, c
}

// spec is an answer to req for ada, in groups.
func (h *samlHarness) spec(req samltest.Request, groups ...string) samltest.Spec {
	return samltest.Spec{Audience: h.c.ServiceEntityID(samlBase), Recipient: h.c.ACSURL(samlBase), InResponseTo: req.ID,
		NameID: "ada@example.com", SignAssertion: true,
		Attributes: []samltest.Attribute{{Name: "groups", Values: groups}, {Name: "displayName", Values: []string{"Ada L."}},
			{Name: "email", Values: []string{"ada@example.com"}}, {Name: "employee", Values: []string{"e-17"}}}}
}

// post sends the answer doc to the assertion consumer service of replica i,
// as the identity provider's page makes the browser do.
func (h *samlHarness) post(t *testing.T, i int, doc *etree.Document, relay string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"SAMLResponse": {samltest.Encode(doc)}}
	if relay != "" {
		form.Set("RelayState", relay)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, samlACSPath("corp"), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://idp.example.com")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return h.serve(i, req)
}

// signIn signs ada in with groups, starting on replica 0 and finishing on
// replica 1, and returns the answer of the assertion consumer service.
func (h *samlHarness) signIn(t *testing.T, groups ...string) *httptest.ResponseRecorder {
	t.Helper()
	req, c := h.start(t, "")
	return h.post(t, 1, h.idp.Signed(h.spec(req, groups...)), req.RelayState, c)
}

func (h *samlHarness) audited(t *testing.T, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(h.events.String(), want) {
			t.Errorf("the audit log lacks %s:\n%s", want, h.events.String())
		}
	}
}

// TestSAMLSignInAcrossReplicas starts a sign-in on one replica and finishes
// it on the other, and checks the session both resolve.
func TestSAMLSignInAcrossReplicas(t *testing.T) {
	h := newSAMLHarness(t, false, "")
	req, c := h.start(t, "&return=%2Fui%2Ftokens")
	// The cookie must come along with a POST from the provider's site.
	if c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly || c.Path != "/" || c.MaxAge != int(LoginStateTTL.Seconds()) {
		t.Errorf("cookie = %+v", c)
	}
	if req.Signature != nil || !strings.HasPrefix(req.Destination, "https://idp.example.com/sso") {
		t.Errorf("request = %+v", req)
	}
	rec := h.post(t, 1, h.idp.Signed(h.spec(req, "staff", "stowhouse-admins")), req.RelayState, c)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/tokens" || sc == nil {
		t.Fatalf("acs = %d to %q, cookie %v: %s", rec.Code, rec.Header().Get("Location"), sc, rec.Body)
	}
	if sc.SameSite != http.SameSiteLaxMode || !sc.Secure || !sc.HttpOnly {
		t.Errorf("session cookie = %+v", sc)
	}
	if gone := cookie(t, rec, samlCookie); gone == nil || gone.MaxAge >= 0 {
		t.Errorf("the sign-in's cookie is not deleted: %+v", gone)
	}
	for i := range h.replicas {
		id, err := h.identify(t, i, sc)
		if err != nil {
			t.Fatal(err)
		}
		if id.Principal != "saml:corp:ada@example.com" || id.Role != oidc.RoleAdmin || id.Name != "Ada L." || id.Email != "ada@example.com" || id.Via != ViaSession {
			t.Errorf("replica %d: identity = %+v", i, id)
		}
	}
	u, err := h.store.GetSSOUser(t.Context(), "saml:corp", "ada@example.com")
	if err != nil || u.Role != meta.UserRoleAdmin || u.Kind != meta.UserSSO {
		t.Errorf("user = %+v, %v", u, err)
	}
	h.audited(t, `"saml:corp:ada@example.com"`, "SAML sign-in (corp), role admin")

	// The same answer again: the sign-in it answered is over.
	if rec := h.post(t, 0, h.idp.Signed(h.spec(req, "stowhouse-admins")), req.RelayState, c); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("second answer to one sign-in = %d", rec.Code)
	}
}

func TestSAMLRoles(t *testing.T) {
	h := newSAMLHarness(t, false, "")
	role := func(rec *httptest.ResponseRecorder) Identity {
		t.Helper()
		sc := cookie(t, rec, CookieName)
		if rec.Code != http.StatusSeeOther || sc == nil {
			t.Fatalf("acs = %d: %s", rec.Code, rec.Body)
		}
		id, err := h.identify(t, 0, sc)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if id := role(h.signIn(t, "stowhouse-viewers")); id.Role != oidc.RoleViewer {
		t.Errorf("viewer group: role %q", id.Role)
	}
	if id := role(h.signIn(t, "stowhouse-viewers", "stowhouse-admins")); id.Role != oidc.RoleAdmin {
		t.Errorf("both groups: role %q", id.Role)
	}
	// The groups of ui.oidc mean nothing here.
	rec := h.signIn(t, "admins")
	if rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Fatalf("no group of the provider = %d", rec.Code)
	}
	if u, err := h.store.GetSSOUser(t.Context(), "saml:corp", "ada@example.com"); err != nil || !u.Disabled() {
		t.Errorf("user after losing every group = %+v, %v; want disabled", u, err)
	}
	h.audited(t, "SAML sign-in (corp): no role")

	// A role binding on a group of the provider gives a role on one
	// repository, and a session without a global role.
	h2 := newSAMLHarness(t, true, "")
	h2.bind(t, meta.ClaimSubject("saml:corp", "team-npm"), meta.RepositoryInFile, "npm", meta.RepositoryPublisher)
	rec = h2.signIn(t, "team-npm")
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("with a role binding = %d: %s", rec.Code, rec.Body)
	}
	id, err := h2.identify(t, 1, sc)
	if err != nil || id.Role != oidc.RoleNone || id.RepositoryRole("npm") != meta.RepositoryPublisher {
		t.Errorf("identity = %+v, %v", id, err)
	}
	// A binding on the same value of another issuer gives nothing.
	h3 := newSAMLHarness(t, true, "")
	h3.bind(t, meta.ClaimSubject(samlIDPEntity, "team-npm"), meta.RepositoryInFile, "npm", meta.RepositoryPublisher)
	if rec := h3.signIn(t, "team-npm"); rec.Code != http.StatusForbidden {
		t.Errorf("binding of another issuer = %d", rec.Code)
	}
}

// TestSAMLChooser: the provider is on the sign-in page beside the others,
// and alone it is where the sign-in page leads.
func TestSAMLChooser(t *testing.T) {
	h := newSAMLHarness(t, false, "")
	rec := h.get(t, 0, LoginPath+"?return=%2Fui%2Ftokens")
	body := rec.Body.String()
	for _, want := range []string{
		`<a href="/ui/auth/login?provider=default&amp;return=%2Fui%2Ftokens">Sign in with Staff</a>`,
		`<a href="/ui/auth/login?provider=corp&amp;return=%2Fui%2Ftokens">Sign in with Corp &lt;SAML&gt;</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s:\n%s", want, body)
		}
	}
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 0 {
		t.Errorf("chooser = %d, cookies %v", rec.Code, rec.Result().Cookies())
	}
	// OpenID Connect goes on working beside it.
	h.p.SetPerson("sub-1", map[string]any{"groups": []string{"admins"}})
	rec = h.get(t, 0, LoginPath+"?provider=default")
	if rec.Code != http.StatusFound || cookie(t, rec, h.replicas[0].loginName) == nil || !strings.HasPrefix(rec.Header().Get("Location"), h.p.URL) {
		t.Errorf("OIDC login = %d to %q", rec.Code, rec.Header().Get("Location"))
	}

	alone := newSAMLHarness(t, true, "")
	rec = alone.get(t, 0, LoginPath)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "https://idp.example.com/sso?SAMLRequest=") || cookie(t, rec, samlCookie) == nil {
		t.Errorf("login with one provider = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestSAMLMetadataEndpoint(t *testing.T) {
	h := newSAMLHarness(t, true, "")
	rec := h.get(t, 1, samlMetadataPath("corp"))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/samlmetadata+xml" ||
		!strings.Contains(body, `entityID="https://stowhouse.example.com/ui/auth/saml/corp/metadata"`) ||
		!strings.Contains(body, `Location="https://stowhouse.example.com/ui/auth/saml/corp/acs"`) {
		t.Errorf("metadata = %d %q: %s", rec.Code, rec.Header().Get("Content-Type"), body)
	}
	if rec := h.get(t, 1, samlMetadataPath("other")); rec.Code != http.StatusNotFound {
		t.Errorf("metadata of no provider = %d", rec.Code)
	}
	if rec := h.get(t, 1, samlACSPath("corp")); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET of the assertion consumer service = %d", rec.Code)
	}
}

// TestSAMLBoundToBrowser: an answer signs in only the browser that asked for
// it (login CSRF).
func TestSAMLBoundToBrowser(t *testing.T) {
	h := newSAMLHarness(t, true, "")
	// The attacker's own sign-in, whose answer they hand to a victim.
	req, c := h.start(t, "")
	answer := h.idp.Signed(h.spec(req, "stowhouse-admins"))

	if rec := h.post(t, 1, answer, req.RelayState); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("without the cookie = %d", rec.Code)
	}
	// A victim in the middle of a sign-in of their own has a cookie, for
	// another RelayState.
	victimReq, victim := h.start(t, "")
	if rec := h.post(t, 1, answer, req.RelayState, victim); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("with another sign-in's cookie = %d", rec.Code)
	}
	// And with the victim's RelayState the answer is to another request.
	rec := h.post(t, 1, answer, victimReq.RelayState, victim)
	if rec.Code != http.StatusUnauthorized || cookie(t, rec, CookieName) != nil || !strings.Contains(h.log(), "InResponseTo") {
		t.Errorf("answer to another request = %d: %s", rec.Code, h.log())
	}
	h.audited(t, "SAML sign-in (corp): SAML response rejected")
	// Nothing was spent of the attacker's sign-in by any of this.
	if rec := h.post(t, 0, answer, req.RelayState, c); rec.Code != http.StatusSeeOther {
		t.Errorf("the sign-in in its own browser = %d: %s", rec.Code, rec.Body)
	}
	// An unsolicited answer is refused: the provider does not allow them.
	s := h.spec(samltest.Request{}, "stowhouse-admins")
	if rec := h.post(t, 0, h.idp.Signed(s), ""); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("unsolicited answer = %d", rec.Code)
	}
}

func TestSAMLExpiredSignIn(t *testing.T) {
	h := newSAMLHarness(t, true, "")
	req, c := h.start(t, "")
	h.clock.add(LoginStateTTL)
	if rec := h.post(t, 1, h.idp.Signed(h.spec(req, "stowhouse-admins")), req.RelayState, c); rec.Code != http.StatusBadRequest {
		t.Errorf("after the sign-in expired = %d", rec.Code)
	}
}

func TestSAMLRefusals(t *testing.T) {
	h := newSAMLHarness(t, true, "")
	refused := func(name string, status int, build func(req samltest.Request) *etree.Document) {
		t.Helper()
		req, c := h.start(t, "")
		rec := h.post(t, 1, build(req), req.RelayState, c)
		if rec.Code != status || cookie(t, rec, CookieName) != nil {
			t.Errorf("%s = %d, want %d and no session: %s", name, rec.Code, status, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "ada@example.com") {
			t.Errorf("%s: the page quotes the answer: %s", name, rec.Body)
		}
	}
	refused("unsigned", http.StatusUnauthorized, func(req samltest.Request) *etree.Document {
		s := h.spec(req, "stowhouse-admins")
		s.SignAssertion = false
		return h.idp.Signed(s)
	})
	refused("tampered", http.StatusUnauthorized, func(req samltest.Request) *etree.Document {
		doc := h.idp.Signed(h.spec(req, "staff"))
		samltest.Assertion(doc).FindElement("./AttributeStatement/Attribute/AttributeValue").SetText("stowhouse-admins")
		return doc
	})
	refused("second assertion", http.StatusUnauthorized, func(req samltest.Request) *etree.Document {
		doc := h.idp.Signed(h.spec(req, "staff"))
		forged := samltest.Assertion(h.idp.Response(h.spec(req, "stowhouse-admins")))
		doc.Root().InsertChildAt(samltest.Assertion(doc).Index(), forged.Copy())
		return doc
	})
	refused("for another service", http.StatusUnauthorized, func(req samltest.Request) *etree.Document {
		s := h.spec(req, "stowhouse-admins")
		s.Audience = "https://other.example.com/sp"
		return h.idp.Signed(s)
	})
	refused("expired", http.StatusUnauthorized, func(req samltest.Request) *etree.Document {
		doc := h.idp.Signed(h.spec(req, "stowhouse-admins"))
		h.clock.add(5*time.Minute + time.Minute)
		return doc
	})
	refused("transient name", http.StatusForbidden, func(req samltest.Request) *etree.Document {
		s := h.spec(req, "stowhouse-admins")
		s.NameIDFormat = saml.FormatTransient
		return h.idp.Signed(s)
	})
	refused("name that does not print", http.StatusForbidden, func(req samltest.Request) *etree.Document {
		s := h.spec(req, "stowhouse-admins")
		s.NameID = "ada\u202eadmin"
		return h.idp.Signed(s)
	})
	refused("the provider says no", http.StatusForbidden, func(req samltest.Request) *etree.Document {
		doc := h.idp.Response(h.spec(req))
		doc.Root().RemoveChild(samltest.Assertion(doc))
		doc.Root().FindElement("./Status/StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")
		return doc
	})
	refused("more groups than fit", http.StatusUnauthorized, func(req samltest.Request) *etree.Document {
		groups := []string{"stowhouse-admins"}
		for i := range saml.MaxResponseElements {
			groups = append(groups, fmt.Sprintf("g%d", i))
		}
		// Not signed: the test provider's library signs no element that
		// large either. The size is refused before any signature is looked
		// at.
		s := h.spec(req, groups...)
		s.SignAssertion = false
		return h.idp.Signed(s)
	})
	h.audited(t, "SAML sign-in (corp): SAML response rejected", "SAML sign-in (corp): the identity provider refused",
		"SAML sign-in (corp): the NameID is transient")
	if !strings.Contains(h.log(), "have the identity provider send fewer") {
		t.Errorf("the log does not say why a large answer was refused:\n%s", h.log())
	}
	if _, err := h.store.GetSSOUser(t.Context(), "saml:corp", "ada@example.com"); err == nil {
		t.Error("a refused sign-in left a user")
	}

	// Forms that are no answer.
	for name, body := range map[string]string{"empty": "", "no answer": "RelayState=x", "not a form": "%zz"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, samlACSPath("corp"), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if rec := h.serve(0, req); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}
	big := httptest.NewRequestWithContext(t.Context(), http.MethodPost, samlACSPath("corp"), strings.NewReader("SAMLResponse="+strings.Repeat("A", maxSAMLForm)))
	big.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if rec := h.serve(0, big); rec.Code != http.StatusBadRequest {
		t.Errorf("oversized form = %d", rec.Code)
	}
}

// TestSAMLUnsolicited: with allow_idp_initiated an answer to no request
// signs in, once, on whichever replica.
func TestSAMLUnsolicited(t *testing.T) {
	h := newSAMLHarness(t, true, "      allow_idp_initiated: true\n")
	answer := h.idp.Signed(h.spec(samltest.Request{}, "stowhouse-admins"))
	rec := h.post(t, 0, answer, "/ui/repositories")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/repositories" || cookie(t, rec, CookieName) == nil {
		t.Fatalf("unsolicited answer = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	// Replayed, on the other replica.
	rec = h.post(t, 1, answer, "")
	if rec.Code != http.StatusUnauthorized || cookie(t, rec, CookieName) != nil {
		t.Fatalf("replayed answer = %d", rec.Code)
	}
	h.audited(t, "SAML sign-in (corp): the assertion was used before")
	// A RelayState that is no page of this server is not followed.
	rec = h.post(t, 1, h.idp.Signed(h.spec(samltest.Request{}, "stowhouse-admins")), "https://evil.example/")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != DefaultReturn {
		t.Errorf("foreign RelayState = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	// An answer to a request, without the browser that made it, is not
	// unsolicited.
	req, _ := h.start(t, "")
	if rec := h.post(t, 1, h.idp.Signed(h.spec(req, "stowhouse-admins")), req.RelayState); rec.Code != http.StatusUnauthorized {
		t.Errorf("solicited answer without its cookie = %d", rec.Code)
	}
	// A sign-in started here still works.
	if rec := h.signIn(t, "stowhouse-admins"); rec.Code != http.StatusSeeOther {
		t.Errorf("started here = %d: %s", rec.Code, rec.Body)
	}
}

// TestSAMLReplayCache: the same assertion in two answers signs in once, and
// what is remembered goes when the assertion has expired.
func TestSAMLReplayCache(t *testing.T) {
	h := newSAMLHarness(t, true, "      allow_idp_initiated: true\n")
	answer := h.idp.Signed(h.spec(samltest.Request{}, "stowhouse-admins"))
	results := make(chan int, 8)
	for i := range cap(results) {
		go func() { results <- h.post(t, i%2, answer, "").Code }()
	}
	in := 0
	for range cap(results) {
		if code := <-results; code == http.StatusSeeOther {
			in++
		} else if code != http.StatusUnauthorized {
			t.Errorf("racing answer = %d", code)
		}
	}
	if in != 1 {
		t.Fatalf("%d of %d racing answers signed in; want 1", in, cap(results))
	}
	p := h.replicas[0].findProvider("corp")
	id, _ := samltest.Assertion(answer).SelectAttrValue("ID", ""), 0
	seen := meta.LoginState{StateHash: p.samlSeenHash(id), Nonce: "x", Verifier: "x", ReturnPath: "/", CreatedAt: h.clock.now(), ExpiresAt: h.clock.now().Add(time.Hour)}
	if err := h.store.PutLoginState(t.Context(), seen); err == nil {
		t.Fatal("the assertion is not remembered")
	}
	// Still refused, and still remembered, until it could not be accepted
	// anyway.
	h.clock.add(5*time.Minute + h.c.ClockSkew.Std())
	if rec := h.post(t, 0, answer, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("after expiry = %d", rec.Code)
	}
	if _, err := h.store.DeleteExpiredSessions(t.Context(), h.clock.now(), h.clock.now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := h.store.PutLoginState(t.Context(), seen); err != nil {
		t.Errorf("the expired assertion is still remembered: %v", err)
	}
}

func TestSAMLSubjectAttribute(t *testing.T) {
	h := newSAMLHarness(t, true, "      subject_attribute: employee\n")
	rec := h.signIn(t, "stowhouse-viewers")
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("acs = %d: %s", rec.Code, rec.Body)
	}
	if id, err := h.identify(t, 0, sc); err != nil || id.Principal != "saml:corp:e-17" {
		t.Errorf("identity = %+v, %v", id, err)
	}
	// Two values are nobody.
	req, c := h.start(t, "")
	s := h.spec(req, "stowhouse-viewers")
	s.Attributes = append(s.Attributes, samltest.Attribute{Name: "employee", Values: []string{"e-1"}})
	if rec := h.post(t, 1, h.idp.Signed(s), req.RelayState, c); rec.Code != http.StatusForbidden {
		t.Errorf("two subjects = %d", rec.Code)
	}
}

// TestSAMLSubjectOfAnother: somebody of ui.oidc whose subject reads like a
// SAML provider's principal is refused, as one who reads like the proxy's.
func TestSAMLSubjectOfAnother(t *testing.T) {
	h := newSAMLHarness(t, false, "")
	h.p.SetPerson("saml:corp:ada@example.com", map[string]any{"groups": []string{"admins"}})
	rec := h.get(t, 0, LoginPath+"?provider=default")
	lc := cookie(t, rec, h.replicas[0].loginName)
	if rec.Code != http.StatusFound || lc == nil {
		t.Fatalf("login = %d", rec.Code)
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
	if err != nil {
		t.Fatal(err)
	}
	if rec := h.get(t, 1, cb.RequestURI(), lc); rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Errorf("callback = %d: %s", rec.Code, rec.Body)
	}
}

func TestSAMLOptions(t *testing.T) {
	h := newSAMLHarness(t, true, "")
	if _, err := New(Options{Config: h.cfg, Store: h.store}); err == nil {
		t.Error("New without the service provider of ui.saml_providers succeeded")
	}
	if _, err := New(Options{Config: h.cfg, Store: h.store, SAMLProviders: map[string]*saml.Provider{"other": nil}}); err == nil {
		t.Error("New with another provider's service provider succeeded")
	}
}

// TestSAMLReLoginReplacesSession verifies that completing a SAML sign-in
// while presenting an existing session cookie revokes the old session.
func TestSAMLReLoginReplacesSession(t *testing.T) {
	h := newSAMLHarness(t, false, "")
	rec1 := h.signIn(t, "stowhouse-admins")
	sc1 := cookie(t, rec1, CookieName)
	if rec1.Code != http.StatusSeeOther || sc1 == nil {
		t.Fatalf("first sign-in = %d, cookie = %v", rec1.Code, sc1)
	}

	req, lc := h.start(t, "")
	rec2 := h.post(t, 1, h.idp.Signed(h.spec(req, "stowhouse-viewers")), req.RelayState, lc, sc1)
	sc2 := cookie(t, rec2, CookieName)
	if rec2.Code != http.StatusSeeOther || sc2 == nil || sc2.Value == sc1.Value {
		t.Fatalf("re-login acs = %d, sc2 = %v", rec2.Code, sc2)
	}
	if _, err := h.identify(t, 0, sc1); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old session after SAML re-login: err = %v, want ErrUnauthenticated", err)
	}
	if id, err := h.identify(t, 0, sc2); err != nil || id.Role != oidc.RoleViewer {
		t.Errorf("new session = %+v, %v", id, err)
	}
	if h.store.Sessions() != 1 {
		t.Errorf("%d sessions stored, want 1", h.store.Sessions())
	}
}
