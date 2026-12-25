package session

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// certHarness is an auditHarness, with ui.oidc and local users, that people
// sign in to with a client certificate as well.
type certHarness struct {
	*auditHarness
	ca, people *testutil.ClientCA
}

func newCertHarness(t *testing.T, edit func(*config.CertificateSignIn)) *certHarness {
	t.Helper()
	h := &certHarness{auditHarness: newAuditHarness(t, nil), ca: testutil.NewClientCA(t, "root")}
	h.people = h.ca.Intermediate(t, "people")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, h.ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	authority, err := clientcert.New(clientcert.Options{Config: config.ClientAuth{Mode: config.ClientAuthRequest, CAFile: caFile}, Now: h.clock.now})
	if err != nil {
		t.Fatal(err)
	}
	c := &config.CertificateSignIn{Name: "staff", DisplayName: "Staff <card>", UsernameFrom: config.CertNameCommonName, GroupsFrom: config.CertGroupsOrganization,
		Match:       config.CertificateMatch{IssuerSPKISHA256: []string{h.people.SPKISHA256()}},
		AdminGroups: []string{"admins"}, ViewerGroups: []string{"viewers"}}
	if edit != nil {
		edit(c)
	}
	h.cfg.UI.CertificateSignIn = c
	for i, m := range h.replicas {
		if m.cert, err = newCertSignIn(c, authority, m.secure, h.clock.now); err != nil {
			t.Fatal(err)
		}
		m.certPrincipals = true
		mux := http.NewServeMux()
		m.Mount(func(p string, hd http.Handler) { mux.Handle(p, hd) })
		h.muxes[i] = mux
	}
	return h
}

// do sends a request on a connection whose client presented c.
func (h *certHarness) do(t *testing.T, method, target string, c *tls.Certificate, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	req.TLS = &tls.ConnectionState{}
	if c != nil {
		for _, der := range c.Certificate {
			x, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			req.TLS.PeerCertificates = append(req.TLS.PeerCertificates, x)
		}
	}
	req.RemoteAddr = "10.0.0.9:4711"
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", localBase)
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	return h.serve(1, req)
}

// enter opens the form and posts it, both with c.
func (h *certHarness) enter(t *testing.T, c *tls.Certificate) *httptest.ResponseRecorder {
	t.Helper()
	rec := h.do(t, http.MethodGet, CertificateLoginPath, c, nil)
	pre := cookie(t, rec, preCertCookie)
	if rec.Code != http.StatusOK || pre == nil {
		t.Fatalf("form = %d: %s", rec.Code, rec.Body)
	}
	return h.do(t, http.MethodPost, CertificateLoginPath, c, url.Values{CSRFField: {pre.Value}}, pre)
}

func (h *certHarness) wantRow(t *testing.T, want string) {
	t.Helper()
	rows := h.rows(t)
	for _, r := range rows {
		if strings.Contains(r, want) {
			return
		}
	}
	t.Errorf("no audit row has %q:\n%s", want, strings.Join(rows, "\n"))
}

func TestCertificateSignIn(t *testing.T) {
	h := newCertHarness(t, nil)
	h.addAlice(t)
	c := h.people.Issue(t, testutil.ClientCert{CommonName: "Alice", Organization: []string{"staff", "admins"}, Emails: []string{"alice@example.com"}})

	form := h.do(t, http.MethodGet, CertificateLoginPath+"?return=%2Fui%2Ftokens", &c, nil)
	for _, want := range []string{"Staff &lt;card&gt;", `name="return" value="/ui/tokens"`, `href="/ui/auth/local?return=%2Fui%2Ftokens"`} {
		if !strings.Contains(form.Body.String(), want) {
			t.Errorf("the form lacks %s:\n%s", want, form.Body)
		}
	}
	if h.store.Sessions() != 0 {
		t.Error("a GET started a session")
	}
	rec := h.enter(t, &c)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("sign-in = %d: %s", rec.Code, rec.Body)
	}
	// The session is the cookie's, on a connection without the certificate
	// too.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ui/", nil)
	req.AddCookie(sc)
	id, err := h.replicas[0].Identify(req)
	if err != nil || id.Principal != "cert:staff:alice" || id.Role != oidc.RoleAdmin || id.Name != "Alice" || id.Email != "alice@example.com" {
		t.Fatalf("Identify = %+v, %v", id, err)
	}
	// Somebody else than the local user of that name.
	local, err := h.db.GetLocalUser(t.Context(), "alice")
	if err != nil || local.ID == id.UserID {
		t.Errorf("the local alice is %+v, %v", local, err)
	}
	if u, err := h.db.GetSSOUser(t.Context(), "cert:staff", "alice"); err != nil || u.ID != id.UserID {
		t.Errorf("user = %+v, %v", u, err)
	}
	h.wantRow(t, "cert:staff:alice 10.0.0.9: certificate sign-in, role admin; subject=")
	h.wantRow(t, "sha256="+clientcert.Fingerprint(c.Leaf))
	// The certificate alone is nobody's session.
	bare := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ui/", nil)
	bare.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c.Leaf}}
	if _, err := h.replicas[0].Identify(bare); notRefused(err) {
		t.Errorf("the certificate without a session: %v", err)
	}
}

func TestCertificateSignInRoles(t *testing.T) {
	h := newCertHarness(t, func(c *config.CertificateSignIn) {
		c.UsernameFrom, c.GroupsFrom = config.CertNameEmail, config.CertGroupsOrganizationalUnit
	})
	viewer := h.people.Issue(t, testutil.ClientCert{CommonName: "Bob B", Organization: []string{"admins"}, Units: []string{"viewers"}, Emails: []string{"Bob@Example.com"}})
	rec := h.enter(t, &viewer)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("sign-in = %d: %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ui/", nil)
	req.AddCookie(sc)
	if id, err := h.replicas[0].Identify(req); err != nil || id.Principal != "cert:staff:bob@example.com" || id.Role != oidc.RoleViewer {
		t.Fatalf("Identify = %+v, %v", id, err)
	}
	// In no group that gives a role.
	nobody := h.people.Issue(t, testutil.ClientCert{CommonName: "Carol", Units: []string{"guests"}, Emails: []string{"carol@example.com"}})
	if rec := h.enter(t, &nobody); rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Errorf("without a role = %d", rec.Code)
	}
	h.wantRow(t, "cert:staff:carol@example.com")
}

// TestCertificateSignInRefused: a certificate that does not count is refused
// and audited, for the page and for the sign-in.
func TestCertificateSignInRefused(t *testing.T) {
	now := time.Now()
	for name, tt := range map[string]struct {
		cert func(h *certHarness) *tls.Certificate
		edit func(*config.CertificateSignIn)
		why  string
	}{
		"none": {func(*certHarness) *tls.Certificate { return nil }, nil, ""},
		"another authority": {func(h *certHarness) *tls.Certificate {
			c := testutil.NewClientCA(t, "root").Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}})
			return &c
		}, nil, whyCertInvalid},
		"expired": {func(h *certHarness) *tls.Certificate {
			c := h.people.Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)})
			return &c
		}, nil, whyCertInvalid},
		"a server's": {func(h *certHarness) *tls.Certificate {
			c := h.people.Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return &c
		}, nil, whyCertInvalid},
		"of the machines' authority": {func(h *certHarness) *tls.Certificate {
			c := h.ca.Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}})
			return &c
		}, nil, whyCertNoMatch},
		"a name with a space": {func(h *certHarness) *tls.Certificate {
			c := h.people.Issue(t, testutil.ClientCert{CommonName: "Alice A", Organization: []string{"admins"}})
			return &c
		}, nil, whyCertNoName},
		"no name": {func(h *certHarness) *tls.Certificate {
			c := h.people.Issue(t, testutil.ClientCert{Organization: []string{"admins"}})
			return &c
		}, nil, whyCertNoName},
		"no email": {func(h *certHarness) *tls.Certificate {
			c := h.people.Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}})
			return &c
		}, func(c *config.CertificateSignIn) { c.UsernameFrom = config.CertNameEmail }, whyCertNoName},
		"two emails": {func(h *certHarness) *tls.Certificate {
			c := h.people.Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}, Emails: []string{"a@example.com", "admin@example.com"}})
			return &c
		}, func(c *config.CertificateSignIn) { c.UsernameFrom = config.CertNameEmail }, whyCertManyEmail},
	} {
		t.Run(name, func(t *testing.T) {
			h := newCertHarness(t, tt.edit)
			c := tt.cert(h)
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				rec := h.do(t, method, CertificateLoginPath, c, url.Values{CSRFField: {"x"}})
				if rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil || cookie(t, rec, preCertCookie) != nil {
					t.Fatalf("%s = %d with cookies %v", method, rec.Code, rec.Result().Cookies())
				}
				if !strings.Contains(rec.Body.String(), "/ui/auth/local") {
					t.Errorf("the refusal has no link to another way in:\n%s", rec.Body)
				}
				if tt.why != "" && strings.Contains(rec.Body.String(), tt.why) {
					t.Errorf("the page says why: %s", rec.Body)
				}
			}
			rows := h.rows(t)
			switch {
			case tt.why == "" && len(rows) != 0:
				t.Errorf("a request without a certificate was audited: %v", rows)
			case tt.why != "" && (len(rows) == 0 || !strings.Contains(rows[0], "anonymous 10.0.0.9: certificate sign-in: "+tt.why)):
				t.Errorf("rows = %v, want a refusal for %q", rows, tt.why)
			}
			if h.store.Sessions() != 0 {
				t.Error("a session began")
			}
		})
	}
}

// A sign-in needs the form of this site, as every other does.
func TestCertificateSignInNeedsTheForm(t *testing.T) {
	h := newCertHarness(t, nil)
	c := h.people.Issue(t, testutil.ClientCert{CommonName: "alice", Organization: []string{"admins"}})
	if rec := h.do(t, http.MethodPost, CertificateLoginPath, &c, url.Values{CSRFField: {"guess"}}); rec.Code != http.StatusForbidden {
		t.Errorf("without the form's cookie = %d", rec.Code)
	}
	form := h.do(t, http.MethodGet, CertificateLoginPath, &c, nil)
	pre := cookie(t, form, preCertCookie)
	if rec := h.do(t, http.MethodPost, CertificateLoginPath, &c, url.Values{CSRFField: {"guess"}}, pre); rec.Code != http.StatusForbidden {
		t.Errorf("with another token = %d", rec.Code)
	}
	if h.store.Sessions() != 0 {
		t.Error("a session began")
	}
}

// Somebody of the identity provider whose subject looks like a certificate's
// principal is refused: the audit log could not tell them apart.
func TestCertificatePrincipalNotImitated(t *testing.T) {
	h := newCertHarness(t, nil)
	if !h.replicas[0].imitatesProxy(provider{}, "cert:staff:alice") || !h.replicas[0].imitatesProxy(provider{}, "cert:build:spiffe://x") {
		t.Error("a bare subject that begins with cert: is not refused")
	}
	if h.replicas[0].imitatesProxy(h.replicas[0].cert.provider, "cert:staff:alice") || h.replicas[0].imitatesProxy(provider{}, "certainly") {
		t.Error("an ordinary subject is refused")
	}
}
