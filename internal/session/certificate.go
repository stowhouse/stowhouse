package session

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Sign-in with the TLS client certificate of the browser (ADR 0142).
//
//   - The certificate signs somebody in at CertificateLoginPath and nowhere
//     else, with a click, where an ordinary session begins: a cookie's, which
//     ends as every other does. No other request looks at the certificate, so
//     a browser that presents one is anonymous until then.
//   - It is the certificate of this request's own connection, verified now
//     (clientcert.Authority). No header is read.
//   - The person's role comes from the groups in the certificate's subject, as
//     an identity provider's groups give one, at each sign-in.

// CertificateLoginPath is the page where people sign in with a certificate.
const CertificateLoginPath = "/ui/auth/certificate"

// Pre-session CSRF cookies of the page's form, as preLoginCookie is of the
// local one.
const (
	preCertCookie   = "__Host-stowhouse-precert"
	insecurePreCert = "stowhouse-precert"
)

const viaCertificate = "certificate sign-in"

// Reasons for refusing a certificate, for the audit log.
const (
	whyCertNone      = "the browser presented no certificate"
	whyCertInvalid   = "the certificate does not verify"
	whyCertNoMatch   = "the certificate is not one ui.certificate_sign_in.match is for"
	whyCertNoName    = "the certificate has no name that is one identifier"
	whyCertManyEmail = "the certificate has more than one email address"
)

// certSignIn is the state of sign-in through ui.certificate_sign_in.
type certSignIn struct {
	provider  provider
	label     string
	preName   string
	authority *clientcert.Authority
	match     clientcert.Matcher
	username  string // config.CertName*
	groups    string // config.CertGroups*
	// client and all are this endpoint's own budgets of sign-ins, per client
	// and overall.
	client, all *auth.ClientLimiter
}

func newCertSignIn(c *config.CertificateSignIn, authority *clientcert.Authority, secure bool, now func() time.Time) (*certSignIn, error) {
	if authority == nil {
		return nil, errors.New("session: Options.Certificates is required with ui.certificate_sign_in")
	}
	s := &certSignIn{label: c.Label(), preName: preCertCookie, authority: authority, match: clientcert.NewMatcher(c.Match),
		username: c.UsernameFrom, groups: c.GroupsFrom,
		client:   auth.NewClientLimiter(loginClientBurst, loginClientRefill, auth.DefaultMaxClients, now),
		all:      auth.NewClientLimiter(loginGlobalBurst, loginGlobalRefill, 1, now),
		provider: provider{issuer: c.Issuer(), via: viaCertificate, claim: c.GroupsFrom, prefix: c.Issuer() + ":", admin: c.AdminGroups, viewer: c.ViewerGroups}}
	if !secure {
		s.preName = insecurePreCert
	}
	return s, nil
}

// check returns the person the certificate of r's connection names, and the
// certificate if there is a verified one. why is the reason, for the audit
// log, if it does not count.
func (s *certSignIn) check(r *http.Request) (who person, cert *clientcert.Certificate, why string) {
	cert, err := s.authority.Verify(r)
	switch {
	case errors.Is(err, clientcert.ErrNoCertificate):
		return person{}, nil, whyCertNone
	case err != nil:
		return person{}, nil, whyCertInvalid
	case !s.match.Match(cert):
		return person{}, cert, whyCertNoMatch
	}
	name := cert.Leaf.Subject.CommonName
	if s.username == config.CertNameEmail {
		// Which of several would it be? One that says who it is has one.
		if len(cert.Leaf.EmailAddresses) > 1 {
			return person{}, cert, whyCertManyEmail
		}
		name = strings.Join(cert.Leaf.EmailAddresses, "")
	}
	subject, ok := proxySubject(name)
	if !ok || subject == "" {
		return person{}, cert, whyCertNoName
	}
	who = person{subject: subject, name: auditSubject(cert.Leaf.Subject.CommonName), groups: cert.Leaf.Subject.Organization}
	if s.groups == config.CertGroupsOrganizationalUnit {
		who.groups = cert.Leaf.Subject.OrganizationalUnit
	}
	if len(cert.Leaf.EmailAddresses) == 1 {
		who.email = auditSubject(cert.Leaf.EmailAddresses[0])
	}
	return who, cert, ""
}

// serveCertForm asks for the click that signs in. A GET alone does not, so
// that no other site can start or replace a session, and so that signing out
// is not undone by the next page.
func (m *Manager) serveCertForm(w http.ResponseWriter, r *http.Request) {
	if _, cert, why := m.cert.check(r); why != "" {
		m.refuseCert(w, r, cert, why)
		return
	}
	csrf, ret, ok := m.newForm(w, r, m.cert.preName)
	if !ok {
		return
	}
	f := &Form{Action: CertificateLoginPath, CSRF: csrf, Submit: "Sign in", Links: m.otherWaysThan(wayCertificate, ret)}
	if ret != DefaultReturn {
		f.Hidden = []Hidden{{Name: fieldReturn, Value: ret}}
	}
	m.page(w, http.StatusOK, Page{Title: "Sign in", Message: "Sign in with the certificate your browser presented (" + m.cert.label + ").", Form: f})
}

// serveCertLogin signs in whom the certificate names.
func (m *Manager) serveCertLogin(w http.ResponseWriter, r *http.Request) {
	s, ctx := m.cert, r.Context()
	who, cert, why := s.check(r)
	if why != "" {
		m.refuseCert(w, r, cert, why)
		return
	}
	_, ret, ok := m.postedForm(w, r, s.preName)
	if !ok || !m.allowCert(w, r) {
		return
	}
	if len(who.groups) > maxProxyGroups {
		m.refuse(r, s.provider, who.subject, meta.User{}, whyTooManyGroup)
		m.writePage(w, http.StatusForbidden, "Not authorised", "You are in too many groups, so your role is not known. Ask an administrator.", false)
		return
	}
	u, role, ok := m.admit(w, r, s.provider, who)
	if !ok {
		return
	}
	// A session the browser already had is ended: the new one has a new ID.
	if old, err := m.loadSession(r); err == nil {
		m.dropSession(ctx, old.IDHash, "replaced")
	}
	// The line that says which certificate the session began with.
	m.log.LogAttrs(ctx, slog.LevelInfo, "certificate sign-in: certificate accepted",
		append([]slog.Attr{slog.String("subject", s.provider.prefix+who.subject)}, cert.Attrs()...)...)
	if !m.beginWith(w, r, s.provider, u, role, "; "+cert.Describe()) {
		return
	}
	m.setCookie(w, s.preName, "", 0)
	http.Redirect(w, r, ret, http.StatusSeeOther) //nolint:gosec // ret is DefaultReturn or a form value that passed ValidReturnPath.
}

// allowCert spends one sign-in of the client's budget and of everybody's, or
// answers 429 and reports false.
func (m *Manager) allowCert(w http.ResponseWriter, r *http.Request) bool {
	ip := audit.ClientIP(r, m.trusted)
	ok, retry := m.cert.client.Take(ip)
	if ok {
		ok, retry = m.cert.all.Take(loginGlobalKey)
	}
	if ok {
		return true
	}
	m.log.LogAttrs(r.Context(), slog.LevelWarn, "certificate sign-in: refused, too many sign-ins", slog.String("client_ip", ip))
	m.refuse(r, m.cert.provider, "", meta.User{}, "too many sign-ins")
	w.Header().Set("Retry-After", retry)
	m.writePage(w, http.StatusTooManyRequests, "Too many sign-ins", "Too many sign-ins were started. Wait a little and try again.", false)
	return false
}

// refuseCert answers a request whose certificate does not count, or that has
// none, and records it if it had one: somebody tried to sign in with it.
// Which check failed is for the log only.
func (m *Manager) refuseCert(w http.ResponseWriter, r *http.Request, cert *clientcert.Certificate, why string) {
	if why != whyCertNone {
		attrs := []slog.Attr{slog.String("reason", why), slog.String("client_ip", audit.ClientIP(r, m.trusted))}
		if cert != nil {
			attrs = append(attrs, cert.Attrs()...)
			why += "; " + cert.Describe()
		}
		m.log.LogAttrs(r.Context(), slog.LevelWarn, "certificate sign-in: refused", attrs...)
		m.refuse(r, m.cert.provider, "", meta.User{}, why)
	}
	msg := "This sign-in needs a certificate that " + m.cert.label + " accepts, and your browser presented none. " +
		"Close the browser, open it again and choose your certificate when it asks."
	if why != whyCertNone {
		msg = "The certificate your browser presented cannot be used to sign in here. Ask an administrator: the server's log has the reason."
	}
	m.page(w, http.StatusForbidden, Page{Title: "Sign-in refused", Message: msg, Links: m.otherWaysThan(wayCertificate, DefaultReturn)})
}
