package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Sign-in by headers that an authenticating reverse proxy sets (ADR 0136).
//
//   - HideProxyHeaders, the outermost handler of the server, takes the headers
//     out of every request, so nothing behind it can log them or pass them on.
//   - They sign somebody in at ProxyLoginPath and nowhere else, where an
//     ordinary session begins. On other requests they can only end the session
//     of a person of the proxy, when it now names somebody else.
//   - They count only from a connection whose own address is listed and with
//     the proxy's secret (check). Anything else that has them is refused at
//     ProxyLoginPath, and audited.

// ProxyLoginPath is the page where people a reverse proxy has authenticated
// sign in.
const ProxyLoginPath = "/ui/auth/proxy"

// Pre-session CSRF cookies of the page's form, as preLoginCookie is of the
// local one.
const (
	preProxyCookie   = "__Host-stowhouse-preproxy"
	insecurePreProxy = "stowhouse-preproxy"
)

const viaProxy = "reverse proxy sign-in"

const (
	// maxProxySubject bounds who the proxy may say somebody is, in bytes.
	maxProxySubject = 255
	// maxProxyGroups bounds how many groups are looked at. With more the
	// person's role is unknown.
	maxProxyGroups = 1000
)

// Reasons for refusing the proxy's headers, for the audit log.
const (
	whyNotPeer      = "the connection is not from one of allowed_peers"
	whyNoSecret     = "no proxy secret"
	whyWrongSecret  = "wrong proxy secret"
	whyAmbiguous    = "a header is there twice or in another spelling"
	whyNoUser       = "the proxy names nobody"
	whyBadUser      = "the user header is not one identifier"
	whyTooManyGroup = "too many groups, so the role is unknown"
	whyOtherPerson  = "the reverse proxy names somebody else now"
)

// proxySignIn is the state of sign-in through ui.proxy_sign_in.
type proxySignIn struct {
	provider provider
	label    string
	preName  string
	// peers are the addresses the proxy connects from.
	peers      []netip.Prefix
	secretHash [sha256.Size]byte
	// The headers' names as net/http has them; name and email may be empty.
	secret, user, groups, name, email string
	// headers are these names by config.SameHeader.
	headers    map[string]string
	separator  string
	signOutURL string
	// client and all are this endpoint's own budgets of sign-ins, per client
	// and overall. Only people the proxy vouches for spend them.
	client, all *auth.ClientLimiter
}

func newProxySignIn(c *config.ProxySignIn, secret string, secure bool, now func() time.Time) (*proxySignIn, error) {
	if err := config.CheckProxySecret(secret); err != nil {
		return nil, fmt.Errorf("session: the secret of ui.proxy_sign_in %w", err)
	}
	p := &proxySignIn{label: c.Label(), preName: preProxyCookie, peers: c.PeerPrefixes(), secretHash: sha256.Sum256([]byte(secret)),
		secret: http.CanonicalHeaderKey(c.SecretHeader), user: http.CanonicalHeaderKey(c.UserHeader), groups: http.CanonicalHeaderKey(c.GroupsHeader),
		name: http.CanonicalHeaderKey(c.NameHeader), email: http.CanonicalHeaderKey(c.EmailHeader),
		headers: map[string]string{}, separator: c.GroupsSeparator, signOutURL: c.SignOutURL,
		client:   auth.NewClientLimiter(loginClientBurst, loginClientRefill, auth.DefaultMaxClients, now),
		all:      auth.NewClientLimiter(loginGlobalBurst, loginGlobalRefill, 1, now),
		provider: provider{issuer: c.Issuer(), via: viaProxy, claim: c.GroupsHeader, prefix: c.Issuer() + ":", admin: c.AdminGroups, viewer: c.ViewerGroups}}
	for _, h := range c.Headers() {
		p.headers[config.SameHeader(h)] = http.CanonicalHeaderKey(h)
	}
	if !secure {
		p.preName = insecurePreProxy
	}
	return p, nil
}

// proxyHeader is what a request had of one of the proxy's headers.
type proxyHeader struct {
	values []string
	// odd is whether some of it came in another spelling, such as with "_"
	// for "-".
	odd bool
}

type proxyHeadersKey struct{}

// HideProxyHeaders takes the headers of ui.proxy_sign_in, in any spelling, out
// of each request before next sees it, and keeps them where only this package
// finds them. It has to be the server's outermost handler. Without
// ui.proxy_sign_in it is next.
func (m *Manager) HideProxyHeaders(next http.Handler) http.Handler {
	if m.proxy == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := m.proxy.take(r.Header); got != nil {
			r = r.WithContext(context.WithValue(r.Context(), proxyHeadersKey{}, got))
		}
		next.ServeHTTP(w, r)
	})
}

// take removes the proxy's headers from h and returns them by name, nil if
// there are none.
func (p *proxySignIn) take(h http.Header) map[string]proxyHeader {
	var out map[string]proxyHeader
	for key, values := range h {
		name, ours := p.headers[config.SameHeader(key)]
		if !ours {
			continue
		}
		if out == nil {
			out = map[string]proxyHeader{}
		}
		got := out[name]
		out[name] = proxyHeader{values: append(got.values, values...), odd: got.odd || key != name}
		delete(h, key)
	}
	return out
}

// check returns the person the proxy's headers of r name. why is the reason,
// for the audit log, if they do not count; it never quotes them. Without any,
// present is false.
func (p *proxySignIn) check(r *http.Request) (who person, present bool, why string) {
	got, _ := r.Context().Value(proxyHeadersKey{}).(map[string]proxyHeader)
	if len(got) == 0 {
		return person{}, false, whyNoUser
	}
	if !p.fromPeer(r) {
		return person{}, true, whyNotPeer
	}
	for _, h := range got {
		if h.odd || len(h.values) != 1 {
			return person{}, true, whyAmbiguous
		}
	}
	value := func(name string) string {
		if h, ok := got[name]; ok && name != "" {
			return h.values[0]
		}
		return ""
	}
	secret := value(p.secret)
	if secret == "" {
		return person{}, true, whyNoSecret
	}
	// Of the hashes, so that the time does not tell the length either.
	if sum := sha256.Sum256([]byte(secret)); subtle.ConstantTimeCompare(sum[:], p.secretHash[:]) != 1 {
		return person{}, true, whyWrongSecret
	}
	user := value(p.user)
	if user == "" {
		return person{}, true, whyNoUser
	}
	subject, ok := proxySubject(user)
	if !ok {
		return person{}, true, whyBadUser
	}
	who = person{subject: subject, name: auditSubject(value(p.name)), email: auditSubject(value(p.email))}
	for g := range strings.SplitSeq(value(p.groups), p.separator) {
		if g = strings.TrimSpace(g); g != "" {
			who.groups = append(who.groups, g)
		}
	}
	return who, true, ""
}

// fromPeer reports whether the TCP connection of r is from the proxy.
// X-Forwarded-For has no say.
func (p *proxySignIn) fromPeer(r *http.Request) bool {
	a, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	for _, pfx := range p.peers {
		if pfx.Contains(a.Addr().Unmap()) {
			return true
		}
	}
	return false
}

// proxySubject is the subject of whom the proxy calls user: printable ASCII
// without spaces, in lower case. Proxies pass on a name as it was typed, and
// many directories do not tell "Ada" from "ada", so somebody disabled as one
// must not come back as the other. A comma is what joins the values of a
// repeated header.
func proxySubject(user string) (_ string, ok bool) {
	if len(user) > maxProxySubject || strings.ContainsFunc(user, func(r rune) bool { return r <= ' ' || r > '~' || r == ',' }) {
		return "", false
	}
	return strings.ToLower(user), true
}

// namesOther reports whether the proxy says that r is from somebody other than
// l, one of its own people. Headers that do not count say nothing.
func (p *proxySignIn) namesOther(r *http.Request, l liveSession) bool {
	if p == nil || l.user.Issuer != p.provider.issuer {
		return false
	}
	who, _, why := p.check(r)
	return why == "" && who.subject != l.user.Subject
}

// endOther ends the session l because the proxy now names somebody else.
func (m *Manager) endOther(r *http.Request, l liveSession) {
	m.dropSession(r.Context(), l.IDHash, "another person's")
	m.log.LogAttrs(r.Context(), slog.LevelInfo, "session: ended, "+whyOtherPerson, slog.String("subject", l.Subject))
	m.auditUser(r.Context(), userEvent{action: meta.ActionUserSignOut, principal: m.principalOf(l), name: userName(l.user),
		clientIP: audit.ClientIP(r, m.trusted), reason: whyOtherPerson})
}

// serveProxyForm asks for the click that signs in. A GET alone does not, so
// that no other site can start or replace a session, and so that signing out
// is not undone by the next page.
func (m *Manager) serveProxyForm(w http.ResponseWriter, r *http.Request) {
	if _, present, why := m.proxy.check(r); why != "" {
		m.refuseProxy(w, r, present, why)
		return
	}
	csrf, ret, ok := m.newForm(w, r, m.proxy.preName)
	if !ok {
		return
	}
	f := &Form{Action: ProxyLoginPath, CSRF: csrf, Submit: "Sign in", Links: m.otherWaysThan(wayProxy, ret)}
	if ret != DefaultReturn {
		f.Hidden = []Hidden{{Name: fieldReturn, Value: ret}}
	}
	m.page(w, http.StatusOK, Page{Title: "Sign in", Message: "Sign in with " + m.proxy.label + ".", Form: f})
}

// serveProxyLogin signs in whom the proxy names.
func (m *Manager) serveProxyLogin(w http.ResponseWriter, r *http.Request) {
	p, ctx := m.proxy, r.Context()
	// Before the form, so that made-up headers are audited without one.
	who, _, why := p.check(r)
	if why != "" {
		m.refuseProxy(w, r, true, why)
		return
	}
	_, ret, ok := m.postedForm(w, r, p.preName)
	if !ok || !m.allowProxy(w, r) {
		return
	}
	if len(who.groups) > maxProxyGroups {
		m.log.LogAttrs(ctx, slog.LevelWarn, "reverse proxy sign-in: "+whyTooManyGroup, slog.String("subject", who.subject), slog.Int("groups", len(who.groups)))
		m.refuse(r, p.provider, who.subject, meta.User{}, whyTooManyGroup)
		m.writePage(w, http.StatusForbidden, "Not authorised", "You are in too many groups, so your role is not known. Ask an administrator.", false)
		return
	}
	u, role, ok := m.admit(w, r, p.provider, who)
	if !ok {
		return
	}
	// A session the browser already had is ended: the new one has a new ID.
	if old, err := m.loadSession(r); err == nil {
		m.dropSession(ctx, old.IDHash, "replaced")
	}
	if !m.begin(w, r, p.provider, u, role) {
		return
	}
	m.setCookie(w, p.preName, "", 0)
	http.Redirect(w, r, ret, http.StatusSeeOther) //nolint:gosec // ret is DefaultReturn or a form value that passed ValidReturnPath.
}

// allowProxy spends one sign-in of the client's budget and of everybody's, or
// answers 429 and reports false. Behind a proxy that is not in
// server.trusted_proxies all clients have its address, and only the second
// counts.
func (m *Manager) allowProxy(w http.ResponseWriter, r *http.Request) bool {
	ip := audit.ClientIP(r, m.trusted)
	ok, retry := true, ""
	if ip != audit.ClientIP(r, nil) {
		ok, retry = m.proxy.client.Take(ip)
	}
	if ok {
		ok, retry = m.proxy.all.Take(loginGlobalKey)
	}
	if ok {
		return true
	}
	m.log.LogAttrs(r.Context(), slog.LevelWarn, "reverse proxy sign-in: refused, too many sign-ins", slog.String("client_ip", ip))
	m.refuse(r, m.proxy.provider, "", meta.User{}, "too many sign-ins")
	w.Header().Set("Retry-After", retry)
	m.writePage(w, http.StatusTooManyRequests, "Too many sign-ins", "Too many sign-ins were started. Wait a little and try again.", false)
	return false
}

// refuseProxy answers a request whose headers do not count, or that has none,
// and records it if claimed: somebody tried to sign in, or said who they are.
// Which check failed is for the log only.
func (m *Manager) refuseProxy(w http.ResponseWriter, r *http.Request, claimed bool, why string) {
	if claimed {
		m.log.LogAttrs(r.Context(), slog.LevelWarn, "reverse proxy sign-in: refused", slog.String("reason", why),
			slog.String("peer", audit.ClientIP(r, nil)), slog.String("client_ip", audit.ClientIP(r, m.trusted)))
		m.refuse(r, m.proxy.provider, "", meta.User{}, why)
	}
	m.page(w, http.StatusForbidden, Page{Title: "Sign-in refused",
		Message: "This sign-in works only through the reverse proxy of " + m.proxy.label + ", for somebody who has signed in there. " +
			"If you came that way, ask an administrator: the server's log has the reason.",
		Links: m.otherWaysThan(wayProxy, DefaultReturn)})
}

// Ways to sign in that have a page of their own with links to the others.
const (
	wayProxy       = "proxy"
	wayCertificate = "certificate"
)

// otherWaysThan are the links on the page of way to every other way in.
func (m *Manager) otherWaysThan(way, ret string) []Link {
	var out []Link
	for i := range m.sso {
		out = append(out, Link{Href: m.loginLink(&m.sso[i], ret), Text: "Sign in with " + m.sso[i].label + " instead"})
	}
	if m.proxy != nil && way != wayProxy {
		out = append(out, Link{Href: withReturn(ProxyLoginPath, ret), Text: "Sign in with " + m.proxy.label + " instead"})
	}
	if m.cert != nil && way != wayCertificate {
		out = append(out, Link{Href: withReturn(CertificateLoginPath, ret), Text: "Sign in with a certificate (" + m.cert.label + ") instead"})
	}
	if m.directory != nil {
		out = append(out, Link{Href: withReturn(DirectoryLoginPath, ret), Text: "Sign in with a directory account instead"})
	}
	if m.local != nil {
		out = append(out, Link{Href: withReturn(LocalLoginPath, ret), Text: "Sign in with a local stowhouse account instead"})
	}
	return out
}

// signedOutPage is the page after a sign-out. It ends the session here only:
// the proxy goes on knowing the person.
func (m *Manager) signedOutPage() Page {
	p := Page{Title: "Signed out", Message: "You have signed out of stowhouse.", SignIn: true}
	if m.proxy != nil {
		p.Message += " If you signed in with " + m.proxy.label + ", you are still signed in there."
		if m.proxy.signOutURL != "" {
			p.Links = []Link{{Href: m.proxy.signOutURL, Text: "Sign out of " + m.proxy.label}}
		}
	}
	return p
}

// imitatesProxy reports whether a person of p, whose principal is their bare
// subject, would pass in the audit log for one of the proxy's, or for whom a
// TLS client certificate names (ADR 0142).
func (m *Manager) imitatesProxy(p provider, subject string) bool {
	if p.prefix != "" {
		return false
	}
	return m.proxy != nil && strings.HasPrefix(subject, m.proxy.provider.prefix) ||
		m.certPrincipals && strings.HasPrefix(subject, config.CertificatePrincipalPrefix)
}

// refuseImitation refuses them.
func (m *Manager) refuseImitation(w http.ResponseWriter, r *http.Request, p provider) (meta.User, oidc.Role, bool) {
	m.log.LogAttrs(r.Context(), slog.LevelWarn, "sign-in: refused, the subject begins like that of somebody the reverse proxy or a certificate signs in")
	m.refuse(r, p, "", meta.User{}, "the subject begins like that of somebody the reverse proxy or a certificate signs in")
	m.writePage(w, http.StatusForbidden, "Not authorised", "Your identifier cannot be used here. Ask an administrator.", false)
	return meta.User{}, "", false
}
