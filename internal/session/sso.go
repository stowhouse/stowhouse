package session

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Several identity providers (ADR 0114). A sign-in belongs to the provider it
// was started with, so that an answer of one is never taken for another's
// (the mix-up attack, RFC 9700 section 4.4):
//
//   - each has a redirect URI of its own, and the callback there talks to that
//     provider alone;
//   - the login state is stored under a hash of the issuer and the state
//     (stateHash), so another provider's callback does not find it;
//   - an iss parameter in the answer (RFC 9207) must name the provider, and
//     where there are several one that promises it must send it;
//   - the ID token must have the provider's issuer, client ID and nonce.

// Query parameters of LoginPath.
const (
	// fieldProvider starts a sign-in with the provider of this name.
	fieldProvider = "provider"
	// fieldMethod with methodSSO asks for single sign-on where LoginPath
	// leads to the directory's form.
	fieldMethod = "method"
	methodSSO   = "sso"
)

// ssoProvider is an identity provider people can sign in with.
type ssoProvider struct {
	provider
	// name is config.OIDCProvider.Name, label what people are shown, and key
	// the place in the configuration, for the log.
	name, label, key string
	// client is the relying party of an OpenID Connect provider, and saml
	// the service provider of one of ui.saml_providers (saml.go): exactly
	// one is set.
	client *oidc.Client
	saml   *samlSignIn
}

// newSSOProvider returns the provider c describes. ui.oidc keeps what it had
// as the only one: the principal of its people is the bare subject.
func newSSOProvider(c config.OIDCProvider, client *oidc.Client) ssoProvider {
	p := ssoProvider{name: c.Name, label: c.Label(), key: c.Key(), client: client,
		provider: provider{issuer: c.Issuer, via: viaSSO, claim: c.GroupsClaim, admin: c.AdminGroups, viewer: c.ViewerGroups}}
	if !p.isDefault() {
		p.via += " (" + c.Name + ")"
		p.prefix = "sso:" + c.Name + ":"
	}
	return p
}

func (p *ssoProvider) isDefault() bool { return p.name == config.DefaultOIDCProvider }

// callbackPath is the path of the redirect URI of the provider name.
func callbackPath(name string) string {
	if name == config.DefaultOIDCProvider {
		return CallbackPath
	}
	return CallbackPath + "/" + name
}

// RedirectURI returns the OIDC redirect URI of the provider name (see
// config.UI.SSO) for base_url.
func RedirectURI(baseURL, name string) string {
	return strings.TrimSuffix(baseURL, "/") + callbackPath(name)
}

// stateHash is the key of a login state. ui.oidc's is the hash of the state
// alone, as in the previous release, which may finish a sign-in this one
// started.
func (p *ssoProvider) stateHash(state string) string {
	if p.isDefault() {
		return hashID([]byte(state))
	}
	return hashID([]byte(p.issuer + "\x00" + state))
}

// findProvider returns the provider called name, or nil.
func (m *Manager) findProvider(name string) *ssoProvider {
	if i := slices.IndexFunc(m.sso, func(p ssoProvider) bool { return p.name == name }); i >= 0 {
		return &m.sso[i]
	}
	return nil
}

// principalOf is the principal of l in audit events, bounded.
func (m *Manager) principalOf(l liveSession) string {
	providers := make([]provider, 0, len(m.sso)+1)
	for _, p := range m.sso {
		providers = append(providers, p.provider)
	}
	if m.proxy != nil {
		providers = append(providers, m.proxy.provider)
	}
	if m.cert != nil {
		providers = append(providers, m.cert.provider)
	}
	for _, p := range providers {
		if p.issuer == l.user.Issuer && strings.HasPrefix(l.Subject, p.prefix) {
			return p.principal(strings.TrimPrefix(l.Subject, p.prefix))
		}
	}
	return auditSubject(l.Subject)
}

// choose is whether LoginPath asks how to sign in: single sign-on starts by
// itself only where it is the one way that needs no form of its own.
func (m *Manager) choose() bool {
	return len(m.sso) > 1 || len(m.sso) == 1 && (m.proxy != nil || m.cert != nil)
}

// relyingParties is how many of the providers speak OpenID Connect: an answer
// can be mixed up only among those.
func (m *Manager) relyingParties() int {
	n := 0
	for i := range m.sso {
		if m.sso[i].client != nil {
			n++
		}
	}
	return n
}

// loginLink is the address that starts a sign-in with p.
func (m *Manager) loginLink(p *ssoProvider, ret string) string {
	q := url.Values{}
	switch {
	case m.choose():
		q.Set(fieldProvider, p.name)
	case m.directory != nil:
		q.Set(fieldMethod, methodSSO)
	}
	if ret != DefaultReturn {
		q.Set(fieldReturn, ret)
	}
	if len(q) == 0 {
		return LoginPath
	}
	return LoginPath + "?" + q.Encode()
}

// ssoLinks are the links to single sign-on and to the reverse proxy's sign-in
// on the page of another way in.
func (m *Manager) ssoLinks(ret string) []Link {
	var out []Link
	for i := range m.sso {
		p := &m.sso[i]
		l := Link{Href: m.loginLink(p, ret), Text: "Sign in with single sign-on instead"}
		if m.choose() {
			l.Text = "Sign in with " + p.label + " instead"
		}
		out = append(out, l)
	}
	if m.proxy != nil {
		out = append(out, Link{Href: withReturn(ProxyLoginPath, ret), Text: "Sign in with " + m.proxy.label + " instead"})
	}
	if m.cert != nil {
		out = append(out, Link{Href: withReturn(CertificateLoginPath, ret), Text: "Sign in with a certificate (" + m.cert.label + ") instead"})
	}
	return out
}

// serveChooser asks how to sign in. It writes no
// login state, so it needs no limit.
func (m *Manager) serveChooser(w http.ResponseWriter, ret string) {
	p := Page{Title: "Sign in", Message: "Choose how to sign in."}
	for i := range m.sso {
		p.Choices = append(p.Choices, Link{Href: m.loginLink(&m.sso[i], ret), Text: "Sign in with " + m.sso[i].label})
	}
	if m.proxy != nil {
		p.Choices = append(p.Choices, Link{Href: withReturn(ProxyLoginPath, ret), Text: "Sign in with " + m.proxy.label})
	}
	if m.cert != nil {
		p.Choices = append(p.Choices, Link{Href: withReturn(CertificateLoginPath, ret), Text: "Sign in with a certificate (" + m.cert.label + ")"})
	}
	if m.directory != nil {
		p.Choices = append(p.Choices, Link{Href: withReturn(DirectoryLoginPath, ret), Text: "Sign in with a directory account"})
	}
	if m.local != nil {
		p.Choices = append(p.Choices, Link{Href: withReturn(LocalLoginPath, ret), Text: "Sign in with a local stowhouse account"})
	}
	m.page(w, http.StatusOK, p)
}

// refuseSSO records a single sign-on with p that was refused before the
// person's user was looked at. subject is empty before the ID token was
// verified.
func (m *Manager) refuseSSO(r *http.Request, p *ssoProvider, subject, why string) {
	m.refuse(r, p.provider, subject, meta.User{}, why)
}
