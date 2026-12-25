package session

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/saml"
)

// Sign-in with a SAML 2.0 identity provider (ADR 0138). A provider of
// ui.saml_providers stands beside the OpenID Connect ones on the sign-in page
// and ends in the same session; what differs is how the answer comes back.
//
//   - GET LoginPath with provider=<name> sends the browser to the identity
//     provider with an authentication request, and stores a login state: the
//     hash of the RelayState, and the request's ID as the nonce.
//   - POST /ui/auth/saml/<name>/acs is the assertion consumer service. The
//     identity provider's page posts the answer there from another site, so
//     the cookie that ties the sign-in to the browser is SameSite=None: a
//     Lax cookie would not come along. It holds the RelayState and nothing
//     else. The answer must come with it, match a stored state, and answer
//     that state's request (InResponseTo), or it is refused, unless the
//     provider has allow_idp_initiated.
//   - GET /ui/auth/saml/<name>/metadata is the service provider's metadata.
//
// An assertion signs a person in once: its ID is kept, hashed, among the
// login states until it has expired, where every replica sees it.

const (
	// samlCookie ties a sign-in to the browser, as loginCookie does for
	// OpenID Connect; see above for why it is another cookie.
	samlCookie         = "__Host-stowhouse-saml"
	insecureSAMLCookie = "stowhouse-saml"
	// samlState is the verifier of a SAML login state, which has no use for
	// one, and of a remembered assertion.
	samlState = "saml"
	// maxSAMLForm bounds the body of a request to the assertion consumer
	// service: the answer in base64, which a form may write with three
	// bytes for one, and a RelayState.
	maxSAMLForm = 3*saml.MaxEncodedResponse + 8<<10
)

// samlSignIn is what a provider of ui.saml_providers has beyond an
// ssoProvider.
type samlSignIn struct {
	sp *saml.Provider
	// The names of the attributes; all but groups may be empty.
	subject, name, email, groups string
	// unsolicited is allow_idp_initiated.
	unsolicited bool
	cookie      string
}

// newSAMLProvider returns the provider c describes.
func newSAMLProvider(c config.SAMLProvider, sp *saml.Provider, secure bool) ssoProvider {
	s := &samlSignIn{sp: sp, subject: c.SubjectAttribute, name: c.NameAttribute, email: c.EmailAttribute, groups: c.GroupsAttribute,
		unsolicited: c.AllowIDPInitiated, cookie: samlCookie}
	if !secure {
		s.cookie = insecureSAMLCookie
	}
	return ssoProvider{name: c.Name, label: c.Label(), key: c.Key(), saml: s,
		provider: provider{issuer: c.Issuer(), via: "SAML sign-in (" + c.Name + ")", claim: c.GroupsAttribute, prefix: c.Issuer() + ":",
			admin: c.AdminGroups, viewer: c.ViewerGroups}}
}

// samlACSPath and samlMetadataPath are the paths of the provider name.
func samlACSPath(name string) string      { return config.SAMLBasePath(name) + "/acs" }
func samlMetadataPath(name string) string { return config.SAMLBasePath(name) + "/metadata" }

// samlStateHash is the key of the login state of a sign-in with p, and
// samlSeenHash that of an assertion of p that has signed somebody in. Neither
// can be the key of the other or of an OpenID Connect state.
func (p *ssoProvider) samlStateHash(relayState string) string {
	return hashID([]byte("saml state\x00" + p.issuer + "\x00" + relayState))
}

func (p *ssoProvider) samlSeenHash(assertionID string) string {
	return hashID([]byte("saml assertion\x00" + p.issuer + "\x00" + assertionID))
}

// setSAMLCookie sets or, with an empty value, deletes the cookie of a SAML
// sign-in. SameSite=None needs Secure, which an http loopback base_url (tests
// only) cannot have; there it is Lax, which a browser sends when the identity
// provider is on the loopback host too.
func (m *Manager) setSAMLCookie(w http.ResponseWriter, p *ssoProvider, value string) {
	c := &http.Cookie{Name: p.saml.cookie, Value: value, Path: "/", HttpOnly: true, Secure: m.secure, SameSite: http.SameSiteNoneMode, MaxAge: -1} //nolint:gosec // Secure is off only for an http loopback base_url, which only tests use (ADR 0016).
	if !m.secure {
		c.SameSite = http.SameSiteLaxMode
	}
	if value != "" {
		c.MaxAge = int(LoginStateTTL.Seconds())
	}
	http.SetCookie(w, c)
}

// startSAML sends the browser to the identity provider of p. serveLogin has
// checked ret and spent the sign-in's budget.
func (m *Manager) startSAML(w http.ResponseWriter, r *http.Request, p *ssoProvider, ret string) {
	state, err1 := oidc.RandomString()
	id, err2 := saml.NewID()
	if err := errors.Join(err1, err2); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: random", err)
		return
	}
	ctx := r.Context()
	target, err := p.saml.sp.AuthnRequestURL(ctx, id, state)
	if err != nil {
		m.fail(w, r, http.StatusBadGateway, "sign-in: identity provider metadata", err)
		return
	}
	now := m.now()
	if err := m.store.PutLoginState(ctx, meta.LoginState{
		StateHash: p.samlStateHash(state), Nonce: id, Verifier: samlState, ReturnPath: ret,
		CreatedAt: now, ExpiresAt: now.Add(LoginStateTTL),
	}); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: store login state", err)
		return
	}
	m.setSAMLCookie(w, p, state)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// serveSAMLMetadata answers with the service provider's metadata of p. It
// says nothing the identity provider's administrator was not told already.
func (m *Manager) serveSAMLMetadata(w http.ResponseWriter, _ *http.Request, p *ssoProvider) {
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(p.saml.sp.Metadata())
}

// serveSAMLACS finishes a sign-in at the assertion consumer service of p.
func (m *Manager) serveSAMLACS(w http.ResponseWriter, r *http.Request, p *ssoProvider) {
	ctx := r.Context()
	LimitBodyTime(w, r)
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLForm)
	if err := r.ParseForm(); err != nil {
		m.writePage(w, http.StatusBadRequest, "Sign-in failed", "The identity provider's answer could not be read. Start again.", true)
		return
	}
	encoded, relay := r.PostForm.Get("SAMLResponse"), r.PostForm.Get("RelayState")
	if encoded == "" {
		m.writePage(w, http.StatusBadRequest, "Sign-in failed", "The identity provider sent no answer. Start again.", true)
		return
	}
	// Which sign-in this answers: one this browser started, by its cookie,
	// or none.
	requestID, ret := "", DefaultReturn
	c, err := r.Cookie(p.saml.cookie)
	switch started := err == nil && relay != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(relay)) == 1; {
	case started:
		m.setSAMLCookie(w, p, "")
		ls, err := m.store.TakeLoginState(ctx, p.samlStateHash(relay), m.now())
		switch {
		case errors.Is(err, meta.ErrNotFound):
			m.writePage(w, http.StatusBadRequest, "Sign-in failed", "This sign-in has expired or was already used. Start again.", true)
			return
		case err != nil:
			m.fail(w, r, http.StatusInternalServerError, "sign-in: take login state", err)
			return
		}
		requestID, ret = ls.Nonce, ls.ReturnPath
	case p.saml.unsolicited:
		// Anybody can post here, and each answer costs a signature check.
		if !m.allowLogin(w, r, p) {
			return
		}
		if ValidReturnPath(relay) {
			ret = relay
		}
	default:
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: SAML answer without a matching login cookie", slog.String("provider", p.name))
		m.writePage(w, http.StatusBadRequest, "Sign-in failed",
			"This sign-in was not started in this browser, or it took too long. Start again.", true)
		return
	}
	a, err := p.saml.sp.ParseResponse(ctx, encoded, requestID)
	switch {
	case errors.Is(err, saml.ErrStatus):
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: identity provider refused", slog.String("provider", p.name), slog.String("error", err.Error()))
		m.refuseSSO(r, p, "", "the identity provider refused")
		m.writePage(w, http.StatusForbidden, "Sign-in failed", "The identity provider refused the sign-in.", true)
		return
	case errors.Is(err, saml.ErrResponse):
		m.log.LogAttrs(ctx, slog.LevelWarn, "sign-in: SAML response rejected", slog.String("provider", p.name), slog.String("error", err.Error()))
		m.refuseSSO(r, p, "", "SAML response rejected")
		m.writePage(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer did not pass verification.", true)
		return
	case err != nil:
		m.refuseSSO(r, p, "", "identity provider metadata unavailable")
		m.fail(w, r, http.StatusBadGateway, "sign-in: identity provider metadata", err)
		return
	}
	who, why := p.saml.person(a)
	if why != "" {
		m.log.LogAttrs(ctx, slog.LevelWarn, "sign-in: SAML assertion does not say who the person is: "+why+" ("+p.key+")", slog.String("provider", p.name))
		m.refuseSSO(r, p, "", why)
		m.writePage(w, http.StatusForbidden, "Not authorised",
			"The identity provider's answer does not say who you are in a way this server can use. Ask an administrator.", false)
		return
	}
	// One assertion, one sign-in, on whichever replica: the insert of two
	// that race succeeds once.
	now := m.now()
	err = m.store.PutLoginState(ctx, meta.LoginState{StateHash: p.samlSeenHash(a.ID), Nonce: samlState, Verifier: samlState,
		ReturnPath: DefaultReturn, CreatedAt: now, ExpiresAt: a.Expires})
	switch {
	case errors.Is(err, meta.ErrConflict):
		m.log.LogAttrs(ctx, slog.LevelWarn, "sign-in: SAML assertion presented a second time", slog.String("provider", p.name), slog.String("subject", who.subject))
		m.refuseSSO(r, p, who.subject, "the assertion was used before")
		m.writePage(w, http.StatusUnauthorized, "Sign-in failed", "This answer of the identity provider was used before. Start again.", true)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "sign-in: remember assertion", err)
		return
	}
	u, role, ok := m.admit(w, r, p.provider, who)
	if !ok {
		return
	}
	if !m.begin(w, r, p.provider, u, role) {
		return
	}
	http.Redirect(w, r, ret, http.StatusSeeOther) //nolint:gosec // ret is DefaultReturn, a stored path or a RelayState, each of which passed ValidReturnPath.
}

// Reasons an assertion does not say who somebody is, for the audit log.
const (
	whySAMLNoSubject   = "the assertion has no NameID"
	whySAMLTransient   = "the NameID is transient, new at every sign-in; send a persistent one or set subject_attribute"
	whySAMLNoAttribute = "the subject attribute is missing or has several values"
	whySAMLBadSubject  = "the subject is too long or does not print"
)

// person is whom a names. why is the reason, for the audit log, if it names
// nobody this server can keep a user for.
func (s *samlSignIn) person(a *saml.Assertion) (who person, why string) {
	switch {
	case s.subject != "":
		v := a.Attributes[s.subject]
		if len(v) != 1 || v[0] == "" {
			return person{}, whySAMLNoAttribute
		}
		who.subject = v[0]
	case a.NameID == "":
		return person{}, whySAMLNoSubject
	case a.NameIDFormat == saml.FormatTransient:
		return person{}, whySAMLTransient
	default:
		who.subject = a.NameID
	}
	if len(who.subject) > maxAuditSubject || !utf8.ValidString(who.subject) ||
		strings.ContainsFunc(who.subject, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return person{}, whySAMLBadSubject
	}
	first := func(name string) string {
		if v := a.Attributes[name]; name != "" && len(v) > 0 {
			return auditSubject(v[0])
		}
		return ""
	}
	who.name, who.email = first(s.name), first(s.email)
	for _, g := range a.Attributes[s.groups] {
		if g != "" {
			who.groups = append(who.groups, g)
		}
	}
	return who, ""
}

// imitatesSAML reports whether a person of p, whose principal is their bare
// subject, would pass for one of a SAML provider's in the audit log.
func (m *Manager) imitatesSAML(p provider, subject string) bool {
	if p.prefix != "" {
		return false
	}
	for i := range m.sso {
		if m.sso[i].saml != nil && strings.HasPrefix(subject, m.sso[i].prefix) {
			return true
		}
	}
	return false
}
