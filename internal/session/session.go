// Package session signs people in to the web UI through OIDC and keeps
// their sessions (ADR 0016), and resolves who is calling the admin API and
// web UI: a signed-in browser by its session cookie, or automation by a
// bearer token with the admin scope (or the viewer scope, read-only).
//
// Everything a replica needs to finish a sign-in or recognise a session is
// in the metadata store, never in memory: the identity provider may send
// the browser back to any replica, and a sign-out on one replica must end
// the session on all of them. The store holds only SHA-256 hashes of the
// state parameter and of session IDs, so a database read yields neither a
// usable callback nor a usable cookie.
//
// Routes (mounted only with ui.enabled):
//
//   - GET  /ui/auth/login?return=<path> starts a sign-in and redirects to
//     the identity provider. return must be a same-origin relative path,
//     so the flow cannot be used as an open redirect. Starts are
//     rate-limited per client and per replica (429), because each one
//     writes a login state to the store.
//     With several identity providers (ADR 0114) it is a page to choose one,
//     whose links have provider=<name>.
//   - GET  /ui/auth/callback finishes it, /ui/auth/callback/<name> for a
//     provider of ui.oidc_providers: the state is taken from the
//     store once, the code is exchanged with the PKCE verifier, the ID
//     token is checked (internal/oidc), the role is derived from the
//     groups claim, and a session is created. A person matching no group
//     gets a session too, with role none, if a role binding gives them a
//     role on some repository (ADR 0063, with auth.repository_roles);
//     otherwise a 403 "not authorised" page and no session.
//     What ends in a session, and in a refusal of a sign-in that was started
//     here, is audited (ADR 0085, refusals.go).
//   - POST /ui/auth/logout deletes the session (CSRF-checked).
//   - GET  /ui/auth/signed-out is the page logout lands on.
//
// With ui.local_users.enabled, local users (ADR 0062) also have:
//
//   - GET  /ui/auth/local shows the username and password form, and
//     POST /ui/auth/local signs in with it (local.go).
//   - GET  /ui/auth/password shows the password change form of a local
//     user's session, and POST /ui/auth/password changes it. A session
//     whose user must change the password reaches nothing else.
//   - GET and POST /ui/auth/code ask for the code of a user with a second
//     factor (ADR 0120) after the password; only then is there a session.
//   - /ui/auth/mfa and what is below it is where a user turns that on and
//     off (mfa.go).
//
// With ui.ldap, people of an LDAP directory (ADR 0087) have:
//
//   - GET  /ui/auth/ldap shows a username and password form, and
//     POST /ui/auth/ldap signs in with it (directory.go). /ui/auth/login
//     then leads there, and to the identity provider with method=sso.
//
// With ui.proxy_sign_in, people a reverse proxy has authenticated (ADR 0136)
// have:
//
//   - GET  /ui/auth/proxy shows a button, and POST /ui/auth/proxy signs in
//     whom the proxy's headers name (proxy.go).
//
// Besides the session cookie, a sign-in sets a short-lived login cookie
// holding the state, which the callback must present: without it, someone
// could start a sign-in as themselves and hand the callback URL to a
// victim, signing the victim in as them (login CSRF; RFC 6749 section
// 10.12 binds the state to the user agent for this reason).
//
// With ui.saml_providers, people of a SAML 2.0 identity provider (ADR 0138)
// start at /ui/auth/login like those of an OpenID Connect one, and have:
//
//   - POST /ui/auth/saml/<name>/acs, where the identity provider's page posts
//     its signed answer, and GET /ui/auth/saml/<name>/metadata, the service
//     provider's metadata (saml.go).
//
// CSRF: a state-changing request that carries the session cookie must
// present the session's CSRF token (form field "csrf" or header
// X-CSRF-Token, compared in constant time) and an Origin, or failing that a
// Referer, matching server.base_url. Bearer-token requests carry no cookie
// and are not checked: a browser never attaches a bearer token on its own.
package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/saml"
	"github.com/stowhouse/stowhouse/internal/users"
)

// Paths of the sign-in routes.
const (
	LoginPath     = "/ui/auth/login"
	CallbackPath  = "/ui/auth/callback"
	LogoutPath    = "/ui/auth/logout"
	SignedOutPath = "/ui/auth/signed-out"
	// SessionsPath is where people see and end their own sessions (ADR
	// 0122); internal/ui serves it.
	SessionsPath = "/ui/sessions"
	// DefaultReturn is where a sign-in without a return path lands.
	DefaultReturn = "/ui/"
)

// Cookie names. The __Host- prefix makes browsers refuse the cookie unless
// it is Secure, has Path=/ and no Domain, so no other host (a sibling
// subdomain) can set or shadow it. An http loopback base_url (tests only)
// cannot have Secure cookies, so it uses the names without the prefix.
const (
	CookieName         = "__Host-stowhouse-session"
	InsecureCookieName = "stowhouse-session"
	loginCookie        = "__Host-stowhouse-login"
	insecureLogin      = "stowhouse-login"
)

const (
	// LoginStateTTL is how long a sign-in may take at the identity
	// provider.
	LoginStateTTL = 10 * time.Minute
	// touchInterval is how stale LastSeen may get before a request writes
	// it again, so that a busy session does not write on every request.
	touchInterval = time.Minute
	// maxReturnPath bounds the return path a sign-in remembers.
	maxReturnPath = 2048
	// maxFormBody bounds a form body read for its CSRF token.
	maxFormBody = 64 << 10
)

// Sign-in start limits. Every GET of LoginPath writes a login-state row
// before anyone has authenticated, so starts are rate-limited per client
// (the token-failure limiter's budget: 20 in a row, then one every 3 s) and
// per replica overall, which bounds the live rows an attacker spreading
// over many addresses can make to about loginGlobalBurst plus
// LoginStateTTL / loginGlobalRefill per replica (some 7000) until the GC
// removes them. Past either limit the start answers 429 with Retry-After.
const (
	loginClientBurst  = auth.DefaultFailureBurst
	loginClientRefill = auth.DefaultFailureRefill
	loginGlobalBurst  = 1000
	loginGlobalRefill = 100 * time.Millisecond
	// loginGlobalKey is the one key of the overall limiter.
	loginGlobalKey = "0.0.0.0"
)

// CSRFField and CSRFHeader are the form field and the header that carry the
// CSRF token.
const (
	CSRFField  = "csrf"
	CSRFHeader = "X-CSRF-Token"
)

// Via says how a caller authenticated.
type Via string

// Ways of authenticating.
const (
	ViaSession Via = "session"
	ViaToken   Via = "token"
)

// Identity is who is calling the admin API or web UI.
type Identity struct {
	// Principal is the session's subject, or the token's name: the actor
	// recorded on changes.
	Principal string
	// Name and Email are for display (sessions only; either may be empty).
	Name  string
	Email string
	// Role is what the caller may do in the registry as a whole: for a
	// session the lesser of the role from sign-in and the one its user has
	// now (see loadSession), or for a token admin with the admin scope and viewer
	// with only the viewer scope. A session with oidc.RoleNone always has
	// a role on some repository.
	Role oidc.Role
	// RepositoryRoles are the roles the user's bindings give now, by
	// repository name (ADR 0063). They add to Role and never take away:
	// an admin may do everything and a viewer read everything whatever is
	// here. Bindings on repositories that are gone are left out already.
	// Nil when auth.repository_roles is off, for a token caller, and for a
	// session without a user; otherwise not nil, but it may be empty. Do
	// not change it. See RepositoryRole.
	RepositoryRoles map[string]meta.RepositoryRole
	// Grants are what the user's bindings give now that a role per
	// repository cannot say (ADR 0139): the actions of custom roles, roles
	// on patterns of repository names, and roles limited to paths. They
	// add to Role and RepositoryRoles. Nil where RepositoryRoles is. Do
	// not change it. The API and UI decide by repository and ask Actions;
	// what decides by path builds OwnerRights.
	Grants []meta.Grant
	// GrantedActions are the actions Grants give on the whole of each
	// repository there is, by name: those of the grants not limited to
	// paths, with their patterns matched against the repositories served
	// now. Without a list of those (no Options.Tokens), only for the names
	// a grant spells out. Do not change it.
	GrantedActions map[string]meta.RoleActions
	// Projects are the projects the user is a member of, by key (ADR
	// 0156): whether as their administrator, and which repositories are
	// each one's now. What a membership allows on those repositories is in
	// RepositoryRoles and Grants already. Nil while projects.enabled is
	// off, for a token caller and for a user in no project. Do not change
	// it.
	Projects map[string]meta.ProjectAccess
	// GrantRepositories are the names of the repositories some grant of
	// Grants is on, limited to paths or not, sorted: those found as
	// GrantedActions finds them. They are for a form to offer; they decide
	// nothing.
	GrantRepositories []string
	// Via is how the caller authenticated.
	Via Via
	// CSRFToken is the session's CSRF token, for forms to embed. Empty for
	// a token.
	CSRFToken string
	// ExpiresAt is when the session ends at the latest. Zero for a token.
	ExpiresAt time.Time
	// UserID is the user a session belongs to (ADR 0062). Zero for a
	// token, and for a session without a user (one created before users
	// existed, or by a previous-release replica).
	UserID int64
	// SessionID is what people call the session (meta.Session.ID). Zero for
	// a token.
	SessionID int64
	// OwnerUserID is the user who owns the robot token a token caller
	// presented (ADR 0062), for the owner attribute of its audit events.
	// Zero for a session, a service or configuration token, and a
	// federated workload. The token, not the owner, is the principal.
	OwnerUserID int64
}

// RepositoryRole returns the role the caller's bindings give on repo, or ""
// for none. It does not look at Role: a check of an action on a repository
// asks Role first and then this.
func (id Identity) RepositoryRole(repo string) meta.RepositoryRole { return id.RepositoryRoles[repo] }

// Actions returns what the caller's bindings allow on the whole of repo:
// the actions of its role there (RepositoryRole) and of its grants on it
// that are not limited to paths. Like RepositoryRole it does not look at
// Role. A grant limited to paths allows nothing here: the API and UI
// decide by repository, and showing a repository shows all of it.
func (id Identity) Actions(repo string) meta.RoleActions {
	return id.RepositoryRoles[repo].Actions() | id.GrantedActions[repo]
}

// BoundRepositories returns the names of the repositories the caller's
// bindings allow something on the whole of, sorted.
func (id Identity) BoundRepositories() []string {
	out := make([]string, 0, len(id.RepositoryRoles)+len(id.GrantedActions))
	for name := range id.RepositoryRoles {
		out = append(out, name)
	}
	for name := range id.GrantedActions {
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// AdministersProject reports whether the caller's membership makes them
// an administrator of the project key. It does not look at Role.
func (id Identity) AdministersProject(key string) bool { return id.Projects[key].Admin }

// AdministeredProjects returns the keys of the projects the caller
// administers, sorted.
func (id Identity) AdministeredProjects() []string {
	out := []string{}
	for key, p := range id.Projects {
		if p.Admin {
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

// AdministeredProjectOf returns the key of the project the caller
// administers that the repository repo is in now, or "".
func (id Identity) AdministeredProjectOf(repo string) string {
	for key, p := range id.Projects {
		if p.Admin && slices.Contains(p.Repositories, repo) {
			return key
		}
	}
	return ""
}

// HasBindings reports whether some binding of the caller grants something
// now, if only on some paths or on a pattern no repository matches yet.
func (id Identity) HasBindings() bool { return len(id.RepositoryRoles) > 0 || len(id.Grants) > 0 }

// OwnerRights returns what the caller, a signed-in person, may do with a
// package client, which is the most a personal token of theirs does: the
// one rule of internal/auth for their global role and everything their
// bindings grant.
func (id Identity) OwnerRights() auth.OwnerRights {
	return auth.NewOwnerAccess(string(id.Role), meta.Access{Roles: id.RepositoryRoles, Grants: id.Grants})
}

// Errors from Identify and Check. Each maps to one status; see Status.
var (
	// ErrUnauthenticated: no session cookie or token, or a session that is
	// missing, expired or idle.
	ErrUnauthenticated = errors.New("session: not signed in")
	// ErrForbidden: a valid token with neither the admin nor the viewer
	// scope.
	ErrForbidden = errors.New("session: token lacks the admin or viewer scope")
	// ErrCSRF: a state-changing request with the session cookie whose CSRF
	// token or origin does not match.
	ErrCSRF = errors.New("session: CSRF check failed")
	// ErrMustChangePassword: a local user's session whose password must be
	// changed (at PasswordPath) before anything else.
	ErrMustChangePassword = errors.New("session: the password must be changed first")
	// ErrMustEnrolMFA: a local user's session who must have a second factor
	// (ui.local_users.mfa.required_for) and has to set it up (at MFAPath)
	// before anything else.
	ErrMustEnrolMFA = errors.New("session: two-step sign-in must be set up first")
)

// Status returns the HTTP status for an error from Identify or Check, and
// the Retry-After value when the status is 429.
func Status(err error) (status int, retryAfter string) {
	var rl *auth.RateLimitedError
	switch {
	case errors.Is(err, ErrUnauthenticated), errors.Is(err, auth.ErrInvalidToken):
		return http.StatusUnauthorized, ""
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrCSRF), errors.Is(err, ErrMustChangePassword), errors.Is(err, ErrMustEnrolMFA):
		return http.StatusForbidden, ""
	case errors.As(err, &rl):
		return http.StatusTooManyRequests, rl.RetryAfter()
	default:
		return http.StatusInternalServerError, ""
	}
}

// Store is the part of the metadata store sessions use: sessions, the
// users they belong to and what those users are bound to.
type Store interface {
	meta.Sessions
	meta.Users
	meta.LocalMFA
	meta.RoleBindings
}

// Options configure a Manager.
type Options struct {
	// Config is a validated configuration with ui.enabled: the file's own,
	// not one extended with runtime repositories, as its repositories tell
	// which bindings on file repositories count. Its server.base_url, ui,
	// ui.oidc, ui.oidc_providers, ui.ldap, ui.proxy_sign_in and
	// auth.repository_roles blocks are used. Required.
	Config *config.Config
	// Store holds login states and sessions. Required.
	Store Store
	// OIDC is the relying party. Required exactly when ui.oidc is set.
	OIDC *oidc.Client
	// OIDCProviders are the relying parties of ui.oidc_providers, by name.
	// Required exactly for those there are.
	OIDCProviders map[string]*oidc.Client
	// SAMLProviders are the service providers of ui.saml_providers, by name
	// (ADR 0138). Required exactly for those there are.
	SAMLProviders map[string]*saml.Provider
	// Directory checks passwords for ui.ldap. Required exactly when that is
	// set.
	Directory Directory
	// ProxySecret is the secret the reverse proxy of ui.proxy_sign_in sends.
	// Required exactly when that is set. Serve every request through
	// HideProxyHeaders then: without it nobody can sign in with the proxy.
	ProxySecret string
	// Tokens resolves bearer tokens. Nil means tokens are not accepted.
	Tokens *auth.Authenticator
	// Logger receives sign-in outcomes and failures (never a secret). Nil
	// discards.
	Logger *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Page writes the message pages of the sign-in routes ("not
	// authorised", "signed out", failures). Nil means WritePlainPage; the
	// web UI passes one that renders them in its layout.
	Page PageFunc
	// Audit records sign-ins, refused ones within bounds (ADR 0085),
	// lockouts, sign-outs and password changes. Nil records none (they are
	// still logged).
	Audit *audit.Recorder
	// DisableUser disables a user whose SSO sign-in matched no role and no
	// role binding,
	// revokes the tokens they own and audits both, as an admin's disable
	// does by default (ADR 0062). Nil means Store.DisableUser alone,
	// which revokes and audits nothing.
	DisableUser func(ctx context.Context, userID int64) error
	// Hasher hashes and checks local users' passwords. Pass the one the
	// admin service has, so that both share its cap on concurrent hashes.
	// Nil means one of the Manager's own (NewHasher).
	Hasher *users.Hasher
	// Certificates verifies TLS client certificates (ADR 0142). Required
	// exactly when ui.certificate_sign_in is set.
	Certificates *clientcert.Authority
	// MFAKeys encrypt the authenticator secrets of local users
	// (MFAKeyring). Required exactly when ui.local_users.mfa.key_envs is set
	// and local users are enabled.
	MFAKeys *mfa.Keyring
}

// Manager runs sign-in and resolves identities. It holds no per-session
// state of its own and is safe for concurrent use. Close it at the end.
type Manager struct {
	store      Store
	sso        []ssoProvider // in the order people are shown them
	tokens     *auth.Authenticator
	log        *slog.Logger
	now        func() time.Time
	page       PageFunc
	audit      *audit.Recorder
	refused    *refusals
	disable    func(ctx context.Context, userID int64) error
	origin     string // scheme://host[:port] of base_url
	secure     bool   // https base_url: __Host- cookies with Secure
	ttl, idle  time.Duration
	cookieName string
	loginName  string
	trusted    []netip.Prefix
	// loginClient and loginGlobal limit sign-in starts per client and
	// overall (see loginClientBurst).
	loginClient *auth.ClientLimiter
	loginGlobal *auth.ClientLimiter
	// inFile tells the file's repositories when auth.repository_roles is
	// on; nil when it is off.
	inFile func(repo string) bool
	// projects is projects.enabled: whether a membership of a project
	// counts (ADR 0156).
	projects bool
	// local is local sign-in, nil unless ui.local_users.enabled.
	local *localSignIn
	// directory is sign-in through ui.ldap, nil without it.
	directory *directorySignIn
	// proxy is sign-in through ui.proxy_sign_in, nil without it.
	proxy *proxySignIn
	// cert is sign-in through ui.certificate_sign_in, nil without it.
	cert *certSignIn
	// certPrincipals is whether some principal begins with "cert:": those
	// of cert, and of the rules of auth.client_certificates.
	certPrincipals bool
}

// New checks o and returns a Manager.
func New(o Options) (*Manager, error) {
	switch {
	case o.Config == nil || (len(o.Config.UI.SSO()) == 0 && len(o.Config.UI.SAMLProviders) == 0 && o.Config.UI.LDAP == nil && o.Config.UI.ProxySignIn == nil && o.Config.UI.CertificateSignIn == nil && !o.Config.UI.LocalUsers.Enabled):
		return nil, errors.New("session: Options.Config with ui.oidc, ui.oidc_providers, ui.saml_providers, ui.ldap, ui.proxy_sign_in, ui.certificate_sign_in or ui.local_users is required")
	case o.Store == nil:
		return nil, errors.New("session: Options.Store is required")
	case (o.Config.UI.OIDC == nil) != (o.OIDC == nil):
		return nil, errors.New("session: Options.OIDC is required exactly when ui.oidc is set")
	case (o.Config.UI.LDAP == nil) != (o.Directory == nil):
		return nil, errors.New("session: Options.Directory is required exactly when ui.ldap is set")
	}
	base, err := url.Parse(o.Config.Server.BaseURL)
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, fmt.Errorf("session: server.base_url %q is not an absolute http(s) URL", o.Config.Server.BaseURL)
	}
	if base.Scheme == "http" && !config.IsLoopbackHost(base.Hostname()) {
		return nil, fmt.Errorf("session: server.base_url %q must be https (http only for a loopback host)", o.Config.Server.BaseURL)
	}
	ui := o.Config.UI
	m := &Manager{
		store: o.Store, tokens: o.Tokens, log: o.Logger, now: o.Now, page: o.Page, audit: o.Audit, disable: o.DisableUser,
		origin: base.Scheme + "://" + strings.ToLower(base.Host), secure: base.Scheme == "https",
		ttl: ui.SessionTTL.Std(), idle: ui.SessionIdleTimeout.Std(),
		cookieName: CookieName, loginName: loginCookie,
	}
	if len(o.OIDCProviders) != len(ui.OIDCProviders) {
		return nil, errors.New("session: Options.OIDCProviders must be those of ui.oidc_providers")
	}
	for _, c := range ui.SSO() {
		client := o.OIDC
		if c.Name != config.DefaultOIDCProvider {
			client = o.OIDCProviders[c.Name]
		}
		if client == nil {
			return nil, fmt.Errorf("session: no relying party for %s", c.Key())
		}
		m.sso = append(m.sso, newSSOProvider(c, client))
	}
	if len(o.SAMLProviders) != len(ui.SAMLProviders) {
		return nil, errors.New("session: Options.SAMLProviders must be those of ui.saml_providers")
	}
	for _, c := range ui.SAMLProviders {
		sp := o.SAMLProviders[c.Name]
		if sp == nil {
			return nil, fmt.Errorf("session: no service provider for %s", c.Key())
		}
		m.sso = append(m.sso, newSAMLProvider(c, sp, base.Scheme == "https"))
	}
	if o.Config.Auth.RepositoryRoles.Enabled {
		m.inFile = o.Config.DeclaresRepository
		m.projects = o.Config.Projects.Enabled
	}
	if !m.secure {
		m.cookieName, m.loginName = InsecureCookieName, insecureLogin
	}
	if m.ttl <= 0 || m.idle <= 0 {
		return nil, errors.New("session: ui.session_ttl and ui.session_idle_timeout must be positive")
	}
	if m.log == nil {
		m.log = slog.New(slog.DiscardHandler)
	}
	if m.now == nil {
		m.now = time.Now
	}
	m.refused = newRefusals(m.auditUser, m.now)
	if m.disable == nil {
		m.disable = func(ctx context.Context, id int64) error {
			_, err := m.store.DisableUser(ctx, id, m.now())
			return err
		}
	}
	if m.page == nil {
		m.page = WritePlainPage
	}
	m.trusted = o.Config.Server.TrustedProxyPrefixes()
	m.loginClient = auth.NewClientLimiter(loginClientBurst, loginClientRefill, auth.DefaultMaxClients, m.now)
	m.loginGlobal = auth.NewClientLimiter(loginGlobalBurst, loginGlobalRefill, 1, m.now)
	if ui.LocalUsers.Enabled {
		if m.local, err = newLocalSignIn(ui.LocalUsers, o.Hasher, o.MFAKeys, base.Host, m.secure, m.now); err != nil {
			return nil, err
		}
		m.local.mfa.security = newSecurityKeys(ui.LocalUsers.MFA.SecurityKeys, base)
	}
	if ui.LDAP != nil {
		if m.directory, err = newDirectorySignIn(ui.LDAP, o.Directory, m.secure, m.now); err != nil {
			return nil, err
		}
	}
	if ui.ProxySignIn != nil {
		if m.proxy, err = newProxySignIn(ui.ProxySignIn, o.ProxySecret, m.secure, m.now); err != nil {
			return nil, err
		}
	}
	if ui.CertificateSignIn != nil {
		if m.cert, err = newCertSignIn(ui.CertificateSignIn, o.Certificates, m.secure, m.now); err != nil {
			return nil, err
		}
	}
	m.certPrincipals = m.cert != nil || len(o.Config.Auth.ClientCertificates) > 0
	return m, nil
}

// CookieName returns the session cookie's name for this deployment.
func (m *Manager) CookieName() string { return m.cookieName }

// Mount registers the sign-in routes through mount (pattern, handler), so
// the server can wrap them like its other endpoints.
func (m *Manager) Mount(mount func(pattern string, h http.Handler)) {
	mount("GET "+LoginPath, http.HandlerFunc(m.serveLogin))
	for i := range m.sso {
		p := &m.sso[i]
		if p.saml != nil {
			mount("POST "+samlACSPath(p.name), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serveSAMLACS(w, r, p) }))
			mount("GET "+samlMetadataPath(p.name), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serveSAMLMetadata(w, r, p) }))
			continue
		}
		mount("GET "+callbackPath(p.name), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serveCallback(w, r, p) }))
	}
	mount("POST "+LogoutPath, http.HandlerFunc(m.serveLogout))
	mount("GET "+SignedOutPath, http.HandlerFunc(m.serveSignedOut))
	if m.local != nil {
		mount("GET "+LocalLoginPath, http.HandlerFunc(m.serveLocalForm))
		mount("POST "+LocalLoginPath, http.HandlerFunc(m.serveLocalLogin))
		mount("GET "+PasswordPath, http.HandlerFunc(m.servePasswordForm))
		mount("POST "+PasswordPath, http.HandlerFunc(m.servePasswordChange))
		m.mountMFA(mount)
	}
	if m.directory != nil {
		mount("GET "+DirectoryLoginPath, http.HandlerFunc(m.serveDirectoryForm))
		mount("POST "+DirectoryLoginPath, http.HandlerFunc(m.serveDirectoryLogin))
	}
	if m.proxy != nil {
		mount("GET "+ProxyLoginPath, http.HandlerFunc(m.serveProxyForm))
		mount("POST "+ProxyLoginPath, http.HandlerFunc(m.serveProxyLogin))
	}
	if m.cert != nil {
		mount("GET "+CertificateLoginPath, http.HandlerFunc(m.serveCertForm))
		mount("POST "+CertificateLoginPath, http.HandlerFunc(m.serveCertLogin))
	}
}

// hashID returns the stored form of a random value: hex SHA-256.
func hashID(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ValidReturnPath reports whether p is a same-origin relative path a
// sign-in may return to: it starts with a single "/" (not "//", which a
// browser reads as another host), has no backslash (which browsers treat
// as "/"), no control characters or white space, no scheme, host or
// fragment, and is at most 2048 bytes.
func ValidReturnPath(p string) bool {
	if p == "" || len(p) > maxReturnPath || p[0] != '/' || strings.HasPrefix(p, "//") ||
		strings.ContainsRune(p, '\\') || strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return false
	}
	u, err := url.Parse(p)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil && u.Fragment == "" && !u.ForceQuery &&
		strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//")
}

// setCookie sets a cookie with the attributes ADR 0016 fixes: HttpOnly,
// SameSite=Lax, Path=/, Secure on https; maxAge <= 0 deletes it.
func (m *Manager) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: m.secure, SameSite: http.SameSiteLaxMode} //nolint:gosec // Secure is off only for an http loopback base_url, which only tests use (ADR 0016).
	if maxAge > 0 {
		c.MaxAge = int(maxAge / time.Second)
	} else {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (m *Manager) serveLogin(w http.ResponseWriter, r *http.Request) {
	ret, q := DefaultReturn, r.URL.Query()
	if q.Has("return") {
		if ret = q.Get("return"); !ValidReturnPath(ret) {
			m.writePage(w, http.StatusBadRequest, "Sign-in refused", "The return address is not a page of this server.", true)
			return
		}
	}
	// With a directory its form is the sign-in page, and leads on to the
	// other ways: a redirect to the identity provider would hide it. With
	// neither, the local form is the only one.
	var p *ssoProvider
	switch {
	case len(m.sso) > 0 && q.Has(fieldProvider):
		if p = m.findProvider(q.Get(fieldProvider)); p == nil {
			m.writePage(w, http.StatusBadRequest, "Sign-in refused", "This server has no such identity provider.", true)
			return
		}
	case m.directory != nil && (len(m.sso) == 0 || q.Get(fieldMethod) != methodSSO):
		http.Redirect(w, r, withReturn(DirectoryLoginPath, ret), http.StatusSeeOther)
		return
	case len(m.sso) == 0 && m.proxy != nil:
		http.Redirect(w, r, withReturn(ProxyLoginPath, ret), http.StatusSeeOther)
		return
	case len(m.sso) == 0 && m.cert != nil && m.local == nil:
		http.Redirect(w, r, withReturn(CertificateLoginPath, ret), http.StatusSeeOther)
		return
	case len(m.sso) == 0:
		http.Redirect(w, r, withReturn(LocalLoginPath, ret), http.StatusSeeOther)
		return
	case m.choose():
		m.serveChooser(w, ret)
		return
	default:
		p = &m.sso[0]
	}
	if !m.allowLogin(w, r, p) {
		return
	}
	if p.saml != nil {
		m.startSAML(w, r, p, ret)
		return
	}
	state, err1 := oidc.RandomString()
	nonce, err2 := oidc.RandomString()
	verifier, err3 := oidc.RandomString()
	if err := errors.Join(err1, err2, err3); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: random", err)
		return
	}
	ctx := r.Context()
	target, err := p.client.AuthURL(ctx, state, nonce, verifier)
	if err != nil {
		m.fail(w, r, http.StatusBadGateway, "sign-in: identity provider discovery", err)
		return
	}
	now := m.now()
	if err := m.store.PutLoginState(ctx, meta.LoginState{
		StateHash: p.stateHash(state), Nonce: nonce, Verifier: verifier, ReturnPath: ret,
		CreatedAt: now, ExpiresAt: now.Add(LoginStateTTL),
	}); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: store login state", err)
		return
	}
	m.setCookie(w, m.loginName, state, LoginStateTTL)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// withReturn adds the return path to a sign-in page's address, if it is not
// the usual one.
func withReturn(path, ret string) string {
	if ret == DefaultReturn {
		return path
	}
	return path + "?" + url.Values{fieldReturn: {ret}}.Encode()
}

// allowLogin spends one sign-in start of the client's and of the overall
// budget, or answers 429 and reports false. The client's budget is checked
// first, so a client over its own limit does not use up everyone's.
func (m *Manager) allowLogin(w http.ResponseWriter, r *http.Request, p *ssoProvider) bool {
	ip := audit.ClientIP(r, m.trusted)
	ok, retry := m.loginClient.Take(ip)
	scope := "client"
	if ok {
		ok, retry = m.loginGlobal.Take(loginGlobalKey)
		scope = "all clients"
	}
	if ok {
		return true
	}
	m.log.LogAttrs(r.Context(), slog.LevelWarn, "sign-in: start refused, too many sign-ins",
		slog.String("client_ip", ip), slog.String("limit", scope))
	m.refuseSSO(r, p, "", "too many sign-ins started")
	w.Header().Set("Retry-After", retry)
	m.writePage(w, http.StatusTooManyRequests, "Too many sign-ins",
		"Too many sign-ins were started. Wait a little and try again.", false)
	return false
}

// serveCallback finishes a sign-in at the redirect URI of p.
func (m *Manager) serveCallback(w http.ResponseWriter, r *http.Request, p *ssoProvider) {
	ctx := r.Context()
	q := r.URL.Query()
	state := q.Get("state")
	c, err := r.Cookie(m.loginName)
	if state == "" || err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: callback without a matching login cookie")
		m.writePage(w, http.StatusBadRequest, "Sign-in failed",
			"This sign-in was not started in this browser, or it took too long. Start again.", true)
		return
	}
	m.setCookie(w, m.loginName, "", 0)
	ls, err := m.store.TakeLoginState(ctx, p.stateHash(state), m.now())
	switch {
	case errors.Is(err, meta.ErrNotFound):
		m.writePage(w, http.StatusBadRequest, "Sign-in failed", "This sign-in has expired or was already used. Start again.", true)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "sign-in: take login state", err)
		return
	}
	// Before anything of the answer is used, the error included.
	switch err := p.client.CheckResponseIssuer(ctx, q["iss"], m.relyingParties() > 1); {
	case errors.Is(err, oidc.ErrResponseIssuer):
		m.log.LogAttrs(ctx, slog.LevelWarn, "sign-in: answer of another issuer refused", slog.String("provider", p.name), slog.String("error", err.Error()))
		m.refuseSSO(r, p, "", "the answer is not from the issuer")
		m.writePage(w, http.StatusBadRequest, "Sign-in failed", "The answer did not come from the identity provider this sign-in was started with. Start again.", true)
		return
	case err != nil:
		m.fail(w, r, http.StatusBadGateway, "sign-in: identity provider discovery", err)
		return
	}
	if e := q.Get("error"); e != "" {
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: identity provider refused", slog.String("error", printable(e)))
		m.refuseSSO(r, p, "", "the identity provider refused ("+ssoError(e)+")")
		m.writePage(w, http.StatusForbidden, "Sign-in failed", "The identity provider refused the sign-in ("+printable(e)+").", true)
		return
	}
	code := q.Get("code")
	if code == "" {
		m.refuseSSO(r, p, "", "no authorization code")
		m.writePage(w, http.StatusBadRequest, "Sign-in failed", "The identity provider sent no authorization code.", true)
		return
	}
	claims, err := p.client.Exchange(ctx, code, ls.Verifier, ls.Nonce)
	switch {
	case errors.Is(err, oidc.ErrIDToken):
		m.log.LogAttrs(ctx, slog.LevelWarn, "sign-in: ID token rejected", slog.String("error", err.Error()))
		m.refuseSSO(r, p, "", "ID token rejected")
		m.writePage(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer did not pass verification.", true)
		return
	case err != nil:
		m.refuseSSO(r, p, "", "code exchange failed")
		m.fail(w, r, http.StatusBadGateway, "sign-in: code exchange", err)
		return
	}
	values, overage := claims.Values(p.claim)
	if overage {
		m.log.LogAttrs(ctx, slog.LevelWarn,
			"sign-in: the ID token has too many groups to list (Entra group overage), so none are matched; "+
				"assign app roles and set "+p.key+".groups_claim: roles",
			slog.String("subject", claims.Subject), slog.String("claim", p.claim))
		// The person's role is unknown, not lost: refused, but their user
		// stays enabled.
		m.refuseSSO(r, p, claims.Subject, "groups not listed, so the role is unknown")
		m.writePage(w, http.StatusForbidden, "Not authorised",
			"The identity provider did not list your groups, because you are in too many, so your role is not known. "+
				"Ask an administrator to use app roles instead of groups.", false)
		return
	}
	u, role, ok := m.admit(w, r, p.provider,
		person{subject: claims.Subject, name: claims.Name, email: claims.Email, groups: values})
	if !ok {
		return
	}
	if !m.begin(w, r, p.provider, u, role) {
		return
	}
	http.Redirect(w, r, ls.ReturnPath, http.StatusSeeOther)
}

// How somebody signed in, as the reasons of audit events begin.
const (
	viaSSO       = "single sign-on"
	viaDirectory = "directory sign-in"
)

// provider is who vouches for a person: the identity provider or the
// directory.
type provider struct {
	issuer string
	via    string
	claim  string // for the log
	// prefix comes before the subject in a person's principal: empty for
	// ui.oidc and ui.ldap, "sso:<name>:" for a provider of
	// ui.oidc_providers, "proxy:<name>:" for ui.proxy_sign_in. Two providers
	// may give two people one subject.
	prefix string
	// admin and viewer are the groups that give these roles.
	admin, viewer []string
}

// principal is subject as audit events have it.
func (p provider) principal(subject string) string { return p.prefix + auditSubject(subject) }

// person is somebody a provider has authenticated.
type person struct {
	subject, name, email string
	groups               []string
}

// admit works out the role of who and stores it on their user. It returns
// the user and the role, or answers the request and returns false for
// somebody who may not sign in: one with no role and no role binding is
// disabled if they have a user.
func (m *Manager) admit(w http.ResponseWriter, r *http.Request, p provider, who person) (_ meta.User, _ oidc.Role, ok bool) {
	if m.imitatesProxy(p, who.subject) || m.imitatesSAML(p, who.subject) {
		return m.refuseImitation(w, r, p)
	}
	ctx := r.Context()
	role, ok := oidc.MapRole(who.groups, p.admin, p.viewer)
	bindings, err := m.store.SignInRoles(ctx, p.issuer, who.subject, who.groups)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: role bindings", err)
		return meta.User{}, "", false
	}
	// The row this sign-in leaves. The values are stored with the key off
	// too, so that they are there when it is turned on.
	row := meta.User{Issuer: p.issuer, Subject: who.subject, Role: string(role),
		DisplayName: who.name, Email: who.email, ClaimValues: bindings.ClaimValues}
	switch {
	case ok:
	case !m.access(bindings.Bound).Empty():
		role, row.Role = oidc.RoleNone, meta.UserRoleNone
	case !bindings.Bound.Empty():
		m.log.LogAttrs(ctx, slog.LevelWarn,
			"sign-in: refused; no admin or viewer group matches, and the person's role bindings grant nothing now "+
				"(auth.repository_roles.enabled is off, or the configuration no longer has the repositories)",
			slog.String("subject", who.subject), slog.Bool("repository_roles", m.inFile != nil))
		u, err := m.demoteSSOUser(ctx, row)
		if err != nil {
			m.fail(w, r, http.StatusInternalServerError, "sign-in: record that the user has no global role", err)
			return meta.User{}, "", false
		}
		m.refuse(r, p, who.subject, u, "role bindings not in effect")
		m.writePage(w, http.StatusForbidden, "Not authorised",
			"You signed in, but the access you were given is not in effect on this server now. Ask an administrator.", false)
		return meta.User{}, "", false
	default:
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: not authorised; no admin or viewer group and no role binding matches",
			slog.String("subject", who.subject), slog.String("claim", p.claim), slog.Int("values", len(who.groups)))
		// A leaver signs in no more often than anyone else, so the one
		// sign-in that shows they lost every role disables their user
		// (ADR 0062, threat model row 24). A token without the claim
		// counts too: that is how Entra and others say "none".
		u, err := m.disableSSOUser(ctx, row)
		if err != nil {
			m.fail(w, r, http.StatusInternalServerError, "sign-in: disable user with no role", err)
			return meta.User{}, "", false
		}
		m.refuse(r, p, who.subject, u, whyNoRole)
		m.writePage(w, http.StatusForbidden, "Not authorised",
			"You signed in, but you are not in a group allowed to use stowhouse. Ask an administrator to add you.", false)
		return meta.User{}, "", false
	}
	user, err := m.store.UpsertSSOUser(ctx, row, m.now())
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: record user", err)
		return meta.User{}, "", false
	}
	if user.Disabled() {
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: refused, the user is disabled",
			slog.String("subject", who.subject), slog.Int64("user_id", user.ID))
		m.refuse(r, p, who.subject, user, "disabled")
		m.writePage(w, http.StatusForbidden, "Not authorised",
			"Your stowhouse account is disabled. Ask an administrator to enable it.", false)
		return meta.User{}, "", false
	}
	return user, role, true
}

// begin starts a session of u, which admit returned, and records the
// sign-in. It reports false when it answered with an error instead.
func (m *Manager) begin(w http.ResponseWriter, r *http.Request, p provider, u meta.User, role oidc.Role) bool {
	return m.beginWith(w, r, p, u, role, "")
}

// beginWith is begin with more for the reason of the audit event.
func (m *Manager) beginWith(w http.ResponseWriter, r *http.Request, p provider, u meta.User, role oidc.Role, detail string) bool {
	ctx := r.Context()
	// A session the browser already had is ended: the new one has a new ID.
	if old, err := m.loadSession(r); err == nil {
		m.dropSession(ctx, old.IDHash, "replaced")
	}
	if err := m.startSession(w, r, meta.Session{Subject: p.prefix + u.Subject, Name: u.DisplayName, Email: u.Email,
		Role: string(role), UserID: u.ID}); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in: create session", err)
		return false
	}
	m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in", slog.String("subject", p.prefix+u.Subject), slog.String("role", string(role)))
	m.auditUser(ctx, userEvent{action: meta.ActionUserSignIn, principal: p.principal(u.Subject), name: userName(u),
		clientIP: audit.ClientIP(r, m.trusted), reason: p.via + ", role " + string(role) + detail})
	return true
}

// access returns what b grants now, or the zero Access, whose Roles are
// nil, when auth.repository_roles is off.
func (m *Manager) access(b meta.BoundRoles) meta.Access {
	if m.inFile == nil {
		return meta.Access{}
	}
	if !m.projects {
		// A membership of a project gives nothing while projects are off.
		b = b.WithoutProjects()
	}
	return b.Access(m.inFile)
}

// granted returns Identity.GrantedActions and Identity.GrantRepositories
// for a: nil without grants.
func (m *Manager) granted(a meta.Access) (map[string]meta.RoleActions, []string) {
	if len(a.Grants) == 0 {
		return nil, nil
	}
	only := meta.Access{Grants: a.Grants}
	names := only.ExactRepositories()
	if m.tokens != nil {
		names = m.tokens.Repositories()
	}
	on := slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		return !slices.ContainsFunc(a.Grants, func(g meta.Grant) bool { return g.OnRepository(name) })
	})
	return only.WholeActions(names), on
}

// mayEnter reports whether a user with a global role and what their
// bindings grant may do anything at all. A grant counts whatever it is on:
// one limited to paths lets its holder sign in to make a token.
func mayEnter(role string, a meta.Access) bool {
	return role == meta.UserRoleAdmin || role == meta.UserRoleViewer || !a.Empty()
}

// demoteSSOUser stores row, with role none, for a person who has a user and
// is refused without being disabled: their bindings may count again later,
// but the admin or viewer role they had is gone, and their open sessions
// and tokens must not keep it. Someone with no user gets none, and the zero
// User is returned.
func (m *Manager) demoteSSOUser(ctx context.Context, row meta.User) (meta.User, error) {
	_, err := m.store.GetSSOUser(ctx, row.Issuer, row.Subject)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.User{}, nil
	case err != nil:
		return meta.User{}, err
	}
	row.Role = meta.UserRoleNone
	return m.store.UpsertSSOUser(context.WithoutCancel(ctx), row, m.now())
}

// disableSSOUser disables the SSO user of row's subject at its issuer, if there
// is one, which ends their sessions, and revokes the tokens they own
// (Options.DisableUser). It does so for a disabled user too, whose tokens
// may still work: v0.10.0 revoked none, and a revoke can have failed. It
// goes on if the browser hangs up. It returns the user as they were, the
// zero User if there is none. A user that a provisioning client provisioned
// and that is enabled is not disabled, only left without a global role.
func (m *Manager) disableSSOUser(ctx context.Context, row meta.User) (meta.User, error) {
	issuer, subject := row.Issuer, row.Subject
	u, err := m.store.GetSSOUser(ctx, issuer, subject)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.User{}, nil
	case err != nil:
		return meta.User{}, err
	}
	if u.ProvisionedBy != "" && !u.Disabled() {
		// A provisioning client says whether this person is active (ADR
		// 0141), and it says they are: a sign-in before anybody gave them
		// access must not end that. They lose the global role they had,
		// as somebody whose bindings are not in effect does, and with no
		// role and no binding their tokens do nothing.
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in: a provisioned user matches no admin or viewer group and no role binding; refused, not disabled",
			slog.String("subject", subject), slog.Int64("user_id", u.ID), slog.String("provisioned_by", u.ProvisionedBy))
		row.Role = meta.UserRoleNone
		return m.store.UpsertSSOUser(context.WithoutCancel(ctx), row, m.now())
	}
	if err := m.disable(context.WithoutCancel(ctx), u.ID); err != nil {
		return meta.User{}, err
	}
	if u.Disabled() {
		return u, nil
	}
	m.log.LogAttrs(ctx, slog.LevelWarn, "sign-in: user disabled and their tokens revoked, they no longer match any admin or viewer group or role binding",
		slog.String("subject", subject), slog.Int64("user_id", u.ID))
	return u, nil
}

// startSession creates a session from s (its ID hash, CSRF token, times,
// address and browser are filled in here) and sets its cookie. The ID is new random bytes,
// never one the browser offered, so a sign-in cannot be fixed to a
// session an attacker knows.
func (m *Manager) startSession(w http.ResponseWriter, r *http.Request, s meta.Session) error {
	id, err := oidc.RandomString()
	csrf, err2 := oidc.RandomString()
	if err := errors.Join(err, err2); err != nil {
		return fmt.Errorf("random: %w", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return fmt.Errorf("random: %w", err)
	}
	now := m.now()
	s.IDHash, s.CSRFToken, s.CreatedAt, s.LastSeen, s.ExpiresAt = hashID(raw), csrf, now, now, now.Add(m.ttl)
	s.ClientIP, s.Browser = audit.ClientIP(r, m.trusted), browserName(r.UserAgent())
	if err := m.store.CreateSession(r.Context(), s); err != nil {
		return err
	}
	m.setCookie(w, m.cookieName, id, m.ttl)
	w.Header().Set("Cache-Control", "no-store")
	return nil
}

func (m *Manager) serveLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// loadSession, not session: a user who must change the password may
	// still sign out.
	l, err := m.loadSession(r)
	switch {
	case errors.Is(err, ErrUnauthenticated):
		// Nothing to end; clear whatever cookie is left.
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "sign-out", err)
		return
	default:
		if err := m.CheckCSRF(w, r, l.CSRFToken); err != nil {
			m.writePage(w, http.StatusForbidden, "Sign-out refused", "The request did not come from this site's sign-out form.", false)
			return
		}
		if err := m.store.DeleteSession(ctx, l.IDHash); err != nil {
			m.fail(w, r, http.StatusInternalServerError, "sign-out", err)
			return
		}
		m.log.LogAttrs(ctx, slog.LevelInfo, "sign-out", slog.String("subject", l.Subject))
		m.auditUser(ctx, userEvent{action: meta.ActionUserSignOut, principal: m.principalOf(l), name: userName(l.user),
			clientIP: audit.ClientIP(r, m.trusted), reason: "signed out"})
	}
	m.setCookie(w, m.cookieName, "", 0)
	http.Redirect(w, r, SignedOutPath, http.StatusSeeOther)
}

func (m *Manager) serveSignedOut(w http.ResponseWriter, _ *http.Request) {
	m.page(w, http.StatusOK, m.signedOutPage())
}

// fail logs err and answers status with a generic page: the details stay in
// the log, which an operator reads, not in the browser.
func (m *Manager) fail(w http.ResponseWriter, r *http.Request, status int, what string, err error) {
	m.log.LogAttrs(r.Context(), slog.LevelError, what, slog.String("error", err.Error()))
	msg := "Something went wrong signing you in. Try again later; the server log has the details."
	if status == http.StatusBadGateway {
		msg = "The identity provider could not be reached or refused the request. Try again later."
	}
	m.writePage(w, status, "Sign-in unavailable", msg, true)
}

// liveSession is a session that may be used, as loadSession found it.
type liveSession struct {
	// Session is the stored session, but its Role is the lesser of that
	// and the one on its user's row.
	meta.Session
	// user is the zero User for a session with no UserID.
	user meta.User
	// access is what the user's bindings grant: Identity.RepositoryRoles
	// and Identity.Grants.
	access meta.Access
}

// session returns the valid session the request's cookie names,
// as loadSession does, except that a session whose user must change
// the password is ErrMustChangePassword: it may reach only the password
// change and sign-out, which call loadSession. One whose user must set up a
// second factor is ErrMustEnrolMFA in the same way.
func (m *Manager) session(r *http.Request) (liveSession, error) {
	l, err := m.loadSession(r)
	if err != nil {
		return liveSession{}, err
	}
	if m.mustChange(l.user) {
		return liveSession{}, ErrMustChangePassword
	}
	if m.mustEnrol(l.user) {
		return liveSession{}, ErrMustEnrolMFA
	}
	return l, nil
}

// loadSession returns the valid session the request's cookie names, with
// its user. A missing, unknown, expired or idle session, or one whose user
// is disabled, gone or left with no role and no role on any repository, or
// has a second factor the session was not signed in with, is
// ErrUnauthenticated; such a session is deleted on the way. So is one of a
// person of ui.proxy_sign_in when the proxy says the request is from somebody
// else.
// LastSeen is written when more than a minute stale.
//
// Its Role is the lesser of the one given at sign-in and the one the user has
// now (ADR 0062), so a demotion, seen when the person signs in again
// anywhere, reaches the sessions they already had. A promotion does not: a
// higher global role takes a new sign-in, so a session someone else holds
// never gains one. Role bindings, which an admin here sets, count as they are.
//
// The user is read on every request, not only on the LastSeen write: a
// must-change flag, a changed role and a changed role binding (ADR 0063)
// must hold from the next request on every replica, and the read is one
// statement: the user by primary key and its bindings by index. DisableUser already deletes the user's sessions; the
// check covers a session created by a sign-in that raced the disable.
func (m *Manager) loadSession(r *http.Request) (liveSession, error) {
	c, err := r.Cookie(m.cookieName)
	if err != nil {
		return liveSession{}, ErrUnauthenticated
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return liveSession{}, ErrUnauthenticated
	}
	ctx := r.Context()
	hash := hashID(raw)
	s, err := m.store.GetSession(ctx, hash)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return liveSession{}, ErrUnauthenticated
	case err != nil:
		return liveSession{}, fmt.Errorf("session: %w", err)
	}
	now := m.now()
	if !now.Before(s.ExpiresAt) || !now.Before(s.LastSeen.Add(m.idle)) {
		m.dropSession(ctx, hash, "expired")
		return liveSession{}, ErrUnauthenticated
	}
	l := liveSession{Session: s}
	if s.UserID != 0 {
		u, bound, err := m.store.GetUserRoles(ctx, s.UserID)
		switch {
		case errors.Is(err, meta.ErrNotFound) || err == nil && u.Disabled():
			m.dropSession(ctx, hash, "disabled user")
			return liveSession{}, ErrUnauthenticated
		case err != nil:
			return liveSession{}, fmt.Errorf("session: user: %w", err)
		}
		if u.MFAEnrolled() && s.MFA == "" {
			// Made by a replica of a release that does not ask for the
			// second factor (ADR 0120).
			m.dropSession(ctx, hash, "single-factor")
			return liveSession{}, ErrUnauthenticated
		}
		l.user, l.Role, l.access = u, meta.LesserUserRole(s.Role, u.Role), m.access(bound)
		if !mayEnter(l.Role, l.access) {
			m.dropSession(ctx, hash, "user without a role")
			return liveSession{}, ErrUnauthenticated
		}
		if m.proxy.namesOther(r, l) {
			m.endOther(r, l)
			return liveSession{}, ErrUnauthenticated
		}
	}
	if now.Sub(s.LastSeen) >= touchInterval {
		if err := m.store.TouchSession(ctx, hash, now); err != nil {
			m.log.LogAttrs(ctx, slog.LevelWarn, "session: update last seen", slog.String("error", err.Error()))
		}
	}
	return l, nil
}

// dropSession deletes a session that may no longer be used, logging a
// failure: the caller refuses the request either way.
func (m *Manager) dropSession(ctx context.Context, hash, why string) {
	if err := m.store.DeleteSession(ctx, hash); err != nil {
		m.log.LogAttrs(ctx, slog.LevelWarn, "session: delete "+why+" session", slog.String("error", err.Error()))
	}
}

// Identify resolves the caller of r. A request with an Authorization
// header is a token request: the token must be valid and have the admin
// scope (role admin, via token) or the viewer scope (role viewer), and the
// session cookie is ignored. Any other request is a session request: the
// session cookie must name a session that has neither expired nor been
// idle too long. Errors map to
// statuses through Status; a token request's failures count against its
// client's failure budget as repository requests do.
func (m *Manager) Identify(r *http.Request) (Identity, error) {
	if r.Header.Get("Authorization") != "" {
		if m.tokens == nil {
			return Identity{}, auth.ErrInvalidToken
		}
		t, err := m.tokens.Identify(r)
		switch {
		case errors.Is(err, auth.ErrNoCredentials):
			return Identity{}, ErrUnauthenticated
		case err != nil:
			return Identity{}, err
		case t.Admin:
			return Identity{Principal: t.Name, Role: oidc.RoleAdmin, Via: ViaToken, OwnerUserID: t.OwnerUserID}, nil
		case t.Viewer:
			return Identity{Principal: t.Name, Role: oidc.RoleViewer, Via: ViaToken, OwnerUserID: t.OwnerUserID}, nil
		}
		m.tokens.ObserveForbidden()
		return Identity{}, ErrForbidden
	}
	s, err := m.session(r)
	if err != nil {
		return Identity{}, err
	}
	granted, on := m.granted(s.access)
	return Identity{Principal: s.Subject, Name: s.Name, Email: s.Email, Role: oidc.Role(s.Role), RepositoryRoles: s.access.Roles,
		Grants: s.access.Grants, GrantedActions: granted, GrantRepositories: on, Projects: s.access.Projects,
		Via: ViaSession, CSRFToken: s.CSRFToken, ExpiresAt: s.ExpiresAt, UserID: s.UserID, SessionID: s.ID}, nil
}

// Check is Identify plus the CSRF check: a request authenticated by its
// session cookie whose method is not safe (GET, HEAD, OPTIONS, TRACE) must
// pass CheckCSRF. w bounds a form body read for the token, and the time any
// body of such a request may take (LimitBodyTime).
func (m *Manager) Check(w http.ResponseWriter, r *http.Request) (Identity, error) {
	if !safeMethod(r.Method) {
		LimitBodyTime(w, r)
	}
	id, err := m.Identify(r)
	if err != nil {
		return Identity{}, err
	}
	if id.Via == ViaSession && !safeMethod(r.Method) {
		if err := m.CheckCSRF(w, r, id.CSRFToken); err != nil {
			m.log.LogAttrs(r.Context(), slog.LevelWarn, "session: CSRF check failed",
				slog.String("principal", id.Principal), slog.String("method", r.Method), slog.String("path", r.URL.Path))
			return Identity{}, err
		}
	}
	return id, nil
}

func safeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// CheckCSRF checks a state-changing request of a session whose CSRF token
// is want: the request must come from this site (its Origin, or when it
// has none its Referer, has base_url's origin) and present want in the
// X-CSRF-Token header or, for a form body, the "csrf" field, compared in
// constant time. A form body is read through a 64 KiB limit; its fields
// stay available to the handler through r.PostForm.
func (m *Manager) CheckCSRF(w http.ResponseWriter, r *http.Request, want string) error {
	if !m.sameOrigin(r) {
		return fmt.Errorf("%w: origin is not %s", ErrCSRF, m.origin)
	}
	got := r.Header.Get(CSRFHeader)
	if got == "" {
		if r.PostForm == nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
		}
		if err := r.ParseForm(); err != nil {
			return fmt.Errorf("%w: unreadable form: %w", ErrCSRF, err)
		}
		got = r.PostForm.Get(CSRFField)
	}
	if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: token missing or wrong", ErrCSRF)
	}
	return nil
}

// sameOrigin reports whether r's Origin header, or its Referer when Origin
// is absent, has base_url's origin. A request with neither fails: every
// browser sends Origin on a cross-site POST.
func (m *Manager) sameOrigin(r *http.Request) bool {
	if o := r.Header.Values("Origin"); len(o) > 0 {
		return len(o) == 1 && strings.EqualFold(o[0], m.origin)
	}
	ref := r.Header.Get("Referer")
	if ref == "" {
		return false
	}
	u, err := url.Parse(ref)
	return err == nil && u.Host != "" && strings.EqualFold(u.Scheme+"://"+u.Host, m.origin)
}

type identityKey struct{}

// WithIdentity returns ctx carrying id.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// IdentityFrom returns the identity Middleware stored in ctx.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// Middleware runs Check on every request: an identified request reaches
// next with its Identity in the context (see IdentityFrom); a refused one
// goes to deny with the status from Status, which the admin API answers
// as JSON and the web UI with a page or, for 401, a redirect to sign-in.
// Every answer is marked Cache-Control: no-store.
func (m *Manager) Middleware(next http.Handler, deny func(w http.ResponseWriter, r *http.Request, status int, err error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id, err := m.Check(w, r)
		if err != nil {
			m.denied(w, r, err, deny)
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(WithIdentity(r.Context(), id), id.Principal)))
	})
}

// denied has deny answer a request that Check or UploadMiddleware refused
// with err.
func (m *Manager) denied(w http.ResponseWriter, r *http.Request, err error, deny func(w http.ResponseWriter, r *http.Request, status int, err error)) {
	status, retry := Status(err)
	if status == http.StatusInternalServerError {
		m.log.LogAttrs(r.Context(), slog.LevelError, "session: identify", slog.String("error", err.Error()))
	}
	if retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	deny(w, r, status, err)
}

// printable returns s cut to 64 characters of [A-Za-z0-9_.-], for quoting
// a provider's error code.
func printable(s string) string {
	b := make([]byte, 0, min(len(s), 64))
	for i := 0; i < len(s) && len(b) < 64; i++ {
		if c := s[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-' {
			b = append(b, c)
		}
	}
	return string(b)
}

// SetUIHeaders sets the security headers every web UI response carries
// (ADR 0015).
func SetUIHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// Page is a message page of the sign-in routes: sign-in failures, "not
// authorised", "signed out". SignIn offers a link to sign in (again).
// Form, when set, is a form to show below the message: the local sign-in
// and the password change.
type Page struct {
	Title, Message string
	SignIn         bool
	// Choices are ways to sign in to choose from, as buttons.
	Choices []Link
	// Authenticator, when set, is what an authenticator app needs to know,
	// and RecoveryCodes are new recovery codes. Both are secrets that only
	// this page shows; they come between the message and the form.
	Authenticator *Authenticator
	RecoveryCodes []string
	// Keys are the user's security keys, each with the form that removes it.
	Keys []KeyRow
	// Next is the way on, as a button before the form.
	Next *Link
	Form *Form
	// Key asks a security key, after the form.
	Key *KeyForm
	// Links are offered at the end.
	Links []Link
}

// Authenticator is a new authenticator's secret, as a page shows it.
type Authenticator struct {
	// Key is the secret to type, in groups of 4 letters and digits.
	Key string
	// URI is the otpauth address that has it.
	URI template.URL
	// QR draws URI: the data of an SVG path in a square of QRSize units,
	// with the margin a reader needs. Empty when URI is too long for one.
	QR     string
	QRSize int
}

// Form is a POST form of a sign-in route.
type Form struct {
	// Action is the path the form posts to.
	Action string
	// CSRF is the token for the CSRFField hidden field.
	CSRF string
	// Hidden are other hidden fields, such as the return path.
	Hidden []Hidden
	Fields []Field
	Submit string
	// Links are offered below the form, such as the SSO sign-in.
	Links []Link
	// Secondary is whether the button is not the main thing to do here.
	Secondary bool
}

// Hidden is a hidden form field.
type Hidden struct{ Name, Value string }

// Field is a text or password input. Type is "text" or "password";
// Autocomplete is the autocomplete attribute ("username",
// "current-password", "new-password", "one-time-code"). InputMode is the
// inputmode attribute ("numeric"), or "". Hint is a line below the input, or
// "".
type Field struct{ Name, Label, Type, Autocomplete, InputMode, Hint string }

// Link is a link offered on a page.
type Link struct{ Href, Text string }

// PageFunc writes a Page with status. It must set the UI headers
// (SetUIHeaders) and escape Title and Message.
type PageFunc func(w http.ResponseWriter, status int, p Page)

// page is the minimal page of the sign-in routes, used when Options.Page
// is nil; the web UI passes its own, in its layout.
var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} - stowhouse</title></head>
<body><main><h1>{{.Title}}</h1><p>{{.Message}}</p>{{if .SignIn}}<p><a href="` + LoginPath + `">Sign in</a></p>{{end}}
{{range .Choices}}<p><a href="{{.Href}}">{{.Text}}</a></p>{{end}}
{{with .Authenticator}}<p>Key: <code>{{.Key}}</code></p><p><a href="{{.URI}}">Open in an authenticator app</a></p>{{end}}
{{if .RecoveryCodes}}<ul>{{range .RecoveryCodes}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
{{if .Keys}}<ul>{{range .Keys}}<li>{{.Name}} ({{.Detail}}) <form method="post" action="{{.Remove.Action}}"><input type="hidden" name="` + CSRFField + `" value="{{.Remove.CSRF}}">{{range .Remove.Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<button type="submit">{{.Remove.Submit}}</button></form></li>{{end}}</ul>{{end}}
{{with .Next}}<p><a href="{{.Href}}">{{.Text}}</a></p>{{end}}
{{with .Form}}<form method="post" action="{{.Action}}"><input type="hidden" name="` + CSRFField + `" value="{{.CSRF}}">
{{range .Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}
{{range .Fields}}<p><label for="{{.Name}}">{{.Label}}</label> <input id="{{.Name}}" name="{{.Name}}" type="{{.Type}}" autocomplete="{{.Autocomplete}}"{{with .InputMode}} inputmode="{{.}}"{{end}} required>{{with .Hint}} {{.}}{{end}}</p>
{{end}}<p><button type="submit">{{.Submit}}</button></p></form>
{{range .Links}}<p><a href="{{.Href}}">{{.Text}}</a></p>{{end}}{{end}}
{{with .Key}}<form method="post" action="{{.Action}}" data-webauthn="{{if .Create}}create{{else}}get{{end}}" data-options="{{.Options}}"><input type="hidden" name="` + CSRFField + `" value="{{.CSRF}}">
{{range .Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<input type="hidden" name="` + fieldResponse + `" value="">
<p><button type="submit" disabled>{{.Submit}}</button> <span role="status" data-webauthn-status>Security keys need a browser with JavaScript.</span></p></form>
<script src="` + KeyScriptPath + `" defer></script>{{end}}
{{range .Links}}<p><a href="{{.Href}}">{{.Text}}</a></p>{{end}}</main></body></html>
`))

// WritePlainPage is the PageFunc used when Options.Page is nil.
func WritePlainPage(w http.ResponseWriter, status int, p Page) {
	SetUIHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = page.Execute(w, p)
}

func (m *Manager) writePage(w http.ResponseWriter, status int, title, message string, signIn bool) {
	m.page(w, status, Page{Title: title, Message: message, SignIn: signIn})
}
