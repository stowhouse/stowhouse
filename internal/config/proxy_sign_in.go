package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Defaults and bounds of ui.proxy_sign_in.
const (
	defaultProxySignInName  = "proxy"
	defaultProxySecretEnv   = "STOWHOUSE_PROXY_SIGN_IN_SECRET" //nolint:gosec // An environment variable name, not a credential.
	defaultProxySecretName  = "X-Stowhouse-Proxy-Secret"       //nolint:gosec // A header's name, not a credential.
	defaultProxyUserHeader  = "X-Remote-User"
	defaultProxyGroupHeader = "X-Remote-Groups"
	defaultGroupsSeparator  = ","
	// MaxProxyPeers bounds ui.proxy_sign_in.allowed_peers.
	MaxProxyPeers = 100
	// Bounds of the proxy's secret, and how many different characters it has
	// at least: 32 random hexadecimal digits all but never have fewer.
	MinProxySecret         = 32
	maxProxySecret         = 1024
	minProxySecretDistinct = 8
)

// ProxySignIn configures sign-in to the web UI by headers that an
// authenticating reverse proxy sets (ADR 0136). Whoever could set them could
// be anybody, so they count only at one route, from a connection whose own
// address is in AllowedPeers, and with the secret only the proxy knows.
type ProxySignIn struct {
	// Name is part of what identifies a user, "proxy:<name>" with the value
	// of UserHeader, and of their principal in the audit log,
	// "proxy:<name>:<user>": changing it makes everybody a new user. A
	// lower-case name as a repository's. Default "proxy".
	Name string `yaml:"name"`
	// DisplayName is what the sign-in page calls it. Default: Name.
	DisplayName string `yaml:"display_name"`
	// AllowedPeers are the CIDR prefixes, in canonical form, the proxy
	// connects from. It is the address of the TCP connection that counts,
	// never X-Forwarded-For, and server.trusted_proxies has no say here.
	// Required, at most MaxProxyPeers.
	AllowedPeers []string `yaml:"allowed_peers"`
	// SecretEnv names the environment variable with the secret the proxy
	// sends in SecretHeader; see CheckProxySecret. Default
	// "STOWHOUSE_PROXY_SIGN_IN_SECRET". The server does not start without it.
	SecretEnv string `yaml:"secret_env"`
	// SecretHeader is the header with the secret. Default
	// "X-Stowhouse-Proxy-Secret".
	SecretHeader string `yaml:"secret_header"`
	// UserHeader is the header with who the person is: one identifier that
	// stays theirs. Default "X-Remote-User".
	UserHeader string `yaml:"user_header"`
	// GroupsHeader is the header with their groups, separated by
	// GroupsSeparator. Default "X-Remote-Groups" and ",".
	GroupsHeader    string `yaml:"groups_header"`
	GroupsSeparator string `yaml:"groups_separator"`
	// NameHeader and EmailHeader, when set, are headers with the person's
	// name and email address, for display. Default none.
	NameHeader  string `yaml:"name_header"`
	EmailHeader string `yaml:"email_header"`
	// AdminGroups and ViewerGroups are the groups that make a person an
	// admin or a viewer, as OIDC's are. At least one is set.
	AdminGroups  []string `yaml:"admin_groups"`
	ViewerGroups []string `yaml:"viewer_groups"`
	// SignOutURL, when set, is where the proxy ends its own session: an
	// absolute https URL or a path on this host. The page after a sign-out
	// links to it. Default none.
	SignOutURL string `yaml:"sign_out_url"`
}

// ProxyIssuerPrefix starts the issuer of people a reverse proxy signs in. An
// identity provider's issuer is an http or https URL and a directory's starts
// with DirectoryIssuerPrefix, so none can be taken for another.
const ProxyIssuerPrefix = "proxy:"

// Issuer is the issuer of the proxy's users and of role bindings on its
// groups.
func (p *ProxySignIn) Issuer() string { return ProxyIssuerPrefix + p.Name }

// Label is what people are shown as the proxy's name.
func (p *ProxySignIn) Label() string { return cmp.Or(p.DisplayName, p.Name) }

// Headers are the names of the headers the proxy sets, the secret's first.
func (p *ProxySignIn) Headers() []string {
	return slices.DeleteFunc([]string{p.SecretHeader, p.UserHeader, p.GroupsHeader, p.NameHeader, p.EmailHeader},
		func(h string) bool { return h == "" })
}

// PeerPrefixes returns AllowedPeers parsed. It must only be called on a block
// that passed Validate; entries that do not parse are skipped.
func (p *ProxySignIn) PeerPrefixes() []netip.Prefix {
	return Server{TrustedProxies: p.AllowedPeers}.TrustedProxyPrefixes()
}

// CheckProxySecret refuses a secret for ui.proxy_sign_in that is missing or
// could be guessed. The error does not quote it.
func CheckProxySecret(s string) error {
	seen := map[rune]bool{}
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return errors.New("has a space or a character that is not printable ASCII")
		}
		seen[r] = true
	}
	switch {
	case s == "":
		return errors.New("is unset or empty")
	case len(s) < MinProxySecret || len(s) > maxProxySecret:
		return fmt.Errorf("has %d characters, not %d to %d; make one with: openssl rand -hex 32", len(s), MinProxySecret, maxProxySecret)
	case len(seen) < minProxySecretDistinct:
		return fmt.Errorf("has only %d different characters; make one with: openssl rand -hex 32", len(seen))
	}
	return nil
}

// SameHeader is the form in which two header names are compared: in lower
// case, with "-" for every character that is no letter or digit. Programs that
// pass headers on as CGI variables cannot tell X-Remote-User from
// X_Remote_User.
func SameHeader(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		}
		return '-'
	}, name)
}

// takenHeaders are headers that mean something else to the server, a browser
// or a proxy, in the form of SameHeader.
var takenHeaders = []string{"authorization", "connection", "cookie", "date", "expect", "forwarded", "from", "host", "keep-alive", "origin", "range",
	"referer", "te", "traceparent", "tracestate", "trailer", "transfer-encoding", "upgrade", "user-agent", "via", "x-csrf-token",
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "x-request-id"}

func applyProxySignInDefaults(p *ProxySignIn) {
	for _, d := range []struct {
		field *string
		value string
	}{{&p.Name, defaultProxySignInName}, {&p.SecretEnv, defaultProxySecretEnv}, {&p.SecretHeader, defaultProxySecretName},
		{&p.UserHeader, defaultProxyUserHeader}, {&p.GroupsHeader, defaultProxyGroupHeader}, {&p.GroupsSeparator, defaultGroupsSeparator}} {
		if *d.field == "" {
			*d.field = d.value
		}
	}
}

func (v *validator) proxySignIn(c *Config) {
	const at = "ui.proxy_sign_in."
	p := c.UI.ProxySignIn
	if msg := checkName(p.Name); msg != "" {
		v.add(at+"name", "%s", msg)
	}
	v.displayName(at+"display_name", p.DisplayName)
	if slices.ContainsFunc(c.UI.SSO(), func(o OIDCProvider) bool { return strings.EqualFold(o.Label(), p.Label()) }) {
		v.add(at+"display_name", "the sign-in page would call an identity provider %q too", p.Label())
	}
	v.proxyPeers(p.AllowedPeers)
	if !isEnvName(p.SecretEnv) {
		v.add(at+"secret_env", "%q is not an environment variable name", p.SecretEnv)
	} else {
		others := *c
		others.UI.ProxySignIn = nil
		if what, taken := others.reservedSecretEnv()[p.SecretEnv]; taken {
			v.add(at+"secret_env", "%q holds the %s, which the proxy must not know; give it a secret of its own", p.SecretEnv, what)
		}
	}
	seen := map[string]string{}
	for _, h := range []struct{ key, name string }{{"secret_header", p.SecretHeader}, {"user_header", p.UserHeader},
		{"groups_header", p.GroupsHeader}, {"name_header", p.NameHeader}, {"email_header", p.EmailHeader}} {
		if h.name == "" {
			continue // The last two may be left out.
		}
		same := SameHeader(h.name)
		switch {
		case !headerName(h.name):
			v.add(at+h.key, "%q must be letters, digits and \"-\", at most 64: proxies drop or confuse other header names", h.name)
		case slices.Contains(takenHeaders, same) || strings.HasPrefix(same, "accept") || strings.HasPrefix(same, "content-") ||
			strings.HasPrefix(same, "if-") || strings.HasPrefix(same, "proxy-") || strings.HasPrefix(same, "sec-"):
			v.add(at+h.key, "%q means something else already; choose another header", h.name)
		case seen[same] != "":
			v.add(at+h.key, "%q is %s already", h.name, seen[same])
		}
		seen[same] = h.key
	}
	if s := p.GroupsSeparator; len(s) != 1 || s[0] <= ' ' || s[0] > '~' {
		v.add(at+"groups_separator", "%q must be one printable ASCII character", s)
	}
	if len(p.AdminGroups) == 0 && len(p.ViewerGroups) == 0 {
		v.add(at+"admin_groups", "admin_groups or viewer_groups must list at least one group; nobody could sign in otherwise")
	}
	for _, g := range []struct {
		key    string
		values []string
	}{{"admin_groups", p.AdminGroups}, {"viewer_groups", p.ViewerGroups}} {
		v.groupValues(at+g.key, g.values)
		for i, name := range g.values {
			if p.GroupsSeparator != "" && strings.Contains(name, p.GroupsSeparator) {
				v.add(fmt.Sprintf("%s%s[%d]", at, g.key, i), "%q has the groups_separator %q in it and would never match", name, p.GroupsSeparator)
			}
		}
	}
	if s := p.SignOutURL; s != "" && !signOutURL(s) {
		v.add(at+"sign_out_url", "must be an absolute https URL without user info, or a path on this host such as /oauth2/sign_out")
	}
}

func (v *validator) proxyPeers(peers []string) {
	const at = "ui.proxy_sign_in.allowed_peers"
	if len(peers) == 0 || len(peers) > MaxProxyPeers {
		v.add(at, "must list 1 to %d addresses the proxy connects from, such as 192.0.2.1/32", MaxProxyPeers)
		return
	}
	for i, s := range peers {
		p := fmt.Sprintf("%s[%d]", at, i)
		pfx, ok := v.prefix(p, s)
		switch {
		case !ok:
		case pfx.Bits() == 0:
			v.add(p, "%q is every address; list only the proxy's", s)
		case pfx.Addr().Is4In6():
			v.add(p, "%q never matches: write it as an IPv4 prefix", s)
		case slices.Index(peers, s) < i:
			v.add(p, "%q is listed twice", s)
		}
	}
}

func headerName(s string) bool {
	return len(s) <= 64 && s[0] != '-' && s[len(s)-1] != '-' && SameHeader(s) == strings.ToLower(s)
}

// signOutURL reports whether a page may link to s.
func signOutURL(s string) bool {
	if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' }) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme == "" {
		return u.Host == "" && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//")
	}
	return u.Scheme == "https" && u.Hostname() != ""
}
