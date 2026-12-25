package config

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

// TLS client certificates (ADR 0142). server.tls.client_auth makes the
// listener ask for one and names the authorities that sign them;
// auth.client_certificates maps a verified one to what a token would grant,
// and ui.certificate_sign_in to a person of the web UI.

// Values of ClientAuth.Mode.
const (
	// ClientAuthOff does not ask for a certificate.
	ClientAuthOff = "off"
	// ClientAuthRequest asks for one, and goes on without: a certificate
	// that is presented must verify, or the handshake fails.
	ClientAuthRequest = "request"
	// ClientAuthRequire refuses every connection without one.
	ClientAuthRequire = "require"
)

// Names of a certificate that a rule can take the principal from, and that a
// CertificateMatch looks at.
const (
	CertNameURI        = "uri"
	CertNameDNS        = "dns"
	CertNameEmail      = "email"
	CertNameCommonName = "common_name"
)

// Where the groups of a person who signs in with a certificate come from.
const (
	CertGroupsOrganization       = "organization"
	CertGroupsOrganizationalUnit = "organizational_unit"
)

// Bounds of the client certificate settings.
const (
	// MaxCertificateRules bounds auth.client_certificates.
	MaxCertificateRules = 100
	// maxIssuerPins bounds the issuers one match lists, of each kind.
	maxIssuerPins = 16
	// maxIssuerSubject bounds one issuer_subject.
	maxIssuerSubject = 512

	defaultCertificateSignInName = "cert"
)

// CertificatePrincipalPrefix starts the principal of a client that
// authenticated with a certificate, "cert:<rule>:<name>", and the issuer of
// the people ui.certificate_sign_in signs in, "cert:<name>". No token name
// has a ':'.
const CertificatePrincipalPrefix = "cert:"

// ClientAuth makes the listener ask clients for a certificate (ADR 0142). The
// files are read again while the server runs, as the server's own are.
type ClientAuth struct {
	// Mode is "off" (the default), "request" or "require". With "request" a
	// client may connect without a certificate, and one it presents must
	// verify. With "require" every connection needs one, health checks and
	// the metrics scrape included.
	Mode string `yaml:"mode"`
	// CAFile is the absolute path of a PEM bundle of the certificate
	// authorities whose certificates are accepted. Required unless Mode is
	// "off".
	CAFile string `yaml:"ca_file"`
	// CRLFile, when set, is the absolute path of a PEM file of certificate
	// revocation lists. Every certificate of a chain below the authority in
	// CAFile must then be covered by a list its issuer signed that is not
	// past its next update, and must not be on it.
	CRLFile string `yaml:"crl_file"`
}

// On reports whether the listener asks for a certificate.
func (c ClientAuth) On() bool { return c.Mode == ClientAuthRequest || c.Mode == ClientAuthRequire }

// CertificateMatch says which verified certificates a rule is for. Every
// part that is set must hold.
type CertificateMatch struct {
	// IssuerSPKISHA256 lists SHA-256 digests, in hex, of the
	// SubjectPublicKeyInfo of certificate authorities: one of them must be
	// in the verified chain above the certificate.
	IssuerSPKISHA256 []string `yaml:"issuer_spki_sha256,omitempty"`
	// IssuerSubject lists distinguished names as RFC 2253 writes them
	// ("CN=Build CA,O=Example"): the certificate's issuer must be one of
	// them, exactly.
	IssuerSubject []string `yaml:"issuer_subject,omitempty"`
	// CommonName, DNS, URI and Email are patterns, in the syntax of a
	// federation rule's claims (MatchClaimPattern): the subject's common
	// name, or one subject alternative name of that kind, must match one of
	// them.
	CommonName ClaimPatterns `yaml:"common_name,omitempty"`
	DNS        ClaimPatterns `yaml:"dns,omitempty"`
	URI        ClaimPatterns `yaml:"uri,omitempty"`
	Email      ClaimPatterns `yaml:"email,omitempty"`
}

// Patterns returns the patterns of the name kind (CertName*).
func (m CertificateMatch) Patterns(kind string) ClaimPatterns {
	switch kind {
	case CertNameURI:
		return m.URI
	case CertNameDNS:
		return m.DNS
	case CertNameEmail:
		return m.Email
	case CertNameCommonName:
		return m.CommonName
	}
	return nil
}

// certNameKinds are the kinds in the order a rule's principal defaults to.
var certNameKinds = []string{CertNameURI, CertNameDNS, CertNameEmail, CertNameCommonName}

// CertificateRule grants a client that presents a verified certificate
// matching Match what a token would hold: Repositories, Scopes and Paths with
// the meaning they have on a Token. The principal of a request it admits is
// "cert:<name>:<the certificate's name>". Rules are tried in order and the
// first that matches decides. A request with a token as well is the token's.
type CertificateRule struct {
	// Name identifies the rule in the principal, logs and metrics. Same
	// syntax as Repository.Name; unique among the rules.
	Name string `yaml:"name"`
	// Match is which certificates the rule is for. At least one of its
	// names must be listed, and unless an issuer is, one pattern must be
	// more than wildcards.
	Match CertificateMatch `yaml:"match"`
	// Principal is the kind of name that identifies the client in the
	// principal: "uri", "dns", "email" or "common_name". It must be one
	// Match lists. Default: the first of these that Match lists. Of several
	// alternative names it is the first that matches.
	Principal string `yaml:"principal,omitempty"`
	// Repositories, Scopes, Paths and AllowedCIDRs are as on a Token. Scopes
	// default to [read].
	Repositories []string `yaml:"repositories"`
	Scopes       []string `yaml:"scopes"`
	Paths        []string `yaml:"paths,omitempty"`
	AllowedCIDRs []string `yaml:"allowed_cidrs,omitempty"`
}

// PrincipalKind is the kind of name the principal is taken from.
func (r CertificateRule) PrincipalKind() string {
	if r.Principal != "" {
		return r.Principal
	}
	for _, k := range certNameKinds {
		if len(r.Match.Patterns(k)) > 0 {
			return k
		}
	}
	return ""
}

// CertificateSignIn signs a person in to the web UI with the certificate
// their browser presents (ADR 0142). A session begins at one page, as with
// every other way to sign in, and is a cookie's from then on.
type CertificateSignIn struct {
	// Name is part of what identifies a user, "cert:<name>" with the
	// certificate's name, and of their principal, "cert:<name>:<user>":
	// changing it makes everybody a new user. A lower-case name as a
	// repository's, and not that of a rule of auth.client_certificates.
	// Default "cert".
	Name string `yaml:"name"`
	// DisplayName is what the sign-in page calls it. Default: Name.
	DisplayName string `yaml:"display_name"`
	// Match is which certificates sign a person in. Default: every one an
	// authority of server.tls.client_auth.ca_file signed.
	Match CertificateMatch `yaml:"match,omitempty"`
	// UsernameFrom is the name that identifies the person: "common_name"
	// (the default) or "email", the certificate's one email address. It is
	// compared in lower case and must be printable ASCII without spaces.
	UsernameFrom string `yaml:"username_from"`
	// GroupsFrom is the subject attribute whose values are the person's
	// groups: "organization" (the default, as Kubernetes reads it) or
	// "organizational_unit".
	GroupsFrom string `yaml:"groups_from"`
	// AdminGroups and ViewerGroups are the groups that make a person an
	// admin or a viewer, as OIDC's are. At least one is set.
	AdminGroups  []string `yaml:"admin_groups"`
	ViewerGroups []string `yaml:"viewer_groups"`
}

// Issuer is the issuer of the users and of role bindings on their groups.
func (s *CertificateSignIn) Issuer() string { return CertificatePrincipalPrefix + s.Name }

// Label is what people are shown as its name.
func (s *CertificateSignIn) Label() string { return cmp.Or(s.DisplayName, s.Name) }

func applyClientCertificateDefaults(c *Config) {
	if t := c.Server.TLS; t != nil && t.ClientAuth.Mode == "" {
		t.ClientAuth.Mode = ClientAuthOff
	}
	for i := range c.Auth.ClientCertificates {
		if c.Auth.ClientCertificates[i].Scopes == nil {
			c.Auth.ClientCertificates[i].Scopes = []string{ScopeRead}
		}
	}
	if s := c.UI.CertificateSignIn; s != nil {
		s.Name = cmp.Or(s.Name, defaultCertificateSignInName)
		s.UsernameFrom = cmp.Or(s.UsernameFrom, CertNameCommonName)
		s.GroupsFrom = cmp.Or(s.GroupsFrom, CertGroupsOrganization)
	}
}

// clientAuth validates server.tls.client_auth.
func (v *validator) clientAuth(a ClientAuth) {
	const at = "server.tls.client_auth."
	switch a.Mode {
	case "", ClientAuthOff, ClientAuthRequest, ClientAuthRequire: // Empty in a Config built in code.
	default:
		v.add(at+"mode", "%q must be %q, %q or %q", a.Mode, ClientAuthOff, ClientAuthRequest, ClientAuthRequire)
	}
	for _, f := range []struct{ key, val string }{{"ca_file", a.CAFile}, {"crl_file", a.CRLFile}} {
		if f.val != "" && (!filepath.IsAbs(f.val) || strings.ContainsFunc(f.val, unicode.IsControl)) {
			v.add(at+f.key, "%q must be an absolute path without control characters", f.val)
		}
	}
	if a.On() && a.CAFile == "" {
		v.add(at+"ca_file", "required with mode %q: the authorities whose certificates are accepted", a.Mode)
	}
	if a.CRLFile != "" && a.CAFile == "" {
		v.add(at+"crl_file", "needs ca_file")
	}
}

// clientCertificatesOn reports whether the listener asks for certificates,
// and says at path that what is configured there needs it otherwise.
func (v *validator) clientCertificatesOn(c *Config, path string) bool {
	if t := c.Server.TLS; t != nil && t.ClientAuth.On() {
		return true
	}
	v.add(path, "needs server.tls with client_auth.mode %q or %q: without it the listener never asks for a certificate "+
		"(one that a reverse proxy has seen does not reach stowhouse)", ClientAuthRequest, ClientAuthRequire)
	return false
}

// certificateRules validates auth.client_certificates.
func (v *validator) certificateRules(c *Config) {
	rules := c.Auth.ClientCertificates
	if len(rules) == 0 {
		return
	}
	const at = "auth.client_certificates"
	v.clientCertificatesOn(c, at)
	if len(rules) > MaxCertificateRules {
		v.add(at, "has %d rules; at most %d are allowed", len(rules), MaxCertificateRules)
		return
	}
	names := make(map[string]int, len(rules))
	for i := range rules {
		r := &rules[i]
		p := fmt.Sprintf("%s[%d]", at, i)
		if msg := checkName(r.Name); msg != "" {
			v.add(p+".name", "%s", msg)
		} else if j, dup := names[r.Name]; dup {
			v.add(p+".name", "%q is already used by %s[%d]", r.Name, at, j)
		} else {
			names[r.Name] = i
		}
		literal, named := v.certificateMatch(p+".match", r.Match)
		switch pinned := len(r.Match.IssuerSPKISHA256) > 0 || len(r.Match.IssuerSubject) > 0; {
		case !named:
			v.add(p+".match", "at least one of uri, dns, email and common_name must be matched: the principal is taken from it")
		case !literal && !pinned:
			v.add(p+".match", "at least one pattern must be more than wildcards, or an issuer must be listed; "+
				"otherwise every certificate of every authority in ca_file would be admitted")
		}
		if k := r.Principal; k != "" {
			switch {
			case !slices.Contains(certNameKinds, k):
				v.add(p+".principal", "%q must be %q, %q, %q or %q", k, CertNameURI, CertNameDNS, CertNameEmail, CertNameCommonName)
			case len(r.Match.Patterns(k)) == 0:
				v.add(p+".principal", "%q is not matched by the rule; list patterns for it under match", k)
			}
		}
		v.grants(p, Token{Repositories: r.Repositories, Scopes: r.Scopes, Paths: r.Paths, AllowedCIDRs: r.AllowedCIDRs}, c)
	}
}

// certificateMatch validates m at path. literal is whether some pattern is
// more than wildcards, named whether a name is matched at all.
func (v *validator) certificateMatch(path string, m CertificateMatch) (literal, named bool) {
	if n := len(m.IssuerSPKISHA256); n > maxIssuerPins {
		v.add(path+".issuer_spki_sha256", "has %d entries; at most %d are allowed", n, maxIssuerPins)
	}
	for i, s := range m.IssuerSPKISHA256 {
		p := fmt.Sprintf("%s.issuer_spki_sha256[%d]", path, i)
		switch b, err := hex.DecodeString(s); {
		case err != nil || len(b) != 32 || strings.ToLower(s) != s:
			v.add(p, "must be the SHA-256 of an authority's public key as 64 lowercase hex digits "+
				"(openssl x509 -in ca.pem -noout -pubkey | openssl pkey -pubin -outform der | sha256sum)")
		case slices.Index(m.IssuerSPKISHA256, s) < i:
			v.add(p, "%q is listed twice", s)
		}
	}
	if n := len(m.IssuerSubject); n > maxIssuerPins {
		v.add(path+".issuer_subject", "has %d entries; at most %d are allowed", n, maxIssuerPins)
	}
	for i, s := range m.IssuerSubject {
		p := fmt.Sprintf("%s.issuer_subject[%d]", path, i)
		switch {
		case s == "" || len(s) > maxIssuerSubject || strings.TrimSpace(s) != s || !isClaimValue(s):
			v.add(p, "must be a distinguished name of 1 to %d bytes with no control characters, such as \"CN=Build CA,O=Example\"", maxIssuerSubject)
		case slices.Index(m.IssuerSubject, s) < i:
			v.add(p, "%q is listed twice", s)
		}
	}
	for _, kind := range certNameKinds {
		pats := m.Patterns(kind)
		if pats == nil {
			continue
		}
		named = true
		kp := path + "." + kind
		if len(pats) == 0 {
			v.add(kp, "must list at least one pattern")
		}
		for j, pat := range pats {
			pp := fmt.Sprintf("%s[%d]", kp, j)
			if msg := checkClaimPattern(pat); msg != "" {
				v.add(pp, "%s", msg)
			} else if slices.Index(pats, pat) < j {
				v.add(pp, "%q is listed twice", pat)
			}
			if strings.Trim(pat, "*") != "" {
				literal = true
			}
		}
	}
	return literal, named
}

// certificateSignIn validates ui.certificate_sign_in.
func (v *validator) certificateSignIn(c *Config) {
	const at = "ui.certificate_sign_in"
	s := c.UI.CertificateSignIn
	v.clientCertificatesOn(c, at)
	switch msg := checkName(s.Name); {
	case msg != "":
		v.add(at+".name", "%s", msg)
	case slices.ContainsFunc(c.Auth.ClientCertificates, func(r CertificateRule) bool { return r.Name == s.Name }):
		v.add(at+".name", "%q is the name of a rule of auth.client_certificates; their principals would look the same in the audit log", s.Name)
	}
	v.displayName(at+".display_name", s.DisplayName)
	if slices.ContainsFunc(c.UI.SSO(), func(o OIDCProvider) bool { return strings.EqualFold(o.Label(), s.Label()) }) ||
		c.UI.ProxySignIn != nil && strings.EqualFold(c.UI.ProxySignIn.Label(), s.Label()) {
		v.add(at+".display_name", "the sign-in page would call another way to sign in %q too", s.Label())
	}
	v.certificateMatch(at+".match", s.Match)
	if s.UsernameFrom != CertNameCommonName && s.UsernameFrom != CertNameEmail {
		v.add(at+".username_from", "%q must be %q or %q", s.UsernameFrom, CertNameCommonName, CertNameEmail)
	}
	if s.GroupsFrom != CertGroupsOrganization && s.GroupsFrom != CertGroupsOrganizationalUnit {
		v.add(at+".groups_from", "%q must be %q or %q", s.GroupsFrom, CertGroupsOrganization, CertGroupsOrganizationalUnit)
	}
	if len(s.AdminGroups) == 0 && len(s.ViewerGroups) == 0 {
		v.add(at+".admin_groups", "admin_groups or viewer_groups must list at least one group; nobody could sign in otherwise")
	}
	v.groupValues(at+".admin_groups", s.AdminGroups)
	v.groupValues(at+".viewer_groups", s.ViewerGroups)
}
