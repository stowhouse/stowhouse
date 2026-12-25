package config

import (
	"fmt"
	"slices"
	"strings"
)

// SCIMPath is where the SCIM endpoint is served, on the main listener.
const SCIMPath = "/scim/v2"

// The SCIM attributes a client's SubjectAttribute may name.
const (
	SCIMSubjectExternalID = "externalId"
	SCIMSubjectUserName   = "userName"
)

// MaxSCIMClients bounds scim.clients.
const MaxSCIMClients = 20

// SCIM configures provisioning of users and groups by identity providers
// (SCIM 2.0, RFC 7643 and 7644; ADR 0141), served at SCIMPath.
type SCIM struct {
	// Enabled serves the endpoint. Default false. It needs
	// auth.repository_roles.enabled: a provisioned user has no role on the
	// registry until they sign in, and a provisioned group gives only what
	// role bindings on it give.
	Enabled bool `yaml:"enabled"`
	// Clients are the identity providers' provisioning clients. At least
	// one while Enabled, at most MaxSCIMClients.
	Clients []SCIMClient `yaml:"clients,omitempty"`
}

// SCIMClient is one identity provider's provisioning client: which token
// it presents and whose users it provisions.
type SCIMClient struct {
	// Name labels what the client provisions, in the audit log, the API and
	// the UI. A lower-case name as a repository's, unique. Changing it
	// leaves the users and groups it provisioned to no client.
	Name string `yaml:"name"`
	// Token is the name of the token the client presents: one in
	// auth.tokens or a tokens file, or a service token made through the
	// admin API, whose only scope is ScopeSCIM. Unique among clients.
	Token string `yaml:"token"`
	// Issuer is the identity provider whose users the client provisions:
	// ui.oidc.issuer, the issuer of an entry of ui.oidc_providers, or
	// "saml:<name>" for an entry of ui.saml_providers. Unique among
	// clients. A user the client provisions is the user who signs in
	// through that provider with the subject SubjectAttribute names.
	Issuer string `yaml:"issuer"`
	// SubjectAttribute is the SCIM attribute whose value is the subject
	// the provider sends at sign-in (the OIDC sub claim, the SAML NameID
	// or the provider's subject_attribute): SCIMSubjectExternalID or
	// SCIMSubjectUserName. Required; there is no default, because a wrong
	// one provisions users nobody signs in as.
	SubjectAttribute string `yaml:"subject_attribute"`
}

// SCIMClientForToken returns the client that presents the token named
// token, if SCIM is on and one does.
func (c *Config) SCIMClientForToken(token string) (SCIMClient, bool) {
	if !c.SCIM.Enabled {
		return SCIMClient{}, false
	}
	for _, cl := range c.SCIM.Clients {
		if cl.Token == token {
			return cl, true
		}
	}
	return SCIMClient{}, false
}

// SCIMClientNamed returns the client named name, if SCIM is on and there
// is one.
func (c *Config) SCIMClientNamed(name string) (SCIMClient, bool) {
	if !c.SCIM.Enabled {
		return SCIMClient{}, false
	}
	for _, cl := range c.SCIM.Clients {
		if cl.Name == name {
			return cl, true
		}
	}
	return SCIMClient{}, false
}

// scimIssuers are the issuers a SCIM client may provision users of: those
// of the OIDC and SAML identity providers.
func (c *Config) scimIssuers() []string {
	var out []string
	for _, o := range c.UI.SSO() {
		out = append(out, o.Issuer)
	}
	for i := range c.UI.SAMLProviders {
		out = append(out, c.UI.SAMLProviders[i].Issuer())
	}
	return out
}

func (v *validator) scim(c *Config) {
	s := &c.SCIM
	if s.Enabled {
		if !c.Auth.RepositoryRoles.Enabled {
			v.add("scim.enabled", "needs auth.repository_roles.enabled: provisioned users and groups get their rights from role bindings")
		}
		if !c.UI.Enabled {
			v.add("scim.enabled", "needs ui.enabled: the users it provisions sign in to the web UI")
		}
		if len(s.Clients) == 0 {
			v.add("scim.clients", "required when scim.enabled is true")
		}
		if p := c.Metrics.Path; p == "/scim" || strings.HasPrefix(p, "/scim/") {
			v.add("metrics.path", "%q collides with the SCIM endpoint", p)
		}
	}
	if len(s.Clients) > MaxSCIMClients {
		v.add("scim.clients", "has %d entries; at most %d are allowed", len(s.Clients), MaxSCIMClients)
	}
	issuers := c.scimIssuers()
	for i, cl := range s.Clients {
		p := fmt.Sprintf("scim.clients[%d].", i)
		before := s.Clients[:i]
		switch msg := checkName(cl.Name); {
		case msg != "":
			v.add(p+"name", "%s", msg)
		case slices.ContainsFunc(before, func(o SCIMClient) bool { return o.Name == cl.Name }):
			v.add(p+"name", "%q is listed twice", cl.Name)
		}
		switch {
		case cl.Token == "":
			v.add(p+"token", "required: the name of the token the client presents")
		case slices.ContainsFunc(before, func(o SCIMClient) bool { return o.Token == cl.Token }):
			v.add(p+"token", "%q is another client's token; each client has its own", cl.Token)
		default:
			for _, t := range c.Auth.Tokens {
				if t.Name == cl.Token && !slices.Equal(t.Scopes, []string{ScopeSCIM}) {
					v.add(p+"token", "the token %q must have the scope %q and no other", cl.Token, ScopeSCIM)
				}
			}
		}
		switch {
		case cl.Issuer == "":
			v.add(p+"issuer", "required: the issuer of the identity provider whose users the client provisions")
		case !slices.Contains(issuers, cl.Issuer):
			v.add(p+"issuer", "%q is not ui.oidc.issuer, the issuer of an entry of ui.oidc_providers or \"saml:<name>\" of an entry of ui.saml_providers", cl.Issuer)
		case slices.ContainsFunc(before, func(o SCIMClient) bool { return o.Issuer == cl.Issuer }):
			v.add(p+"issuer", "%q has a client already; one client provisions the users of an identity provider", cl.Issuer)
		}
		if cl.SubjectAttribute != SCIMSubjectExternalID && cl.SubjectAttribute != SCIMSubjectUserName {
			v.add(p+"subject_attribute", "must be %q or %q: the SCIM attribute whose value is the subject the identity provider sends at sign-in; got %q",
				SCIMSubjectExternalID, SCIMSubjectUserName, cl.SubjectAttribute)
		}
	}
}
