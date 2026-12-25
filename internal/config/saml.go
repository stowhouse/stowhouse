package config

import (
	"cmp"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// MaxSAMLProviders bounds ui.saml_providers.
	MaxSAMLProviders = 20
	// SAMLIssuerPrefix starts the issuer of people a SAML identity provider
	// signs in. An OpenID Connect issuer is an http or https URL, a
	// directory's starts with DirectoryIssuerPrefix and a reverse proxy's
	// with ProxyIssuerPrefix, so none can be taken for another: a SAML
	// entity ID may well be the URL that is the same product's OpenID
	// Connect issuer, and is not used.
	SAMLIssuerPrefix = "saml:"

	defaultSAMLGroupsAttribute = "groups"
	defaultSAMLClockSkew       = Duration(time.Minute)
	minSAMLClockSkew           = Duration(time.Second)
	maxSAMLClockSkew           = Duration(5 * time.Minute)
	// maxSAMLAttributeName bounds the name of an attribute, in bytes.
	maxSAMLAttributeName = 256
)

// SAMLProvider is an entry of ui.saml_providers: a SAML 2.0 identity
// provider people sign in to the web UI with (ADR 0138), beside those of
// ui.oidc and ui.oidc_providers. stowhouse is the service provider.
type SAMLProvider struct {
	// Name is the provider's name in the service provider's addresses,
	// <server.base_url>/ui/auth/saml/<name>/acs and .../metadata, in what
	// identifies its users, "saml:<name>" with the subject, and in their
	// principal in the audit log, "saml:<name>:<subject>": changing it makes
	// everybody a new user. Required and unique among ui.saml_providers and
	// ui.oidc_providers; a name like a repository's, and not "default".
	Name string `yaml:"name"`
	// DisplayName is what the sign-in page calls the provider. Default:
	// Name.
	DisplayName string `yaml:"display_name"`
	// IDPEntityID is the identity provider's entity ID: the entity read
	// from the metadata, and the Issuer every assertion must have, compared
	// exactly. Required.
	IDPEntityID string `yaml:"idp_entity_id"`
	// IDPMetadataFile is the absolute path of the identity provider's
	// metadata document, read at startup. IDPMetadataURL is where to fetch
	// it instead, at the first sign-in and then hourly: https, except http
	// for a loopback host (tests). At least one is required; with both, the
	// file is used until the first fetch succeeds. The metadata gives the
	// certificates assertions must be signed with and the address sign-ins
	// are sent to, so whoever can change it can sign in as anybody.
	IDPMetadataFile string `yaml:"idp_metadata_file"`
	IDPMetadataURL  string `yaml:"idp_metadata_url"`
	// EntityID names this service provider to the identity provider: the
	// Issuer of requests and the audience assertions must be for. Default:
	// the address of the service provider's metadata,
	// <server.base_url>/ui/auth/saml/<name>/metadata.
	EntityID string `yaml:"entity_id"`
	// SubjectAttribute, when set, names the attribute whose one value is
	// who a person is, in place of the assertion's NameID. It must stay
	// theirs and never be given to another. Default none: the NameID, which
	// must then not be of the transient format.
	SubjectAttribute string `yaml:"subject_attribute"`
	// NameAttribute and EmailAttribute, when set, name the attributes with
	// the person's name and email address, for display. Default none.
	NameAttribute  string `yaml:"name_attribute"`
	EmailAttribute string `yaml:"email_attribute"`
	// GroupsAttribute names the attribute whose values are matched against
	// AdminGroups and ViewerGroups and against role bindings. Default
	// "groups".
	GroupsAttribute string `yaml:"groups_attribute"`
	// AdminGroups and ViewerGroups are the values of GroupsAttribute that
	// make a person an admin or a viewer, as OIDC's are. At least one is
	// set.
	AdminGroups  []string `yaml:"admin_groups"`
	ViewerGroups []string `yaml:"viewer_groups"`
	// ClockSkew is how far the identity provider's clock may be from this
	// server's in every time an assertion has. 1s to 5m. Default 1m.
	ClockSkew Duration `yaml:"clock_skew"`
	// RequestSigningKeyEnv names the environment variable holding the PEM
	// of an RSA private key of at least 2048 bits that signs authentication
	// requests, or RequestSigningKeyFile is the absolute path of such a
	// file, read at startup. At most one is set. Default neither: requests
	// are not signed. The service provider's metadata then carries the
	// key's certificate.
	RequestSigningKeyEnv  string `yaml:"request_signing_key_env"`
	RequestSigningKeyFile string `yaml:"request_signing_key_file"`
	// AllowIDPInitiated accepts an answer that no request was made for: a
	// sign-in started at the identity provider's own page. Default false.
	// Nothing ties such an answer to the browser that presents it, so
	// whoever has a valid one, their own included, can sign another
	// person's browser in with it (login CSRF), and only the replay cache
	// stands between a stolen answer and a session.
	AllowIDPInitiated bool `yaml:"allow_idp_initiated"`
}

// Issuer is the issuer of the provider's users and of role bindings on its
// groups.
func (s *SAMLProvider) Issuer() string { return SAMLIssuerPrefix + s.Name }

// Key is the provider's place in the file, for messages.
func (s *SAMLProvider) Key() string { return "ui.saml_providers[" + s.Name + "]" }

// Label is what people are shown as the provider's name.
func (s *SAMLProvider) Label() string { return cmp.Or(s.DisplayName, s.Name) }

// SAMLBasePath is where the addresses of the SAML provider name begin.
func SAMLBasePath(name string) string { return "/ui/auth/saml/" + name }

// ACSURL is the provider's assertion consumer service for base_url, and
// MetadataURL the address of the service provider's metadata.
func (s *SAMLProvider) ACSURL(baseURL string) string {
	return strings.TrimSuffix(baseURL, "/") + SAMLBasePath(s.Name) + "/acs"
}

// MetadataURL is the address of the service provider's metadata for
// base_url.
func (s *SAMLProvider) MetadataURL(baseURL string) string {
	return strings.TrimSuffix(baseURL, "/") + SAMLBasePath(s.Name) + "/metadata"
}

// ServiceEntityID is the service provider's entity ID for base_url.
func (s *SAMLProvider) ServiceEntityID(baseURL string) string {
	return cmp.Or(s.EntityID, s.MetadataURL(baseURL))
}

func applySAMLDefaults(s *SAMLProvider) {
	if s.GroupsAttribute == "" {
		s.GroupsAttribute = defaultSAMLGroupsAttribute
	}
	if s.ClockSkew == 0 {
		s.ClockSkew = defaultSAMLClockSkew
	}
}

// samlProviders checks ui.saml_providers, and what no two providers of any
// kind may share.
func (v *validator) samlProviders(c *Config) {
	const p = "ui.saml_providers"
	u := &c.UI
	if len(u.SAMLProviders) > MaxSAMLProviders {
		v.add(p, "lists %d providers; at most %d are allowed", len(u.SAMLProviders), MaxSAMLProviders)
		return
	}
	oidc := u.SSO()
	for i := range u.SAMLProviders {
		s := &u.SAMLProviders[i]
		ip := p + "[" + strconv.Itoa(i) + "]."
		before := u.SAMLProviders[:i]
		shared := func(same func(b *SAMLProvider) bool) bool {
			return slices.ContainsFunc(before, func(b SAMLProvider) bool { return same(&b) })
		}
		switch msg := checkName(s.Name); {
		case msg != "":
			v.add(ip+"name", "%s", msg)
		case s.Name == DefaultOIDCProvider:
			v.add(ip+"name", "%q stands for ui.oidc; choose another name", s.Name)
		case shared(func(b *SAMLProvider) bool { return b.Name == s.Name }):
			v.add(ip+"name", "%q is listed twice", s.Name)
		case slices.ContainsFunc(oidc, func(o OIDCProvider) bool { return o.Name == s.Name }):
			// The sign-in page's links name a provider of either kind.
			v.add(ip+"name", "%q is a provider of ui.oidc_providers already", s.Name)
		}
		v.displayName(ip+"display_name", s.DisplayName)
		label := s.Label()
		if label != "" && (shared(func(b *SAMLProvider) bool { return strings.EqualFold(b.Label(), label) }) ||
			slices.ContainsFunc(oidc, func(o OIDCProvider) bool { return strings.EqualFold(o.Label(), label) }) ||
			u.ProxySignIn != nil && strings.EqualFold(u.ProxySignIn.Label(), label)) {
			v.add(ip+"display_name", "the sign-in page would call two providers %q", label)
		}
		v.samlProvider(ip, s)
		// One identity provider twice would be one person as two users.
		if s.IDPEntityID != "" && shared(func(b *SAMLProvider) bool { return b.IDPEntityID == s.IDPEntityID }) {
			v.add(ip+"idp_entity_id", "%q is another provider's identity provider already", s.IDPEntityID)
		}
		if s.RequestSigningKeyEnv != "" && isEnvName(s.RequestSigningKeyEnv) {
			others := *c
			others.UI.SAMLProviders = nil
			if what, taken := others.reservedSecretEnv()[s.RequestSigningKeyEnv]; taken {
				v.add(ip+"request_signing_key_env", "%q holds the %s; give the key a variable of its own", s.RequestSigningKeyEnv, what)
			}
		}
	}
}

// samlProvider checks the settings of one provider under the path p.
func (v *validator) samlProvider(p string, s *SAMLProvider) {
	uri := func(key, val string) {
		if !isToken(val) || len(val) > 1024 {
			v.add(p+key, "%q must be an entity ID: a URI of at most 1024 characters with no whitespace or control characters", val)
		}
	}
	if s.IDPEntityID == "" {
		v.add(p+"idp_entity_id", "required: the entityID of the identity provider's metadata")
	} else {
		uri("idp_entity_id", s.IDPEntityID)
	}
	if s.EntityID != "" {
		uri("entity_id", s.EntityID)
	}
	if s.IDPMetadataFile == "" && s.IDPMetadataURL == "" {
		v.add(p+"idp_metadata_file", "idp_metadata_file or idp_metadata_url is required: the identity provider's signing certificates come from its metadata")
	}
	absolute := func(key, val string) {
		if val != "" && (!filepath.IsAbs(val) || strings.ContainsFunc(val, unicode.IsControl)) {
			v.add(p+key, "%q must be an absolute path", val)
		}
	}
	absolute("idp_metadata_file", s.IDPMetadataFile)
	absolute("request_signing_key_file", s.RequestSigningKeyFile)
	if m := s.IDPMetadataURL; m != "" {
		switch {
		case checkURL(m, true) != "":
			v.add(p+"idp_metadata_url", "%s", checkURL(m, true))
		case !httpsOrLoopback(m):
			v.add(p+"idp_metadata_url", "%q must be https (http only for a loopback host): the metadata says whose signatures are believed", m)
		}
	}
	for _, a := range []struct {
		key, val string
		required bool
	}{{"subject_attribute", s.SubjectAttribute, false}, {"name_attribute", s.NameAttribute, false},
		{"email_attribute", s.EmailAttribute, false}, {"groups_attribute", s.GroupsAttribute, true}} {
		if a.val == "" && !a.required {
			continue
		}
		if !isToken(a.val) || len(a.val) > maxSAMLAttributeName {
			v.add(p+a.key, "%q must be the Name of an attribute: at most %d characters with no whitespace or control characters", a.val, maxSAMLAttributeName)
		}
	}
	if len(s.AdminGroups) == 0 && len(s.ViewerGroups) == 0 {
		v.add(p+"admin_groups", "admin_groups or viewer_groups must list at least one %s value; nobody could sign in otherwise", s.GroupsAttribute)
	}
	v.groupValues(p+"admin_groups", s.AdminGroups)
	v.groupValues(p+"viewer_groups", s.ViewerGroups)
	if s.ClockSkew < minSAMLClockSkew || s.ClockSkew > maxSAMLClockSkew {
		v.add(p+"clock_skew", "must be %s to %s", minSAMLClockSkew, maxSAMLClockSkew)
	}
	switch {
	case s.RequestSigningKeyEnv != "" && s.RequestSigningKeyFile != "":
		v.add(p+"request_signing_key_file", "request_signing_key_env is set too; give the key one way")
	case s.RequestSigningKeyEnv != "" && !isEnvName(s.RequestSigningKeyEnv):
		v.add(p+"request_signing_key_env", "%q is not an environment variable name", s.RequestSigningKeyEnv)
	}
}
