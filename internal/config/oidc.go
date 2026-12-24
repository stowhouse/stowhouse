package config

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxOIDCProviders bounds ui.oidc_providers.
	MaxOIDCProviders = 20
	// DefaultOIDCProvider is what ui.oidc is called where a provider is
	// chosen by name, so no entry of ui.oidc_providers may have it.
	DefaultOIDCProvider = "default"
	// maxDisplayName bounds display_name, in characters.
	maxDisplayName = 64
)

// OIDCProvider is an entry of ui.oidc_providers: an identity provider beside
// ui.oidc, with its own client, groups and users (ADR 0114).
type OIDCProvider struct {
	// Name is the provider's name in the redirect URI,
	// <server.base_url>/ui/auth/callback/<name>, and in the principal of its
	// people in the audit log, "sso:<name>:<sub>". Required, unique, and a
	// name like a repository's; "default" is ui.oidc.
	Name string `yaml:"name"`
	OIDC `yaml:",inline"`
}

// SSO returns every identity provider in the order people are shown them:
// ui.oidc, if it is set, with the name DefaultOIDCProvider, and then
// ui.oidc_providers.
func (u *UI) SSO() []OIDCProvider {
	var out []OIDCProvider
	if u.OIDC != nil {
		out = append(out, OIDCProvider{Name: DefaultOIDCProvider, OIDC: *u.OIDC})
	}
	return append(out, u.OIDCProviders...)
}

// Key is the provider's place in the file, for messages.
func (o *OIDCProvider) Key() string {
	if o.Name == DefaultOIDCProvider {
		return "ui.oidc"
	}
	return "ui.oidc_providers[" + o.Name + "]"
}

// Label is what people are shown as the provider's name.
func (o *OIDCProvider) Label() string {
	if o.DisplayName != "" || o.Name != DefaultOIDCProvider {
		return cmp.Or(o.DisplayName, o.Name)
	}
	if u, err := url.Parse(o.Issuer); err == nil && u.Host != "" {
		return u.Host
	}
	return o.Name
}

func applyOIDCDefaults(o *OIDC) {
	if o.Scopes == nil {
		o.Scopes = slices.Clone(DefaultOIDCScopes)
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = defaultOIDCGroupsClaim
	}
}

// oidcProviders checks ui.oidc_providers, and what no two providers, ui.oidc
// among them, may share.
func (v *validator) oidcProviders(u *UI) {
	const p = "ui.oidc_providers"
	if len(u.OIDCProviders) > MaxOIDCProviders {
		v.add(p, "lists %d providers; at most %d are allowed", len(u.OIDCProviders), MaxOIDCProviders)
		return
	}
	all := u.SSO()
	first := len(all) - len(u.OIDCProviders)
	for i := range u.OIDCProviders {
		o := &u.OIDCProviders[i]
		ip := p + "[" + strconv.Itoa(i) + "]."
		before := all[:first+i]
		shared := func(same func(b *OIDCProvider) bool) bool {
			return slices.ContainsFunc(before, func(b OIDCProvider) bool { return same(&b) })
		}
		switch msg := checkName(o.Name); {
		case msg != "":
			v.add(ip+"name", "%s", msg)
		case o.Name == DefaultOIDCProvider:
			v.add(ip+"name", "%q stands for ui.oidc; choose another name", o.Name)
		case shared(func(b *OIDCProvider) bool { return b.Name == o.Name }):
			v.add(ip+"name", "%q is listed twice", o.Name)
		}
		v.oidc(ip, &o.OIDC)
		// One issuer twice would be one person with two sets of groups.
		if o.Issuer != "" && shared(func(b *OIDCProvider) bool { return b.Issuer == o.Issuer }) {
			v.add(ip+"issuer", "%q is another provider's issuer already", o.Issuer)
		}
		// Sharing one would show each provider the other's secret.
		if o.ClientSecretEnv != "" && shared(func(b *OIDCProvider) bool { return b.ClientSecretEnv == o.ClientSecretEnv }) {
			v.add(ip+"client_secret_env", "%q holds another provider's client secret; give each its own", o.ClientSecretEnv)
		}
		if o.Label() != "" && shared(func(b *OIDCProvider) bool { return strings.EqualFold(b.Label(), o.Label()) }) {
			v.add(ip+"display_name", "the sign-in page would call two providers %q", o.Label())
		}
	}
}

func (v *validator) displayName(path, s string) {
	if strings.TrimSpace(s) != s || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxDisplayName ||
		strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		v.add(path, "%q must be at most %d printable characters with no space at either end", s, maxDisplayName)
	}
}
