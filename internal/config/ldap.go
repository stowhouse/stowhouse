package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/ldap"
)

// Defaults and bounds of ui.ldap.
const (
	defaultLDAPName          = "directory"
	defaultLDAPTimeout       = 5 * time.Second
	defaultLDAPPasswordEnv   = "STOWHOUSE_LDAP_BIND_PASSWORD" //nolint:gosec // An environment variable name, not a credential.
	defaultLDAPUserFilter    = "(&(objectClass=inetOrgPerson)(uid={username}))"
	defaultLDAPGroupFilter   = "(member={dn})"
	defaultLDAPMaxFailures   = 3
	defaultLDAPFailureWindow = 15 * time.Minute
	maxLDAPURLs              = 10
)

func applyLDAPDefaults(l *LDAP) {
	for _, d := range []struct {
		dst *string
		val string
	}{
		{&l.Name, defaultLDAPName}, {&l.UserFilter, defaultLDAPUserFilter}, {&l.IDAttribute, "entryUUID"},
		{&l.UsernameAttribute, "uid"}, {&l.NameAttribute, "cn"}, {&l.EmailAttribute, "mail"},
	} {
		if *d.dst == "" {
			*d.dst = d.val
		}
	}
	if l.BindPasswordEnv == "" && l.BindPasswordFile == "" {
		l.BindPasswordEnv = defaultLDAPPasswordEnv
	}
	if l.GroupBaseDN == "" && l.GroupFilter == "" && l.GroupAttribute == "" {
		l.GroupAttribute = "memberOf"
	}
	if l.GroupBaseDN != "" && l.GroupFilter == "" {
		l.GroupFilter = defaultLDAPGroupFilter
	}
	if l.Timeout == 0 {
		l.Timeout = Duration(defaultLDAPTimeout)
	}
	if l.MaxFailures == 0 {
		l.MaxFailures = defaultLDAPMaxFailures
	}
	if l.FailureWindow == 0 {
		l.FailureWindow = Duration(defaultLDAPFailureWindow)
	}
}

// Directory returns what internal/ldap needs of l, which must be valid,
// without the service account's password if that is in the environment.
func (l *LDAP) Directory() (ldap.Options, error) {
	o := ldap.Options{URLs: l.URLs, CAFile: l.CAFile, Plaintext: l.InsecurePlaintext, Timeout: l.Timeout.Std(),
		BindDN: l.BindDN, BindPasswordFile: l.BindPasswordFile, UserBaseDN: l.UserBaseDN, IDAttribute: l.IDAttribute,
		UsernameAttribute: l.UsernameAttribute, NameAttribute: l.NameAttribute, EmailAttribute: l.EmailAttribute,
		GroupAttribute: l.GroupAttribute, GroupBaseDN: l.GroupBaseDN}
	var err error
	if o.UserFilter, err = ldap.ParseFilter(l.UserFilter, ldap.PlaceholderUsername); err != nil {
		return ldap.Options{}, fmt.Errorf("config: ui.ldap.user_filter: %w", err)
	}
	if l.GroupBaseDN != "" {
		if o.GroupFilter, err = ldap.ParseFilter(l.GroupFilter, ldap.PlaceholderDN, ldap.PlaceholderUsername); err != nil {
			return ldap.Options{}, fmt.Errorf("config: ui.ldap.group_filter: %w", err)
		}
	}
	return o, nil
}

// ldap checks the block. A message never quotes the service account's DN.
func (v *validator) ldap(l *LDAP) {
	const p = "ui.ldap."
	if msg := checkName(l.Name); msg != "" {
		v.add(p+"name", "%s", msg)
	}
	if len(l.URLs) == 0 || len(l.URLs) > maxLDAPURLs {
		v.add(p+"urls", "must list 1 to %d servers", maxLDAPURLs)
	}
	plain := false
	for i, raw := range l.URLs {
		up := fmt.Sprintf("%surls[%d]", p, i)
		scheme, _, _, err := ldap.ParseURL(raw)
		switch {
		case err != nil:
			// Not quoted: it may have a password in it.
			v.add(up, "%s", err)
		case slices.Index(l.URLs, raw) < i:
			v.add(up, "%q is listed twice", raw)
		}
		plain = plain || scheme == "ldap"
	}
	if l.InsecurePlaintext && !plain {
		v.add(p+"insecure_plaintext", "has no effect: no ldap:// server is listed")
	}
	for _, f := range []struct{ key, val string }{{"ca_file", l.CAFile}, {"bind_password_file", l.BindPasswordFile}} {
		if f.val != "" && !filepath.IsAbs(f.val) {
			v.add(p+f.key, "%q must be an absolute path", f.val)
		}
	}
	if d := l.Timeout.Std(); d < 100*time.Millisecond || d > 10*time.Second {
		v.add(p+"timeout", "%s must be 100ms to 10s", l.Timeout)
	}
	if _, err := ldap.NormalizeDN(l.BindDN); err != nil && !windowsAccount(l.BindDN) {
		v.add(p+"bind_dn", "%s", err)
	}
	switch {
	case l.BindPasswordEnv != "" && l.BindPasswordFile != "":
		v.add(p+"bind_password_env", "set bind_password_env or bind_password_file, not both")
	case l.BindPasswordEnv != "" && !isEnvName(l.BindPasswordEnv):
		v.add(p+"bind_password_env", "%q is not an environment variable name", l.BindPasswordEnv)
	}
	if _, err := ldap.NormalizeDN(l.UserBaseDN); err != nil {
		v.add(p+"user_base_dn", "%q %s", l.UserBaseDN, err)
	}
	if f, err := ldap.ParseFilter(l.UserFilter, ldap.PlaceholderUsername); err != nil {
		v.add(p+"user_filter", "%q %s", l.UserFilter, err)
	} else if !f.Uses(ldap.PlaceholderUsername) {
		v.add(p+"user_filter", "%q must use {username}: it would find the same entry for everybody", l.UserFilter)
	}
	for _, a := range []struct{ key, val string }{{"id_attribute", l.IDAttribute}, {"username_attribute", l.UsernameAttribute},
		{"name_attribute", l.NameAttribute}, {"email_attribute", l.EmailAttribute}} {
		if !ldap.ValidAttribute(a.val) {
			v.add(p+a.key, "%q is not an attribute name", a.val)
		}
	}
	if a := strings.ToLower(l.IDAttribute); a == "dn" || a == "distinguishedname" || a == "entrydn" {
		v.add(p+"id_attribute", "%q changes when an entry is moved and passes to a new entry of the name; use entryUUID, or objectGUID in Active Directory", l.IDAttribute)
	}
	v.ldapGroups(l)
	if l.MaxFailures < 1 || l.MaxFailures > 100 {
		v.add(p+"max_failures", "%d must be 1 to 100", l.MaxFailures)
	}
	if d := l.FailureWindow.Std(); d < time.Minute || d > 24*time.Hour {
		v.add(p+"failure_window", "%s must be 1m to 24h", l.FailureWindow)
	}
}

func (v *validator) ldapGroups(l *LDAP) {
	const p = "ui.ldap."
	switch {
	case l.GroupBaseDN == "":
		if l.GroupFilter != "" {
			v.add(p+"group_filter", "needs group_base_dn")
		}
		if l.GroupAttribute != "" && !ldap.ValidAttribute(l.GroupAttribute) {
			v.add(p+"group_attribute", "%q is not an attribute name", l.GroupAttribute)
		}
	case l.GroupAttribute != "":
		v.add(p+"group_attribute", "set group_attribute or group_base_dn, not both")
	default:
		if _, err := ldap.NormalizeDN(l.GroupBaseDN); err != nil {
			v.add(p+"group_base_dn", "%q %s", l.GroupBaseDN, err)
		}
		if f, err := ldap.ParseFilter(l.GroupFilter, ldap.PlaceholderDN, ldap.PlaceholderUsername); err != nil {
			v.add(p+"group_filter", "%q %s", l.GroupFilter, err)
		} else if !f.Uses(ldap.PlaceholderDN) && !f.Uses(ldap.PlaceholderUsername) {
			v.add(p+"group_filter", "%q must use {dn} or {username}: everybody would be in the same groups", l.GroupFilter)
		}
	}
	if len(l.AdminGroups) == 0 && len(l.ViewerGroups) == 0 {
		v.add(p+"admin_groups", "admin_groups or viewer_groups must list at least one group's DN; nobody could sign in otherwise")
	}
	for _, g := range []struct {
		key    string
		values []string
	}{{"admin_groups", l.AdminGroups}, {"viewer_groups", l.ViewerGroups}} {
		seen := map[string]bool{}
		for i, dn := range g.values {
			gp := fmt.Sprintf("%s%s[%d]", p, g.key, i)
			n, err := ldap.NormalizeDN(dn)
			switch {
			case err != nil:
				v.add(gp, "%q %s", dn, err)
			case seen[n]:
				v.add(gp, "%q is listed twice", dn)
			}
			seen[n] = true
		}
	}
}

// windowsAccount reports whether s is one of the other names Active Directory
// takes in a bind: user@domain or DOMAIN\\user.
func windowsAccount(s string) bool {
	i := strings.IndexAny(s, `@\`)
	return i > 0 && i < len(s)-1 && isToken(s)
}
