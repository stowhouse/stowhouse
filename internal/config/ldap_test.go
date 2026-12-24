package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const ldapHead = "server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true\n  ldap:\n"

// ldapMinimal is the least a ldap block needs.
const ldapMinimal = ldapHead + `    urls: [ldaps://dc1.example.com]
    bind_dn: cn=stowhouse,ou=services,dc=example,dc=com
    user_base_dn: ou=people,dc=example,dc=com
    admin_groups: ["cn=admins,ou=groups,dc=example,dc=com"]
`

func TestLDAPDefaults(t *testing.T) {
	if l := mustParse(t, minimal).UI.LDAP; l != nil {
		t.Fatalf("ldap = %+v, want nil when omitted", l)
	}
	l := mustParse(t, minimal+ldapMinimal).UI.LDAP
	if l.Issuer() != "ldap:directory" || l.Timeout.Std() != 5*time.Second || l.BindPasswordEnv != "STOWHOUSE_LDAP_BIND_PASSWORD" ||
		l.UserFilter != "(&(objectClass=inetOrgPerson)(uid={username}))" || l.IDAttribute != "entryUUID" || l.UsernameAttribute != "uid" ||
		l.NameAttribute != "cn" || l.EmailAttribute != "mail" || l.GroupAttribute != "memberOf" || l.GroupFilter != "" ||
		l.InsecurePlaintext || l.MaxFailures != 3 || l.FailureWindow.Std() != 15*time.Minute {
		t.Errorf("defaults = %+v", l)
	}
	if o, err := l.Directory(); err != nil || o.BindPassword != "" || o.GroupBaseDN != "" {
		t.Errorf("Directory = %+v, %v", o, err)
	}
	l = mustParse(t, minimal+ldapMinimal+"    group_base_dn: ou=groups,dc=example,dc=com\n    bind_password_file: /etc/ldap/password\n").UI.LDAP
	if l.GroupAttribute != "" || l.GroupFilter != "(member={dn})" || l.BindPasswordEnv != "" {
		t.Errorf("with a group search and a password file = %+v", l)
	}
	if _, err := l.Directory(); err != nil {
		t.Error(err)
	}
}

func TestValidateLDAP(t *testing.T) {
	for name, tc := range map[string]struct {
		yaml string
		want []string
	}{
		"minimal":   {ldapMinimal, nil},
		"with oidc": {strings.Replace(ldapMinimal, "\n  ldap:", uiOIDC+"  ldap:", 1), nil},
		"active directory": {ldapHead + `    name: corp
    urls: [ldaps://dc1.corp.example, "ldap://dc2.corp.example:3890"]
    ca_file: /etc/stowhouse/ldap/ca.crt
    bind_dn: stowhouse@corp.example
    user_base_dn: DC=corp,DC=example
    user_filter: (&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))
    id_attribute: objectGUID
    username_attribute: sAMAccountName
    group_base_dn: DC=corp,DC=example
    group_filter: (member:1.2.840.113556.1.4.1941:={dn})
    viewer_groups: ["CN=Developers,OU=Groups,DC=corp,DC=example"]
`, nil},
		"empty":                {ldapHead + "    name: x\n", []string{"ui.ldap.urls", "ui.ldap.bind_dn", "ui.ldap.user_base_dn", "ui.ldap.admin_groups"}},
		"validated when off":   {"ui:\n  ldap: {name: x}\n", []string{"ui.ldap.urls", "ui.ldap.bind_dn", "ui.ldap.user_base_dn", "ui.ldap.admin_groups"}},
		"name":                 {ldapMinimal + "    name: \"a:b\"\n", []string{"ui.ldap.name"}},
		"both passwords":       {ldapMinimal + "    bind_password_env: A\n    bind_password_file: /p\n", []string{"ui.ldap.bind_password_env"}},
		"password in env":      {ldapMinimal + "    bind_password_env: hunter-2\n", []string{"ui.ldap.bind_password_env"}},
		"relative files":       {ldapMinimal + "    ca_file: ca.pem\n    bind_password_file: p\n", []string{"ui.ldap.ca_file", "ui.ldap.bind_password_file"}},
		"plaintext unused":     {ldapMinimal + "    insecure_plaintext: true\n", []string{"ui.ldap.insecure_plaintext"}},
		"timeout":              {ldapMinimal + "    timeout: 11s\n", []string{"ui.ldap.timeout"}},
		"filter for all":       {ldapMinimal + "    user_filter: (uid=*)\n", []string{"ui.ldap.user_filter"}},
		"filter broken":        {ldapMinimal + "    user_filter: (uid={username}\n", []string{"ui.ldap.user_filter"}},
		"filter unknown":       {ldapMinimal + "    user_filter: (uid={user})\n", []string{"ui.ldap.user_filter"}},
		"id is the dn":         {ldapMinimal + "    id_attribute: entryDN\n", []string{"ui.ldap.id_attribute"}},
		"attributes":           {ldapMinimal + "    name_attribute: \"a b\"\n    group_attribute: \"m;x\"\n", []string{"ui.ldap.name_attribute", "ui.ldap.group_attribute"}},
		"group filter alone":   {ldapMinimal + "    group_filter: (member={dn})\n", []string{"ui.ldap.group_filter"}},
		"groups both ways":     {ldapMinimal + "    group_attribute: memberOf\n    group_base_dn: dc=x\n", []string{"ui.ldap.group_attribute"}},
		"group filter for all": {ldapMinimal + "    group_base_dn: x\n    group_filter: (cn=*)\n", []string{"ui.ldap.group_base_dn", "ui.ldap.group_filter"}},
		"group values":         {ldapMinimal + "    viewer_groups: [admins, \"cn=a,dc=x\", \"CN=A, DC=x\"]\n", []string{"ui.ldap.viewer_groups[0]", "ui.ldap.viewer_groups[2]"}},
		"failures":             {ldapMinimal + "    max_failures: 101\n    failure_window: 25h\n", []string{"ui.ldap.max_failures", "ui.ldap.failure_window"}},
	} {
		_, err := Parse(strings.NewReader(minimal + tc.yaml))
		if got := fieldPaths(err); !slices.Equal(got, tc.want) {
			t.Errorf("%s: paths = %q, want %q\n%v", name, got, tc.want, err)
		}
	}
	// A URL's password is not repeated.
	_, err := Parse(strings.NewReader(minimal + strings.Replace(ldapMinimal, "ldaps://", "ldaps://x:hunter2@", 1)))
	if got := fieldPaths(err); !slices.Equal(got, []string{"ui.ldap.urls[0]"}) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a URL with a password: %v", err)
	}
}
