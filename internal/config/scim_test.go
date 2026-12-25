package config

import (
	"slices"
	"strings"
	"testing"
)

// scimBase is a configuration with what SCIM needs and no scim block: role
// bindings on, the web UI with an OIDC and a SAML identity provider, and
// tokens for clients.
var scimBase = strings.Replace(minimal, "auth: {anonymous_read: true}", `auth:
  repository_roles: {enabled: true}
  tokens:
    - {name: scim-okta, sha256: "`+strings.Repeat("a", 64)+`", repositories: ["*"], scopes: [scim]}
    - {name: scim-entra, sha256: "`+strings.Repeat("b", 64)+`", repositories: ["*"], scopes: [scim]}
    - {name: ops, sha256: "`+strings.Repeat("c", 64)+`", repositories: ["*"], scopes: [admin]}
server: {base_url: "https://stowhouse.example.com"}
ui:
  enabled: true
  oidc: {issuer: "https://login.example.com/", client_id: stowhouse, admin_groups: [admins]}
  saml_providers:
    - {name: corp, idp_entity_id: "https://idp.example.com/saml", idp_metadata_file: /etc/stowhouse/idp.xml, admin_groups: [admins]}`, 1)

const scimOkta = "    - {name: okta, token: scim-okta, issuer: \"https://login.example.com/\", subject_attribute: externalId}\n"

func TestSCIMDefaults(t *testing.T) {
	c := mustParse(t, scimBase)
	if c.SCIM.Enabled || len(c.SCIM.Clients) != 0 {
		t.Fatalf("scim without a block = %+v, want off", c.SCIM)
	}
	if _, ok := c.SCIMClientForToken("scim-okta"); ok {
		t.Errorf("a client with scim off")
	}
	c = mustParse(t, scimBase+"scim:\n  enabled: true\n  clients:\n"+scimOkta+
		"    - {name: entra, token: scim-entra, issuer: \"saml:corp\", subject_attribute: userName}\n")
	okta, ok := c.SCIMClientForToken("scim-okta")
	entra, ok2 := c.SCIMClientNamed("entra")
	if !ok || !ok2 || okta.Name != "okta" || okta.SubjectAttribute != SCIMSubjectExternalID || entra.Issuer != "saml:corp" || entra.Token != "scim-entra" {
		t.Errorf("clients = %+v %+v", okta, entra)
	}
	for _, name := range []string{"ops", "", "okta"} {
		if cl, ok := c.SCIMClientForToken(name); ok {
			t.Errorf("SCIMClientForToken(%q) = %+v", name, cl)
		}
	}
	// A list with scim off is checked and gives no client.
	c = mustParse(t, scimBase+"scim:\n  clients:\n"+scimOkta)
	if _, ok := c.SCIMClientForToken("scim-okta"); ok || c.SCIM.Enabled {
		t.Errorf("a client with scim.enabled false")
	}
}

func TestValidateSCIM(t *testing.T) {
	const on = "scim:\n  enabled: true\n  clients:\n"
	client := func(name, token, issuer, attr string) string {
		return "    - {name: " + name + ", token: " + token + ", issuer: \"" + issuer + "\", subject_attribute: " + attr + "}\n"
	}
	const oidc, saml = "https://login.example.com/", "saml:corp"
	for name, tc := range map[string]struct {
		base, yaml string
		want       []string
	}{
		"one client":             {scimBase, on + scimOkta, nil},
		"no clients":             {scimBase, "scim: {enabled: true}\n", []string{"scim.clients"}},
		"validated when off":     {scimBase, "scim:\n  clients:\n" + client("okta", "scim-okta", "https://elsewhere.example", "id"), []string{"scim.clients[0].issuer", "scim.clients[0].subject_attribute"}},
		"no subject attribute":   {scimBase, on + "    - {name: okta, token: scim-okta, issuer: \"" + oidc + "\"}\n", []string{"scim.clients[0].subject_attribute"}},
		"nothing":                {scimBase, on + "    - {}\n", []string{"scim.clients[0].name", "scim.clients[0].token", "scim.clients[0].issuer", "scim.clients[0].subject_attribute"}},
		"a bad name":             {scimBase, on + client("\"a b\"", "scim-okta", oidc, "userName"), []string{"scim.clients[0].name"}},
		"a name twice":           {scimBase, on + scimOkta + client("okta", "scim-entra", saml, "userName"), []string{"scim.clients[1].name"}},
		"a token twice":          {scimBase, on + scimOkta + client("entra", "scim-okta", saml, "userName"), []string{"scim.clients[1].token"}},
		"an issuer twice":        {scimBase, on + scimOkta + client("entra", "scim-entra", oidc, "userName"), []string{"scim.clients[1].issuer"}},
		"an admin token":         {scimBase, on + client("okta", "ops", oidc, "externalId"), []string{"scim.clients[0].token"}},
		"an unknown issuer":      {scimBase, on + client("okta", "scim-okta", "https://login.example.com", "externalId"), []string{"scim.clients[0].issuer"}},
		"a directory":            {scimBase, on + client("okta", "scim-okta", "ldap:directory", "externalId"), []string{"scim.clients[0].issuer"}},
		"local users":            {scimBase, on + client("okta", "scim-okta", "local", "userName"), []string{"scim.clients[0].issuer"}},
		"an unknown SAML name":   {scimBase, on + client("okta", "scim-okta", "saml:other", "userName"), []string{"scim.clients[0].issuer"}},
		"an unknown attribute":   {scimBase, on + client("okta", "scim-okta", oidc, "id"), []string{"scim.clients[0].subject_attribute"}},
		"the attribute's case":   {scimBase, on + client("okta", "scim-okta", oidc, "externalid"), []string{"scim.clients[0].subject_attribute"}},
		"without role bindings":  {strings.Replace(scimBase, "repository_roles: {enabled: true}", "repository_roles: {enabled: false}", 1), on + scimOkta, []string{"scim.enabled"}},
		"without the web UI":     {strings.Replace(scimBase, "ui:\n  enabled: true", "ui:\n  enabled: false", 1), on + scimOkta, []string{"auth.repository_roles.enabled", "scim.enabled"}},
		"metrics under the path": {scimBase, "metrics: {path: /scim/v2/metrics}\n" + on + scimOkta, []string{"metrics.path"}},
		"a mixed token": {strings.Replace(scimBase, "scopes: [scim]}", "scopes: [scim, read]}", 1), on + scimOkta,
			[]string{"auth.tokens[0].scopes[0]", "scim.clients[0].token"}},
		"a token of some repositories": {strings.Replace(scimBase, `repositories: ["*"], scopes: [scim]}`, `repositories: [npm], scopes: [scim]}`, 1), "",
			[]string{"auth.tokens[0].scopes[0]"}},
		"a token with paths": {strings.Replace(scimBase, `scopes: [scim]}`, `scopes: [scim], paths: ["a/*"]}`, 1), "", []string{"auth.tokens[0].scopes[0]"}},
	} {
		_, err := Parse(strings.NewReader(tc.base + tc.yaml))
		if got := fieldPaths(err); !slices.Equal(got, tc.want) {
			t.Errorf("%s: paths = %q, want %q\n%v", name, got, tc.want, err)
		}
	}
	many := on
	for i := range MaxSCIMClients + 1 {
		many += client("c"+string(rune('a'+i)), "t"+string(rune('a'+i)), oidc, "userName")
	}
	if _, err := Parse(strings.NewReader(scimBase + many)); !slices.Contains(fieldPaths(err), "scim.clients") {
		t.Errorf("more clients than allowed: %v", err)
	}
}
