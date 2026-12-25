package config

import (
	"slices"
	"strings"
	"testing"
)

// certServer is a server that asks for client certificates. It names no
// repository, so it goes before minimal's.
const certServer = "server:\n  base_url: \"https://stowhouse.example.com\"\n  tls:\n    cert_file: /tls/tls.crt\n    key_file: /tls/tls.key\n" +
	"    client_auth: {mode: request, ca_file: /tls/clients.pem}\n"

// noAuth is minimal without its auth block, for tests that write one.
var noAuth = strings.Replace(minimal, "auth: {anonymous_read: true}\n", "", 1)

func TestClientAuthDefaults(t *testing.T) {
	c := mustParse(t, minimal+"server:\n  base_url: \"https://stowhouse.example.com\"\n  tls: {cert_file: /a, key_file: /b}\n")
	if a := c.Server.TLS.ClientAuth; a.Mode != ClientAuthOff || a.On() {
		t.Errorf("default = %+v, want mode off", a)
	}
	c = mustParse(t, noAuth+certServer+"auth:\n  client_certificates:\n    - name: ci\n      match: {dns: \"*.ci.example.com\", common_name: [a, b]}\n      repositories: [\"*\"]\n"+
		"ui:\n  enabled: true\n  certificate_sign_in: {admin_groups: [ops]}\n")
	r := c.Auth.ClientCertificates[0]
	if !slices.Equal(r.Scopes, []string{ScopeRead}) || r.PrincipalKind() != CertNameDNS || !slices.Equal(r.Match.CommonName, []string{"a", "b"}) {
		t.Errorf("rule = %+v", r)
	}
	s := c.UI.CertificateSignIn
	if s.Name != "cert" || s.Issuer() != "cert:cert" || s.Label() != "cert" || s.UsernameFrom != CertNameCommonName || s.GroupsFrom != CertGroupsOrganization {
		t.Errorf("sign-in = %+v", s)
	}
	if !c.Server.TLS.ClientAuth.On() {
		t.Error("mode request is not on")
	}
}

func TestClientAuthValidation(t *testing.T) {
	const tlsOn = "server:\n  base_url: \"https://stowhouse.example.com\"\n  tls:\n    cert_file: /a\n    key_file: /b\n"
	for name, tt := range map[string]struct {
		yaml string
		want []string
	}{
		"off":                 {tlsOn + "    client_auth: {mode: \"off\"}\n", nil},
		"require":             {tlsOn + "    client_auth: {mode: require, ca_file: /ca.pem, crl_file: /crl.pem}\n", nil},
		"an unknown mode":     {tlsOn + "    client_auth: {mode: optional, ca_file: /ca.pem}\n", []string{"server.tls.client_auth.mode"}},
		"no authorities":      {tlsOn + "    client_auth: {mode: request}\n", []string{"server.tls.client_auth.ca_file"}},
		"a relative path":     {tlsOn + "    client_auth: {mode: request, ca_file: ca.pem}\n", []string{"server.tls.client_auth.ca_file"}},
		"lists alone":         {tlsOn + "    client_auth: {crl_file: /crl.pem}\n", []string{"server.tls.client_auth.crl_file"}},
		"a relative list":     {tlsOn + "    client_auth: {mode: request, ca_file: /ca.pem, crl_file: crl.pem}\n", []string{"server.tls.client_auth.crl_file"}},
		"rules without TLS":   {"auth:\n  client_certificates:\n    - {name: ci, match: {dns: a.example.com}, repositories: [\"*\"]}\n", []string{"auth.client_certificates"}},
		"rules with mode off": {tlsOn + "auth:\n  client_certificates:\n    - {name: ci, match: {dns: a.example.com}, repositories: [\"*\"]}\n", []string{"auth.client_certificates"}},
		"sign-in without TLS": {"server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true\n  certificate_sign_in: {admin_groups: [ops]}\n",
			[]string{"ui.certificate_sign_in"}},
	} {
		base := minimal
		if strings.Contains(tt.yaml, "auth:\n") {
			base = noAuth
		}
		if got := fieldPaths(second(Parse(strings.NewReader(base + tt.yaml)))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q", name, got, tt.want)
		}
	}
}

func TestCertificateRuleValidation(t *testing.T) {
	const p = "auth.client_certificates[0]"
	key := strings.Repeat("ab", 32)
	for name, tt := range map[string]struct {
		rule string
		want []string
	}{
		"everything": {"{name: ci, match: {issuer_spki_sha256: [" + key + "], issuer_subject: [\"CN=Build CA,O=Example\"], uri: \"spiffe://example.org/ns/*/sa/ci\", " +
			"dns: [a.example.com], email: \"*@example.com\", common_name: ci}, principal: email, repositories: [npm], scopes: [read], paths: [\"@acme/*\"], allowed_cidrs: [10.0.0.0/8]}", nil},
		"wildcards with an issuer": {"{name: ci, match: {issuer_spki_sha256: [" + key + "], uri: \"**\"}, repositories: [\"*\"]}", nil},
		"no name":                  {"{match: {dns: a.example.com}, repositories: [\"*\"]}", []string{p + ".name"}},
		"no match":                 {"{name: ci, repositories: [\"*\"]}", []string{p + ".match"}},
		"an issuer alone":          {"{name: ci, match: {issuer_spki_sha256: [" + key + "]}, repositories: [\"*\"]}", []string{p + ".match"}},
		"wildcards alone":          {"{name: ci, match: {uri: \"**\", dns: \"*\"}, repositories: [\"*\"]}", []string{p + ".match"}},
		"an empty list":            {"{name: ci, match: {uri: \"spiffe://a/b\", dns: []}, repositories: [\"*\"]}", []string{p + ".match.dns"}},
		"three stars":              {"{name: ci, match: {uri: \"spiffe://a/***\"}, repositories: [\"*\"]}", []string{p + ".match.uri[0]"}},
		"a pattern twice":          {"{name: ci, match: {dns: [a.example.com, a.example.com]}, repositories: [\"*\"]}", []string{p + ".match.dns[1]"}},
		"a short key":              {"{name: ci, match: {issuer_spki_sha256: [abcd], dns: a.example.com}, repositories: [\"*\"]}", []string{p + ".match.issuer_spki_sha256[0]"}},
		"an upper-case key":        {"{name: ci, match: {issuer_spki_sha256: [" + strings.ToUpper(key) + "], dns: a.example.com}, repositories: [\"*\"]}", []string{p + ".match.issuer_spki_sha256[0]"}},
		"an empty issuer":          {"{name: ci, match: {issuer_subject: [\"\"], dns: a.example.com}, repositories: [\"*\"]}", []string{p + ".match.issuer_subject[0]"}},
		"an unknown principal":     {"{name: ci, match: {dns: a.example.com}, principal: subject, repositories: [\"*\"]}", []string{p + ".principal"}},
		"a principal not matched":  {"{name: ci, match: {dns: a.example.com}, principal: uri, repositories: [\"*\"]}", []string{p + ".principal"}},
		"no repositories":          {"{name: ci, match: {dns: a.example.com}}", []string{p + ".repositories"}},
		"an unknown repository":    {"{name: ci, match: {dns: a.example.com}, repositories: [nope]}", []string{p + ".repositories[0]"}},
		"an unknown scope":         {"{name: ci, match: {dns: a.example.com}, repositories: [\"*\"], scopes: [root]}", []string{p + ".scopes[0]"}},
		"admin on one repository":  {"{name: ci, match: {dns: a.example.com}, repositories: [npm], scopes: [admin]}", []string{p + ".scopes[0]"}},
		"a bad range":              {"{name: ci, match: {dns: a.example.com}, repositories: [\"*\"], allowed_cidrs: [10.0.0.1/8]}", []string{p + ".allowed_cidrs[0]"}},
	} {
		got := fieldPaths(second(Parse(strings.NewReader(noAuth + certServer + "auth:\n  client_certificates:\n    - " + tt.rule + "\n"))))
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q", name, got, tt.want)
		}
	}
	if _, err := Parse(strings.NewReader(noAuth + certServer + "auth:\n  client_certificates:\n    - {name: ci, match: {dns: a.example.com, ip: 10.0.0.1}, repositories: [\"*\"]}\n")); err == nil {
		t.Error("a kind of name that is not matched was accepted")
	}
	twice := noAuth + certServer + "auth:\n  client_certificates:\n    - {name: ci, match: {dns: a.example.com}, repositories: [\"*\"]}\n    - {name: ci, match: {dns: b.example.com}, repositories: [\"*\"]}\n"
	if got := fieldPaths(second(Parse(strings.NewReader(twice)))); !slices.Equal(got, []string{"auth.client_certificates[1].name"}) {
		t.Errorf("a name twice: paths = %q", got)
	}
}

func TestCertificateSignInValidation(t *testing.T) {
	const p = "ui.certificate_sign_in."
	for name, tt := range map[string]struct {
		yaml string
		want []string
	}{
		"everything": {"    name: staff\n    display_name: Staff card\n    match: {issuer_subject: [\"CN=People CA\"], email: \"*@example.com\"}\n    username_from: email\n" +
			"    groups_from: organizational_unit\n    admin_groups: [ops]\n    viewer_groups: [dev]\n", nil},
		"groups alone":      {"    viewer_groups: [dev]\n", nil},
		"no groups":         {"    name: staff\n", []string{p + "admin_groups"}},
		"a name with a :":   {"    name: \"a:b\"\n    admin_groups: [ops]\n", []string{p + "name"}},
		"another username":  {"    username_from: uri\n    admin_groups: [ops]\n", []string{p + "username_from"}},
		"other groups":      {"    groups_from: country\n    admin_groups: [ops]\n", []string{p + "groups_from"}},
		"a group twice":     {"    admin_groups: [ops, ops]\n", []string{p + "admin_groups[1]"}},
		"a bad pattern":     {"    match: {common_name: \"a b\"}\n    admin_groups: [ops]\n", []string{p + "match.common_name[0]"}},
		"a rule's name":     {"    name: ci\n    admin_groups: [ops]\n", []string{p + "name"}},
		"a long label":      {"    display_name: \"" + strings.Repeat("x", 200) + "\"\n    admin_groups: [ops]\n", []string{p + "display_name"}},
		"wildcards allowed": {"    match: {common_name: \"**\"}\n    admin_groups: [ops]\n", nil},
	} {
		src := noAuth + certServer + "auth:\n  client_certificates:\n    - {name: ci, match: {dns: a.example.com}, repositories: [\"*\"]}\n" +
			"ui:\n  enabled: true\n  certificate_sign_in:\n" + tt.yaml
		if got := fieldPaths(second(Parse(strings.NewReader(src)))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q", name, got, tt.want)
		}
	}
}
