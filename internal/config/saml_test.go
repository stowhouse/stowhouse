package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const samlMinimal = "server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true\n  saml_providers:\n    - name: corp\n" +
	"      idp_entity_id: https://idp.example.com/saml\n      idp_metadata_file: /etc/stowhouse/idp.xml\n      admin_groups: [admins]\n"

func TestSAMLDefaults(t *testing.T) {
	if s := mustParse(t, minimal).UI.SAMLProviders; s != nil {
		t.Fatalf("without the list: %+v", s)
	}
	c := mustParse(t, minimal+samlMinimal)
	s := &c.UI.SAMLProviders[0]
	if s.Label() != "corp" || s.Issuer() != "saml:corp" || s.GroupsAttribute != "groups" || s.ClockSkew.Std() != time.Minute || s.AllowIDPInitiated ||
		s.SubjectAttribute != "" || s.RequestSigningKeyEnv != "" {
		t.Errorf("defaults = %+v", s)
	}
	const base = "https://stowhouse.example.com"
	if s.ACSURL(base+"/") != base+"/ui/auth/saml/corp/acs" || s.MetadataURL(base) != base+"/ui/auth/saml/corp/metadata" || s.ServiceEntityID(base) != s.MetadataURL(base) {
		t.Errorf("addresses = %q, %q, %q", s.ACSURL(base), s.MetadataURL(base), s.ServiceEntityID(base))
	}
	c = mustParse(t, minimal+samlMinimal+"      entity_id: urn:stowhouse:prod\n      request_signing_key_env: SAML_KEY\n")
	s = &c.UI.SAMLProviders[0]
	if s.ServiceEntityID(base) != "urn:stowhouse:prod" {
		t.Errorf("entity ID = %q", s.ServiceEntityID(base))
	}
	if c.reservedSecretEnv()["SAML_KEY"] == "" {
		t.Error("an admin could send the request signing key to an upstream")
	}
}

func TestSAMLValidation(t *testing.T) {
	const p = "ui.saml_providers[0]."
	for name, tt := range map[string]struct {
		yaml string
		want []string
	}{
		"everything": {"      display_name: Corp\n      idp_metadata_url: https://idp.example.com/metadata\n      entity_id: urn:stowhouse\n" +
			"      subject_attribute: uid\n      name_attribute: displayName\n      email_attribute: urn:oid:0.9.2342.19200300.100.1.3\n" +
			"      groups_attribute: http://schemas.microsoft.com/ws/2008/06/identity/claims/groups\n      viewer_groups: [staff]\n" +
			"      clock_skew: 2m\n      request_signing_key_file: /run/secrets/saml.pem\n      allow_idp_initiated: true\n", nil},
		"a key from the environment":  {"      request_signing_key_env: SAML_KEY\n", nil},
		"metadata over loopback http": {"      idp_metadata_url: http://127.0.0.1:8080/metadata\n", nil},
		"metadata over plain http":    {"      idp_metadata_url: http://idp.example.com/metadata\n", []string{p + "idp_metadata_url"}},
		"metadata from a file URL":    {"      idp_metadata_url: file:///etc/passwd\n", []string{p + "idp_metadata_url"}},
		"a relative file":             {"      request_signing_key_file: saml.pem\n", []string{p + "request_signing_key_file"}},
		"a key both ways":             {"      request_signing_key_env: SAML_KEY\n      request_signing_key_file: /run/saml.pem\n", []string{p + "request_signing_key_file"}},
		"no variable":                 {"      request_signing_key_env: a-b\n", []string{p + "request_signing_key_env"}},
		"another secret":              {"      request_signing_key_env: STOWHOUSE_POSTGRES_DSN\n", []string{p + "request_signing_key_env"}},
		"an entity ID with a space":   {"      entity_id: \"urn:a b\"\n", []string{p + "entity_id"}},
		"an attribute with a space":   {"      groups_attribute: \"member of\"\n", []string{p + "groups_attribute"}},
		"no skew to speak of":         {"      clock_skew: 1ms\n", []string{p + "clock_skew"}},
		"an hour of skew":             {"      clock_skew: 1h\n", []string{p + "clock_skew"}},
		"a group twice":               {"      viewer_groups: [a, a]\n", []string{p + "viewer_groups[1]"}},
	} {
		if got := fieldPaths(second(Parse(strings.NewReader(minimal + samlMinimal + tt.yaml)))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q", name, got, tt.want)
		}
	}
	// Encrypted assertions are not built, and no setting pretends otherwise.
	if _, err := Parse(strings.NewReader(minimal + samlMinimal + "      want_assertions_encrypted: true\n")); err == nil {
		t.Error("a setting that is not one was accepted")
	}
	for name, tt := range map[string]struct {
		old, new string
		want     []string
	}{
		"no identity provider": {"      idp_entity_id: https://idp.example.com/saml\n", "", []string{p + "idp_entity_id"}},
		"no metadata":          {"      idp_metadata_file: /etc/stowhouse/idp.xml\n", "", []string{p + "idp_metadata_file"}},
		"no groups":            {"      admin_groups: [admins]\n", "", []string{p + "admin_groups"}},
		"the name of ui.oidc":  {"name: corp", "name: default", []string{p + "name"}},
		"a path as a name":     {"name: corp", "name: a/b", []string{p + "name"}},
	} {
		src := minimal + strings.Replace(samlMinimal, tt.old, tt.new, 1)
		if got := fieldPaths(second(Parse(strings.NewReader(src)))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q", name, got, tt.want)
		}
	}
}

// TestSAMLAmongProviders: no two ways in share a name, a label or an
// identity provider, and the list alone is a way in.
func TestSAMLAmongProviders(t *testing.T) {
	second := func(name, label, idp string) string {
		return "    - name: " + name + "\n      display_name: " + label + "\n      idp_entity_id: " + idp +
			"\n      idp_metadata_file: /etc/stowhouse/other.xml\n      viewer_groups: [staff]\n"
	}
	const q = "ui.saml_providers[1]."
	for name, tt := range map[string]struct {
		yaml string
		want []string
	}{
		"two providers":         {second("partner", "Partner", "https://partner.example.com/saml"), nil},
		"a name twice":          {second("corp", "Partner", "https://partner.example.com/saml"), []string{q + "name"}},
		"a label twice":         {second("partner", "CORP", "https://partner.example.com/saml"), []string{q + "display_name"}},
		"one identity provider": {second("partner", "Partner", "https://idp.example.com/saml"), []string{q + "idp_entity_id"}},
		"the name of an OIDC one": {"  oidc_providers:\n    - {name: corp, display_name: Other, issuer: \"https://op.example.com\", client_id: x, client_secret_env: OP_SECRET, admin_groups: [a]}\n",
			[]string{"ui.saml_providers[0].name"}},
		"the label of an OIDC one": {"  oidc_providers:\n    - {name: other, display_name: Corp, issuer: \"https://op.example.com\", client_id: x, client_secret_env: OP_SECRET, admin_groups: [a]}\n",
			[]string{"ui.saml_providers[0].display_name"}},
	} {
		_, err := Parse(strings.NewReader(minimal + samlMinimal + tt.yaml))
		if got := fieldPaths(err); !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q (%v)", name, got, tt.want, err)
		}
	}
	many := minimal + samlMinimal
	for i := range MaxSAMLProviders {
		many += second("p"+string(rune('a'+i)), "P"+string(rune('a'+i)), "https://idp"+string(rune('a'+i))+".example.com")
	}
	if got := fieldPaths(errOf(Parse(strings.NewReader(many)))); !slices.Equal(got, []string{"ui.saml_providers"}) {
		t.Errorf("too many providers: %q", got)
	}
	none := minimal + "server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true\n  saml_providers: []\n"
	if _, err := Parse(strings.NewReader(none)); err == nil || !strings.Contains(err.Error(), "ui.saml_providers") {
		t.Errorf("ui.enabled with no way in: %v", err)
	}
}

func errOf(_ *Config, err error) error { return err }
