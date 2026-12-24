package config

import (
	"slices"
	"strings"
	"testing"
)

const proxyMinimal = "server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true\n  proxy_sign_in:\n    allowed_peers: [10.0.0.7/32]\n    admin_groups: [admins]\n"

func TestProxySignInDefaults(t *testing.T) {
	if p := mustParse(t, minimal).UI.ProxySignIn; p != nil {
		t.Fatalf("without the block: %+v", p)
	}
	c := mustParse(t, minimal+proxyMinimal)
	p := c.UI.ProxySignIn
	if p.Name != "proxy" || p.Label() != "proxy" || p.Issuer() != "proxy:proxy" || p.SecretEnv != "STOWHOUSE_PROXY_SIGN_IN_SECRET" || p.GroupsSeparator != "," ||
		!slices.Equal(p.Headers(), []string{"X-Stowhouse-Proxy-Secret", "X-Remote-User", "X-Remote-Groups"}) || len(p.PeerPrefixes()) != 1 {
		t.Errorf("defaults = %+v", p)
	}
	if c.reservedSecretEnv()[p.SecretEnv] == "" {
		t.Error("an admin could send the secret to an upstream")
	}
}

func TestProxySignInValidation(t *testing.T) {
	const p = "ui.proxy_sign_in."
	for name, tt := range map[string]struct {
		yaml string
		want []string
	}{
		"everything": {"    name: front\n    display_name: Acme login\n    secret_env: S\n    secret_header: X-Proof\n    user_header: Remote-User\n    groups_header: Remote-Groups\n" +
			"    groups_separator: \"|\"\n    name_header: Remote-Name\n    email_header: Remote-Email\n    viewer_groups: [\"a,b\"]\n    sign_out_url: https://auth.example.com/logout?rd=x\n", nil},
		"a path to sign out":       {"    sign_out_url: /oauth2/sign_out\n", nil},
		"a URL as a name":          {"    name: a/b\n", []string{p + "name"}},
		"a script to sign out":     {"    sign_out_url: \"javascript:alert(1)\"\n", []string{p + "sign_out_url"}},
		"another host to sign out": {"    sign_out_url: //evil.example\n", []string{p + "sign_out_url"}},
		"plain http to sign out":   {"    sign_out_url: http://auth.example.com\n", []string{p + "sign_out_url"}},
		"no variable":              {"    secret_env: a-b\n", []string{p + "secret_env"}},
		"another secret":           {"    secret_env: STOWHOUSE_POSTGRES_DSN\n", []string{p + "secret_env"}},
		"an underscore":            {"    user_header: X_Remote_User\n", []string{p + "user_header"}},
		"a header twice":           {"    groups_header: x-remote-user\n", []string{p + "groups_header"}},
		"the secret as a name":     {"    name_header: X-Stowhouse-Proxy-Secret\n", []string{p + "name_header"}},
		"the server's header":      {"    user_header: Authorization\n", []string{p + "user_header"}},
		"a client's address":       {"    user_header: x-forwarded-for\n", []string{p + "user_header"}},
		"a browser's header":       {"    user_header: Sec-Fetch-User\n", []string{p + "user_header"}},
		"a long separator":         {"    groups_separator: \", \"\n", []string{p + "groups_separator"}},
		"a group never sent":       {"    viewer_groups: [\"a,b\"]\n", []string{p + "viewer_groups[0]"}},
		"a group twice":            {"    viewer_groups: [a, a]\n", []string{p + "viewer_groups[1]"}},
	} {
		if got := fieldPaths(second(Parse(strings.NewReader(minimal + proxyMinimal + tt.yaml)))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q", name, got, tt.want)
		}
	}
	for peers, want := range map[string][]string{
		"[10.0.0.0/8, \"fd00::/8\"]": nil,
		"[]":                         {p + "allowed_peers"},
		"[0.0.0.0/0, \"::/0\"]":      {p + "allowed_peers[0]", p + "allowed_peers[1]"},
		"[10.0.0.7]":                 {p + "allowed_peers[0]"},
		"[10.0.0.7/8]":               {p + "allowed_peers[0]"},
		"[\"::ffff:10.0.0.7/128\"]":  {p + "allowed_peers[0]"},
		"[10.0.0.7/32, 10.0.0.7/32]": {p + "allowed_peers[1]"},
	} {
		if got := fieldPaths(second(Parse(strings.NewReader(minimal + strings.Replace(proxyMinimal, "[10.0.0.7/32]", peers, 1))))); !slices.Equal(got, want) {
			t.Errorf("allowed_peers %s: paths = %q, want %q", peers, got, want)
		}
	}
	none := strings.Replace(proxyMinimal, "    admin_groups: [admins]\n", "", 1)
	if got := fieldPaths(second(Parse(strings.NewReader(minimal + none)))); !slices.Equal(got, []string{p + "admin_groups"}) {
		t.Errorf("without groups: %q", got)
	}
	same := strings.TrimSuffix(strings.Replace(proxyMinimal, "  proxy_sign_in:", strings.TrimPrefix(uiOIDC, "\n")+"  proxy_sign_in:", 1), "\n") + "\n    display_name: login.example.com\n"
	if got := fieldPaths(second(Parse(strings.NewReader(minimal + same)))); !slices.Equal(got, []string{p + "display_name"}) {
		t.Errorf("an identity provider's label: %q", got)
	}
}

func second(_ *Config, err error) error { return err }

func TestCheckProxySecret(t *testing.T) {
	const good = "6f1c0a9be27d43588a0e5bd1f2c37496"
	for s, ok := range map[string]bool{
		good: true, "": false, good[1:]: false, strings.Repeat("a", 40): false, strings.Repeat("changeme", 5): false,
		good + " ": false, good + "é": false, strings.Repeat(good, 33): false,
	} {
		err := CheckProxySecret(s)
		if (err == nil) != ok || err != nil && s != "" && strings.Contains(err.Error(), s) {
			t.Errorf("%q: %v", s, err)
		}
	}
}
