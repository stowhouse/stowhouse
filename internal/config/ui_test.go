package config

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// uiOIDC is a valid oidc block for the cases below to change.
const uiOIDC = `
  oidc:
    issuer: https://login.example.com/
    client_id: stowhouse
    admin_groups: [stowhouse-admins]
`

func TestUIDefaults(t *testing.T) {
	cfg := mustParse(t, minimal)
	if cfg.UI.Enabled || cfg.RuntimeRepositories.Enabled || cfg.RuntimeRepositories.AllowPrivateUpstreams {
		t.Errorf("ui = %+v, runtime_repositories = %+v; want everything off", cfg.UI, cfg.RuntimeRepositories)
	}
	if cfg.UI.Title != "" || cfg.UI.Banner != nil {
		t.Errorf("title = %q, banner = %+v, want none", cfg.UI.Title, cfg.UI.Banner)
	}
	if cfg.UI.OIDC != nil {
		t.Errorf("oidc = %+v, want nil when omitted", cfg.UI.OIDC)
	}
	if cfg.UI.SessionTTL.Std() != 12*time.Hour || cfg.UI.SessionIdleTimeout.Std() != time.Hour {
		t.Errorf("session_ttl = %v, session_idle_timeout = %v", cfg.UI.SessionTTL, cfg.UI.SessionIdleTimeout)
	}
	if l := cfg.UI.LocalUsers; l.Enabled || l.MaxConcurrentHashes != 2 || l.BootstrapAdminEnv != "STOWHOUSE_BOOTSTRAP_ADMIN" {
		t.Errorf("local_users = %+v, want off, 2 hashes, STOWHOUSE_BOOTSTRAP_ADMIN", l)
	}
	if cfg.RuntimeRepositories.PollInterval.Std() != 5*time.Second {
		t.Errorf("poll_interval = %v", cfg.RuntimeRepositories.PollInterval)
	}

	cfg = mustParse(t, minimal+"server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true"+uiOIDC)
	o := cfg.UI.OIDC
	if o.ClientSecretEnv != "STOWHOUSE_OIDC_CLIENT_SECRET" || o.GroupsClaim != "groups" ||
		!slices.Equal(o.Scopes, []string{"openid", "profile", "email"}) {
		t.Errorf("oidc defaults = %+v", o)
	}
	o.Scopes[0] = "changed"
	if DefaultOIDCScopes[0] != "openid" {
		t.Error("the scopes default aliases DefaultOIDCScopes")
	}
}

func TestValidateUI(t *testing.T) {
	const https = "server: {base_url: \"https://stowhouse.example.com\"}\n"
	enabled := "ui:\n  enabled: true" + uiOIDC
	oidc := func(extra string) string { return "ui:\n  enabled: true" + uiOIDC + extra }
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"enabled", https + enabled, nil},
		{"disabled without oidc", "ui: {enabled: false}\n", nil},
		{"enabled without oidc", https + "ui: {enabled: true}\n", []string{"ui.oidc"}},
		{"disabled oidc still validated", "ui:\n  enabled: false\n  oidc: {issuer: \"ftp://x\"}\n", []string{"ui.oidc.issuer", "ui.oidc.client_id", "ui.oidc.admin_groups"}},
		{"enabled without base_url", enabled, []string{"server.base_url"}},
		{"enabled http base_url", "server: {base_url: \"http://stowhouse.example.com\"}\n" + enabled, []string{"server.base_url"}},
		{"enabled http loopback base_url", "server: {base_url: \"http://127.0.0.1:8080\"}\n" + enabled, nil},
		{"enabled http localhost base_url", "server: {base_url: \"http://localhost:8080\"}\n" + enabled, nil},
		{"enabled http ipv6 loopback base_url", "server: {base_url: \"http://[::1]:8080\"}\n" + enabled, nil},
		{"enabled invalid base_url once", "server: {base_url: \"ftp://h\"}\n" + enabled, []string{"server.base_url"}},
		{"disabled http base_url", "server: {base_url: \"http://stowhouse.example.com\"}\n", nil},
		{"metrics under ui", https + "metrics: {path: /ui/metrics}\n" + enabled, []string{"metrics.path"}},
		{"metrics under api", https + "metrics: {path: /api}\n" + enabled, []string{"metrics.path"}},
		{"metrics under ui when disabled", "metrics: {path: /ui/metrics}\n", nil},
		{"session ttl zero", https + oidc("  session_ttl: 0s\n"), []string{"ui.session_ttl"}},
		{"idle timeout zero", https + oidc("  session_idle_timeout: 0s\n"), []string{"ui.session_idle_timeout"}},
		{"idle longer than ttl", https + oidc("  session_ttl: 1h\n  session_idle_timeout: 2h\n"), []string{"ui.session_idle_timeout"}},
		{"idle equals ttl", https + oidc("  session_ttl: 1h\n  session_idle_timeout: 1h\n"), nil},
		{"http issuer", https + "ui:\n  enabled: true\n  oidc: {issuer: \"http://login.example.com\", client_id: s, viewer_groups: [v]}\n", []string{"ui.oidc.issuer"}},
		{"http loopback issuer", https + "ui:\n  enabled: true\n  oidc: {issuer: \"http://127.0.0.1:9000/realms/x\", client_id: s, viewer_groups: [v]}\n", nil},
		{"issuer with query", https + "ui:\n  enabled: true\n  oidc: {issuer: \"https://login.example.com/?x=1\", client_id: s, viewer_groups: [v]}\n", []string{"ui.oidc.issuer"}},
		{"client id whitespace", https + "ui:\n  enabled: true\n  oidc: {issuer: \"https://l.example\", client_id: \"a b\", viewer_groups: [v]}\n", []string{"ui.oidc.client_id"}},
		{"client secret env", https + oidc("    client_secret_env: 1BAD\n"), []string{"ui.oidc.client_secret_env"}},
		{"scopes without openid", https + oidc("    scopes: [profile]\n"), []string{"ui.oidc.scopes"}},
		{"scopes empty", https + oidc("    scopes: []\n"), []string{"ui.oidc.scopes"}},
		{"scopes duplicate and blank", https + oidc("    scopes: [openid, email, email, \"a b\"]\n"), []string{"ui.oidc.scopes[2]", "ui.oidc.scopes[3]"}},
		{"groups claim roles", https + oidc("    groups_claim: roles\n"), nil},
		{"groups claim blank", https + oidc("    groups_claim: \" \"\n"), []string{"ui.oidc.groups_claim"}},
		{"no groups", https + "ui:\n  enabled: true\n  oidc: {issuer: \"https://l.example\", client_id: s}\n", []string{"ui.oidc.admin_groups"}},
		{"viewer groups only", https + "ui:\n  enabled: true\n  oidc: {issuer: \"https://l.example\", client_id: s, viewer_groups: [readers]}\n", nil},
		{"group values", https + "ui:\n  enabled: true\n  oidc: {issuer: \"https://l.example\", client_id: s, admin_groups: [\"Stowhouse Admins\", \" x\", \"\"], viewer_groups: [a, a, \"b\\tc\"]}\n",
			[]string{"ui.oidc.admin_groups[1]", "ui.oidc.admin_groups[2]", "ui.oidc.viewer_groups[1]", "ui.oidc.viewer_groups[2]"}},
		{"runtime repositories", "runtime_repositories: {enabled: true, poll_interval: 1s, allow_private_upstreams: true}\n", nil},
		{"runtime poll zero", "runtime_repositories: {poll_interval: 0s}\n", []string{"runtime_repositories.poll_interval"}},
		{"oidc unknown field", https + oidc("    client_secret: hunter2\n"), []string{"decode"}},
		{"local users", https + oidc("  local_users: {enabled: true, max_concurrent_hashes: 4, bootstrap_admin_env: BREAK_GLASS}\n"), nil},
		{"local users only, no oidc", https + "ui:\n  enabled: true\n  local_users: {enabled: true}\n", nil},
		{"local users only needs base_url", "ui:\n  enabled: true\n  local_users: {enabled: true}\n", []string{"server.base_url"}},
		{"local users without ui", "ui:\n  local_users: {enabled: true}\n", []string{"ui.local_users.enabled"}},
		{"local users bounds", https + oidc("  local_users: {enabled: true, max_concurrent_hashes: 0, bootstrap_admin_env: 1BAD}\n"),
			[]string{"ui.local_users.max_concurrent_hashes", "ui.local_users.bootstrap_admin_env"}},
		{"local users too many hashes", "ui:\n  local_users: {max_concurrent_hashes: 65}\n", []string{"ui.local_users.max_concurrent_hashes"}},
		{"password expiry", https + oidc("  local_users: {enabled: true, password_max_age: 90d}\n"), nil},
		{"password expiry off", https + oidc("  local_users: {enabled: true, password_max_age: 0}\n"), nil},
		{"password expiry too short", https + oidc("  local_users: {enabled: true, password_max_age: 90m}\n"), []string{"ui.local_users.password_max_age"}},
		{"password expiry negative", https + oidc("  local_users: {enabled: true, password_max_age: -48h}\n"), []string{"ui.local_users.password_max_age"}},
		{"mfa", https + oidc("  local_users: {enabled: true, mfa: {key_envs: [K_NEW, K_OLD], required_for: admins}}\n"), nil},
		{"mfa keys only", https + oidc("  local_users: {enabled: true, mfa: {key_envs: [K]}}\n"), nil},
		{"mfa keys", https + oidc("  local_users: {mfa: {key_envs: [K, 1BAD, K]}}\n"),
			[]string{"ui.local_users.mfa.key_envs", "ui.local_users.mfa.key_envs[1]", "ui.local_users.mfa.key_envs[2]"}},
		{"mfa required without a key", https + oidc("  local_users: {enabled: true, mfa: {required_for: all}}\n"), []string{"ui.local_users.mfa.required_for"}},
		{"security keys", https + oidc("  local_users: {enabled: true, mfa: {key_envs: [K], security_keys: {enabled: true, user_verification: required}}}\n"), nil},
		{"security keys without a key", https + oidc("  local_users: {enabled: true, mfa: {security_keys: {enabled: true}}}\n"), []string{"ui.local_users.mfa.security_keys.enabled"}},
		{"security keys at an address", "server: {base_url: \"https://192.0.2.7:8443\"}\n" + oidc("  local_users: {enabled: true, mfa: {key_envs: [K], security_keys: {enabled: true}}}\n"), []string{"ui.local_users.mfa.security_keys.enabled"}},
		{"security keys verification", https + oidc("  local_users: {enabled: true, mfa: {key_envs: [K], security_keys: {enabled: true, user_verification: always}}}\n"), []string{"ui.local_users.mfa.security_keys.user_verification"}},
		{"mfa required for whom", https + oidc("  local_users: {enabled: true, mfa: {key_envs: [K], required_for: viewers}}\n"), []string{"ui.local_users.mfa.required_for"}},
		{"title and banner", "ui:\n  title: Acme packages\n  banner: {text: \"Maintenance <b>tonight</b>, 22:00\", level: warning, url: \"https://wiki.example.com/p?id=1#when\"}\n", nil},
		{"title at the limit", "ui: {title: \"" + strings.Repeat("é", 40) + "\"}\n", nil},
		{"title too long", "ui: {title: \"" + strings.Repeat("é", 41) + "\"}\n", []string{"ui.title"}},
		{"title with a bidi override", "ui: {title: \"a\\u202eb\"}\n", []string{"ui.title"}},
		{"banner with a bidi isolate", "ui: {banner: {text: \"a\\u2066b\\u2069\"}}\n", []string{"ui.banner.text"}},
		{"banner with a zero-width space", "ui: {banner: {text: \"a\\u200bb\"}}\n", []string{"ui.banner.text"}},
		{"banner with emoji and Persian joiners", "ui: {banner: {text: \"\\U0001F469\\u200D\\U0001F4BB \\u0645\\u06CC\\u200C\\u062E\"}}\n", nil},
		{"title with a control character", "ui: {title: \"a\\u0007b\"}\n", []string{"ui.title"}},
		{"title with a line separator", "ui: {title: \"a\\u2028b\"}\n", []string{"ui.title"}},
		{"title of spaces", "ui: {title: \"  \"}\n", []string{"ui.title"}},
		{"banner folded with a trailing line break", "ui:\n  banner:\n    text: >\n      one\n      two\n", []string{"ui.banner.text"}},
		{"banner folded without one", "ui:\n  banner:\n    text: >-\n      one\n      two\n", nil},
		{"banner at the limit", "ui: {banner: {text: \"" + strings.Repeat("é", 300) + "\"}}\n", nil},
		{"banner too long", "ui: {banner: {text: \"" + strings.Repeat("x", 301) + "\"}}\n", []string{"ui.banner.text"}},
		{"banner without text", "ui: {banner: {level: info}}\n", []string{"ui.banner.text"}},
		{"banner level", "ui: {banner: {text: x, level: critical}}\n", []string{"ui.banner.level"}},
		{"banner http url", "ui: {banner: {text: x, url: \"http://wiki.example.com/\"}}\n", []string{"ui.banner.url"}},
		{"banner script url", "ui: {banner: {text: x, url: \"javascript:alert(1)\"}}\n", []string{"ui.banner.url"}},
		{"banner relative url", "ui: {banner: {text: x, url: \"//wiki.example.com/\"}}\n", []string{"ui.banner.url"}},
		{"banner url without a host", "ui: {banner: {text: x, url: \"https://:443/\"}}\n", []string{"ui.banner.url"}},
		{"banner url with user info", "ui: {banner: {text: x, url: \"https://u:p@wiki.example.com/\"}}\n", []string{"ui.banner.url"}},
		{"banner html", "ui: {banner: {text: x, html: y}}\n", []string{"decode"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimal + tt.yaml))
			if slices.Equal(tt.want, []string{"decode"}) {
				if err == nil || errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not found") {
					t.Fatalf("err = %v, want an unknown-field decode error", err)
				}
				return
			}
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

// TestOIDCProviders: ui.oidc_providers beside ui.oidc and alone, its defaults,
// and what two providers may not share.
func TestOIDCProviders(t *testing.T) {
	const head = "server: {base_url: \"https://stowhouse.example.com\"}\nui:\n  enabled: true"
	const partner = `
  oidc_providers:
    - {name: partner, issuer: "https://partner.example", client_id: s, client_secret_env: PARTNER_SECRET, viewer_groups: [v]}
`
	cfg := mustParse(t, minimal+head+uiOIDC+partner)
	sso := cfg.UI.SSO()
	if len(sso) != 2 || sso[0].Name != DefaultOIDCProvider || sso[0].Label() != "login.example.com" || sso[0].Key() != "ui.oidc" ||
		sso[1].Label() != "partner" || sso[1].GroupsClaim != "groups" || !slices.Equal(sso[1].Scopes, DefaultOIDCScopes) {
		t.Errorf("SSO = %+v", sso)
	}
	if r := cfg.reservedSecretEnv(); r["PARTNER_SECRET"] == "" || r["STOWHOUSE_OIDC_CLIENT_SECRET"] == "" {
		t.Errorf("reserved variables = %v", r)
	}
	if sso = mustParse(t, minimal+head+partner).UI.SSO(); len(sso) != 1 || sso[0].Name != "partner" {
		t.Errorf("without ui.oidc: %+v", sso)
	}
	many := "\n  oidc_providers:\n" + strings.Repeat("    - {name: x}\n", MaxOIDCProviders+1)
	entry := func(s string) string { return partner + "    - {client_id: s, viewer_groups: [v], " + s + "}\n" }
	const p = "ui.oidc_providers"
	for name, tt := range map[string]struct {
		yaml string
		want []string
	}{
		"two":              {entry(`name: b, issuer: "https://b.example", client_secret_env: B, display_name: "Bée Ltd"`), nil},
		"no name":          {entry(`issuer: "https://b.example", client_secret_env: B`), []string{p + "[1].name"}},
		"a path as a name": {entry(`name: a/b, issuer: "https://b.example", client_secret_env: B`), []string{p + "[1].name"}},
		"reserved name":    {entry(`name: default, issuer: "https://b.example", client_secret_env: B`), []string{p + "[1].name"}},
		"same name":        {entry(`name: partner, issuer: "https://b.example", client_secret_env: B`), []string{p + "[1].display_name", p + "[1].name"}},
		"no secret":        {entry(`name: b, issuer: "https://b.example"`), []string{p + "[1].client_secret_env"}},
		"shared secret":    {entry(`name: b, issuer: "https://b.example", client_secret_env: STOWHOUSE_OIDC_CLIENT_SECRET`), []string{p + "[1].client_secret_env"}},
		"same issuer":      {entry(`name: b, issuer: "https://partner.example", client_secret_env: B`), []string{p + "[1].issuer"}},
		"ui.oidc's issuer": {entry(`name: b, issuer: "https://login.example.com/", client_secret_env: B`), []string{p + "[1].issuer"}},
		"http issuer":      {entry(`name: b, issuer: "http://b.example", client_secret_env: B`), []string{p + "[1].issuer"}},
		"same label":       {entry(`name: b, issuer: "https://b.example", client_secret_env: B, display_name: Partner`), []string{p + "[1].display_name"}},
		"blank label":      {entry(`name: b, issuer: "https://b.example", client_secret_env: B, display_name: " "`), []string{p + "[1].display_name"}},
		"too many":         {many, []string{p}},
	} {
		_, err := Parse(strings.NewReader(minimal + head + uiOIDC + tt.yaml))
		got := fieldPaths(err)
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: paths = %q, want %q\nerror: %v", name, got, tt.want, err)
		}
	}
}

// TestUIBannerDefaults checks a banner without a level is information.
func TestUIBannerDefaults(t *testing.T) {
	if b := mustParse(t, minimal+"ui: {banner: {text: Hello}}\n").UI.Banner; b == nil || *b != (Banner{Text: "Hello", Level: BannerInfo}) {
		t.Errorf("banner = %+v", b)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "127.0.0.1": true, "127.1.2.3": true, "::1": true, "::ffff:127.0.0.1": true,
		"": false, "localhost.example.com": false, "10.0.0.1": false, "::": false, "0.0.0.0": false, "stowhouse.example.com": false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %t, want %t", host, got, want)
		}
	}
}
