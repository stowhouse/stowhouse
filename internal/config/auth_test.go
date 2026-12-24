package config

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Digests of no particular token: validation only checks the form.
var (
	digestA = strings.Repeat("a", 64)
	digestB = strings.Repeat("b", 64)
	digestC = strings.Repeat("c", 64)
)

// closedBase is a configuration with anonymous read off and no auth block,
// so each case adds its own.
const closedBase = `
version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: pypi, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}}
`

func TestAuthDefaults(t *testing.T) {
	cfg := mustParse(t, closedBase+"auth:\n  tokens:\n    - {name: ci, sha256: "+digestA+", repositories: [npm]}\n")
	a := cfg.Auth
	if a.AnonymousRead {
		t.Error("anonymous_read defaults to true; the production default must be closed")
	}
	if a.TokensFileCheckInterval.Std() != defaultTokensFileInterval {
		t.Errorf("tokens_file_check_interval = %v", a.TokensFileCheckInterval)
	}
	if got := a.Tokens[0].Scopes; !slices.Equal(got, []string{ScopeRead}) {
		t.Errorf("default scopes = %q, want [read]", got)
	}
	if cfg.Metrics.RequireToken {
		t.Error("metrics.require_token defaults to true")
	}
	if x := a.TokenExchange; x.KeyFile != "" || x.TokenLifetime.Std() != DefaultExchangeTokenLifetime {
		t.Errorf("token_exchange defaults = %+v, want off and %s", x, DefaultExchangeTokenLifetime)
	}
}

func TestValidateTokenExchange(t *testing.T) {
	base := closedBase + "auth:\n  tokens:\n    - {name: ci, sha256: " + digestA + ", repositories: [npm]}\n"
	for _, tt := range []struct {
		yaml, want string
	}{
		{"{key_file: /etc/stowhouse/exchange.key}", ""},
		{"{key_file: /etc/stowhouse/exchange.key, token_lifetime: 1h}", ""},
		{"{key_file: /etc/stowhouse/exchange.key, token_lifetime: 1m}", ""},
		{"{key_file: exchange.key}", "auth.token_exchange.key_file"},
		{"{key_file: /k, token_lifetime: 59s}", "auth.token_exchange.token_lifetime"},
		{"{key_file: /k, token_lifetime: 61m}", "auth.token_exchange.token_lifetime"},
		{"{key_file: /k, token_lifetime: 0s}", "auth.token_exchange.token_lifetime"},
		{"{key: secret}", "key"},
	} {
		cfg, err := Parse(strings.NewReader(base + "  token_exchange: " + tt.yaml + "\n"))
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: %v", tt.yaml, err)
		case tt.want == "" && cfg.Auth.TokenExchange.KeyFile == "":
			t.Errorf("%s: key_file not set", tt.yaml)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: error %v, want one naming %s", tt.yaml, err, tt.want)
		}
	}
}

func TestAgentRunsConfig(t *testing.T) {
	x := mustParse(t, closedBase+"auth: {anonymous_read: true}\n").Auth.AgentRuns
	if want := (AgentRuns{DefaultLifetime: Duration(time.Hour), MaxLifetime: Duration(24 * time.Hour), MaxActive: 100}); x != want {
		t.Errorf("defaults = %+v, want %+v", x, want)
	}
	for _, tt := range []struct{ yaml, want string }{
		{"{enabled: true}", ""},
		{"{enabled: true, default_lifetime: 1m, max_lifetime: 168h, max_active: 1000}", ""},
		{"{max_lifetime: 169h}", "auth.agent_runs.max_lifetime: must be between"},
		{"{default_lifetime: 59s}", "auth.agent_runs.default_lifetime: must be between"},
		{"{default_lifetime: 2h, max_lifetime: 1h}", "auth.agent_runs.default_lifetime: must be between"},
		{"{max_active: 0}", "auth.agent_runs.max_active: must be from 1 to 1000"},
		{"{max_active: 1001}", "auth.agent_runs.max_active: must be from 1 to 1000"},
		{"{on: true}", "field on not found"},
	} {
		_, err := Parse(strings.NewReader(closedBase + "auth: {anonymous_read: true, agent_runs: " + tt.yaml + "}\n"))
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: error %v, want %q", tt.yaml, err, tt.want)
		}
	}
}

func TestValidateAuth(t *testing.T) {
	tok := func(name, digest, repos string, extra ...string) string {
		s := "    - {name: " + name + ", sha256: " + digest + ", repositories: " + repos
		for _, e := range extra {
			s += ", " + e
		}
		return s + "}\n"
	}
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"closed without tokens", "", []string{"auth"}},
		{"closed with empty auth block", "auth: {}\n", []string{"auth"}},
		{"anonymous without tokens", "auth: {anonymous_read: true}\n", nil},
		{"closed with tokens", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]"), nil},
		{"closed with tokens file only", "auth: {tokens_file: /etc/stowhouse/tokens.yaml}\n", nil},
		{"tokens file relative", "auth: {anonymous_read: true, tokens_file: tokens.yaml}\n", []string{"auth.tokens_file"}},
		{"check interval zero", "auth: {anonymous_read: true, tokens_file_check_interval: 0s}\n", []string{"auth.tokens_file_check_interval"}},
		{"wildcard", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`), nil},
		{"wildcard with others", "auth:\n  tokens:\n" + tok("ci", digestA, `["*", npm]`), []string{"auth.tokens[0].repositories"}},
		{"no repositories", "auth:\n  tokens:\n" + tok("ci", digestA, "[]"), []string{"auth.tokens[0].repositories"}},
		{"unknown repository", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm, maven]"), []string{"auth.tokens[0].repositories[1]"}},
		{"repository twice", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm, npm]"), []string{"auth.tokens[0].repositories[1]"}},
		{"bad name", "auth:\n  tokens:\n" + tok("CI", digestA, "[npm]"), []string{"auth.tokens[0].name"}},
		{"duplicate name", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]") + tok("ci", digestB, "[npm]"), []string{"auth.tokens[1].name"}},
		{"duplicate digest", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]") + tok("cd", digestA, "[npm]"), []string{"auth.tokens[1].sha256"}},
		{"uppercase digest", "auth:\n  tokens:\n" + tok("ci", strings.ToUpper(digestA), "[npm]"), []string{"auth.tokens[0].sha256"}},
		{"short digest", "auth:\n  tokens:\n" + tok("ci", digestA[:63], "[npm]"), []string{"auth.tokens[0].sha256"}},
		{"plaintext token", "auth:\n  tokens:\n" + tok("ci", "stw_"+digestA[:43], "[npm]"), []string{"auth.tokens[0].sha256"}},
		{"read scope", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", "scopes: [read]"), nil},
		{"write and delete scopes", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", "scopes: [read, write, delete]"), nil},
		{"unknown scope", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", "scopes: [publish]"), []string{"auth.tokens[0].scopes[0]"}},
		{"paths", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", `paths: ["@acme/*", "releases/**", "a?c"]`), nil},
		{"paths invalid", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", `paths: ["/abs", "a//b", "a**", "[", "a b", "ok", "ok"]`), []string{
			"auth.tokens[0].paths[0]", "auth.tokens[0].paths[1]", "auth.tokens[0].paths[2]",
			"auth.tokens[0].paths[3]", "auth.tokens[0].paths[4]", "auth.tokens[0].paths[6]",
		}},
		{"admin scope", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [admin]"), nil},
		{"admin and read scopes", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [read, admin]"), nil},
		{"admin scope needs wildcard", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm, pypi]", "scopes: [read, admin]"), []string{"auth.tokens[0].scopes[1]"}},
		{"admin scope twice", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [admin, admin]"), []string{"auth.tokens[0].scopes[1]"}},
		{"viewer scope", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [viewer]"), nil},
		{"viewer and admin scopes", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [viewer, admin]"), nil},
		{"viewer scope needs wildcard", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", "scopes: [read, viewer]"), []string{"auth.tokens[0].scopes[1]"}},
		{"viewer scope twice", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [viewer, viewer]"), []string{"auth.tokens[0].scopes[1]"}},
		{"viewer scope with paths", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [viewer]", `paths: ["@acme/*"]`), []string{"auth.tokens[0].paths"}},
		{"admin scope with paths", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`, "scopes: [read, admin]", `paths: ["@acme/*"]`), []string{"auth.tokens[0].paths"}},
		{"runtime off: future repository", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm, later]"), []string{"auth.tokens[0].repositories[1]"}},
		{"runtime on: future repository", "runtime_repositories: {enabled: true}\nauth:\n  tokens:\n" + tok("ci", digestA, "[npm, later]"), nil},
		{"runtime on: invalid name", "runtime_repositories: {enabled: true}\nauth:\n  tokens:\n" + tok("ci", digestA, "[npm, Later]"), []string{"auth.tokens[0].repositories[1]"}},
		{"runtime on: future repository twice", "runtime_repositories: {enabled: true}\nauth:\n  tokens:\n" + tok("ci", digestA, "[later, later]"), []string{"auth.tokens[0].repositories[1]"}},
		{"empty scopes", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", "scopes: []"), []string{"auth.tokens[0].scopes"}},
		{"scope twice", "auth:\n  tokens:\n" + tok("ci", digestA, "[npm]", "scopes: [read, read]"), []string{"auth.tokens[0].scopes[1]"}},
		{"metrics token without tokens", "auth: {anonymous_read: true}\nmetrics: {require_token: true}\n", []string{"metrics.require_token"}},
		{"metrics token with tokens", "auth:\n  tokens:\n" + tok("ci", digestA, `["*"]`) + "metrics: {require_token: true}\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(closedBase + tt.yaml))
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

func TestPlaintextTokenField(t *testing.T) {
	_, err := Parse(strings.NewReader(closedBase + "auth:\n  tokens:\n    - {name: ci, token: stw_x, repositories: [npm]}\n"))
	if err == nil || !strings.Contains(err.Error(), "field token not found") {
		t.Fatalf("err = %v, want unknown field token", err)
	}
}

func TestParseTokens(t *testing.T) {
	cfg := mustParse(t, closedBase+"auth:\n  tokens:\n    - {name: inline, sha256: "+digestA+", repositories: [npm]}\n")
	tests := []struct {
		name    string
		file    string
		want    []string // token names
		wantErr string
	}{
		{name: "empty file", file: "", want: []string{}},
		{name: "empty list", file: "tokens: []\n", want: []string{}},
		{name: "two tokens", file: "tokens:\n  - {name: a, sha256: " + digestB + ", repositories: [npm]}\n  - {name: b, sha256: " + digestC + `, repositories: ["*"]}` + "\n", want: []string{"a", "b"}},
		{name: "name taken inline", file: "tokens:\n  - {name: inline, sha256: " + digestB + ", repositories: [npm]}\n", wantErr: "already used by a token in auth.tokens"},
		{name: "digest taken inline", file: "tokens:\n  - {name: other, sha256: " + digestA + ", repositories: [npm]}\n", wantErr: "digest is already used"},
		{name: "unknown repository", file: "tokens:\n  - {name: a, sha256: " + digestB + ", repositories: [maven]}\n", wantErr: `no repository named "maven"`},
		{name: "admin scope needs wildcard", file: "tokens:\n  - {name: a, sha256: " + digestB + ", repositories: [npm], scopes: [admin]}\n", wantErr: `repositories must be ["*"]`},
		{name: "viewer scope with paths", file: "tokens:\n  - {name: a, sha256: " + digestB + `, repositories: ["*"], scopes: [viewer], paths: ["x/**"]}` + "\n", wantErr: "patterns would limit nothing"},
		{name: "unknown scope", file: "tokens:\n  - {name: a, sha256: " + digestB + ", repositories: [npm], scopes: [publish]}\n", wantErr: `got "publish"`},
		{name: "unknown field", file: "tokens:\n  - {name: a, token: stw_x, repositories: [npm]}\n", wantErr: "field token not found"},
		{name: "unknown top-level", file: "auth: {}\n", wantErr: "field auth not found"},
		{name: "two documents", file: "tokens: []\n---\ntokens: []\n", wantErr: "more than one YAML document"},
		{name: "not yaml", file: "tokens: [\n", wantErr: "tokens file"},
		{name: "too large", file: "#" + strings.Repeat("x", MaxFileSize), wantErr: "larger than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTokens(strings.NewReader(tt.file), cfg)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			names := []string{}
			for _, tok := range got {
				names = append(names, tok.Name)
				if !slices.Equal(tok.Scopes, []string{ScopeRead}) {
					t.Errorf("token %s scopes %q, want default [read]", tok.Name, tok.Scopes)
				}
			}
			if !slices.Equal(names, tt.want) {
				t.Errorf("tokens = %q, want %q", names, tt.want)
			}
		})
	}
}

// FuzzParseTokens checks ParseTokens never panics on an arbitrary tokens
// file and that every token it accepts passes the same validation inline.
func FuzzParseTokens(f *testing.F) {
	f.Add([]byte("tokens:\n  - {name: a, sha256: " + digestB + ", repositories: [npm]}\n"))
	f.Add([]byte("tokens: []\n"))
	f.Add([]byte("tokens:\n  - {name: a, sha256: " + digestB + `, repositories: ["*"], scopes: [read]}` + "\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte(""))
	cfg := mustParse(f, closedBase+"auth: {anonymous_read: true}\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		tokens, err := ParseTokens(bytes.NewReader(data), cfg)
		if err != nil {
			return
		}
		c := *cfg
		c.Auth.Tokens = tokens
		if err := c.Validate(); err != nil {
			t.Fatalf("ParseTokens accepted tokens Validate rejects inline: %v", err)
		}
	})
}

func TestValidateRepositoryRoles(t *testing.T) {
	const ui = "server: {base_url: \"https://stowhouse.example.com\"}\nui: {enabled: true, local_users: {enabled: true}}\n"
	for _, tt := range []struct {
		name, block, rest string
		enabled           bool
		want              string
	}{
		{"omitted", "", ui, false, ""},
		{"empty", "  repository_roles: {}\n", "", false, ""},
		{"off without a ui", "  repository_roles: {enabled: false}\n", "", false, ""},
		{"on", "  repository_roles: {enabled: true}\n", ui, true, ""},
		{"on without a ui", "  repository_roles: {enabled: true}\n", "", false, "auth.repository_roles.enabled"},
		{"unknown key", "  repository_roles: {enable: true}\n", ui, false, "enable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(closedBase + "auth:\n  tokens:\n    - {name: ci, sha256: " + digestA +
				", repositories: [npm]}\n" + tt.block + tt.rest))
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("err = %v, want %q named", err, tt.want)
				}
				return
			}
			if err != nil || cfg.Auth.RepositoryRoles.Enabled != tt.enabled {
				t.Fatalf("enabled = %v, %v; want %t", cfg, err, tt.enabled)
			}
			if !cfg.DeclaresRepository("npm") || cfg.DeclaresRepository("nope") {
				t.Error("DeclaresRepository is wrong")
			}
		})
	}
}

func TestValidatePersonalTokenOwnerIdleTimeout(t *testing.T) {
	const key = "auth.personal_token_owner_idle_timeout"
	const ui = "server: {base_url: \"https://stowhouse.example.com\"}\nui: {enabled: true, local_users: {enabled: true}"
	for _, tt := range []struct {
		name, value, rest, want string
	}{
		{"recommended", "30d", ui + "}\n", ""},
		{"least", "24h", ui + "}\n", ""},
		{"off", "0", "", ""},
		{"minutes for days", "30m", ui + "}\n", key},
		{"negative", "-720h", ui + "}\n", key},
		{"shorter than a session", "7d", ui + ", session_ttl: 8d}\n", key},
		{"as long as a session", "8d", ui + ", session_ttl: 8d}\n", ""},
		{"no ui to sign in to", "30d", "", key},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(closedBase + "auth:\n  tokens:\n    - {name: ci, sha256: " + digestA +
				", repositories: [npm]}\n  personal_token_owner_idle_timeout: " + tt.value + "\n" + tt.rest))
			if tt.want != "" {
				if got := fieldPaths(err); !slices.Equal(got, []string{tt.want}) {
					t.Errorf("paths = %q, want %q: %v", got, tt.want, err)
				}
				return
			}
			if want, _ := ParseDuration(tt.value); err != nil || cfg.Auth.PersonalTokenOwnerIdleTimeout != want {
				t.Errorf("timeout = %v, %v; want %s", cfg, err, want)
			}
		})
	}
	cfg := mustParse(t, closedBase+"auth: {anonymous_read: true}\n")
	if d := cfg.Auth.PersonalTokenOwnerIdleTimeout; d != 0 {
		t.Errorf("default = %s, want off: an upgrade must not suspend tokens", d)
	}
}

func TestValidateTokenLifetimes(t *testing.T) {
	const maxKey, defKey = "auth.max_token_lifetime", "auth.default_token_lifetime"
	for _, tt := range []struct {
		name, max, def string
		want           []string
	}{
		{"both", "90d", "30d", nil},
		{"equal", "90d", "90d", nil},
		{"maximum only", "90d", "0", nil},
		{"default only", "0", "30d", nil},
		{"least", "1h", "1h", nil},
		{"short maximum", "59m", "0", []string{maxKey}},
		{"short default", "90d", "1m", []string{defKey}},
		{"negative", "-2160h", "-1h", []string{maxKey, defKey}},
		{"default over the maximum", "30d", "31d", []string{defKey}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(closedBase + "auth: {anonymous_read: true, max_token_lifetime: " + tt.max + ", default_token_lifetime: " + tt.def + "}\n"))
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Errorf("paths = %q, want %q: %v", got, tt.want, err)
			}
		})
	}
	if a := mustParse(t, closedBase+"auth: {anonymous_read: true}\n").Auth; a.MaxTokenLifetime != 0 || a.DefaultTokenLifetime != 0 {
		t.Errorf("defaults = %s, %s, want off: an upgrade must not refuse or end tokens", a.MaxTokenLifetime, a.DefaultTokenLifetime)
	}
}

func TestAuthTokenLifetime(t *testing.T) {
	const day = 24 * time.Hour
	for _, tt := range []struct{ max, def, suggested, want time.Duration }{
		{0, 0, 0, 0},
		{0, 0, 90 * day, 90 * day},
		{0, 30 * day, 0, 30 * day},
		{0, 30 * day, 90 * day, 30 * day},
		{60 * day, 0, 0, 60 * day},
		{60 * day, 0, 90 * day, 60 * day},
		{60 * day, 0, 30 * day, 30 * day},
		{60 * day, 30 * day, 90 * day, 30 * day},
	} {
		if got := (Auth{MaxTokenLifetime: Duration(tt.max), DefaultTokenLifetime: Duration(tt.def)}).TokenLifetime(tt.suggested); got != tt.want {
			t.Errorf("max %s, default %s, suggested %s: %s, want %s", tt.max, tt.def, tt.suggested, got, tt.want)
		}
	}
}
