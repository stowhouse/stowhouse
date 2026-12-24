package config

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const federationBase = closedBase + "auth:\n  federation:\n"

// fedRule is one federation rule in flow style: name, issuer, audience,
// the claims block and any extra fields.
func fedRule(name, issuer, claims string, extra ...string) string {
	s := "    - {name: " + name + ", issuer: " + quoteYAML(issuer) + ", audience: stowhouse, repositories: [npm], claims: " + claims
	for _, e := range extra {
		s += ", " + e
	}
	return s + "}\n"
}

func quoteYAML(s string) string { return `"` + s + `"` }

func TestFederationParse(t *testing.T) {
	cfg := mustParse(t, federationBase+
		fedRule("github", GitHubActionsIssuer, `{repository: acme/app, ref: [refs/heads/main, "refs/tags/v*"]}`, "scopes: [read, write]", `paths: ["@acme/*"]`)+
		fedRule("k8s", "https://kubernetes.default.svc", `{sub: "system:serviceaccount:ci:builder"}`,
			"jwks_url: https://kubernetes.default.svc/openid/v1/jwks", "ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
			"bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token", "max_token_lifetime: 2h"))
	rules := cfg.Auth.Federation
	if len(rules) != 2 {
		t.Fatalf("%d rules", len(rules))
	}
	gh, k8s := rules[0], rules[1]
	if gh.MaxTokenLifetime.Std() != DefaultMaxTokenLifetime || !slices.Equal(gh.Scopes, []string{ScopeRead, ScopeWrite}) ||
		!slices.Equal(gh.Claims["repository"], ClaimPatterns{"acme/app"}) ||
		!slices.Equal(gh.Claims["ref"], ClaimPatterns{"refs/heads/main", "refs/tags/v*"}) {
		t.Errorf("github rule %+v", gh)
	}
	if k8s.MaxTokenLifetime.Std() != 2*time.Hour || !slices.Equal(k8s.Scopes, []string{ScopeRead}) {
		t.Errorf("k8s rule %+v", k8s)
	}
	// It survives a marshal and re-parse: one pattern as a scalar, several
	// as a list.
	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "repository: acme/app") || !strings.Contains(string(out), "- refs/heads/main") {
		t.Errorf("marshalled:\n%s", out)
	}
	again := mustParse(t, string(out))
	if !slices.Equal(again.Auth.Federation[0].Claims["ref"], gh.Claims["ref"]) {
		t.Errorf("round trip: %+v", again.Auth.Federation[0])
	}
}

func TestClaimPatternsYAML(t *testing.T) {
	var c struct {
		Claims map[string]ClaimPatterns `yaml:"claims"`
	}
	if err := yaml.Unmarshal([]byte("claims: {a: {b: c}}"), &c); err == nil || !strings.Contains(err.Error(), "string or a list") {
		t.Errorf("mapping: %v", err)
	}
	if err := yaml.Unmarshal([]byte("claims: {a: [[x]]}"), &c); err == nil {
		t.Error("nested list accepted")
	}
}

func TestValidateFederation(t *testing.T) {
	const gh = GitHubActionsIssuer
	const k8s = "https://kubernetes.example.com"
	sub := `{sub: "system:serviceaccount:ci:builder"}`
	p := func(s string) string { return "auth.federation[0]" + s }
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"github, repository", fedRule("gh", gh, "{repository: acme/app}"), nil},
		{"github, repository glob", fedRule("gh", gh, `{repository: "acme/*"}`), nil},
		{"github, owner", fedRule("gh", gh, "{repository_owner: acme, ref: refs/heads/main}"), nil},
		{"github, owner id", fedRule("gh", gh, `{repository_owner_id: "123"}`), nil},
		{"github, repository id", fedRule("gh", gh, `{repository_id: "456", environment: prod}`), nil},
		{"github, sub", fedRule("gh", gh, `{sub: "repo:acme/app:**"}`), nil},
		{"github enterprise issuer", fedRule("gh", gh+"/acme-corp", "{repository: acme/app}"), nil},
		{"k8s", fedRule("k8s", k8s, sub), nil},
		{"k8s jwks_file", fedRule("k8s", k8s, sub, "jwks_file: /etc/stowhouse/jwks.json"), nil},
		{"loopback http issuer", fedRule("t", "http://127.0.0.1:8080", sub), nil},
		{"two rules for one issuer", fedRule("a", k8s, sub) + fedRule("b", k8s, `{sub: "system:serviceaccount:ci:*"}`), nil},

		{"github, owner glob", fedRule("gh", gh, `{repository_owner: "acme*"}`), []string{p(".claims")}},
		{"github, repository glob over owner", fedRule("gh", gh, `{repository: "acme*/app"}`), []string{p(".claims")}},
		{"github, repository all", fedRule("gh", gh, `{repository: "*/*"}`), []string{p(".claims")}},
		{"github, ref only", fedRule("gh", gh, "{ref: refs/heads/main}"), []string{p(".claims")}},
		{"github, sub glob", fedRule("gh", gh, `{sub: "repo:*"}`), []string{p(".claims")}},
		{"github, sub empty owner", fedRule("gh", gh, `{sub: "repo:/x"}`), []string{p(".claims")}},
		{"github, repository leading slash", fedRule("gh", gh, `{repository: "/x"}`), []string{p(".claims")}},
		{"github, one unpinned alternative", fedRule("gh", gh, `{repository: [acme/app, "*/app"]}`), []string{p(".claims")}},

		{"no name", fedRule("", k8s, sub), []string{p(".name")}},
		{"bad name", fedRule("K8S", k8s, sub), []string{p(".name")}},
		{"duplicate name", fedRule("a", k8s, sub) + fedRule("a", k8s, sub), []string{"auth.federation[1].name"}},
		{"no issuer", fedRule("a", "", sub), []string{p(".issuer")}},
		{"issuer not a URL", fedRule("a", "token.example.com", sub), []string{p(".issuer")}},
		{"issuer http", fedRule("a", "http://issuer.example.com", sub), []string{p(".issuer")}},
		{"jwks_url http", fedRule("a", k8s, sub, "jwks_url: http://keys.example.com/jwks"), []string{p(".jwks_url")}},
		{"jwks_url query", fedRule("a", k8s, sub, `jwks_url: "https://keys.example.com/jwks?x=1"`), []string{p(".jwks_url")}},
		{"jwks_url and jwks_file", fedRule("a", k8s, sub, "jwks_url: https://k/jwks", "jwks_file: /etc/jwks.json"), []string{p(".jwks_url")}},
		{"jwks_file relative", fedRule("a", k8s, sub, "jwks_file: jwks.json"), []string{p(".jwks_file")}},
		{"ca_file relative", fedRule("a", k8s, sub, "ca_file: ca.crt"), []string{p(".ca_file")}},
		{"ca_file with jwks_file", fedRule("a", k8s, sub, "ca_file: /ca.crt", "jwks_file: /jwks.json"), []string{p(".ca_file")}},
		{"bearer without jwks_url", fedRule("a", k8s, sub, "bearer_token_file: /token"), []string{p(".bearer_token_file")}},
		{"bearer relative", fedRule("a", k8s, sub, "jwks_url: https://k/jwks", "bearer_token_file: token"), []string{p(".bearer_token_file")}},
		{"issuer keys differ", fedRule("a", k8s, sub) + fedRule("b", k8s, sub, "jwks_file: /jwks.json"), []string{"auth.federation[1]"}},
		{"no audience", strings.Replace(fedRule("a", k8s, sub), "audience: stowhouse", "audience: ''", 1), []string{p(".audience")}},
		{"audience with space", strings.Replace(fedRule("a", k8s, sub), "audience: stowhouse", "audience: 'a b'", 1), []string{p(".audience")}},
		{"audience too long", strings.Replace(fedRule("a", k8s, sub), "audience: stowhouse", "audience: "+strings.Repeat("a", 257), 1), []string{p(".audience")}},
		{"audience is the issuer", strings.Replace(fedRule("a", k8s, sub), "audience: stowhouse", "audience: '"+k8s+"/'", 1), []string{p(".audience")}},
		{"audience kubernetes", strings.Replace(fedRule("a", k8s, sub), "audience: stowhouse", "audience: https://kubernetes.default.svc.cluster.local", 1), []string{p(".audience")}},
		{"audience github default", strings.Replace(fedRule("gh", gh, "{repository: acme/app}"), "audience: stowhouse", "audience: https://github.com/acme", 1), []string{p(".audience")}},
		{"lifetime zero is the default", fedRule("a", k8s, sub, "max_token_lifetime: 0s"), nil},
		{"lifetime negative", fedRule("a", k8s, sub, "max_token_lifetime: -1h"), []string{p(".max_token_lifetime")}},
		{"lifetime over a day", fedRule("a", k8s, sub, "max_token_lifetime: 25h"), []string{p(".max_token_lifetime")}},
		{"no claims", fedRule("a", k8s, "{}"), []string{p(".claims")}},
		{"only wildcards", fedRule("a", k8s, `{sub: "**"}`), []string{p(".claims")}},
		{"claim iss", fedRule("a", k8s, `{iss: x, sub: y}`), []string{p(".claims.iss")}},
		{"claim aud", fedRule("a", k8s, `{aud: x, sub: y}`), []string{p(".claims.aud")}},
		{"claim name with space", fedRule("a", k8s, `{"a b": x, sub: y}`), []string{p(".claims.a b")}},
		{"claim no patterns", fedRule("a", k8s, `{env: [], sub: y}`), []string{p(".claims.env")}},
		{"pattern empty", fedRule("a", k8s, `{env: "", sub: y}`), []string{p(".claims.env[0]")}},
		{"pattern with space", fedRule("a", k8s, `{env: "a b", sub: y}`), []string{p(".claims.env[0]")}},
		{"pattern triple star", fedRule("a", k8s, `{env: "a***", sub: y}`), []string{p(".claims.env[0]")}},
		{"pattern too long", fedRule("a", k8s, `{env: "`+strings.Repeat("a", MaxClaimPatternLen+1)+`", sub: y}`), []string{p(".claims.env[0]")}},
		{"pattern twice", fedRule("a", k8s, `{sub: [y, y]}`), []string{p(".claims.sub[1]")}},
		{"unknown repository", strings.Replace(fedRule("a", k8s, sub), "[npm]", "[maven]", 1), []string{p(".repositories[0]")}},
		{"admin needs wildcard", fedRule("a", k8s, sub, "scopes: [admin]"), []string{p(".scopes[0]")}},
		{"viewer with paths", fedRule("a", k8s, sub, `scopes: [viewer]`, `paths: ["@acme/*"]`), []string{p(".scopes[0]"), p(".paths")}},
		{"bad path", fedRule("a", k8s, sub, `paths: ["/x"]`), []string{p(".paths[0]")}},
		{"empty scopes", fedRule("a", k8s, sub, "scopes: []"), []string{p(".scopes")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(federationBase + tt.yaml))
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

// TestFederationSatisfiesAuth: federation rules alone are a way to
// authenticate, for the closed default and for metrics.require_token.
func TestFederationSatisfiesAuth(t *testing.T) {
	rule := fedRule("k8s", "https://k8s.example.com", `{sub: "system:serviceaccount:ci:builder"}`)
	mustParse(t, federationBase+rule)
	mustParse(t, strings.Replace(federationBase+rule, "repositories: [npm]", `repositories: ["*"]`, 1)+"metrics: {require_token: true}\n")
}

func TestMatchClaimPattern(t *testing.T) {
	tests := []struct {
		pattern, value string
		want           bool
	}{
		{"acme/app", "acme/app", true},
		{"acme/app", "acme/app2", false},
		{"acme/app", "xacme/app", false},
		{"acme/app", "Acme/app", false},
		{"acme/app", "acme/app\n", false},
		{"acme/*", "acme/app", true},
		{"acme/*", "acme/", true},
		{"acme/*", "acme/app/x", false},
		{"acme/*", "acme-evil/app", false},
		{"acme/*", "acme", false},
		{"refs/heads/main", "refs/heads/main-evil", false},
		{"refs/tags/v*", "refs/tags/v1.2.0", true},
		{"refs/tags/v*", "refs/tags/v1/x", false},
		{"repo:acme/app:**", "repo:acme/app:ref:refs/heads/main", true},
		{"repo:acme/app:**", "repo:acme/app-evil:ref:refs/heads/main", false},
		{"repo:acme/app:**", "repo:acme/app:", true},
		{"acme/app/.github/workflows/release.yml@refs/heads/*", "acme/app/.github/workflows/release.yml@refs/heads/main", true},
		{"acme/app/.github/workflows/release.yml@**", "acme/app/.github/workflows/release.yml@refs/tags/v1", true},
		{"acme/app/.github/workflows/release.yml@**", "evil/app/.github/workflows/release.yml@x", false},
		{"system:serviceaccount:ci:*", "system:serviceaccount:ci:builder", true},
		{"system:serviceaccount:ci:*", "system:serviceaccount:ci2:builder", false},
		{"*-prod", "eu-prod", true},
		{"*-prod", "eu/x-prod", false},
		{"**-prod", "eu/x-prod", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "acb", false},
		{"a?c", "abc", false},
		{"a?c", "a?c", true},
		{"[a]", "[a]", true},
		{"[a]", "a", false},
		{"prod", "prod\u0000", false},
		{"**", "x\x7f", false},
		{"**", string([]byte{0xff}), false},
		{"**", strings.Repeat("a", MaxClaimValueLen+1), false},
		{"**", strings.Repeat("a", MaxClaimValueLen), true},
		{"a***", "aaa", false},
		{"", "", false},
		{"é", "é", true},
		{"é", "é", false},
	}
	for _, tt := range tests {
		if got := MatchClaimPattern(tt.pattern, tt.value); got != tt.want {
			t.Errorf("MatchClaimPattern(%q, %q) = %t, want %t", tt.pattern, tt.value, got, tt.want)
		}
	}
}

// claimRegexp is the reference semantics of a claim pattern.
func claimRegexp(pattern string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString(`\A(?s:`)
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(`.*`)
			i++
		case pattern[i] == '*':
			b.WriteString(`[^/]*`)
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString(`)\z`)
	return regexp.MustCompile(b.String())
}

// FuzzMatchClaimPattern checks MatchClaimPattern against a regular
// expression built from the pattern, byte for byte, and that a pattern
// without '*' matches only itself.
func FuzzMatchClaimPattern(f *testing.F) {
	for _, s := range [][2]string{
		{"acme/*", "acme/app"}, {"repo:acme/app:**", "repo:acme/app:ref:refs/heads/main"},
		{"a*b**c", "aXb/Yc"}, {"refs/tags/v*", "refs/tags/v1/x"}, {"**", ""}, {"x", "x"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, value string) {
		got := MatchClaimPattern(pattern, value)
		if checkClaimPattern(pattern) != "" || len(value) > MaxClaimValueLen || !isClaimValue(value) {
			if got {
				t.Fatalf("invalid pattern %q or value %q matched", pattern, value)
			}
			return
		}
		// regexp works on UTF-8 runes; the pattern and value are valid UTF-8
		// here (isToken, isClaimValue), so byte and rune semantics agree.
		if want := claimRegexp(pattern).MatchString(value); got != want {
			t.Fatalf("MatchClaimPattern(%q, %q) = %t, regexp says %t", pattern, value, got, want)
		}
		if !strings.Contains(pattern, "*") && got != (pattern == value) {
			t.Fatalf("literal pattern %q matched %q", pattern, value)
		}
	})
}
