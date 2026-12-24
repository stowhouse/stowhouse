package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// runtimeFederationBase trusts one Kubernetes issuer in the file, read
// through jwks_url.
const runtimeFederationBase = federationBase +
	`    - {name: k8s, issuer: "https://k8s.example", jwks_url: "https://k8s.example/openid/v1/jwks", audience: stowhouse, repositories: [npm], claims: {sub: "system:serviceaccount:ci:builder"}}` + "\n"

func ghRule(name string) FederationRule {
	return FederationRule{Name: name, Issuer: GitHubActionsIssuer, Audience: "stowhouse",
		Claims: map[string]ClaimPatterns{"repository": {"acme/app"}}, Repositories: []string{"npm"}}
}

func TestMergeRuntimeFederationRule(t *testing.T) {
	cfg := mustParse(t, runtimeFederationBase)
	mod := func(f func(*FederationRule)) FederationRule {
		r := ghRule("gh")
		f(&r)
		return r
	}
	tests := []struct {
		name   string
		others []FederationRule
		rule   FederationRule
		want   []string // field paths, nil for valid
	}{
		{"github", nil, ghRule("gh"), nil},
		{"same issuer as the file and its key source", nil, mod(func(r *FederationRule) {
			r.Issuer, r.JWKSURL, r.Claims = "https://k8s.example", "https://k8s.example/openid/v1/jwks", map[string]ClaimPatterns{"sub": {"system:serviceaccount:ci:other"}}
		}), nil},
		{"same issuer as the file, another key source", nil, mod(func(r *FederationRule) {
			r.Issuer, r.Claims = "https://k8s.example", map[string]ClaimPatterns{"sub": {"system:serviceaccount:ci:other"}}
		}), []string{""}},
		{"same issuer as another runtime rule, another key source", []FederationRule{mod(func(r *FederationRule) {
			r.Name, r.JWKSURL = "first", "https://keys.example/jwks"
		})}, ghRule("gh"), []string{""}},
		{"a problem of another runtime rule is not this one's", []FederationRule{{Name: "broken"}}, ghRule("gh"), nil},
		{"file name", nil, ghRule("k8s"), []string{"name"}},
		{"bad name", nil, ghRule("Bad Name"), []string{"name"}},
		{"jwks_file", nil, mod(func(r *FederationRule) { r.JWKSFile = "/etc/jwks.json" }), []string{"jwks_file"}},
		{"ca_file and bearer_token_file", nil, mod(func(r *FederationRule) {
			r.JWKSURL, r.CAFile, r.BearerTokenFile = "https://keys.example/jwks", "/ca.crt", "/token"
		}), []string{"ca_file", "bearer_token_file"}},
		{"no audience", nil, mod(func(r *FederationRule) { r.Audience = "" }), []string{"audience"}},
		{"owner not pinned", nil, mod(func(r *FederationRule) { r.Claims = map[string]ClaimPatterns{"ref": {"refs/heads/main"}} }), []string{"claims"}},
		{"unknown repository", nil, mod(func(r *FederationRule) { r.Repositories = []string{"nope"} }), []string{"repositories[0]"}},
		{"lifetime too long", nil, mod(func(r *FederationRule) { r.MaxTokenLifetime = Duration(48 * time.Hour) }), []string{"max_token_lifetime"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(cfg.Auth.Federation)
			eff, err := cfg.MergeRuntimeFederationRule(tt.others, tt.rule)
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("field paths = %q, want %q (%v)", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
			if err != nil && strings.Contains(err.Error(), "auth.federation[") {
				t.Errorf("error %v names a rule by its index in the merged list", err)
			}
			if len(cfg.Auth.Federation) != before {
				t.Error("the file configuration was modified")
			}
			if eff.MaxTokenLifetime == 0 || len(eff.Scopes) == 0 {
				t.Errorf("effective rule %+v has no defaults", eff)
			}
		})
	}
	eff, err := cfg.MergeRuntimeFederationRule(nil, ghRule("gh"))
	if err != nil || eff.MaxTokenLifetime.Std() != DefaultMaxTokenLifetime || !slices.Equal(eff.Scopes, []string{ScopeRead}) {
		t.Errorf("defaults = %+v, %v", eff, err)
	}
}

func TestFederationRuleJSON(t *testing.T) {
	r := ghRule("gh")
	r.Claims["ref"] = ClaimPatterns{"refs/heads/main", "refs/tags/v*"}
	r.Scopes, r.Paths, r.MaxTokenLifetime, r.JWKSURL = []string{"read", "write"}, []string{"@acme/*"}, Duration(90*time.Minute), "https://keys.example/jwks"
	b, err := MarshalFederationRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"max_token_lifetime":"1h30m0s"`, `"repository":"acme/app"`, `"ref":["refs/heads/main","refs/tags/v*"]`, `"jwks_url":"https://keys.example/jwks"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON %s lacks %s", b, want)
		}
	}
	if strings.Contains(string(b), "jwks_file") {
		t.Errorf("JSON %s holds an empty optional field", b)
	}
	back, err := ParseFederationRuleJSON(b)
	if err != nil || !reflect.DeepEqual(back, r) {
		t.Fatalf("round trip = %+v, %v; want %+v", back, err, r)
	}
	for _, bad := range []string{`[]`, `{`, `"x"`, `{"name": "x", "nope": 1}`, `{"name": "a", "name": "b"}`, `{"max_token_lifetime": "forever"}`} {
		if _, err := ParseFederationRuleJSON([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseFederationRuleJSON(%s) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestMarshalFederationYAML(t *testing.T) {
	r := ghRule("gh")
	r.MaxTokenLifetime, r.Scopes = Duration(DefaultMaxTokenLifetime), []string{ScopeRead}
	out, err := MarshalFederationYAML([]FederationRule{r})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "auth:\n  federation:\n    - name: gh\n") {
		t.Errorf("export:\n%s", out)
	}
	// Pasted into a file, it parses and validates.
	cfg := mustParse(t, closedBase+string(out))
	if len(cfg.Auth.Federation) != 1 || cfg.Auth.Federation[0].Name != "gh" ||
		!slices.Equal(cfg.Auth.Federation[0].Claims["repository"], ClaimPatterns{"acme/app"}) {
		t.Errorf("re-parsed = %+v", cfg.Auth.Federation)
	}
	empty, err := MarshalFederationYAML(nil)
	if err != nil || string(empty) != "auth:\n  federation: []\n" {
		t.Errorf("empty export = %q, %v", empty, err)
	}
}

// FuzzParseFederationRuleJSON: whatever the admin API is sent either fails
// to parse or survives a marshal and re-parse unchanged, and validating it
// never panics.
func FuzzParseFederationRuleJSON(f *testing.F) {
	f.Add([]byte(`{"name": "gh", "issuer": "https://token.actions.githubusercontent.com", "audience": "stowhouse", "claims": {"repository": "acme/app"}, "repositories": ["npm"]}`))
	f.Add([]byte(`{"name": "k", "issuer": "https://k8s.example", "jwks_url": "https://k8s.example/jwks", "audience": "a", "max_token_lifetime": "2h", "claims": {"sub": ["x", "y/**"]}, "repositories": ["*"], "scopes": ["read", "admin"], "paths": ["@a/*"]}`))
	f.Add([]byte(`{"name": "f", "jwks_file": "/etc/passwd", "claims": {"sub": 3}}`))
	cfg, err := Parse(strings.NewReader(runtimeFederationBase))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseFederationRuleJSON(data)
		if err != nil {
			return
		}
		b, err := MarshalFederationRuleJSON(r)
		if err != nil {
			t.Fatalf("marshal of a parsed rule: %v", err)
		}
		back, err := ParseFederationRuleJSON(b)
		if err != nil {
			t.Fatalf("re-parse of %s: %v", b, err)
		}
		if again, err := MarshalFederationRuleJSON(back); err != nil || string(again) != string(b) {
			t.Fatalf("round trip changed the rule:\n%s\n%s (%v)", b, again, err)
		}
		_, _ = cfg.MergeRuntimeFederationRule(nil, r)
	})
}
