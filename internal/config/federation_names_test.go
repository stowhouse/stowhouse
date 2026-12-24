package config

import (
	"strings"
	"testing"
)

// TestTokenNamesCannotBeWorkloadPrincipals: configuration and robot token
// names (the robot path is ValidateRuntimeToken) cannot contain ':', so no
// token can take a principal "oidc:<rule>:<sub>" that federation produces.
func TestTokenNamesCannotBeWorkloadPrincipals(t *testing.T) {
	cfg := mustParse(t, closedBase+"auth:\n  tokens:\n    - {name: ci, sha256: "+digestA+", repositories: [npm]}\n")
	for _, name := range []string{"oidc:release:repo:acme/app", "oidc:x", "OIDC:x"} {
		err := cfg.ValidateRuntimeToken(Token{Name: name, SHA256: digestB, Repositories: []string{"npm"}, Scopes: []string{ScopeRead}})
		if err == nil || !strings.Contains(err.Error(), "name") {
			t.Errorf("robot token %q: %v", name, err)
		}
		if _, err := Parse(strings.NewReader(closedBase + "auth:\n  tokens:\n    - {name: \"" + name + "\", sha256: " + digestA + ", repositories: [npm]}\n")); err == nil {
			t.Errorf("configuration token %q accepted", name)
		}
	}
}
