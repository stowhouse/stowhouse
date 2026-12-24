package auth

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// FuzzFederationVerify checks that the federation verifier never panics
// and never admits a token the trusted issuer did not sign: of the inputs
// it accepts, only the seeds were minted by the issuer, every byte of a
// JWS but the signature is signed, and RS256 signatures have one
// encoding. The issuer serves its keys over loopback; the key set's
// refresh limit keeps the fuzzer from flooding it.
func FuzzFederationVerify(f *testing.F) {
	p := testutil.NewOIDCProvider(f, "unused", false)
	cfg := testConfig(f, false, `  federation:
    - {name: gh, issuer: "`+p.URL+`", audience: stowhouse, claims: {repository: "acme/*"}, repositories: [npm]}
`)
	a, err := New(Options{Config: cfg})
	if err != nil {
		f.Fatal(err)
	}
	seeds := map[string]bool{}
	for _, c := range []map[string]any{
		testutil.GitHubClaims("acme/app", "refs/heads/main"),
		testutil.GitHubClaims("evil/app", "refs/heads/main"),
	} {
		tok := p.MintWorkloadToken("stowhouse", c)
		seeds[tok] = true
		f.Add(tok)
	}
	f.Add(p.MintWorkloadToken("other", nil))
	f.Add(strings.Repeat("eyJ.", 3))
	f.Fuzz(func(t *testing.T, tok string) {
		e, _, err := a.fed.Load().verify(t.Context(), tok)
		if err != nil {
			return
		}
		if !seeds[tok] {
			t.Fatalf("admitted a token the issuer did not mint: %q", tok)
		}
		if !strings.HasPrefix(e.name, PrincipalPrefix+"gh:") {
			t.Fatalf("principal %q", e.name)
		}
	})
}
