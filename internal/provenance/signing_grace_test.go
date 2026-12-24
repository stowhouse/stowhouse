package provenance_test

import (
	"context"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// pushed is a Provider for an artifact with digest that the principal
// asking stored itself at own (zero: it did not).
func pushed(digest string, own time.Time) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, ArtifactDigest: digest, OwnPush: own}, nil
	})
}

// signing_grace waives a refusal on the merits for the principal that
// pushed the artifact, from its push until the grace has passed, and for
// nobody else. The waiver is never cached: the decision cache is keyed by
// the artifact, so a remembered one would answer every principal.
func TestSigningGrace(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var bundles []provenance.Bundle
	var ferr error
	w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
		return bundles, ferr
	}))
	newEngine := func(rules ...config.Rule) *policy.Engine {
		e, err := policy.New(policy.Options{Repo: "prod", Rules: rules, DecisionCacheTTL: time.Hour, Store: testutil.NewStore(), Facts: w.facts, Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	eval := func(e *policy.Engine, own time.Time) policy.Result {
		t.Helper()
		res, err := e.Evaluate(t.Context(), ociCoords(platform), pushed(pypiDigest(platform), own))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	at := now
	e := newEngine(signedRule(t, "  signing_grace: 10m\n"))

	wantVerdict(t, eval(e, time.Time{}), policy.Deny, "no signature covers")
	res := eval(e, at)
	wantVerdict(t, res, policy.Allow, "signing grace: the principal that pushed it may read it until 2026-12-19T12:10:00Z")
	if !res.ExpiresAt.IsZero() || res.FromCache {
		t.Errorf("a waived refusal was cached: until %s, from cache %t", res.ExpiresAt, res.FromCache)
	}
	// Another principal straight after is judged afresh, and refused.
	if res := eval(e, time.Time{}); res.Verdict != policy.Deny || res.FromCache {
		t.Errorf("another principal after the pusher = %s (from cache %t): %s", res.Verdict, res.FromCache, res.Reason)
	}

	// A bundle the rule refuses is missing evidence too: cosign attest
	// follows cosign sign under a rule that wants the other.
	bundles = []provenance.Bundle{{Data: cosignSign(t, attacker, platform), Source: provenance.SourceOCIPush}}
	wantVerdict(t, eval(e, time.Time{}), policy.Deny, "no signature of")
	wantVerdict(t, eval(e, at), policy.Allow, "signing grace")
	// Evidence that could not be read is not waived.
	ferr = provenance.ErrEvidenceUnreadable
	wantVerdict(t, eval(e, at), policy.Deny, "and ")
	bundles = nil
	wantVerdict(t, eval(e, at), policy.Deny, "could not be read")
	ferr = nil

	// The window ends at the push plus the grace, to the instant.
	now = at.Add(10*time.Minute - time.Nanosecond)
	wantVerdict(t, eval(e, at), policy.Allow, "signing grace")
	now = at.Add(10 * time.Minute)
	wantVerdict(t, eval(e, at), policy.Deny, "no signature covers")
	// A push dated more than the grace ahead of the clock (a replica
	// whose clock is wrong) is not waived either.
	wantVerdict(t, eval(e, now.Add(10*time.Minute+time.Second)), policy.Deny, "no signature covers")

	// Off by default, and one rule's grace waives no other rule.
	now = at
	wantVerdict(t, eval(newEngine(signedRule(t, "")), at), policy.Deny, "no signature covers")
	attested := rule(t, `name: attested
type: provenance
on_error: fail-closed
provenance:
  identities: [{issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}]
`)
	res = eval(newEngine(signedRule(t, "  signing_grace: 10m\n"), attested), at)
	if res.Verdict != policy.Deny || res.Rule != "attested" {
		t.Errorf("a rule without the grace = %s by %q: %s", res.Verdict, res.Rule, res.Reason)
	}

	// A signature pushed in the window is an ordinary, cached allow.
	bundles = []provenance.Bundle{{Data: cosignSign(t, release, platform), Source: provenance.SourceOCIPush}}
	if res := eval(e, at); res.Verdict != policy.Allow || res.ExpiresAt.IsZero() {
		t.Errorf("signed in the window = %s, cached until %s: %s", res.Verdict, res.ExpiresAt, res.Reason)
	}
}

// The grace is for reads of what a hosted repository holds: a promotion
// is judged with its evidence, never waived.
func TestSigningGraceNotAtPromote(t *testing.T) {
	w := newWorld(t)
	e := engine(t, w.facts, time.Hour, signedRule(t, "  signing_grace: 10m\n"))
	res, err := e.EvaluatePromote(t.Context(), ociCoords(platform), pushed(pypiDigest(platform), time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "no signature covers")
}
