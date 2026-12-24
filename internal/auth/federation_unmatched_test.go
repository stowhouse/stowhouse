package auth

import (
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestFederationUnmatchedIsAFailure: a validly signed token that matches
// no rule (any GitHub account can mint one for a public audience) charges
// the client's failure budget, is not cached, and is logged at most once
// a minute with a count of the ones not logged.
func TestFederationUnmatchedIsAFailure(t *testing.T) {
	e := newFedEnv(t, false, func(o *Options) { o.FailureBurst, o.FailureRefill = 3, time.Hour })
	h := e.a.Middleware("npm", principalEcho)
	const attacker, other = "198.51.100.9:1000", "198.51.100.10:1000"
	stranger := e.ghToken("evil/app", "refs/heads/main", nil)
	for i := range 3 {
		if rec := do(t, h, attacker, "Bearer "+stranger); rec.Code != http.StatusForbidden {
			t.Fatalf("unmatched %d: %d", i, rec.Code)
		}
	}
	if e.a.fed.Load().cached(sha256.Sum256([]byte(stranger)), e.clock.Now()) != nil {
		t.Error("an unmatched token was cached")
	}
	if rec := do(t, h, attacker, "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil)); rec.Code != http.StatusTooManyRequests {
		t.Errorf("after three unmatched tokens: %d, want 429", rec.Code)
	}
	if rec := do(t, h, other, "Bearer "+e.ghToken("acme/app", "refs/heads/main", nil)); rec.Code != 200 {
		t.Errorf("another client: %d", rec.Code)
	}
	if n := strings.Count(e.logs.String(), "matches no rule's claims"); n != 1 {
		t.Errorf("%d unmatched log lines, want 1:\n%s", n, e.logs.String())
	}
	e.clock.Advance(unmatchedLogInterval)
	if rec := do(t, h, other, "Bearer "+stranger); rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	if !strings.Contains(e.logs.String(), "suppressed_since_last=2") {
		t.Errorf("suppressed count not logged:\n%s", e.logs.String())
	}
}

// TestFederationBoundsClientStrings: issuer, kid and audience values the
// client controls appear in errors and logs cut to oidc.Printable's 64
// printable ASCII characters.
func TestFederationBoundsClientStrings(t *testing.T) {
	e := newFedEnv(t, false, func(o *Options) { o.FailureBurst = 1000 })
	attacker := testutil.NewOIDCProvider(t, "unused", false)
	long := strings.Repeat("A", 2000) + "\nlevel=ERROR msg=forged"
	claims := func(extra map[string]any) map[string]any {
		c := testutil.GitHubClaims("acme/app", "refs/heads/main")
		now := time.Now()
		c["iss"], c["aud"], c["iat"], c["exp"] = e.gh.URL, "stowhouse", now.Unix(), now.Add(5*time.Minute).Unix()
		for k, v := range extra {
			c[k] = v
		}
		return c
	}
	for name, tok := range map[string]string{
		"issuer":   attacker.SignToken(nil, claims(map[string]any{"iss": long})),
		"kid":      attacker.SignToken(map[string]any{"kid": "key-1-RS256"}, claims(nil)), // known kid, wrong key
		"audience": e.gh.MintWorkloadToken(long, testutil.GitHubClaims("acme/app", "refs/heads/main")),
	} {
		e.logs.Reset()
		if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != 401 {
			t.Errorf("%s: %d", name, rec.Code)
		}
		out := e.logs.String()
		if strings.Contains(out, strings.Repeat("A", 65)) || strings.Contains(out, "forged") || strings.Contains(out, "\\n") {
			t.Errorf("%s: unbounded client string in the log:\n%.400s", name, out)
		}
	}
	// A long kid on a forged signature is cut too.
	e.logs.Reset()
	tok := e.gh.SignToken(map[string]any{"kid": long}, claims(nil))
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != 401 ||
		strings.Contains(e.logs.String(), strings.Repeat("A", 65)) {
		t.Errorf("long kid: %d\n%.400s", rec.Code, e.logs.String())
	}
}

// TestFederationSubjectCharacters: a sub with a format or other
// non-graphic character (bidi override, zero-width) is refused, so it
// cannot disguise a principal.
func TestFederationSubjectCharacters(t *testing.T) {
	e := newFedEnv(t, false, func(o *Options) { o.FailureBurst = 1000 })
	h := e.a.Middleware("npm", principalEcho)
	for name, sub := range map[string]string{
		"right-to-left override": "repo:acme/app\u202e:ref",
		"zero-width space":       "repo:acme/\u200bapp",
		"byte order mark":        "\ufeffrepo:acme/app",
		"unassigned code point":  "repo:acme/app\U000e0fff",
		"line separator":         "repo:acme/app\u2028",
	} {
		if rec := do(t, h, "", "Bearer "+e.ghToken("acme/app", "refs/heads/main", map[string]any{"sub": sub})); rec.Code != 401 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	for _, sub := range []string{"repo:acme/app:ref:refs/heads/main", "système:éèê", "a b"} {
		if !validSubject(sub) {
			t.Errorf("validSubject(%q) = false", sub)
		}
	}
}

// TestFederationUnmatchedNoBetterThanAnonymous: a workload that matches no
// rule gets nothing anonymous would not: with anonymous read on it reads
// (as anyone may) but cannot write; with it off it is refused reads too.
func TestFederationUnmatchedNoBetterThanAnonymous(t *testing.T) {
	for _, anonymous := range []bool{true, false} {
		e := newFedEnv(t, anonymous)
		stranger := "Bearer " + e.ghToken("evil/app", "refs/heads/main", nil)
		read := do(t, e.a.Middleware("npm", principalEcho), "", stranger).Code
		anonRead := do(t, e.a.Middleware("npm", principalEcho), "", "").Code
		w := e.a.WritableMiddleware("npm", writeHandler(e.a))
		write := send(t, w, http.MethodPut, stranger).Code
		anonWrite := send(t, w, http.MethodPut, "").Code
		if anonymous && (read != 200 || anonRead != 200) || !anonymous && (read != 403 || anonRead != 401) {
			t.Errorf("anonymous_read %t: read %d (anonymous %d)", anonymous, read, anonRead)
		}
		if write != http.StatusForbidden || anonWrite != http.StatusUnauthorized {
			t.Errorf("anonymous_read %t: write %d (anonymous %d), want 403 (401)", anonymous, write, anonWrite)
		}
	}
}
