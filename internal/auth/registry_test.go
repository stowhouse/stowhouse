package auth

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

const testRegistryKey = "fedcba9876543210fedcba9876543210fedcba9876543210"

// withRegistry turns registry tokens on with key, and accepts previous as
// well when it is not "".
func withRegistry(t *testing.T, key, previous string) func(*Options) {
	path, prev := exchangeKey(t, key), ""
	if previous != "" {
		prev = exchangeKey(t, previous)
	}
	return func(o *Options) {
		o.Config.OCI.TokenAuth.KeyFile, o.Config.OCI.TokenAuth.PreviousKeyFile = path, prev
	}
}

var pullApp = []RegistryAccess{{Repo: "npm", Name: "team/app", Pull: true}}

// issue asks a for a registry token with authz from remote.
func issue(t *testing.T, a *Authenticator, authz, remote string, access []RegistryAccess) (IssuedRegistryToken, error) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/token", nil)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	return a.IssueRegistryToken(req, func(Identity) []RegistryAccess { return access })
}

func mustIssue(t *testing.T, a *Authenticator, authz string) IssuedRegistryToken {
	t.Helper()
	tok, err := issue(t, a, authz, "", pullApp)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// present presents tok to a from remote.
func present(t *testing.T, a *Authenticator, tok, remote string) (RegistryIdentity, error) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/npm/team/app/manifests/1", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if remote != "" {
		req.RemoteAddr = remote
	}
	return a.AuthenticateRegistryToken(req, "npm")
}

func registryAuth(t *testing.T, anonymous bool, opts ...func(*Options)) (*Authenticator, *clock, *recordingObserver) {
	t.Helper()
	clk, obs := &clock{t: t0}, newObserver()
	o := Options{Config: testConfig(t, anonymous, ""), Now: clk.now, Observer: obs}
	for _, f := range append([]func(*Options){withRegistry(t, testRegistryKey, "")}, opts...) {
		f(&o)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a, clk, obs
}

// TestRegistryToken: a token of the configuration is traded for a registry
// token that stands for it, with the accesses it was issued for, for the
// configured lifetime and no longer.
func TestRegistryToken(t *testing.T) {
	a, clk, _ := registryAuth(t, false)
	tok := mustIssue(t, a, "Bearer "+tokNPM)
	if !strings.HasPrefix(tok.Token, RegistryTokenPrefix) || tok.Principal != "npm-only" || tok.ExpiresAt.Sub(clk.now()) != 5*time.Minute {
		t.Fatalf("issued %+v", tok)
	}
	if strings.Contains(tok.Token, tokNPM) {
		t.Fatal("the registry token holds its parent")
	}
	ri, err := present(t, a, tok.Token, "")
	if err != nil || ri.Identity.Name() != "npm-only" || len(ri.Access) != 1 || ri.Access[0] != pullApp[0] {
		t.Fatalf("presented: %+v, %v", ri, err)
	}
	// The identity is the parent's: npm and nothing else.
	if a.Authorize(ri.Identity, "npm", ActionRead, "") != nil || a.Authorize(ri.Identity, "pypi", ActionRead, "") == nil {
		t.Error("the identity is not the parent's")
	}
	// Basic credentials are the usual way to ask.
	if tok, err := issue(t, a, basic("user:"+tokAll), "", pullApp); err != nil || tok.Principal != "all" {
		t.Errorf("Basic: %+v, %v", tok, err)
	}
	clk.add(5*time.Minute - time.Second)
	if _, err := present(t, a, tok.Token, ""); err != nil {
		t.Errorf("a second before the end: %v", err)
	}
	clk.add(time.Second)
	if _, err := present(t, a, tok.Token, ""); !errors.Is(err, ErrRegistryTokenExpired) {
		t.Errorf("at the end: %v", err)
	}
}

// TestRegistryTokenOnlyUnderV2: nothing but AuthenticateRegistryToken takes
// a registry token: not a repository's guard, not the admin API, and not
// the token endpoint, which never trades one for another.
func TestRegistryTokenOnlyUnderV2(t *testing.T) {
	a, _, _ := registryAuth(t, false)
	tok := mustIssue(t, a, "Bearer "+tokAll).Token
	if rec := do(t, a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
		t.Errorf("a guard: %d", rec.Code)
	}
	if rec := do(t, a.Middleware("npm", principalEcho), "", basic("x:"+tok)); rec.Code != http.StatusUnauthorized {
		t.Errorf("a guard, Basic: %d", rec.Code)
	}
	if _, err := whoIs(t, a, tok, ""); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Authenticate: %v", err)
	}
	if _, err := issue(t, a, "Bearer "+tok, "", pullApp); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("traded for another: %v", err)
	}
}

// TestRegistryTokenForged: a token that was changed, cut, extended or
// signed with another key is refused and charges the failure budget; an
// expired one does not.
func TestRegistryTokenForged(t *testing.T) {
	a, _, obs := registryAuth(t, false, func(o *Options) { o.FailureBurst = 100 })
	other, _, _ := registryAuth(t, false, withRegistry(t, strings.Repeat("k", 40), ""))
	good := mustIssue(t, a, "Bearer "+tokNPM).Token
	payload, sig, _ := strings.Cut(strings.TrimPrefix(good, RegistryTokenPrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	widened := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"p":"npm-only"`, `"p":"all"`, 1)))
	if widened == payload {
		t.Fatal("the claims do not name the principal as expected")
	}
	flip := func(s string) string {
		b := []byte(s)
		if b[0] == 'A' {
			b[0] = 'B'
		} else {
			b[0] = 'A'
		}
		return string(b)
	}
	for name, tok := range map[string]string{
		"another principal":  RegistryTokenPrefix + widened + "." + sig,
		"a changed MAC":      RegistryTokenPrefix + payload + "." + flip(sig),
		"no MAC":             RegistryTokenPrefix + payload,
		"an empty MAC":       RegistryTokenPrefix + payload + ".",
		"a padded MAC":       good + "=",
		"trailing bytes":     good + "A",
		"another key":        mustIssue(t, other, "Bearer "+tokNPM).Token,
		"only the prefix":    RegistryTokenPrefix,
		"an unsigned object": RegistryTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"k":"a","iat":1,"exp":99999999999,"jti":"x"}`)) + ".",
		"too long":           RegistryTokenPrefix + strings.Repeat("A", MaxRegistryTokenLength) + "." + sig,
	} {
		_, err := present(t, a, tok, "")
		if !errors.Is(err, ErrRegistryToken) || errors.Is(err, ErrRegistryTokenExpired) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), payload) || strings.Contains(err.Error(), sig) {
			t.Errorf("%s: the refusal holds the token", name)
		}
	}
	if n := obs.failures["npm/"+ReasonInvalid]; n != 10 {
		t.Errorf("observed %d refusals, want 10", n)
	}
	if _, err := present(t, a, good, ""); err != nil {
		t.Fatalf("the good token after the forged ones: %v", err)
	}

	// Forged tokens use up the client's failure budget; expired ones do not.
	strict, _, _ := registryAuth(t, false, func(o *Options) { o.FailureBurst = 2 })
	old := mustIssue(t, strict, "Bearer "+tokNPM).Token
	for range 5 {
		if _, err := present(t, strict, old, "192.0.2.7:1"); err != nil {
			t.Fatalf("a good token: %v", err)
		}
	}
	var rl *RateLimitedError
	for range 2 {
		if _, err := present(t, strict, RegistryTokenPrefix+payload+"."+flip(sig), "192.0.2.7:1"); errors.As(err, &rl) {
			t.Fatalf("limited too early: %v", err)
		}
	}
	if _, err := present(t, strict, old, "192.0.2.7:1"); !errors.As(err, &rl) {
		t.Errorf("after two forged tokens: %v, want a rate limit", err)
	}
	if _, err := present(t, strict, old, "192.0.2.8:1"); err != nil {
		t.Errorf("another client: %v", err)
	}
}

// TestRegistryTokenExpiredIsNoFailure: presenting an expired token, which
// every client does once per token, never limits it.
func TestRegistryTokenExpiredIsNoFailure(t *testing.T) {
	a, clk, _ := registryAuth(t, false, func(o *Options) { o.FailureBurst = 2 })
	tok := mustIssue(t, a, "Bearer "+tokNPM).Token
	clk.add(time.Hour)
	for range 20 {
		if _, err := present(t, a, tok, ""); !errors.Is(err, ErrRegistryTokenExpired) {
			t.Fatalf("%v", err)
		}
	}
	if _, err := present(t, a, mustIssue(t, a, "Bearer "+tokNPM).Token, ""); err != nil {
		t.Errorf("a new token after twenty expired ones: %v", err)
	}
}

// TestRegistryTokenKeyRotation: a replica that signs with a new key and
// still accepts the old one takes both replicas' tokens, and one with the
// new key alone refuses the old.
func TestRegistryTokenKeyRotation(t *testing.T) {
	const next = "nextnextnextnextnextnextnextnextnextnext"
	old, _, _ := registryAuth(t, false)
	both, _, _ := registryAuth(t, false, withRegistry(t, next, testRegistryKey))
	ahead, _, _ := registryAuth(t, false, withRegistry(t, testRegistryKey, next))
	only, _, _ := registryAuth(t, false, withRegistry(t, next, ""))
	fromOld, fromBoth := mustIssue(t, old, "Bearer "+tokNPM).Token, mustIssue(t, both, "Bearer "+tokNPM).Token
	for name, c := range map[string]struct {
		a    *Authenticator
		tok  string
		good bool
	}{
		"the new replica, an old token":             {both, fromOld, true},
		"the new replica, its own":                  {both, fromBoth, true},
		"a replica told of the next key, a new one": {ahead, fromBoth, true},
		"the old replica, a new token":              {old, fromBoth, false},
		"the new key alone, an old token":           {only, fromOld, false},
		"the new key alone, a new token":            {only, fromBoth, true},
	} {
		if _, err := present(t, c.a, c.tok, ""); (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestRegistryTokenAnonymous: no credentials get a token for nobody, and
// bad ones get none.
func TestRegistryTokenAnonymous(t *testing.T) {
	a, _, _ := registryAuth(t, true)
	tok, err := issue(t, a, "", "", pullApp)
	if err != nil || tok.Principal != Anonymous {
		t.Fatalf("%+v, %v", tok, err)
	}
	ri, err := present(t, a, tok.Token, "")
	if err != nil || !ri.Identity.IsAnonymous() || len(ri.Access) != 1 {
		t.Fatalf("%+v, %v", ri, err)
	}
	for _, authz := range []string{"Bearer stw_unknown", "Negotiate x", basic("nocolon")} {
		if _, err := issue(t, a, authz, "", pullApp); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%q: %v", authz, err)
		}
	}
}

// TestRegistryTokenOff: without a key nothing is issued or accepted.
func TestRegistryTokenOff(t *testing.T) {
	a, err := New(Options{Config: testConfig(t, false, "")})
	if err != nil {
		t.Fatal(err)
	}
	on, _, _ := registryAuth(t, false)
	if _, err := issue(t, a, "Bearer "+tokAll, "", pullApp); !errors.Is(err, ErrRegistryTokensDisabled) {
		t.Errorf("issue: %v", err)
	}
	if _, err := present(t, a, mustIssue(t, on, "Bearer "+tokAll).Token, ""); !errors.Is(err, ErrRegistryTokensDisabled) {
		t.Errorf("present: %v", err)
	}
	if a.RegistryTokensEnabled() || !on.RegistryTokensEnabled() {
		t.Error("RegistryTokensEnabled")
	}
}

// TestRegistryTokenFollowsRobot: the registry token of a robot token ends
// with it (revoked, expired), is never good for longer, follows its
// address ranges, and names the robot it was issued for, not one that
// took its place.
func TestRegistryTokenFollowsRobot(t *testing.T) {
	short := robot("short", "stw_short_robot", []string{"*"}, []string{"read"})
	short.ExpiresAt = t0.Add(2 * time.Minute)
	bound := robot("bound", "stw_bound_robot", []string{"*"}, []string{"read"})
	bound.AllowedCIDRs = []string{"192.0.2.0/24"}
	e := newRunEnv(t, withRegistry(t, testRegistryKey, ""), robot("ci", tokRobot, []string{"*"}, []string{"read"}), short, bound)
	other := e.replica(t, withRegistry(t, testRegistryKey, ""))

	tok := mustIssue(t, e.a, "Bearer "+tokRobot)
	if tok.Principal != "ci" {
		t.Fatalf("%+v", tok)
	}
	for _, a := range []*Authenticator{e.a, other} {
		if _, err := present(t, a, tok.Token, ""); err != nil {
			t.Fatalf("before the revoke: %v", err)
		}
	}
	e.a.ForgetRobotToken(Hash(tokRobot))
	if _, err := present(t, e.a, tok.Token, ""); !errors.Is(err, ErrRegistryToken) {
		t.Errorf("after the revoke: %v", err)
	}

	// Never longer than the parent.
	st := mustIssue(t, e.a, "Bearer stw_short_robot")
	if !st.ExpiresAt.Equal(short.ExpiresAt) {
		t.Errorf("expires %s, the robot at %s", st.ExpiresAt, short.ExpiresAt)
	}
	e.clk.add(2 * time.Minute)
	if _, err := present(t, e.a, st.Token, ""); !errors.Is(err, ErrRegistryTokenExpired) {
		t.Errorf("after the robot expired: %v", err)
	}
	if _, err := issue(t, e.a, "Bearer stw_short_robot", "", pullApp); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("issued for an expired robot: %v", err)
	}

	// From the parent's addresses only, for the token and for its use.
	if _, err := issue(t, e.a, "Bearer stw_bound_robot", "198.51.100.1:1", pullApp); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("issued outside the ranges: %v", err)
	}
	bt, err := issue(t, e.a, "Bearer stw_bound_robot", "192.0.2.1:1", pullApp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := present(t, e.a, bt.Token, "192.0.2.200:1"); err != nil {
		t.Errorf("inside: %v", err)
	}
	if _, err := present(t, e.a, bt.Token, "198.51.100.1:1"); !errors.Is(err, ErrRegistryToken) {
		t.Errorf("outside: %v", err)
	}
}

// TestRegistryTokenFollowsRun: the registry token of an agent run ends
// when the run is revoked, and when the token that made the run is.
func TestRegistryTokenFollowsRun(t *testing.T) {
	e := newRunEnv(t, withRegistry(t, testRegistryKey, ""), robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	runTok, run := e.mint(t, tokRobot, meta.AgentRun{ExpiresAt: t0.Add(3 * time.Minute)})
	keptTok, _ := e.mint(t, tokRobot, meta.AgentRun{})
	tok, kept := mustIssue(t, e.a, "Bearer "+runTok), mustIssue(t, e.a, "Bearer "+keptTok)
	if !tok.ExpiresAt.Equal(run.ExpiresAt) {
		t.Errorf("expires %s, the run at %s", tok.ExpiresAt, run.ExpiresAt)
	}
	ri, err := present(t, e.a, tok.Token, "")
	if err != nil || ri.Identity.AgentRun().ID != run.ID {
		t.Fatalf("%+v, %v", ri, err)
	}
	if _, err := e.store.RevokeAgentRun(t.Context(), run.ID, "ci", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	e.a.ForgetAgentRun(run)
	if _, err := present(t, e.a, tok.Token, ""); !errors.Is(err, ErrRegistryToken) {
		t.Errorf("after the run was revoked: %v", err)
	}
	if _, err := present(t, e.a, kept.Token, ""); err != nil {
		t.Errorf("the other run: %v", err)
	}
	e.a.ForgetRobotToken(Hash(tokRobot))
	if _, err := present(t, e.a, kept.Token, ""); !errors.Is(err, ErrRegistryToken) {
		t.Errorf("after the run's parent was revoked: %v", err)
	}
}

// TestRegistryTokenOfWorkload: a platform token and an exchanged token get
// registry tokens that end no later than they do and stand for the
// workload under its rule; a platform token no rule admits gets a token
// for nobody.
func TestRegistryTokenOfWorkload(t *testing.T) {
	e := newFedEnv(t, false, withExchange(t), withRegistry(t, testRegistryKey, ""))
	platform := e.ghToken("acme/app", "refs/heads/main", nil)
	tok := mustIssue(t, e.a, "Bearer "+platform)
	if tok.Principal != "oidc:release:"+ghSub {
		t.Fatalf("%+v", tok)
	}
	if left := tok.ExpiresAt.Sub(e.clock.Now()); left > 5*time.Minute || left <= 0 {
		t.Errorf("good for %s", left)
	}
	ri, err := present(t, e.a, tok.Token, "")
	if err != nil || ri.Identity.Name() != tok.Principal || may(e.a, ri.Identity) != "npm:read npm:write" {
		t.Fatalf("%q may %q, %v", ri.Identity.Name(), may(e.a, ri.Identity), err)
	}
	// A platform token that ends in a minute bounds its registry token.
	brief := e.ghToken("acme/app", "refs/heads/main", map[string]any{"exp": e.clock.Now().Add(time.Minute).Unix()})
	if bt := mustIssue(t, e.a, "Bearer "+brief); bt.ExpiresAt.Sub(e.clock.Now()) > time.Minute {
		t.Errorf("outlives the platform token: %s", bt.ExpiresAt.Sub(e.clock.Now()))
	}
	// An exchanged token likewise.
	xt := mustIssue(t, e.a, "Bearer "+mustExchange(t, e.a, platform))
	if ri, err := present(t, e.a, xt.Token, ""); err != nil || ri.Identity.Name() != tok.Principal {
		t.Errorf("exchanged: %v", err)
	}
	// Another replica with other rules refuses it: the rule is not the
	// one that admitted the workload.
	changed := testConfig(t, false, strings.Replace(fedRules(e.gh.URL, e.k8s.URL), "refs/heads/main", "refs/heads/release", 1))
	o := Options{Config: changed, Now: e.clock.Now}
	withRegistry(t, testRegistryKey, "")(&o)
	b, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := present(t, b, tok.Token, ""); !errors.Is(err, ErrRegistryToken) {
		t.Errorf("after the rule changed: %v", err)
	}
	// No rule admits this one: it is nobody.
	stranger := e.ghToken("evil/app", "refs/heads/main", nil)
	if st, err := issue(t, e.a, "Bearer "+stranger, "", pullApp); err != nil || st.Principal != Anonymous {
		t.Errorf("a stranger: %+v, %v", st, err)
	}
}

// TestRegistryTokenTooManyScopes: accesses that do not fit are refused.
func TestRegistryTokenTooManyScopes(t *testing.T) {
	a, _, _ := registryAuth(t, false)
	var many []RegistryAccess
	for range 64 {
		many = append(many, RegistryAccess{Repo: "npm", Name: strings.Repeat("a", 200), Pull: true})
	}
	if _, err := issue(t, a, "Bearer "+tokAll, "", many); !errors.Is(err, ErrRegistryScopes) {
		t.Errorf("%v", err)
	}
}
