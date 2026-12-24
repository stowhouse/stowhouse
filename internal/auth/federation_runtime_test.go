package auth

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fedStore is a federation rule store whose reads can be made to fail.
type fedStore struct {
	meta.FederationRules
	mu      sync.Mutex
	genErr  error
	listErr error
}

func (s *fedStore) fail(gen, list error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.genErr, s.listErr = gen, list
}

func (s *fedStore) FederationRuleGeneration(ctx context.Context) (int64, error) {
	s.mu.Lock()
	err := s.genErr
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return s.FederationRules.FederationRuleGeneration(ctx)
}

func (s *fedStore) ListFederationRules(ctx context.Context) ([]meta.FederationRule, int64, error) {
	s.mu.Lock()
	err := s.listErr
	s.mu.Unlock()
	if err != nil {
		return nil, 0, err
	}
	return s.FederationRules.ListFederationRules(ctx)
}

// runtimeFedEnv is fedEnv with a federation rule store and a third issuer,
// "ci", that only runtime rules name.
type runtimeFedEnv struct {
	*fedEnv
	ci    *testutil.OIDCProvider
	store *fedStore
}

func newRuntimeFedEnv(t *testing.T, allowPrivate bool, opts ...func(*Options)) *runtimeFedEnv {
	t.Helper()
	e := &runtimeFedEnv{ci: testutil.NewOIDCProvider(t, "unused", false), store: &fedStore{FederationRules: testutil.NewStore()}}
	extra := "runtime_repositories: {enabled: true, allow_private_upstreams: false}\n"
	if allowPrivate {
		extra = "runtime_repositories: {enabled: true, allow_private_upstreams: true}\n"
	}
	e.fedEnv = &fedEnv{
		gh: testutil.NewOIDCProvider(t, "unused", false), k8s: testutil.NewOIDCProvider(t, "unused", false),
		clock: newClock(), obs: newObserver(), logs: &syncLog{},
	}
	e.clock.t = time.Now()
	o := Options{
		Config: testConfig(t, false, fedRules(e.gh.URL, e.k8s.URL)+extra), Observer: e.obs, Now: e.clock.Now,
		Logger: slog.New(slog.NewTextHandler(e.logs, nil)), FederationRules: e.store,
	}
	for _, f := range opts {
		f(&o)
	}
	var err error
	if e.a, err = New(o); err != nil {
		t.Fatal(err)
	}
	return e
}

// ciRule is a runtime rule for the ci issuer admitting sub, with write on
// npm.
func (e *runtimeFedEnv) ciRule(name, sub string) config.FederationRule {
	return config.FederationRule{Name: name, Issuer: e.ci.URL, Audience: "stowhouse",
		Claims: map[string]config.ClaimPatterns{"sub": {sub}}, Repositories: []string{"npm"}, Scopes: []string{"read", "write"}}
}

func specOf(t *testing.T, r config.FederationRule) []byte {
	t.Helper()
	b, err := config.MarshalFederationRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e *runtimeFedEnv) create(t *testing.T, name string, spec []byte) meta.FederationRule {
	t.Helper()
	r, err := e.store.CreateFederationRule(t.Context(), meta.FederationRuleWrite{Name: name, Spec: spec, Actor: "admin", Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *runtimeFedEnv) apply(t *testing.T) {
	t.Helper()
	if err := e.a.ApplyFederationRules(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (e *runtimeFedEnv) ciToken(sub string) string {
	return e.ci.MintWorkloadToken("stowhouse", map[string]any{"sub": sub})
}

func (e *runtimeFedEnv) status(t *testing.T, repo, tok string) (int, string) {
	t.Helper()
	rec := do(t, e.a.Middleware(repo, principalEcho), "", "Bearer "+tok)
	return rec.Code, rec.Body.String()
}

// TestRuntimeFederationRuleLifecycle: a runtime rule applies once loaded,
// a narrowed rule stops admitting a token it admitted (its cached
// verification does not outlive the change), and a deleted rule's issuer
// is no longer trusted; the issuer's keys are fetched once throughout.
func TestRuntimeFederationRuleLifecycle(t *testing.T) {
	e := newRuntimeFedEnv(t, true)
	tok := e.ciToken("deployer")
	if code, _ := e.status(t, "npm", tok); code != 401 {
		t.Fatalf("before any rule: %d, want 401", code)
	}
	r := e.create(t, "ci-deploy", specOf(t, e.ciRule("ci-deploy", "deployer")))
	if code, _ := e.status(t, "npm", tok); code != 401 {
		t.Fatalf("stored, not loaded yet: %d, want 401", code)
	}
	e.apply(t)
	if code, body := e.status(t, "npm", tok); code != 200 || body != "oidc:ci-deploy:deployer" {
		t.Fatalf("after load: %d %q", code, body)
	}
	if code, _ := e.status(t, "pypi", tok); code != 403 {
		t.Fatalf("outside the rule's repositories: %d, want 403", code)
	}
	// The file's rules still work beside it.
	if code, _ := e.status(t, "npm", e.ghToken("acme/app", "refs/heads/main", nil)); code != 200 {
		t.Fatalf("file rule after a runtime load: %d", code)
	}

	narrowed := e.ciRule("ci-deploy", "someone-else")
	r, err := e.store.UpdateFederationRule(t.Context(), meta.FederationRuleWrite{Name: "ci-deploy", Spec: specOf(t, narrowed), Version: r.Version, Actor: "admin", Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	e.apply(t)
	if code, body := e.status(t, "npm", tok); code != 403 || body == "oidc:ci-deploy:deployer" {
		t.Fatalf("after narrowing: %d %q, want 403 (claims no longer match)", code, body)
	}
	if err := e.store.DeleteFederationRule(t.Context(), meta.FederationRuleWrite{Name: "ci-deploy", Version: r.Version, Actor: "admin", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	e.apply(t)
	if code, _ := e.status(t, "npm", tok); code != 401 {
		t.Fatalf("after delete: %d, want 401", code)
	}
	if n := e.ci.JWKSCalls(); n != 1 {
		t.Errorf("issuer keys fetched %d times, want 1 (key sets outlive rule changes)", n)
	}
	if !strings.Contains(e.logs.String(), "auth: federation rules loaded") {
		t.Errorf("no load logged:\n%s", e.logs.String())
	}
	// Applying again without a write reads only the generation.
	e.apply(t)
}

// TestRuntimeFederationSharedIssuer: a runtime rule for an issuer the file
// trusts uses the file's key set, after the file's rules.
func TestRuntimeFederationSharedIssuer(t *testing.T) {
	e := newRuntimeFedEnv(t, false)
	deploy := config.FederationRule{Name: "deploy", Issuer: e.gh.URL, Audience: "stowhouse",
		Claims: map[string]config.ClaimPatterns{"repository": {"acme/deploy", "acme-ops/deploy"}}, Repositories: []string{"pypi"}, Scopes: []string{"read"}}
	e.create(t, "deploy", specOf(t, deploy))
	e.apply(t)
	if code, body := e.status(t, "pypi", e.ghToken("acme-ops/deploy", "refs/heads/main", nil)); code != 200 || !strings.HasPrefix(body, "oidc:deploy:") {
		t.Fatalf("runtime rule on the file's issuer: %d %q\n%s", code, body, e.logs.String())
	}
	// "readers" (acme/*, npm) in the file is tried first for acme/deploy.
	tok := e.ghToken("acme/deploy", "refs/heads/main", nil)
	if code, body := e.status(t, "pypi", tok); code != 403 || !strings.Contains(body, "oidc:readers:") {
		t.Fatalf("pypi: %d %q, want 403 as the file's rule, tried first", code, body)
	}
	if n := e.gh.JWKSCalls(); n != 1 {
		t.Errorf("gh keys fetched %d times, want 1 (one key set per issuer)", n)
	}
}

// TestRuntimeFederationSkipsInvalid: stored rules that do not decode, are
// stored under another name, take a file rule's name or name a file are
// left out and logged; the valid one beside them applies.
func TestRuntimeFederationSkipsInvalid(t *testing.T) {
	e := newRuntimeFedEnv(t, true)
	withFile := e.ciRule("files", "x")
	withFile.JWKSFile = "/etc/passwd"
	e.create(t, "a-bad-json", []byte(`{"name": "a-bad-json", "nope": true}`))
	e.create(t, "b-renamed", specOf(t, e.ciRule("other-name", "x")))
	e.create(t, "files", specOf(t, withFile))
	release := e.ciRule("release", "x")
	e.create(t, "release", specOf(t, release))
	e.create(t, "ok", specOf(t, e.ciRule("ok", "deployer")))
	e.apply(t)
	if code, body := e.status(t, "npm", e.ciToken("deployer")); code != 200 || body != "oidc:ok:deployer" {
		t.Fatalf("valid rule: %d %q", code, body)
	}
	if code, _ := e.status(t, "npm", e.ciToken("x")); code != 403 {
		t.Fatalf("token only the skipped rules would admit: %d, want 403", code)
	}
	logs := e.logs.String()
	for _, name := range []string{"a-bad-json", "b-renamed", "files", "release"} {
		if !strings.Contains(logs, "rule="+name) {
			t.Errorf("skipped rule %s not logged:\n%s", name, logs)
		}
	}
	if strings.Count(logs, "runtime federation rule is not applied") != 4 {
		t.Errorf("want 4 skipped rules logged:\n%s", logs)
	}
}

// TestRuntimeFederationGuardsInternalIssuers: without
// allow_private_upstreams, keys of an issuer only runtime rules name are
// not fetched from an internal address, so its tokens are refused.
func TestRuntimeFederationGuardsInternalIssuers(t *testing.T) {
	e := newRuntimeFedEnv(t, false)
	e.create(t, "ci", specOf(t, e.ciRule("ci", "deployer")))
	e.apply(t)
	if code, _ := e.status(t, "npm", e.ciToken("deployer")); code != 401 {
		t.Fatalf("loopback issuer of a runtime rule: %d, want 401", code)
	}
	if n := e.ci.JWKSCalls(); n != 0 {
		t.Errorf("the guarded client reached the loopback issuer %d times", n)
	}
}

// TestRuntimeFederationLoadFailure: a store failure keeps the rules
// loaded, is logged once per distinct error, and the next load recovers.
func TestRuntimeFederationLoadFailure(t *testing.T) {
	e := newRuntimeFedEnv(t, true)
	e.create(t, "ci", specOf(t, e.ciRule("ci", "deployer")))
	e.apply(t)
	tok := e.ciToken("deployer")
	e.store.fail(errors.New("connection refused"), nil)
	for range 3 {
		if err := e.a.ApplyFederationRules(t.Context()); err == nil {
			t.Fatal("load with a failing store succeeded")
		}
	}
	if code, _ := e.status(t, "npm", tok); code != 200 {
		t.Fatalf("after failed loads: %d, want the previous rules", code)
	}
	if n := strings.Count(e.logs.String(), "load failed"); n != 1 {
		t.Errorf("failure logged %d times, want 1", n)
	}
	e.store.fail(nil, errors.New("list failed"))
	e.create(t, "ci2", specOf(t, e.ciRule("ci2", "other")))
	if err := e.a.ApplyFederationRules(t.Context()); err == nil {
		t.Fatal("load with a failing list succeeded")
	}
	e.store.fail(nil, nil)
	e.apply(t)
	if code, body := e.status(t, "npm", e.ciToken("other")); code != 200 || body != "oidc:ci2:other" {
		t.Fatalf("after recovery: %d %q", code, body)
	}
}

// TestRuntimeFederationPolls: Run picks up a rule written elsewhere within
// the poll interval, and its deletion too.
func TestRuntimeFederationPolls(t *testing.T) {
	e := newRuntimeFedEnv(t, true, func(o *Options) { o.RobotPollInterval = 10 * time.Millisecond })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	tok := e.ciToken("deployer")
	r := e.create(t, "ci", specOf(t, e.ciRule("ci", "deployer")))
	waitCode(t, e, tok, 200)
	if err := e.store.DeleteFederationRule(t.Context(), meta.FederationRuleWrite{Name: "ci", Version: r.Version, Actor: "admin", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	waitCode(t, e, tok, 401)
}

func waitCode(t *testing.T, e *runtimeFedEnv, tok string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, _ := e.status(t, "npm", tok)
		if code == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %d, want %d within 5s", code, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestApplyFederationRulesWithoutStore(t *testing.T) {
	a, err := New(Options{Config: testConfig(t, false, "")})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyFederationRules(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a.fed.Load() != nil {
		t.Error("a verifier without any rule")
	}
}
