package admin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// federationBase trusts one issuer in the file, rule "k8s".
const federationBase = `
version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
auth:
  federation:
    - {name: k8s, issuer: "https://k8s.internal.example.com", audience: stowhouse, repositories: [npm], claims: {sub: "system:serviceaccount:ci:builder"}}
`

// fedStoreFail lets a test fail the store's federation operations.
type fedStoreFail struct {
	*testutil.Store
	listErr, historyErr, writeErr error
}

func (s *fedStoreFail) ListFederationRules(ctx context.Context) ([]meta.FederationRule, int64, error) {
	if s.listErr != nil {
		return nil, 0, s.listErr
	}
	return s.Store.ListFederationRules(ctx)
}

func (s *fedStoreFail) ListFederationRuleChanges(ctx context.Context, name string, limit int) ([]meta.FederationRuleChange, error) {
	if s.historyErr != nil {
		return nil, s.historyErr
	}
	return s.Store.ListFederationRuleChanges(ctx, name, limit)
}

func (s *fedStoreFail) CreateFederationRule(ctx context.Context, w meta.FederationRuleWrite) (meta.FederationRule, error) {
	if s.writeErr != nil {
		return meta.FederationRule{}, s.writeErr
	}
	return s.Store.CreateFederationRule(ctx, w)
}

type fakeFedAuthority struct {
	applied int
	err     error
}

func (f *fakeFedAuthority) ApplyFederationRules(context.Context) error {
	f.applied++
	return f.err
}

type fedEnv struct {
	s     *Service
	store *fedStoreFail
	auth  *fakeFedAuthority
	audit *fakeAuditor
}

func newFedService(t *testing.T, extra string) *fedEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(federationBase + extra))
	if err != nil {
		t.Fatal(err)
	}
	e := &fedEnv{store: &fedStoreFail{Store: testutil.NewStore()}, auth: &fakeFedAuthority{}, audit: &fakeAuditor{}}
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	e.s, err = New(Options{Config: cfg, Resolver: fakeResolver{
		"issuer.example.com":       "93.184.215.20",
		"keys.example.com":         "93.184.215.21",
		"internal.example.com":     "10.1.2.3",
		"k8s.internal.example.com": "10.9.9.9",
	}, Now: func() time.Time { return now }, Federation: e.store, FederationAuthority: e.auth, Audit: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func ciRule(name string) config.FederationRule {
	return config.FederationRule{Name: name, Issuer: "https://issuer.example.com", Audience: "stowhouse",
		Claims: map[string]config.ClaimPatterns{"sub": {"deployer"}}, Repositories: []string{"npm"}, Scopes: []string{"read", "write"}}
}

func TestFederationCRUD(t *testing.T) {
	e := newFedService(t, "")
	ctx := t.Context()
	r, err := e.s.CreateFederation(ctx, "alice", ciRule("ci"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != SourceRuntime || r.Version != 1 || r.CreatedBy != "alice" || r.Config.MaxTokenLifetime.Std() != time.Hour {
		t.Fatalf("created = %+v", r)
	}
	if e.auth.applied != 1 || len(e.audit.events) != 1 || e.audit.events[0].Action != meta.ActionFederationCreate ||
		e.audit.actors[0] != "alice" || !strings.Contains(e.audit.events[0].Reason, "claims=sub=deployer") ||
		e.audit.events[0].Coordinates.Ecosystem != meta.AuditEcosystemFederation {
		t.Fatalf("applied %d, audit %+v %v", e.auth.applied, e.audit.events, e.audit.actors)
	}
	if _, err := e.s.CreateFederation(ctx, "alice", ciRule("ci")); !errors.Is(err, ErrFederationConflict) || !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate create: %v", err)
	}

	list, err := e.s.ListFederation(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "k8s" || list[0].Source != SourceFile || list[1].Name != "ci" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if got, err := e.s.GetFederation(ctx, "k8s"); err != nil || got.Source != SourceFile {
		t.Fatalf("get file rule = %+v, %v", got, err)
	}
	if got, err := e.s.GetFederation(ctx, "ci"); err != nil || got.Version != 1 || got.Problem != "" {
		t.Fatalf("get runtime rule = %+v, %v", got, err)
	}
	if _, err := e.s.GetFederation(ctx, "nope"); !errors.Is(err, ErrFederationNotFound) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing: %v", err)
	}

	upd := ciRule("")
	upd.Claims["sub"] = config.ClaimPatterns{"deployer", "releaser"}
	if _, err := e.s.UpdateFederation(ctx, "bob", "ci", 7, upd); !errors.Is(err, ErrFederationConflict) {
		t.Fatalf("stale update: %v", err)
	}
	r, err = e.s.UpdateFederation(ctx, "bob", "ci", 1, upd)
	if err != nil || r.Version != 2 || r.Name != "ci" || r.UpdatedBy != "bob" || len(r.Config.Claims["sub"]) != 2 {
		t.Fatalf("updated = %+v, %v", r, err)
	}
	// Retried with the old version, the same update was applied already:
	// it succeeds and writes nothing. A different one is still stale.
	if again, err := e.s.UpdateFederation(ctx, "carol", "ci", 1, upd); err != nil || again.Version != 2 || again.UpdatedBy != "bob" {
		t.Fatalf("stale update already applied = %+v, %v", again, err)
	}
	if _, err := e.s.UpdateFederation(ctx, "carol", "ci", 1, ciRule("")); !errors.Is(err, ErrFederationConflict) {
		t.Fatalf("stale different update: %v", err)
	}
	if _, err := e.s.UpdateFederation(ctx, "bob", "missing", 1, ciRule("missing")); !errors.Is(err, ErrFederationNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if _, err := e.s.UpdateFederation(ctx, "bob", "ci", 2, ciRule("renamed")); fieldOf(err) != "name" {
		t.Fatalf("rename: %v", err)
	}
	if _, err := e.s.UpdateFederation(ctx, "bob", "k8s", 1, ciRule("k8s")); !errors.Is(err, ErrFederationReadOnly) || !errors.Is(err, ErrReadOnly) {
		t.Fatalf("update file rule: %v", err)
	}
	if err := e.s.DeleteFederation(ctx, "carol", "k8s", 1); !errors.Is(err, ErrFederationReadOnly) {
		t.Fatalf("delete file rule: %v", err)
	}
	if err := e.s.DeleteFederation(ctx, "carol", "ci", 1); !errors.Is(err, ErrFederationConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := e.s.DeleteFederation(ctx, "carol", "ci", 2); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteFederation(ctx, "carol", "ci", 2); !errors.Is(err, ErrFederationNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if e.auth.applied != 3 || len(e.audit.events) != 3 || e.audit.events[2].Action != meta.ActionFederationDelete || e.audit.events[2].Reason != "" {
		t.Fatalf("applied %d, audit %+v", e.auth.applied, e.audit.events)
	}

	hist, err := e.s.FederationHistory(ctx, "ci", 0)
	if err != nil || len(hist) != 3 || hist[0].Action != meta.ChangeDelete || hist[0].Actor != "carol" ||
		hist[2].Action != meta.ChangeCreate || hist[2].Config.Name != "ci" {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	if hist, err := e.s.FederationHistory(ctx, "never", 0); err != nil || hist == nil || len(hist) != 0 {
		t.Fatalf("history of nothing = %#v, %v", hist, err)
	}
}

func fieldOf(err error) string {
	if fe, ok := errors.AsType[*config.FieldError](err); ok {
		return fe.Path
	}
	return ""
}

func TestFederationValidation(t *testing.T) {
	e := newFedService(t, "")
	ctx := t.Context()
	internal := ciRule("internal")
	internal.Issuer = "https://internal.example.com"
	keys := ciRule("keys")
	keys.JWKSURL = "https://internal.example.com/jwks"
	shared := ciRule("shared")
	shared.Issuer = "https://k8s.internal.example.com" // the file's issuer: not checked
	shared.Claims = map[string]config.ClaimPatterns{"sub": {"system:serviceaccount:ci:other"}}
	for _, tc := range []struct {
		name  string
		rule  config.FederationRule
		field string
	}{
		{"file name", ciRule("k8s"), "name"},
		{"jwks_file", func() config.FederationRule { r := ciRule("f"); r.JWKSFile = "/etc/passwd"; return r }(), "jwks_file"},
		{"no claims", func() config.FederationRule { r := ciRule("c"); r.Claims = nil; return r }(), "claims"},
		{"internal issuer", internal, "issuer"},
		{"internal jwks_url", keys, "jwks_url"},
	} {
		if _, err := e.s.CreateFederation(ctx, "alice", tc.rule); fieldOf(err) != tc.field || !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s: %v, want an error on %q", tc.name, err, tc.field)
		}
	}
	if _, err := e.s.CreateFederation(ctx, "alice", shared); err != nil {
		t.Errorf("rule on the file's (internal) issuer: %v", err)
	}
	if e.auth.applied != 1 {
		t.Errorf("applied %d times, want 1 (only the valid write)", e.auth.applied)
	}

	// allow_private_upstreams lifts the address check.
	open := newFedService(t, "runtime_repositories: {allow_private_upstreams: true}\n")
	if _, err := open.s.CreateFederation(ctx, "alice", internal); err != nil {
		t.Errorf("internal issuer with allow_private_upstreams: %v", err)
	}
}

// TestFederationProblems: stored rules that no longer validate are listed
// with their Problem and are not counted among the others a new rule is
// checked against.
func TestFederationProblems(t *testing.T) {
	e := newFedService(t, "")
	ctx := t.Context()
	write := func(name, spec string) {
		t.Helper()
		if _, err := e.store.Store.CreateFederationRule(ctx, meta.FederationRuleWrite{Name: name, Spec: []byte(spec), Actor: "x", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	write("a-undecodable", `{"name": "a-undecodable", "nope": 1}`)
	write("b-renamed", `{"name": "other"}`)
	write("k8s", `{"name": "k8s", "issuer": "https://issuer.example.com", "audience": "stowhouse", "claims": {"sub": "x"}, "repositories": ["npm"], "scopes": ["read"]}`)
	list, err := e.s.ListFederation(ctx)
	if err != nil || len(list) != 4 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	for _, r := range list[1:] {
		if r.Problem == "" {
			t.Errorf("stored rule %s has no problem", r.Name)
		}
	}
	if list[1].Shadowed || list[2].Shadowed || !list[3].Shadowed {
		t.Errorf("shadowed = %v %v %v, want only the stored k8s", list[1].Shadowed, list[2].Shadowed, list[3].Shadowed)
	}
	// The file hides the runtime rule of its name.
	if got, err := e.s.GetFederation(ctx, "k8s"); err != nil || got.Source != SourceFile {
		t.Errorf("get k8s = %+v, %v", got, err)
	}
	if got, err := e.s.GetFederation(ctx, "b-renamed"); err != nil || !strings.Contains(got.Problem, "stored under") {
		t.Errorf("get renamed = %+v, %v", got, err)
	}
	// The shadowed stored rule can be deleted, so it cannot revive when
	// the file rule goes; then only the file rule is left, read-only.
	if err := e.s.DeleteFederation(ctx, "carol", "k8s", list[3].Version); err != nil {
		t.Errorf("delete the shadowed rule: %v", err)
	}
	if err := e.s.DeleteFederation(ctx, "carol", "k8s", list[3].Version); !errors.Is(err, ErrFederationReadOnly) {
		t.Errorf("delete again: %v, want ErrFederationReadOnly", err)
	}
	out, err := e.s.ExportFederation(ctx)
	if err != nil || !strings.Contains(string(out), "# not exported: runtime federation rule \"a-undecodable\"") ||
		!strings.Contains(string(out), "name: other") {
		t.Errorf("export = %s, %v", out, err)
	}
}

func TestFederationExport(t *testing.T) {
	e := newFedService(t, "")
	ctx := t.Context()
	if out, err := e.s.ExportFederation(ctx); err != nil || string(out) != "auth:\n  federation: []\n" {
		t.Fatalf("empty export = %q, %v", out, err)
	}
	if _, err := e.s.CreateFederation(ctx, "alice", ciRule("ci")); err != nil {
		t.Fatal(err)
	}
	out, err := e.s.ExportFederation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(strings.NewReader(federationBase + strings.TrimPrefix(string(out), "auth:\n  federation:\n")))
	if err != nil || len(cfg.Auth.Federation) != 2 {
		t.Fatalf("export does not paste into the file: %v\n%s", err, out)
	}
}

func TestFederationStoreErrors(t *testing.T) {
	e := newFedService(t, "")
	ctx := t.Context()
	boom := errors.New("boom")
	e.store.listErr = boom
	if _, err := e.s.ListFederation(ctx); !errors.Is(err, boom) {
		t.Errorf("list: %v", err)
	}
	if _, err := e.s.GetFederation(ctx, "ci"); !errors.Is(err, boom) {
		t.Errorf("get: %v", err)
	}
	if _, err := e.s.CreateFederation(ctx, "alice", ciRule("ci")); !errors.Is(err, boom) {
		t.Errorf("create: %v", err)
	}
	if _, err := e.s.ExportFederation(ctx); !errors.Is(err, boom) {
		t.Errorf("export: %v", err)
	}
	e.store.listErr = nil
	e.store.historyErr = boom
	if _, err := e.s.FederationHistory(ctx, "ci", 0); !errors.Is(err, boom) {
		t.Errorf("history: %v", err)
	}
	e.store.writeErr = boom
	if _, err := e.s.CreateFederation(ctx, "alice", ciRule("ci")); !errors.Is(err, boom) || errors.Is(err, ErrConflict) {
		t.Errorf("create write: %v", err)
	}
	if _, err := e.s.CreateFederation(ctx, "", ciRule("ci")); err == nil {
		t.Error("write without an actor")
	}

	// A failing apply and audit are logged, not returned: the write stands.
	e.store.writeErr = nil
	e.auth.err = boom
	e.audit.err = boom
	if _, err := e.s.CreateFederation(ctx, "alice", ciRule("ci")); err != nil {
		t.Errorf("create with a failing apply: %v", err)
	}
}

func TestFederationWithoutStore(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(federationBase))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.ListFederation(ctx); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	if _, err := s.GetFederation(ctx, "k8s"); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	if _, err := s.CreateFederation(ctx, "a", ciRule("ci")); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	if _, err := s.UpdateFederation(ctx, "a", "ci", 1, ciRule("ci")); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	if err := s.DeleteFederation(ctx, "a", "ci", 1); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	if _, err := s.FederationHistory(ctx, "ci", 0); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	if _, err := s.ExportFederation(ctx); !errors.Is(err, errNoFederation) {
		t.Error(err)
	}
	// Without an authority or an auditor a write still works.
	s, err = New(Options{Config: cfg, Federation: testutil.NewStore(), Resolver: fakeResolver{"issuer.example.com": "93.184.215.20"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFederation(ctx, "a", ciRule("ci")); err != nil {
		t.Fatal(err)
	}
}
