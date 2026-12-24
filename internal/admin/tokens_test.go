package admin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// tokenBase is a configuration with one inline token, "ops".
//
//nolint:gosec // A test configuration; the digest is zeros, not a credential.
const tokenBase = `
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
  tokens:
    - {name: ops, sha256: 0000000000000000000000000000000000000000000000000000000000000000, repositories: ["*"]}
`

// fakeAuthority records what the service tells the authenticator.
type fakeAuthority struct {
	fileNames []string
	applied   int
	forgotten []string
	applyErr  error
}

func (f *fakeAuthority) FileTokenNamed(name string) bool {
	for _, n := range f.fileNames {
		if n == name {
			return true
		}
	}
	return false
}

func (f *fakeAuthority) ApplyRobotTokens(context.Context) error {
	f.applied++
	return f.applyErr
}

func (f *fakeAuthority) ForgetRobotToken(d string) { f.forgotten = append(f.forgotten, d) }

// fakeAuditor records activities.
type fakeAuditor struct {
	events []audit.Activity
	actors []string
	err    error
}

func (f *fakeAuditor) Activity(_ context.Context, req audit.Request, a audit.Activity) error {
	f.events = append(f.events, a)
	f.actors = append(f.actors, req.Principal)
	return f.err
}

// tokenStore lets a test fail the store's token operations.
type tokenStore struct {
	*testutil.Store
	createErr, listErr, getErr, revokeErr error
}

func (s *tokenStore) CreateRobotToken(ctx context.Context, t meta.RobotToken) (meta.RobotToken, error) {
	if s.createErr != nil {
		return meta.RobotToken{}, s.createErr
	}
	return s.Store.CreateRobotToken(ctx, t)
}

func (s *tokenStore) ListRobotTokens(ctx context.Context) ([]meta.RobotToken, int64, error) {
	if s.listErr != nil {
		return nil, 0, s.listErr
	}
	return s.Store.ListRobotTokens(ctx)
}

func (s *tokenStore) GetRobotToken(ctx context.Context, name string) (meta.RobotToken, error) {
	if s.getErr != nil {
		return meta.RobotToken{}, s.getErr
	}
	return s.Store.GetRobotToken(ctx, name)
}

func (s *tokenStore) RevokeRobotToken(ctx context.Context, name string, at time.Time) (meta.RobotToken, error) {
	if s.revokeErr != nil {
		return meta.RobotToken{}, s.revokeErr
	}
	return s.Store.RevokeRobotToken(ctx, name, at)
}

var tokenNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

type tokenEnv struct {
	svc   *Service
	store *tokenStore
	auth  *fakeAuthority
	audit *fakeAuditor
}

func newTokenEnv(t *testing.T) *tokenEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(tokenBase))
	if err != nil {
		t.Fatal(err)
	}
	e := &tokenEnv{store: &tokenStore{Store: testutil.NewStore()}, auth: &fakeAuthority{fileNames: []string{"from-file"}}, audit: &fakeAuditor{}}
	e.svc, err = New(Options{Config: cfg, Tokens: e.store, TokenAuthority: e.auth, Audit: e.audit, Now: func() time.Time { return tokenNow }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCreateToken(t *testing.T) {
	e := newTokenEnv(t)
	ctx := t.Context()
	spec := TokenSpec{Name: "ci", Repositories: []string{"npm"}, Scopes: []string{"read", "write"}, Paths: []string{"@acme/*"}, ExpiresAt: tokenNow.Add(time.Hour)}
	ct, err := e.svc.CreateToken(ctx, "alice", spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct.Secret, auth.TokenPrefix) || ct.Token.SHA256 != auth.Hash(ct.Secret) {
		t.Errorf("secret %q does not match digest", ct.Secret)
	}
	if ct.Token.CreatedBy != "alice" || !ct.Token.CreatedAt.Equal(tokenNow) || !ct.Token.ExpiresAt.Equal(tokenNow.Add(time.Hour)) {
		t.Errorf("token %+v", ct.Token)
	}
	if e.auth.applied != 1 {
		t.Errorf("applied %d times", e.auth.applied)
	}
	if len(e.audit.events) != 1 || e.audit.events[0].Action != meta.ActionTokenCreate || e.audit.actors[0] != "alice" ||
		e.audit.events[0].Coordinates.Name != "ci" || !strings.Contains(e.audit.events[0].Reason, "scopes=read,write") ||
		!strings.Contains(e.audit.events[0].Reason, "expires_at=") || strings.Contains(e.audit.events[0].Reason, ct.Token.SHA256) {
		t.Errorf("audit %+v", e.audit.events)
	}
	// Without paths: stored empty.
	ct2, err := e.svc.CreateToken(ctx, "alice", TokenSpec{Name: "ci2", Repositories: []string{"*"}, Scopes: []string{"read"}})
	if err != nil || ct2.Token.Paths == nil || len(ct2.Token.Paths) != 0 || ct2.Secret == ct.Secret {
		t.Errorf("second token %+v, %v", ct2.Token, err)
	}
	// The name is taken, and stays taken once revoked.
	if _, err := e.svc.CreateToken(ctx, "alice", spec); !errors.Is(err, ErrTokenConflict) || !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := e.svc.RevokeToken(ctx, "bob", "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateToken(ctx, "alice", spec); !errors.Is(err, ErrTokenConflict) {
		t.Errorf("reuse of a revoked name: %v", err)
	}
}

func TestCreateTokenInvalid(t *testing.T) {
	e := newTokenEnv(t)
	for _, tt := range []struct {
		name  string
		spec  TokenSpec
		field string
	}{
		{"bad name", TokenSpec{Name: "CI!", Repositories: []string{"npm"}, Scopes: []string{"read"}}, "name"},
		{"inline token's name", TokenSpec{Name: "ops", Repositories: []string{"npm"}, Scopes: []string{"read"}}, "name"},
		{"tokens file name", TokenSpec{Name: "from-file", Repositories: []string{"npm"}, Scopes: []string{"read"}}, "name"},
		{"anonymous", TokenSpec{Name: auth.Anonymous, Repositories: []string{"npm"}, Scopes: []string{"read"}}, "name"},
		{"no repositories", TokenSpec{Name: "ci", Scopes: []string{"read"}}, "repositories"},
		{"unknown repository", TokenSpec{Name: "ci", Repositories: []string{"nope"}, Scopes: []string{"read"}}, "repositories[0]"},
		{"no scopes", TokenSpec{Name: "ci", Repositories: []string{"npm"}}, "scopes"},
		{"unknown scope", TokenSpec{Name: "ci", Repositories: []string{"npm"}, Scopes: []string{"read", "own"}}, "scopes[1]"},
		{"admin not on every repository", TokenSpec{Name: "ci", Repositories: []string{"npm"}, Scopes: []string{"admin"}}, "scopes[0]"},
		{"bad path", TokenSpec{Name: "ci", Repositories: []string{"npm"}, Scopes: []string{"write"}, Paths: []string{"a//b"}}, "paths[0]"},
		{"expired", TokenSpec{Name: "ci", Repositories: []string{"npm"}, Scopes: []string{"read"}, ExpiresAt: tokenNow}, "expires_at"},
	} {
		_, err := e.svc.CreateToken(t.Context(), "alice", tt.spec)
		var fe *config.FieldError
		if !errors.Is(err, config.ErrInvalid) || !errors.As(err, &fe) || fe.Path != tt.field {
			t.Errorf("%s: %v, want a field error on %s", tt.name, err, tt.field)
		}
	}
	if len(e.audit.events) != 0 || e.auth.applied != 0 {
		t.Error("an invalid token was applied or audited")
	}
	if _, err := e.svc.CreateToken(t.Context(), "", TokenSpec{Name: "ci"}); err == nil {
		t.Error("create without an actor")
	}
}

func TestRevokeToken(t *testing.T) {
	e := newTokenEnv(t)
	ctx := t.Context()
	ct, err := e.svc.CreateToken(ctx, "alice", TokenSpec{Name: "ci", Repositories: []string{"npm"}, Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.RevokeToken(ctx, "bob", "ci")
	if err != nil || !got.RevokedAt.Equal(tokenNow) {
		t.Fatalf("revoke = %+v, %v", got, err)
	}
	if len(e.auth.forgotten) != 1 || e.auth.forgotten[0] != ct.Token.SHA256 || e.auth.applied != 2 {
		t.Errorf("authority %+v", e.auth)
	}
	if len(e.audit.events) != 2 || e.audit.events[1].Action != meta.ActionTokenRevoke || e.audit.actors[1] != "bob" {
		t.Errorf("audit %+v %v", e.audit.events, e.audit.actors)
	}
	// Idempotent: no second write, forget or audit.
	again, err := e.svc.RevokeToken(ctx, "carol", "ci")
	if err != nil || !again.RevokedAt.Equal(tokenNow) || len(e.audit.events) != 2 || len(e.auth.forgotten) != 1 {
		t.Errorf("second revoke = %+v, %v", again, err)
	}
	if _, err := e.svc.RevokeToken(ctx, "bob", "nope"); !errors.Is(err, ErrTokenNotFound) || !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if _, err := e.svc.RevokeToken(ctx, "", "ci"); err == nil {
		t.Error("revoke without an actor")
	}
}

func TestListAndGetTokens(t *testing.T) {
	e := newTokenEnv(t)
	ctx := t.Context()
	for _, n := range []string{"b", "a"} {
		if _, err := e.svc.CreateToken(ctx, "alice", TokenSpec{Name: n, Repositories: []string{"*"}, Scopes: []string{"read"}}); err != nil {
			t.Fatal(err)
		}
	}
	ts, err := e.svc.ListTokens(ctx)
	if err != nil || len(ts) != 2 || ts[0].Name != "a" {
		t.Errorf("list = %+v, %v", ts, err)
	}
	if got, err := e.svc.GetToken(ctx, "b"); err != nil || got.Name != "b" {
		t.Errorf("get = %+v, %v", got, err)
	}
	if _, err := e.svc.GetToken(ctx, "zzz"); !errors.Is(err, ErrTokenNotFound) {
		t.Errorf("get unknown: %v", err)
	}
}

func TestTokenStoreFailures(t *testing.T) {
	e := newTokenEnv(t)
	ctx := t.Context()
	boom := errors.New("db down")
	e.store.createErr, e.store.listErr, e.store.getErr = boom, boom, boom
	spec := TokenSpec{Name: "ci", Repositories: []string{"*"}, Scopes: []string{"read"}}
	if _, err := e.svc.CreateToken(ctx, "alice", spec); !errors.Is(err, boom) || errors.Is(err, ErrConflict) {
		t.Errorf("create: %v", err)
	}
	if _, err := e.svc.ListTokens(ctx); !errors.Is(err, boom) {
		t.Errorf("list: %v", err)
	}
	if _, err := e.svc.GetToken(ctx, "ci"); !errors.Is(err, boom) || errors.Is(err, ErrNotFound) {
		t.Errorf("get: %v", err)
	}
	if _, err := e.svc.RevokeToken(ctx, "bob", "ci"); !errors.Is(err, boom) {
		t.Errorf("revoke get: %v", err)
	}
	e.store.createErr, e.store.listErr, e.store.getErr = nil, nil, nil

	// A failed apply or audit is logged; the write stands.
	e.auth.applyErr, e.audit.err = boom, boom
	if _, err := e.svc.CreateToken(ctx, "alice", spec); err != nil {
		t.Errorf("create with apply and audit failing: %v", err)
	}
	e.store.revokeErr = boom
	if _, err := e.svc.RevokeToken(ctx, "bob", "ci"); !errors.Is(err, boom) {
		t.Errorf("revoke: %v", err)
	}
}

func TestTokensUnavailable(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(tokenBase))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.CreateToken(ctx, "a", TokenSpec{}); !errors.Is(err, errNoTokens) {
		t.Error(err)
	}
	if _, err := s.ListTokens(ctx); !errors.Is(err, errNoTokens) {
		t.Error(err)
	}
	if _, err := s.GetToken(ctx, "x"); !errors.Is(err, errNoTokens) {
		t.Error(err)
	}
	if _, err := s.RevokeToken(ctx, "a", "x"); !errors.Is(err, errNoTokens) {
		t.Error(err)
	}
	// Without an authority or auditor the writes still work.
	s, err = New(Options{Config: cfg, Tokens: testutil.NewStore(), Now: func() time.Time { return tokenNow }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateToken(ctx, "alice", TokenSpec{Name: "ci", Repositories: []string{"*"}, Scopes: []string{"read"}}); err != nil {
		t.Error(err)
	}
	if _, err := s.RevokeToken(ctx, "alice", "ci"); err != nil {
		t.Error(err)
	}
}
