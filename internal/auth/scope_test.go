package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	tokAdmin     = "stw_admin_only_token"
	tokReadAdmin = "stw_read_and_admin_token"
	tokWriteOnly = "stw_write_only_token"
	tokViewer    = "stw_viewer_only_token"
)

// scopeTokens adds an admin-only token, a read+admin token and a
// write-only token to testConfig's "all" (default scopes, so [read]) and
// "npm-only".
func scopeTokens() string {
	return "    - {name: admin-only, sha256: " + Hash(tokAdmin) + ", repositories: [\"*\"], scopes: [admin]}\n" +
		"    - {name: read-admin, sha256: " + Hash(tokReadAdmin) + ", repositories: [\"*\"], scopes: [read, admin]}\n" +
		"    - {name: write-only, sha256: " + Hash(tokWriteOnly) + ", repositories: [\"*\"], scopes: [write]}\n" +
		"    - {name: viewer-only, sha256: " + Hash(tokViewer) + ", repositories: [\"*\"], scopes: [viewer]}\n"
}

// TestReadScope checks that repository reads and the metrics endpoint need
// the read scope or admin (which implies it): a write-only token is
// refused, a token without scopes in the file reads as before (default
// [read]).
func TestReadScope(t *testing.T) {
	obs := newObserver()
	a, err := New(Options{Config: testConfig(t, false, scopeTokens()), Observer: obs})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, tok string
		repo, all int
	}{
		{"default scopes", tokAll, 200, 200},
		{"admin only", tokAdmin, 200, 200},
		{"read and admin", tokReadAdmin, 200, 200},
		{"write only", tokWriteOnly, 403, 403},
	} {
		if rec := do(t, a.Middleware("npm", principalEcho), "", "Bearer "+tt.tok); rec.Code != tt.repo {
			t.Errorf("%s: repository read = %d, want %d", tt.name, rec.Code, tt.repo)
		}
		if rec := do(t, a.RequireAll(principalEcho), "", "Bearer "+tt.tok); rec.Code != tt.all {
			t.Errorf("%s: metrics = %d, want %d", tt.name, rec.Code, tt.all)
		}
	}
	if obs.failure("npm/"+ReasonForbidden) != 1 || obs.failure("/"+ReasonForbidden) != 1 {
		t.Errorf("failures %v, want one npm/forbidden and one /forbidden", obs.failures)
	}

	// With anonymous read on, a write-only token is treated like a token
	// not granted the repository: served under its own name.
	b, err := New(Options{Config: testConfig(t, true, scopeTokens())})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(t, b.Middleware("npm", principalEcho), "", "Bearer "+tokWriteOnly); rec.Code != 200 || rec.Body.String() != "write-only" {
		t.Errorf("anonymous read, write-only token: %d %q", rec.Code, rec.Body.String())
	}
}

// TestViewerScopeGrantsNoRepositoryAction checks that the viewer scope,
// which grants the admin API's reads, grants no repository action: a
// viewer-only token may neither read a repository nor the metrics.
func TestViewerScopeGrantsNoRepositoryAction(t *testing.T) {
	a, err := New(Options{Config: testConfig(t, false, scopeTokens())})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(t, a.Middleware("npm", principalEcho), "", "Bearer "+tokViewer); rec.Code != http.StatusForbidden {
		t.Errorf("repository read with a viewer token = %d, want 403", rec.Code)
	}
	if rec := do(t, a.RequireAll(principalEcho), "", "Bearer "+tokViewer); rec.Code != http.StatusForbidden {
		t.Errorf("metrics with a viewer token = %d, want 403", rec.Code)
	}
}

func TestIdentify(t *testing.T) {
	obs := newObserver()
	a, err := New(Options{Config: testConfig(t, true, scopeTokens()), Observer: obs, FailureBurst: 2})
	if err != nil {
		t.Fatal(err)
	}
	identify := func(authz string) (TokenIdentity, error) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/me", nil)
		req.RemoteAddr = "192.0.2.7:1234"
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		return a.Identify(req)
	}
	for _, tt := range []struct {
		tok  string
		want TokenIdentity
	}{
		{tokAll, TokenIdentity{Name: "all", Read: true, AllRepositories: true}},
		{tokNPM, TokenIdentity{Name: "npm-only", Read: true}},
		{tokAdmin, TokenIdentity{Name: "admin-only", Admin: true, AllRepositories: true}},
		{tokReadAdmin, TokenIdentity{Name: "read-admin", Read: true, Admin: true, AllRepositories: true}},
		{tokViewer, TokenIdentity{Name: "viewer-only", Viewer: true, AllRepositories: true}},
	} {
		if got, err := identify("Bearer " + tt.tok); err != nil || got != tt.want {
			t.Errorf("Identify(%s) = %+v, %v; want %+v", tt.want.Name, got, err, tt.want)
		}
	}
	// No credentials is not a failure, even with anonymous read on: the
	// admin API decides.
	if _, err := identify(""); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("no credentials: %v", err)
	}
	if _, err := identify("Bearer stw_wrong"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("unknown token: %v", err)
	}
	if _, err := identify("Basic %%%"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("malformed: %v", err)
	}
	// The failure budget (2) is spent: even a valid token is now refused.
	var rl *RateLimitedError
	if _, err := identify("Bearer " + tokAdmin); !errors.As(err, &rl) || rl.RetryAfter() == "" {
		t.Errorf("after the failure budget: %v, want *RateLimitedError", err)
	}
	if obs.failure("/"+ReasonInvalid) != 1 || obs.failure("/"+ReasonMalformed) != 1 || obs.failure("/"+ReasonRateLimited) != 1 {
		t.Errorf("failures %v", obs.failures)
	}
	a.ObserveForbidden()
	if obs.failure("/"+ReasonForbidden) != 1 {
		t.Errorf("ObserveForbidden not observed: %v", obs.failures)
	}
}
