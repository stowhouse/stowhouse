package server

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestRuntimeFederationAcrossReplicas runs two servers on one store: a
// runtime federation rule created on one admits its workloads there at
// once and on the other within the poll interval; deleted, they are
// refused there at once and on the other within the poll interval.
func TestRuntimeFederationAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	p := testutil.NewOIDCProvider(t, "unused", false)
	cfg := w.configWith(t, "public", closedAuth()+runtimeBlock(true))
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()
	const path = "/repository/npm/is-number/-/is-number-7.0.0.tgz"
	tok := p.MintWorkloadToken("stowhouse", testutil.KubernetesClaims("ci", "builder"))
	if code, _ := a.get(t, path, bearer(tok)...); code != http.StatusUnauthorized {
		t.Fatalf("before any rule: %d, want 401", code)
	}

	r, err := a.srv.Admin().CreateFederation(ctx, "alice", config.FederationRule{
		Name: "builder", Issuer: p.URL, Audience: "stowhouse",
		Claims:       map[string]config.ClaimPatterns{"sub": {"system:serviceaccount:ci:builder"}},
		Repositories: []string{"npm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := a.get(t, path, bearer(tok)...); code != http.StatusOK {
		t.Fatalf("writer replica right after create: %d %.200s", code, body)
	}
	if took := b.waitAuth(t, path, tok, http.StatusOK); took > 20*runtimePoll {
		t.Errorf("other replica took %s with a %s poll", took, runtimePoll)
	}
	if code, _ := b.get(t, "/repository/pypi/simple/six/", bearer(tok)...); code != http.StatusForbidden {
		t.Errorf("pypi under an npm-only rule: %d, want 403", code)
	}

	if err := a.srv.Admin().DeleteFederation(ctx, "bob", "builder", r.Version); err != nil {
		t.Fatal(err)
	}
	if code, _ := a.get(t, path, bearer(tok)...); code != http.StatusUnauthorized {
		t.Errorf("writer replica right after delete: %d, want 401", code)
	}
	if took := b.waitAuth(t, path, tok, http.StatusUnauthorized); took > 20*runtimePoll {
		t.Errorf("other replica took %s to refuse with a %s poll", took, runtimePoll)
	}
}

// TestShadowedRuntimeFederationRule: a runtime rule whose name the file
// later takes is not applied, is listed as shadowed, and can be deleted,
// so that removing the file rule again revives nothing.
func TestShadowedRuntimeFederationRule(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	p := testutil.NewOIDCProvider(t, "unused", false)
	const path = "/repository/npm/is-number/-/is-number-7.0.0.tgz"
	tok := p.MintWorkloadToken("stowhouse", testutil.KubernetesClaims("ci", "builder"))
	plain := w.configWith(t, "public", closedAuth()+runtimeBlock(true))

	// A broad runtime rule "ci" admits the builder.
	a := start(t, fakeOptions(plain, store))
	a.waitReady(t)
	if _, err := a.srv.Admin().CreateFederation(t.Context(), "alice", config.FederationRule{
		Name: "ci", Issuer: p.URL, Audience: "stowhouse",
		Claims:       map[string]config.ClaimPatterns{"sub": {"system:serviceaccount:ci:*"}},
		Repositories: []string{"npm"},
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := a.get(t, path, bearer(tok)...); code != http.StatusOK {
		t.Fatalf("runtime rule: %d", code)
	}

	// The file takes the name "ci" with a narrower rule: the runtime rule
	// is shadowed, not applied.
	shadowing := w.configWith(t, "public", `auth:
  tokens:
    - {name: ci, sha256: `+auth.Hash(tokenCI)+`, repositories: ["*"]}
  federation:
    - name: ci
      issuer: "`+p.URL+`"
      audience: stowhouse
      claims: {sub: "system:serviceaccount:ci:other"}
      repositories: [npm]
`+runtimeBlock(true))
	b := start(t, fakeOptions(shadowing, store))
	b.waitReady(t)
	if code, _ := b.get(t, path, bearer(tok)...); code != http.StatusForbidden {
		t.Fatalf("token only the shadowed runtime rule admits: %d, want 403", code)
	}
	list, err := b.srv.Admin().ListFederation(t.Context())
	if err != nil || len(list) != 2 || list[0].Source != admin.SourceFile || !list[1].Shadowed || list[1].Problem == "" {
		t.Fatalf("list = %+v, %v; want the file rule and the shadowed runtime one", list, err)
	}
	if err := b.srv.Admin().DeleteFederation(t.Context(), "bob", "ci", list[1].Version); err != nil {
		t.Fatalf("delete the shadowed runtime rule: %v", err)
	}
	if err := b.srv.Admin().DeleteFederation(t.Context(), "bob", "ci", list[1].Version); !errors.Is(err, admin.ErrFederationReadOnly) {
		t.Fatalf("delete again, only the file rule left: %v, want ErrFederationReadOnly", err)
	}

	// The file rule is removed again: nothing revives.
	c := start(t, fakeOptions(plain, store))
	c.waitReady(t)
	if code, _ := c.get(t, path, bearer(tok)...); code != http.StatusUnauthorized {
		t.Fatalf("after the file rule is removed: %d, want 401 (the runtime rule is gone)", code)
	}
}
