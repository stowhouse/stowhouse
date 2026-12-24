package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// liveEnv is a service whose tokens an Authenticator accepts, with runtime
// repositories and auth.repository_roles on.
type liveEnv struct {
	svc   *Service
	store *testutil.Store
	a     *auth.Authenticator
	cfg   *config.Config
}

func newLiveEnv(t *testing.T) *liveEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(strings.Replace(base, "auth: {anonymous_read: true}",
		"auth:\n  repository_roles: {enabled: true}\n  tokens:\n    - {name: ops, sha256: 0000000000000000000000000000000000000000000000000000000000000000, repositories: [\"*\"]}\nserver: {base_url: \"https://stowhouse.example.com\"}\nui: {enabled: true, local_users: {enabled: true}}", 1)))
	if err != nil {
		t.Fatal(err)
	}
	e := &liveEnv{store: testutil.NewStore(), cfg: cfg}
	now := func() time.Time { return tokenNow }
	if e.a, err = auth.New(auth.Options{Config: cfg, RobotTokens: e.store, Now: now}); err != nil {
		t.Fatal(err)
	}
	if e.svc, err = New(Options{Config: cfg, Store: e.store, Applier: &countingApplier{}, Resolver: resolver, Tokens: e.store,
		TokenAuthority: e.a, Audit: &fakeAuditor{}, Users: e.store, RoleBindings: e.store, Now: now}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *liveEnv) code(t *testing.T, repo, method, secret string) int {
	r := httptest.NewRequestWithContext(t.Context(), method, "/", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	rec := httptest.NewRecorder()
	e.a.WritableMiddleware(repo, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(rec, r)
	return rec.Code
}

func (e *liveEnv) user(t *testing.T, name, role string) int64 {
	u, err := e.store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: name, PasswordHash: "x", Role: role, CreatedAt: tokenNow.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// TestDeleteRepositoryAppliesTokens: a repository created again under a
// deleted one's name is not open to the tokens of who was bound to that.
func TestDeleteRepositoryAppliesTokens(t *testing.T) {
	e := newLiveEnv(t)
	ctx := t.Context()
	r, err := e.svc.Create(ctx, "ada", npmRepo("r", "https://registry.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	bob := e.user(t, "bob", meta.UserRoleNone)
	if _, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "r", UserID: bob, Role: meta.RepositoryPublisher}); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.CreateToken(ctx, "local:bob", TokenSpec{Name: "b", Repositories: []string{"r"}, Scopes: []string{"write"}, OwnerUserID: bob})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.code(t, "r", http.MethodPut, c.Secret); got != http.StatusOK {
		t.Fatalf("before = %d", got)
	}
	if err := e.svc.Delete(ctx, "ada", "r", r.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Create(ctx, "ada", npmRepo("r", "https://registry.example.com")); err != nil {
		t.Fatal(err)
	}
	if got := e.code(t, "r", http.MethodPut, c.Secret); got != http.StatusForbidden {
		t.Errorf("the new repository = %d, want 403", got)
	}
}

// TestOwnTokenLimits: what bounds the tokens of someone who is not an
// admin, and the names nobody, or they, may not take.
func TestOwnTokenLimits(t *testing.T) {
	e := newLiveEnv(t)
	ctx := t.Context()
	e.cfg.UI.OIDC = &config.OIDC{Issuer: "https://idp.example"}
	if _, err := e.store.UpsertSSOUser(ctx, meta.User{Issuer: "https://idp.example", Subject: "someone", Role: meta.UserRoleViewer}, tokenNow); err != nil {
		t.Fatal(err)
	}
	e.cfg.UI.LDAP = &config.LDAP{Name: "corp"}
	if _, err := e.store.UpsertSSOUser(ctx, meta.User{Issuer: "ldap:corp", Subject: "somebody", Role: meta.UserRoleViewer}, tokenNow); err != nil {
		t.Fatal(err)
	}
	vic, ada := e.user(t, "vic", meta.UserRoleViewer), e.user(t, "ada", meta.UserRoleAdmin)
	paths := make([]string, 7000)
	for i := range paths {
		paths[i] = fmt.Sprintf("p%d", i)
	}
	grants := func(n int) []meta.RobotGrant {
		out := make([]meta.RobotGrant, n)
		for i := range out {
			out[i] = grantOf("*", "read")
		}
		return out
	}
	for _, tt := range []struct {
		what  string
		owner int64
		spec  TokenSpec
		want  string // The problem's path; "": minted.
	}{
		{"many paths", vic, TokenSpec{Name: "a", Repositories: []string{"*"}, Scopes: []string{"read"}, Paths: paths}, "paths"},
		{"some paths", vic, TokenSpec{Name: "b", Repositories: []string{"*"}, Scopes: []string{"read"}, Paths: paths[:maxOwnTokenPaths]}, ""},
		{"many grants", ada, TokenSpec{Name: "c", Grants: grants(maxTokenGrants + 1)}, "grants"},
		{"an admin's paths and grants", ada, TokenSpec{Name: "d", Grants: grants(maxTokenGrants), Paths: paths}, ""},
		{"system", ada, TokenSpec{Name: "system", Repositories: []string{"*"}, Scopes: []string{"read"}}, "name"},
		{"a person's subject", vic, TokenSpec{Name: "someone", Repositories: []string{"*"}, Scopes: []string{"read"}}, "name"},
		{"a person's in the directory", vic, TokenSpec{Name: "somebody", Repositories: []string{"*"}, Scopes: []string{"read"}}, "name"},
	} {
		tt.spec.OwnerUserID = tt.owner
		start := time.Now()
		_, err := e.svc.CreateToken(ctx, "x", tt.spec)
		var fe *config.FieldError
		if tt.want == "" && err != nil || tt.want != "" && (!errors.As(err, &fe) || fe.Path != tt.want) {
			t.Errorf("%s: %v, want a problem at %q", tt.what, err, tt.want)
		}
		// Quadratic checks took minutes.
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %s", tt.what, d)
		}
	}
	mint := func(i int) error {
		_, err := e.svc.CreateToken(ctx, "local:vic", TokenSpec{Name: fmt.Sprintf("n%d", i), Repositories: []string{"*"}, Scopes: []string{"read"}, OwnerUserID: vic})
		return err
	}
	for i := range maxOwnTokens - 1 { // They have one already.
		if err := mint(i); err != nil {
			t.Fatal(err)
		}
	}
	if err := mint(maxOwnTokens); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("one more token: %v", err)
	}
	if _, err := e.svc.RevokeToken(ctx, "local:vic", "n0"); err != nil {
		t.Fatal(err)
	}
	if err := mint(maxOwnTokens); err != nil {
		t.Errorf("after revoking one: %v", err)
	}
}

// TestGroupWithStrongerBinding: a repository does not become a group while
// someone is bound to more than reader on it.
func TestGroupWithStrongerBinding(t *testing.T) {
	e := newLiveEnv(t)
	ctx := t.Context()
	member, err := e.svc.Create(ctx, "ada", npmRepo("m", "https://registry.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.svc.Create(ctx, "ada", npmRepo("r", "https://registry.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	bob := e.user(t, "bob", meta.UserRoleNone)
	b, err := e.svc.CreateRoleBinding(ctx, "ada", RoleBindingSpec{Repository: "r", UserID: bob, Role: meta.RepositoryPublisher})
	if err != nil {
		t.Fatal(err)
	}
	group := config.Repository{Name: "r", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{member.Config.Name}}}
	_, err = e.svc.Update(ctx, "ada", "r", r.Version, group)
	if err == nil || fieldPath(t, err) != "type" {
		t.Fatalf("with a publisher: %v, want a problem at type", err)
	}
	if _, err := e.svc.SetRoleBindingRole(ctx, "ada", b.ID, meta.RepositoryReader); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(ctx, "ada", "r", r.Version, group); err != nil {
		t.Errorf("with a reader: %v", err)
	}
}

// TestMintFromOlderSession: a session from before its user was promoted
// mints what its own role allows, no more.
func TestMintFromOlderSession(t *testing.T) {
	e := newLiveEnv(t)
	ada := e.user(t, "ada", meta.UserRoleAdmin)
	for i, tt := range []struct {
		role, scope string
		ok          bool
	}{
		{meta.UserRoleViewer, "admin", false}, {meta.UserRoleViewer, "read", true},
		{meta.UserRoleNone, "read", false}, {meta.UserRoleAdmin, "admin", true},
	} {
		_, err := e.svc.CreateToken(t.Context(), "local:ada", TokenSpec{Name: fmt.Sprintf("t%d", i), Repositories: []string{"*"},
			Scopes: []string{tt.scope}, OwnerUserID: ada, OwnerRole: tt.role})
		if tt.ok != (err == nil) || err != nil && !errors.Is(err, config.ErrInvalid) {
			t.Errorf("a %s session, scope %s: %v", tt.role, tt.scope, err)
		}
	}
}

// TestPersonalTokenNotVEXSender: a rule trusts the VEX documents of a token by
// its name (ADR 0101), so nobody may give that name to a token of their own.
func TestPersonalTokenNotVEXSender(t *testing.T) {
	e := newLiveEnv(t)
	ctx := t.Context()
	e.cfg.Policy.Rules = append(e.cfg.Policy.Rules, config.Rule{Name: "vulnerabilities", Type: config.RuleVulnerability,
		Params: &config.VulnerabilityParams{VEXFrom: []string{"security-team"}}})
	ada := e.user(t, "ada", meta.UserRoleAdmin)
	spec := TokenSpec{Name: "security-team", Repositories: []string{"*"}, Scopes: []string{"write"}, OwnerUserID: ada}
	_, err := e.svc.CreateToken(ctx, "local:ada", spec)
	if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), "VEX") {
		t.Errorf("a personal token of the trusted name = %v, want it refused", err)
	}
	spec.Name = "security-team-2"
	if _, err := e.svc.CreateToken(ctx, "local:ada", spec); err != nil {
		t.Errorf("another name: %v", err)
	}
	spec.Name, spec.OwnerUserID = "security-team", 0
	if _, err := e.svc.CreateToken(ctx, "local:ada", spec); err != nil {
		t.Errorf("a service token: %v", err)
	}
}
