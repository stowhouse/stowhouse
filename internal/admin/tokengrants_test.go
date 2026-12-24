package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// newRolesEnv is newUserEnv with auth.repository_roles on, three more
// repositories in the file, and runtime repositories at runtime.
func newRolesEnv(t *testing.T, runtime bool) *tokenEnv {
	t.Helper()
	e := newTokenEnv(t)
	src := strings.Replace(tokenBase, "auth:\n", `  - {name: pypi, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}}
  - {name: files, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: secret, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
auth:
`, 1)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	// The key needs the UI, which these tests do not.
	cfg.Auth.RepositoryRoles.Enabled = true
	cfg.RuntimeRepositories.Enabled = runtime
	e.svc, err = New(Options{Config: cfg, Store: e.store.Store, Tokens: e.store, TokenAuthority: e.auth, Audit: e.audit,
		Users: e.store.Store, RoleBindings: e.store.Store, Now: func() time.Time { return tokenNow }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *tokenEnv) bind(t *testing.T, user int64, repo string, role meta.RepositoryRole) int64 {
	t.Helper()
	b, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.UserSubject(user), Source: meta.RepositoryInFile,
		Repository: repo, Role: role, CreatedAt: tokenNow, CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return b.ID
}

func grantOf(repos, scopes string) meta.RobotGrant {
	return meta.RobotGrant{Repositories: strings.Fields(repos), Scopes: strings.Fields(scopes)}
}

// problems is err as "path: message" lines.
func problems(err error) []string {
	var out []string
	for _, fe := range configErrors(err) {
		out = append(out, fe.Path+": "+fe.Msg)
	}
	return out
}

// TestMintMatrix: what each kind of user may put on a personal token, how
// it is stored, and where a refusal points.
func TestMintMatrix(t *testing.T) {
	old := func(repos, scopes string) TokenSpec {
		return TokenSpec{Repositories: strings.Fields(repos), Scopes: strings.Fields(scopes)}
	}
	with := func(gs ...meta.RobotGrant) TokenSpec { return TokenSpec{Grants: gs} }
	for _, tt := range []struct {
		name  string
		role  string
		bound string // "repo role, repo role"
		spec  TokenSpec
		// refused are the problems, each a prefix of one; none: minted.
		refused []string
		// oldForm is whether the token is stored in the old form.
		oldForm bool
	}{
		{name: "admin", role: "admin", spec: old("*", "read write delete admin replicate"), oldForm: true},
		{name: "admin, grants", role: "admin", spec: with(grantOf("npm", "write"), grantOf("*", "read"))},
		{name: "admin, a repository not there yet", role: "admin", spec: old("later", "write"), oldForm: true},
		{name: "viewer reads all", role: "viewer", spec: old("*", "read viewer")},
		{name: "viewer writes", role: "viewer", spec: old("*", "read write admin replicate"),
			refused: []string{"scopes[1]: you do not hold", "scopes[2]: \"admin\" is more", "scopes[3]: \"replicate\" is more"}},
		{name: "viewer who publishes", role: "viewer", bound: "npm publisher", spec: with(grantOf("npm", "write"), grantOf("*", "read viewer"))},
		{name: "viewer who publishes, everywhere", role: "viewer", bound: "npm publisher", spec: old("*", "write"), refused: []string{"scopes[0]: you do not hold"}},
		{name: "viewer who publishes, elsewhere", role: "viewer", bound: "npm publisher", spec: with(grantOf("npm pypi files", "read write")),
			refused: []string{`grants[0].scopes[1]: "write" is more than your role allows on "pypi", "files"`}},
		{name: "none, publisher", role: "none", bound: "npm publisher", spec: old("npm", "read write")},
		{name: "none, write one read another", role: "none", bound: "npm publisher, pypi reader", spec: with(grantOf("npm", "read write"), grantOf("pypi", "read"))},
		{name: "none, maintainer", role: "none", bound: "npm maintainer", spec: old("npm", "read write delete")},
		{name: "none, over the role", role: "none", bound: "npm publisher, pypi reader", spec: with(grantOf("npm", "write delete"), grantOf("pypi", "read write")),
			refused: []string{`grants[0].scopes[1]: "delete" is more`, `grants[1].scopes[1]: "write" is more`}},
		{name: "none, everywhere", role: "none", bound: "npm maintainer", spec: old("*", "read"), refused: []string{"repositories[0]: you have no role on every repository"}},
		{name: "none, viewer and admin", role: "none", bound: "npm maintainer", spec: old("npm", "viewer admin replicate"),
			refused: []string{`scopes[0]: "viewer" is more`, `scopes[1]: "admin" is more`, `scopes[2]: "replicate" is more`}},
		{name: "none, viewer everywhere", role: "none", bound: "npm maintainer", spec: old("*", "viewer"),
			refused: []string{"repositories[0]: you have no role on every", `scopes[0]: "viewer" is more`}},
		{name: "none, another repository", role: "none", bound: "npm maintainer", spec: with(grantOf("npm secret", "read")),
			refused: []string{`grants[0].repositories[1]: you have no role on a repository "secret"`}},
		{name: "none, no binding", role: "none", spec: old("npm", "read"), refused: []string{"repositories[0]: you have no role"}},
		{name: "none, a binding that grants nothing", role: "none", bound: "gone maintainer", spec: old("gone", "read"), refused: []string{"repositories[0]: you have no role"}},
		{name: "unknown scope", role: "none", bound: "npm maintainer", spec: old("npm", "own"), refused: []string{"scopes[0]: must be"}},
		{name: "nothing", role: "none", bound: "npm maintainer", spec: TokenSpec{}, refused: []string{"repositories: required", "scopes: must not be empty"}},
		{name: "no grants", role: "admin", spec: TokenSpec{Grants: []meta.RobotGrant{}}, refused: []string{"grants: must not be empty"}},
		{name: "both forms", role: "admin", spec: TokenSpec{Repositories: []string{"npm"}, Grants: []meta.RobotGrant{grantOf("npm", "read")}}, refused: []string{"grants: set grants, or"}},
		{name: "an empty grant", role: "admin", spec: with(grantOf("npm", "read"), grantOf("", "")), refused: []string{"grants[1].repositories: required", "grants[1].scopes: must not"}},
		{name: "one name problem, not one per grant", role: "admin", spec: TokenSpec{Name: "Bad", Paths: []string{"/x"}, Grants: []meta.RobotGrant{grantOf("npm", "read"), grantOf("pypi", "read")}},
			refused: []string{"name: ", "paths[0]: "}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newRolesEnv(t, true)
			user := e.addUser(t, "bob", tt.role)
			for b := range strings.SplitSeq(tt.bound, ", ") {
				if repo, role, ok := strings.Cut(b, " "); ok {
					e.bind(t, user, repo, meta.RepositoryRole(role))
				}
			}
			spec := tt.spec
			spec.OwnerUserID = user
			if spec.Name == "" {
				spec.Name = "bob-ci"
			}
			ct, err := e.svc.CreateToken(t.Context(), "local:bob", spec)
			if len(tt.refused) > 0 {
				got := problems(err)
				ok := errors.Is(err, config.ErrInvalid) && len(got) == len(tt.refused)
				for i := range got {
					ok = ok && strings.HasPrefix(got[i], tt.refused[i])
				}
				if !ok {
					t.Errorf("err = %q\nwant %q", got, tt.refused)
				}
				if ts, _, err := e.store.ListRobotTokens(t.Context()); err != nil || len(ts) != 0 || len(e.audit.events) != 0 {
					t.Errorf("a refused token left %+v, %v and %d audit events", ts, err, len(e.audit.events))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.store.GetRobotToken(t.Context(), "bob-ci")
			if err != nil || got.OwnerUserID != user || !reflect.DeepEqual(got, ct.Token) {
				t.Fatalf("stored %+v, %v; answered %+v", got, err, ct.Token)
			}
			want := spec.Grants
			if want == nil && !tt.oldForm {
				want = []meta.RobotGrant{{Repositories: spec.Repositories, Scopes: spec.Scopes}}
			}
			if tt.oldForm {
				if len(got.Grants) != 0 || !reflect.DeepEqual(got.Repositories, spec.Repositories) || !reflect.DeepEqual(got.Scopes, spec.Scopes) {
					t.Errorf("stored %+v, want the old form", got)
				}
			} else if !reflect.DeepEqual(got.Grants, want) || len(got.Repositories) != 0 || len(got.Scopes) != 0 {
				t.Errorf("stored %+v, want grants %+v", got, want)
			}
		})
	}
}

// TestMintUnknownRepository: someone without a role on a repository gets
// the same answer whether it exists or not, also where the configuration
// alone would tell them apart.
func TestMintUnknownRepository(t *testing.T) {
	for _, runtime := range []bool{false, true} {
		e := newRolesEnv(t, runtime)
		user := e.addUser(t, "bob", "none")
		e.bind(t, user, "npm", meta.RepositoryPublisher)
		answer := func(repo string) string {
			_, err := e.svc.CreateToken(t.Context(), "local:bob", TokenSpec{Name: "x", OwnerUserID: user,
				Grants: []meta.RobotGrant{grantOf("npm "+repo, "read write delete viewer")}})
			return strings.ReplaceAll(fmt.Sprint(problems(err)), repo, "REPO")
		}
		exists := answer("secret")
		for _, repo := range []string{"no-such", "NOT/a-name"} {
			if got := answer(repo); got != exists || !strings.Contains(got, "no role on a repository") {
				t.Errorf("runtime %t: %q answers %s, an existing repository %s", runtime, repo, got, exists)
			}
		}
	}
}

// TestMintReadsNow: the owner's bindings count as they are when the token
// is minted, and a disabled or missing owner mints nothing.
func TestMintReadsNow(t *testing.T) {
	e := newRolesEnv(t, true)
	user := e.addUser(t, "bob", "none")
	b := e.bind(t, user, "npm", meta.RepositoryPublisher)
	mint := func(name string, owner int64) error {
		_, err := e.svc.CreateToken(t.Context(), "local:bob", TokenSpec{Name: name, Repositories: []string{"npm"}, Scopes: []string{"write"}, OwnerUserID: owner})
		return err
	}
	if err := mint("first", user); err != nil {
		t.Fatal(err)
	}
	if err := mint("ghost", 99); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("missing owner: %v", err)
	}
	if _, err := e.store.DeleteRoleBinding(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if err := mint("second", user); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("after the binding is gone: %v", err)
	}
	if _, err := e.store.DisableUser(t.Context(), user, tokenNow); err != nil {
		t.Fatal(err)
	}
	if err := mint("third", user); !errors.Is(err, ErrOwnerDisabled) {
		t.Errorf("disabled owner: %v", err)
	}
	e.svc.roles = nil
	if err := mint("fourth", user); !errors.Is(err, errNoUsers) {
		t.Errorf("no user store: %v", err)
	}
}

// TestMintGrantsService: a service token may have grants, which its owner's
// absence does not limit; with the key off nobody's may.
func TestMintGrantsService(t *testing.T) {
	spec := TokenSpec{Name: "svc", Grants: []meta.RobotGrant{grantOf("npm", "write"), grantOf("*", "read")}}
	ct, err := newRolesEnv(t, true).svc.CreateToken(t.Context(), "ops", spec)
	if err != nil || ct.Token.OwnerUserID != 0 || !reflect.DeepEqual(ct.Token.Grants, spec.Grants) {
		t.Errorf("service token = %+v, %v", ct.Token, err)
	}
	if _, err := newUserEnv(t).svc.CreateToken(t.Context(), "ops", spec); len(problems(err)) != 1 || !strings.HasPrefix(problems(err)[0], "grants: needs auth.repository_roles.enabled") {
		t.Errorf("key off: %v", err)
	}
}

// TestAuditGrants: the audit event of a token with grants says what they
// are, in the log line and in the row, on create and revoke.
func TestAuditGrants(t *testing.T) {
	e := newRolesEnv(t, true)
	user := e.addUser(t, "bob", "none")
	e.bind(t, user, "npm", meta.RepositoryPublisher)
	e.bind(t, user, "files", meta.RepositoryPublisher)
	e.bind(t, user, "pypi", meta.RepositoryReader)
	if _, err := e.svc.CreateToken(t.Context(), "local:bob", TokenSpec{Name: "bob-ci", OwnerUserID: user,
		Grants: []meta.RobotGrant{grantOf("npm files", "read write"), grantOf("pypi", "read")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RevokeToken(t.Context(), "local:bob", "bob-ci"); err != nil {
		t.Fatal(err)
	}
	if len(e.audit.events) != 2 {
		t.Fatalf("%d events, want 2", len(e.audit.events))
	}
	for _, ev := range e.audit.events {
		if want := "grants=npm,files:read,write;pypi:read paths= owner_user_id=1"; ev.Reason != want {
			t.Errorf("%s reason %q, want %q", ev.Action, ev.Reason, want)
		}
		var b strings.Builder
		slog.New(slog.NewJSONHandler(&b, nil)).LogAttrs(t.Context(), slog.LevelInfo, "x", ev.Attrs...)
		var line struct {
			Grants []meta.RobotGrant
			Scopes any
		}
		if err := json.Unmarshal([]byte(b.String()), &line); err != nil || len(line.Grants) != 2 || line.Grants[1].Repositories[0] != "pypi" || line.Scopes != nil {
			t.Errorf("%s line %s, %v", ev.Action, b.String(), err)
		}
	}
}
