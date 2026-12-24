package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// rolesStore is what the tests of tokens under role bindings need.
type rolesStore interface {
	personalStore
	meta.RoleBindings
}

// countingStore counts every read of the store that a token could cause,
// started and finished, and fails owner reads on demand.
type countingStore struct {
	rolesStore
	gens, reads atomic.Int64
	failOwners  atomic.Bool
}

func (s *countingStore) RobotTokenGeneration(ctx context.Context) (int64, error) {
	s.gens.Add(1)
	s.reads.Add(1)
	return s.rolesStore.RobotTokenGeneration(ctx)
}

func (s *countingStore) ListUnrevokedRobotTokens(ctx context.Context) ([]meta.RobotToken, int64, error) {
	s.reads.Add(1)
	return s.rolesStore.ListUnrevokedRobotTokens(ctx)
}

func (s *countingStore) ListRobotTokenOwners(ctx context.Context) ([]meta.RobotTokenOwner, error) {
	s.reads.Add(1)
	if s.failOwners.Load() {
		return nil, errStore
	}
	return s.rolesStore.ListRobotTokenOwners(ctx)
}

func (s *countingStore) GetRobotToken(ctx context.Context, name string) (meta.RobotToken, error) {
	s.reads.Add(1)
	return s.rolesStore.GetRobotToken(ctx, name)
}

func (s *countingStore) GetRobotTokenByDigest(ctx context.Context, d string) (meta.RobotToken, error) {
	s.reads.Add(1)
	return s.rolesStore.GetRobotTokenByDigest(ctx, d)
}

func (s *countingStore) GetUserRoles(ctx context.Context, id int64) (meta.User, meta.BoundRoles, error) {
	s.reads.Add(1)
	return s.rolesStore.GetUserRoles(ctx, id)
}

func (s *countingStore) GetUser(ctx context.Context, id int64) (meta.User, error) {
	s.reads.Add(1)
	return s.rolesStore.GetUser(ctx, id)
}

// newRolesEnv is newPersonalEnv with auth.repository_roles.enabled at on
// and the poll interval every.
func newRolesEnv(t testing.TB, store meta.RobotTokens, on bool, every time.Duration) *personalEnv {
	t.Helper()
	cfg := testConfig(t, false, "")
	cfg.Auth.RepositoryRoles.Enabled = on
	e := &personalEnv{clk: &clock{t: t0}, log: &syncLog{}}
	a, err := New(Options{Config: cfg, RobotTokens: store, Now: e.clk.now, FailureBurst: 1000, RobotPollInterval: every,
		Logger: slog.New(slog.NewJSONHandler(e.log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	return e
}

func bind(t testing.TB, s meta.RoleBindings, user int64, repo string, role meta.RepositoryRole) int64 {
	t.Helper()
	b, err := s.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.UserSubject(user), Repository: repo,
		Source: meta.RepositoryInFile, Role: role, CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return b.ID
}

func addLocal(t testing.TB, s meta.Users, name, role string) int64 {
	t.Helper()
	u, err := s.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: name, PasswordHash: "x", Role: role, CreatedAt: t0}) //nolint:gosec // a test fixture, not a credential.
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func mrg(repos, scopes string) meta.RobotGrant {
	return meta.RobotGrant{Repositories: strings.Fields(repos), Scopes: strings.Fields(scopes)}
}

// createGrants stores a token in the new form; owner 0 is a service token.
func createGrants(t testing.TB, s meta.RobotTokens, name, secret string, owner int64, paths []string, grants ...meta.RobotGrant) {
	t.Helper()
	if _, err := s.CreateRobotToken(t.Context(), meta.RobotToken{Name: name, SHA256: Hash(secret), Grants: grants, Paths: paths,
		CreatedAt: t0, CreatedBy: "ada", OwnerUserID: owner}); err != nil {
		t.Fatal(err)
	}
}

func bearerRequest(t testing.TB, method, secret string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "/", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	return r
}

// checkRights runs every check that reads a token's rights, Authorize,
// mayWrite (behind the writable guard), RequireAll and Identify, for the
// token secret: can is what it may do per repository, "read write delete";
// a repository it does not name is one it may do nothing on.
func checkRights(t *testing.T, a *Authenticator, secret string, can map[string]string, want TokenIdentity) {
	t.Helper()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	code := func(h http.Handler, method string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, bearerRequest(t, method, secret))
		return rec.Code
	}
	status := func(allowed bool) int {
		if allowed {
			return http.StatusOK
		}
		return http.StatusForbidden
	}
	e := a.robots.lookup(sha256.Sum256([]byte(secret)))
	if e == nil {
		t.Fatal("the token is not loaded")
	}
	everywhere := true
	for _, repo := range []string{"npm", "pypi", "other"} {
		has := func(s string) bool { return slices.Contains(strings.Fields(can[repo]), s) }
		for action, scope := range map[Action]string{ActionRead: "read", ActionWrite: "write", ActionDelete: "delete", ActionReplicate: "replicate", ActionAdmin: "admin"} {
			path := "@acme/x"
			if action == ActionReplicate {
				path = ""
			}
			if err := a.Authorize(Identity{e: e}, repo, action, path); (err == nil) != has(scope) {
				t.Errorf("Authorize %s %s: %v, want allowed %t", action, repo, err, has(scope))
			}
		}
		for _, m := range []string{http.MethodPut, http.MethodDelete} {
			if got, want := code(a.WritableMiddleware(repo, ok), m), status(has("write") || has("delete")); got != want {
				t.Errorf("mayWrite: %s %s = %d, want %d", m, repo, got, want)
			}
		}
		if got, want := code(a.Middleware(repo, ok), http.MethodGet), status(has("read")); got != want {
			t.Errorf("GET %s = %d, want %d", repo, got, want)
		}
		everywhere = everywhere && has("read")
	}
	if got, want := code(a.RequireAll(ok), http.MethodGet), status(everywhere); got != want {
		t.Errorf("RequireAll = %d, want %d", got, want)
	}
	got, err := a.Identify(bearerRequest(t, http.MethodGet, secret))
	want.Name, want.Robot, want.OwnerUserID = e.name, true, e.owner
	if err != nil || got != want {
		t.Errorf("Identify = %+v, %v; want %+v", got, err, want)
	}
}

const everything = "read write delete replicate admin"

// TestOwnerCap: in every check a personal token does what both it and its
// owner allow, in the old form and the new, and only with
// auth.repository_roles on do bindings and grants count.
func TestOwnerCap(t *testing.T) {
	for _, tt := range []struct {
		name string
		role string
		// bound are the owner's bindings, "repo role" each.
		bound []string
		// grants are the token's. The old form stores the first instead.
		grants  []meta.RobotGrant
		oldForm bool
		off     bool
		can     map[string]string
		id      TokenIdentity
		// refused is what the log says was left out, "" for no line.
		refused string
	}{
		{name: "publisher here, reader there", role: "none", bound: []string{"npm publisher", "pypi reader"},
			grants: []meta.RobotGrant{mrg("npm", "read write"), mrg("pypi", "read")},
			can:    map[string]string{"npm": "read write", "pypi": "read"}, id: TokenIdentity{Read: true, Write: true}},
		{name: "a grant is more than the binding", role: "none", bound: []string{"npm reader"},
			grants: []meta.RobotGrant{mrg("npm", "read write delete"), mrg("pypi", "read")},
			can:    map[string]string{"npm": "read"}, id: TokenIdentity{Read: true},
			refused: `["delete on npm","read on pypi","write on npm"]`},
		{name: "a token does not grow with its owner", role: "none", bound: []string{"npm maintainer", "pypi maintainer"},
			grants: []meta.RobotGrant{mrg("npm", "write")}, can: map[string]string{"npm": "write"}, id: TokenIdentity{Write: true}},
		{name: "every repository narrows to the bound ones", role: "none", bound: []string{"npm publisher"}, oldForm: true,
			grants: []meta.RobotGrant{mrg("*", "read write delete admin viewer replicate")},
			can:    map[string]string{"npm": "read write"}, id: TokenIdentity{Read: true, Write: true},
			refused: `["admin on *","delete on *","read on *","replicate on *","viewer on *","write on *"]`},
		{name: "old form, named", role: "none", bound: []string{"npm publisher"}, oldForm: true,
			grants: []meta.RobotGrant{mrg("npm pypi", "read write")}, can: map[string]string{"npm": "read write"},
			id: TokenIdentity{Read: true, Write: true}, refused: `["read on pypi","write on pypi"]`},
		{name: "viewer who publishes", role: "viewer", bound: []string{"npm publisher"},
			grants: []meta.RobotGrant{mrg("*", "read write viewer")},
			can:    map[string]string{"npm": "read write", "pypi": "read", "other": "read"},
			id:     TokenIdentity{Read: true, Write: true, Viewer: true}, refused: `["write on *"]`},
		{name: "viewer without bindings", role: "viewer", grants: []meta.RobotGrant{mrg("*", "read viewer")},
			can: map[string]string{"npm": "read", "pypi": "read", "other": "read"}, id: TokenIdentity{Read: true, Viewer: true, AllRepositories: true}},
		{name: "admin", role: "admin", bound: []string{"npm reader"}, grants: []meta.RobotGrant{mrg("*", "admin")},
			can: map[string]string{"npm": everything, "pypi": everything, "other": everything}, id: TokenIdentity{Admin: true, AllRepositories: true}},
		{name: "admin, write one read all", role: "admin", grants: []meta.RobotGrant{mrg("npm", "write"), mrg("*", "read")},
			can: map[string]string{"npm": "read write", "pypi": "read", "other": "read"}, id: TokenIdentity{Read: true, Write: true}},
		{name: "none without bindings", role: "none", grants: []meta.RobotGrant{mrg("npm", "read")}, refused: `["read on npm"]`},
		{name: "a binding the file does not back", role: "none", bound: []string{"other maintainer"}, grants: []meta.RobotGrant{mrg("other", "read")},
			refused: `["read on other"]`},

		{name: "off: bindings do not count", role: "viewer", bound: []string{"npm publisher"}, oldForm: true, off: true,
			grants: []meta.RobotGrant{mrg("*", "read write")},
			can:    map[string]string{"npm": "read", "pypi": "read", "other": "read"}, id: TokenIdentity{Read: true, AllRepositories: true},
			refused: `["write on *"]`},
		{name: "off: admin's old form", role: "admin", oldForm: true, off: true, grants: []meta.RobotGrant{mrg("npm", "read write")},
			can: map[string]string{"npm": "read write"}, id: TokenIdentity{Read: true, Write: true}},
		// What a previous release does with the new form, whose columns it
		// reads are empty.
		{name: "off: the new form grants nothing", role: "admin", off: true, grants: []meta.RobotGrant{mrg("*", "admin")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := testutil.NewStore()
			owner := addLocal(t, store, "bob", tt.role)
			for _, b := range tt.bound {
				repo, role, _ := strings.Cut(b, " ")
				bind(t, store, owner, repo, meta.RepositoryRole(role))
			}
			if tt.oldForm {
				tok := robot("tok", tokAda, tt.grants[0].Repositories, tt.grants[0].Scopes)
				tok.OwnerUserID = owner
				if _, err := store.CreateRobotToken(t.Context(), tok); err != nil {
					t.Fatal(err)
				}
			} else {
				createGrants(t, store, "tok", tokAda, owner, nil, tt.grants...)
			}
			e := newRolesEnv(t, store, !tt.off, 0)
			checkRights(t, e.a, tokAda, tt.can, tt.id)
			e.poll(t)
			log := e.log.String()
			if tt.refused == "" && strings.Contains(log, "personal token is limited") ||
				tt.refused != "" && (strings.Count(log, "personal token is limited") != 1 || !strings.Contains(log, `"refused":`+tt.refused)) {
				t.Errorf("log %s\nwant refused %s, once", log, tt.refused)
			}
		})
	}
}

// TestOwnerCapServiceToken: nothing caps a token without an owner, whatever
// bindings say, in either form.
func TestOwnerCapServiceToken(t *testing.T) {
	store := testutil.NewStore()
	bind(t, store, addLocal(t, store, "bob", "none"), "npm", meta.RepositoryReader)
	createOwned(t, store, "old", tokRobot, 0, "read", "write", "admin")
	createGrants(t, store, "new", tokAda, 0, nil, mrg("npm", "write"), mrg("pypi", "read"))
	e := newRolesEnv(t, store, true, 0)
	all := map[string]string{"npm": everything, "pypi": everything, "other": everything}
	checkRights(t, e.a, tokRobot, all, TokenIdentity{Read: true, Write: true, Admin: true, AllRepositories: true})
	checkRights(t, e.a, tokAda, map[string]string{"npm": "write", "pypi": "read"}, TokenIdentity{Read: true, Write: true})
	if strings.Contains(e.log.String(), "limited") {
		t.Errorf("a service token was limited: %s", e.log)
	}
}

// ownersOf answers owner reads with a fixed list.
type ownersOf struct {
	meta.RobotTokens
	owners []meta.RobotTokenOwner
}

func (s ownersOf) ListRobotTokenOwners(context.Context) ([]meta.RobotTokenOwner, error) {
	return s.owners, nil
}

// TestOwnerCapFailsClosed: an owner who is not among those read, or whose
// role this build does not know, gives a token nothing, whatever their
// bindings; the same for a role on a repository it does not know.
func TestOwnerCapFailsClosed(t *testing.T) {
	bound := func(role string) meta.BoundRoles {
		return meta.NewBoundRoles([]meta.RoleBinding{{Repository: "npm", Source: meta.RepositoryInFile, Role: meta.RepositoryRole(role)}})
	}
	for name, owners := range map[string][]meta.RobotTokenOwner{
		"missing":                 {{UserID: 99, Role: "admin", Bound: bound("maintainer")}},
		"nobody":                  nil,
		"unknown role":            {{UserID: 1, Role: "auditor", Bound: bound("maintainer")}},
		"no role":                 {{UserID: 1, Bound: bound("maintainer")}},
		"unknown repository role": {{UserID: 1, Role: "none", Bound: bound("owner")}},
	} {
		t.Run(name, func(t *testing.T) {
			store := testutil.NewStore()
			createGrants(t, store, "tok", tokAda, addLocal(t, store, "bob", "none"), nil, mrg("npm", "read write"), mrg("*", "read admin viewer"))
			e := newRolesEnv(t, ownersOf{store, owners}, true, 0)
			// AllRepositories says the token names "*": with no scope.
			checkRights(t, e.a, tokAda, nil, TokenIdentity{AllRepositories: true})
		})
	}
	if (OwnerRights{}).Holds("npm", "read") || NewOwnerRights("none", nil).Holds("*", "read") || NewOwnerRights("admin", nil).Holds("npm", "own") {
		t.Error("rights that hold nothing hold something")
	}
}

// TestOwnerCapPaths: the token's paths limit what is left of every grant.
func TestOwnerCapPaths(t *testing.T) {
	store := testutil.NewStore()
	owner := addLocal(t, store, "bob", "none")
	bind(t, store, owner, "npm", meta.RepositoryPublisher)
	bind(t, store, owner, "pypi", meta.RepositoryPublisher)
	createGrants(t, store, "tok", tokAda, owner, []string{"@acme/*"}, mrg("npm", "write"), mrg("pypi", "read"))
	e := newRolesEnv(t, store, true, 0)
	id := Identity{e: e.a.robots.lookup(sha256.Sum256([]byte(tokAda)))}
	for _, tt := range []struct {
		repo   string
		action Action
		path   string
		want   bool
	}{
		{"npm", ActionWrite, "@acme/x", true}, {"npm", ActionWrite, "lodash", false}, {"npm", ActionRead, "@acme/x", false},
		{"pypi", ActionRead, "@acme/x", true}, {"pypi", ActionRead, "lodash", false}, {"pypi", ActionWrite, "@acme/x", false},
	} {
		if err := e.a.Authorize(id, tt.repo, tt.action, tt.path); (err == nil) != tt.want {
			t.Errorf("%s %s %s: %v, want allowed %t", tt.action, tt.repo, tt.path, err, tt.want)
		}
	}
}

// TestOwnerCapGroup: reader on a group reads every member through it and
// nothing on a member's own URL; publishing through it needs the member.
func TestOwnerCapGroup(t *testing.T) {
	store := testutil.NewStore()
	// npm stands for the group and pypi for its writable member: the guards
	// do not look at a repository's type.
	reader, publisher := addLocal(t, store, "bob", "none"), addLocal(t, store, "pam", "none")
	bind(t, store, reader, "npm", meta.RepositoryReader)
	bind(t, store, publisher, "npm", meta.RepositoryReader)
	bind(t, store, publisher, "pypi", meta.RepositoryPublisher)
	createGrants(t, store, "bob", tokAda, reader, nil, mrg("npm pypi", "read write"))
	createGrants(t, store, "pam", tokRobot, publisher, nil, mrg("npm", "read"), mrg("pypi", "read write"))
	e := newRolesEnv(t, store, true, 0)
	member := e.a.WritableMiddleware("pypi", principalEcho)
	group := e.a.GroupMiddleware("npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) {
			r = r.Clone(WithReadAuthorized(r.Context(), "pypi", "npm"))
		}
		member.ServeHTTP(w, r)
	}))
	for _, tt := range []struct {
		what   string
		h      http.Handler
		method string
		secret string
		code   int
	}{
		{"reader through the group", group, http.MethodGet, tokAda, 200},
		{"reader on the member", member, http.MethodGet, tokAda, 403},
		{"reader publishes through the group", group, http.MethodPut, tokAda, 403},
		{"publisher through the group", group, http.MethodPut, tokRobot, 200},
		{"publisher on the member", member, http.MethodGet, tokRobot, 200},
	} {
		rec := httptest.NewRecorder()
		tt.h.ServeHTTP(rec, bearerRequest(t, tt.method, tt.secret))
		if rec.Code != tt.code {
			t.Errorf("%s = %d, want %d", tt.what, rec.Code, tt.code)
		}
	}
}

// testBindingRemoved is the exit test of slice 4: two replicas poll one
// store, a binding is removed, and a write with a token issued before is
// refused on both once each has finished one poll that began after the
// removal. Requests read nothing from the store.
func testBindingRemoved(t *testing.T, base rolesStore) {
	owner := addLocal(t, base, "bob", "none")
	kept := bind(t, base, owner, "pypi", meta.RepositoryReader)
	binding := bind(t, base, owner, "npm", meta.RepositoryPublisher)
	createGrants(t, base, "bob-ci", tokAda, owner, nil, mrg("npm", "read write"), mrg("pypi", "read"))

	// No poll is running: every read is a request's, and there is none.
	quiet := &countingStore{rolesStore: base}
	still := newRolesEnv(t, quiet, true, time.Hour)
	n := quiet.reads.Load()
	for range 200 {
		still.want(t, "publisher", tokAda, 200, 200)
		if _, err := still.a.Identify(bearerRequest(t, http.MethodGet, "stw_unknown")); err == nil {
			t.Fatal("an unknown token passed")
		}
	}
	if got := quiet.reads.Load(); got != n {
		t.Errorf("600 requests read the store %d times, want 0", got-n)
	}

	const every = 100 * time.Millisecond
	type replica struct {
		*personalEnv
		store *countingStore
	}
	var replicas []replica
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	for range 2 {
		r := replica{store: &countingStore{rolesStore: base}}
		r.personalEnv = newRolesEnv(t, r.store, true, every)
		r.want(t, "before", tokAda, 200, 200)
		replicas = append(replicas, r)
		go func() { r.a.Run(ctx); done <- struct{}{} }()
	}
	t.Cleanup(func() {
		cancel()
		<-done
		<-done
	})

	if _, err := base.DeleteRoleBinding(t.Context(), binding); err != nil {
		t.Fatal(err)
	}
	removed := time.Now()
	for i, r := range replicas {
		// The poll in flight may have read before the removal; the next one
		// has not, and it is over when the one after it begins.
		begun := r.store.gens.Load()
		for {
			polls := r.store.gens.Load() - begun
			code := r.code(t, http.MethodPut, tokAda)
			if code == http.StatusForbidden {
				t.Logf("replica %d refused the write %s after the removal, poll interval %s", i, time.Since(removed).Round(time.Millisecond), every)
				break
			}
			if polls > 2 || time.Since(removed) > time.Minute {
				t.Fatalf("replica %d: a write is still %d after %d polls, %s", i, code, polls, time.Since(removed))
			}
			time.Sleep(time.Millisecond)
		}
		checkRights(t, r.a, tokAda, map[string]string{"pypi": "read"}, TokenIdentity{Read: true})
	}

	// A failed owner read keeps the last set; the next good one applies.
	still.poll(t)
	still.want(t, "after a poll", tokAda, 403, 403)
	if _, err := base.DeleteRoleBinding(t.Context(), kept); err != nil {
		t.Fatal(err)
	}
	quiet.failOwners.Store(true)
	if err := still.a.ApplyRobotTokens(t.Context()); !errors.Is(err, errStore) {
		t.Errorf("failed owner read: %v", err)
	}
	checkRights(t, still.a, tokAda, map[string]string{"pypi": "read"}, TokenIdentity{Read: true})
	quiet.failOwners.Store(false)
	still.poll(t)
	checkRights(t, still.a, tokAda, nil, TokenIdentity{})
	// Each loss is logged: npm, then pypi.
	if n := strings.Count(still.log.String(), "personal token is limited"); n != 2 {
		t.Errorf("%d limit lines, want 2: %s", n, still.log)
	}
}

func TestBindingRemoved(t *testing.T) { testBindingRemoved(t, testutil.NewStore()) }

func TestBindingRemovedPostgres(t *testing.T) {
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	testBindingRemoved(t, openPostgres(t, dsn))
}

// TestBindingChangesOff: with auth.repository_roles off a changed binding
// rebuilds nothing.
func TestBindingChangesOff(t *testing.T) {
	store := testutil.NewStore()
	owner := addLocal(t, store, "vic", "viewer")
	createOwned(t, store, "vic", tokAda, owner, "read", "write")
	off, on := newRolesEnv(t, store, false, 0), newRolesEnv(t, store, true, 0)
	bind(t, store, owner, "npm", meta.RepositoryPublisher)
	set := off.a.robots.set.Load()
	off.poll(t)
	on.poll(t)
	if off.a.robots.set.Load() != set {
		t.Error("the set was rebuilt with the key off")
	}
	off.want(t, "off", tokAda, 200, 403)
	on.want(t, "on", tokAda, 200, 200)
}

// BenchmarkTokenReload measures what ADR 0063 asked slice 4 to: a poll of
// 5,000 personal tokens of 1,000 owners with 5,000 bindings on Postgres,
// when nothing changed and when a binding did.
//
//	go test ./internal/auth -run '^$' -bench TokenReload -benchtime 20x
func BenchmarkTokenReload(b *testing.B) {
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		b.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	const owners, perOwner = 1000, 5
	store := openPostgres(b, dsn)
	var files strings.Builder
	for i := range 50 {
		fmt.Fprintf(&files, "  - {name: r%d, format: npm, type: proxy, upstream: {url: \"https://registry.npmjs.org\"}}\n", i)
	}
	src := "version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n" + files.String() + "auth: {anonymous_read: true}\n"
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		b.Fatal(err)
	}
	cfg.Auth.RepositoryRoles.Enabled = true
	var binding int64
	for i := range owners {
		u := addLocal(b, store, fmt.Sprintf("u%d", i), "none")
		for j := range perOwner {
			repo := fmt.Sprintf("r%d", (i+j)%50)
			binding = bind(b, store, u, repo, meta.RepositoryPublisher)
			createGrants(b, store, fmt.Sprintf("t%d-%d", i, j), fmt.Sprintf("stw_%d_%d", i, j), u, nil, mrg(repo, "read write"))
		}
	}
	a, err := New(Options{Config: cfg, RobotTokens: store})
	if err != nil {
		b.Fatal(err)
	}
	if n := len(a.robots.set.Load().byDigest); n != owners*perOwner {
		b.Fatalf("%d tokens loaded", n)
	}
	poll := func(b *testing.B) {
		if err := a.ApplyRobotTokens(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("unchanged", func(b *testing.B) {
		for b.Loop() {
			poll(b)
		}
	})
	b.Run("binding changed", func(b *testing.B) {
		old, err := store.GetRoleBinding(b.Context(), binding)
		if err != nil {
			b.Fatal(err)
		}
		role := []meta.RepositoryRole{meta.RepositoryMaintainer, meta.RepositoryPublisher}
		for i := 0; b.Loop(); i++ {
			b.StopTimer()
			if _, err := store.DeleteRoleBinding(b.Context(), old.ID); err != nil {
				b.Fatal(err)
			}
			old.Role = role[i%2]
			if old, err = store.CreateRoleBinding(b.Context(), old); err != nil {
				b.Fatal(err)
			}
			binding = old.ID
			before := a.robots.set.Load()
			b.StartTimer()
			poll(b)
			if a.robots.set.Load() == before {
				b.Fatal("the set was not rebuilt")
			}
		}
	})
}
