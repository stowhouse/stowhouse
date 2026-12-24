package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const day = 24 * time.Hour

// personalStore is what the tests of personal tokens need of a store.
type personalStore interface {
	meta.RobotTokens
	meta.Users
}

// ownersStore counts and fails owner reads.
type ownersStore struct {
	personalStore
	reads atomic.Int64
	fail  atomic.Bool
}

func (s *ownersStore) ListRobotTokenOwners(ctx context.Context) ([]meta.RobotTokenOwner, error) {
	s.reads.Add(1)
	if s.fail.Load() {
		return nil, errStore
	}
	return s.personalStore.ListRobotTokenOwners(ctx)
}

// personalEnv is an Authenticator (one replica) with its clock and log.
type personalEnv struct {
	a   *Authenticator
	clk *clock
	log *syncLog
}

// newPersonalEnv builds a replica over store with the owner idle timeout
// idle (0: off). It does not poll; tests call ApplyRobotTokens, which is
// what each poll does.
func newPersonalEnv(t *testing.T, store meta.RobotTokens, clk *clock, idle time.Duration) *personalEnv {
	t.Helper()
	cfg := testConfig(t, false, "")
	cfg.Auth.PersonalTokenOwnerIdleTimeout = config.Duration(idle)
	e := &personalEnv{clk: clk, log: &syncLog{}}
	a, err := New(Options{Config: cfg, RobotTokens: store, Now: clk.now, FailureBurst: 1000,
		Logger: slog.New(slog.NewJSONHandler(e.log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	return e
}

func (e *personalEnv) poll(t *testing.T) {
	t.Helper()
	if err := e.a.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// code is the status of a request with method to hosted repository npm.
func (e *personalEnv) code(t *testing.T, method, tok string) int {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	e.a.WritableMiddleware("npm", principalEcho).ServeHTTP(rec, req)
	return rec.Code
}

func (e *personalEnv) want(t *testing.T, what, tok string, read, write int) {
	t.Helper()
	if got := e.code(t, http.MethodGet, tok); got != read {
		t.Errorf("%s: read = %d, want %d", what, got, read)
	}
	if got := e.code(t, http.MethodPut, tok); got != write {
		t.Errorf("%s: write = %d, want %d", what, got, write)
	}
}

func signIn(t *testing.T, s meta.Users, role string, at time.Time) meta.User {
	t.Helper()
	u, err := s.UpsertSSOUser(t.Context(), meta.User{Issuer: "https://idp.example", Subject: "ada", Role: role}, at)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func createOwned(t *testing.T, s meta.RobotTokens, name, secret string, owner int64, scopes ...string) {
	t.Helper()
	tok := robot(name, secret, []string{"*"}, scopes)
	tok.OwnerUserID = owner
	if _, err := s.CreateRobotToken(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
}

func TestPersonalTokenScope(t *testing.T) {
	all := []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete, config.ScopeAdmin, config.ScopeViewer, config.ScopeReplicate}
	for role, want := range map[string]string{
		meta.UserRoleAdmin: "read write delete admin viewer replicate", meta.UserRoleViewer: "read viewer", "": "", "owner": "",
	} {
		var got []string
		for _, s := range all {
			if PersonalTokenScope(role, s) {
				got = append(got, s)
			}
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("role %q may carry %q, want %q", role, g, want)
		}
	}
}

const (
	tokAda      = "stw_ada_read_write"
	tokAdaAdmin = "stw_ada_admin"
)

// testPersonalCap: a demotion recorded at sign-in reaches every replica at
// its next poll, with no token created or revoked, and a promotion gives
// the scopes back (threat model row 11).
func testPersonalCap(t *testing.T, store personalStore) {
	clk := &clock{t: t0}
	ada := signIn(t, store, meta.UserRoleAdmin, t0)
	createOwned(t, store, "ada-ci", tokAda, ada.ID, "read", "write")
	createOwned(t, store, "ada-admin", tokAdaAdmin, ada.ID, "admin")
	createOwned(t, store, "svc", tokRobot, 0, "read", "write", "admin")
	r1, r2 := newPersonalEnv(t, store, clk, 0), newPersonalEnv(t, store, clk, 0)
	for _, r := range []*personalEnv{r1, r2} {
		r.want(t, "admin's token", tokAda, 200, 200)
		r.want(t, "admin's admin token", tokAdaAdmin, 200, 200)
	}

	signIn(t, store, meta.UserRoleViewer, t0.Add(time.Hour))
	for _, r := range []*personalEnv{r1, r2} {
		r.poll(t)
		r.want(t, "demoted", tokAda, 200, 403)
		// The cap takes scopes away and never adds one admin implied.
		r.want(t, "demoted admin scope", tokAdaAdmin, 403, 403)
		r.want(t, "service token", tokRobot, 200, 200)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+tokAdaAdmin)
		if id, err := r.a.Identify(req); err != nil || id.Admin || id.OwnerUserID != ada.ID {
			t.Errorf("Identify after demotion = %+v, %v; want no admin", id, err)
		}
		r.poll(t)
		if n := strings.Count(r.log.String(), "auth: personal token is limited"); n != 2 {
			t.Errorf("limits logged %d times, want once per token: %s", n, r.log)
		}
		if !strings.Contains(r.log.String(), `"token":"ada-ci","owner_user_id":1,"role":"viewer","refused_scopes":["write"]`) {
			t.Errorf("the limit does not say what and why: %s", r.log)
		}
	}

	signIn(t, store, meta.UserRoleAdmin, t0.Add(2*time.Hour))
	r2.poll(t)
	r2.want(t, "promoted again", tokAda, 200, 200)
}

// testPersonalIdle: a personal token stops with time alone, exactly at the
// timeout, and the owner's sign-in restores it on every replica at its
// next poll; tokens without an owner never stop (threat model row 24).
func testPersonalIdle(t *testing.T, store personalStore) {
	clk := &clock{t: t0}
	ada := signIn(t, store, meta.UserRoleAdmin, t0)
	createOwned(t, store, "ada-ci", tokAda, ada.ID, "read", "write")
	createOwned(t, store, "svc", tokRobot, 0, "read", "write")
	r1, r2 := newPersonalEnv(t, store, clk, 30*day), newPersonalEnv(t, store, clk, 30*day)
	off := newPersonalEnv(t, store, clk, 0)

	clk.add(30*day - time.Second)
	r1.want(t, "just inside", tokAda, 200, 200)
	clk.add(time.Second)
	for _, r := range []*personalEnv{r1, r2} {
		r.want(t, "at the timeout, no poll", tokAda, 401, 401)
		r.poll(t)
		r.want(t, "after a poll", tokAda, 401, 401)
		r.want(t, "service token", tokRobot, 200, 200)
		r.want(t, "file token", tokAll, 200, 403)
		for _, want := range []string{`"token":"ada-ci"`, `"owner_user_id":1`, `"owner_last_active":"2026-11-24T12:00:00Z"`, `"idle_timeout":"720h0m0s"`} {
			if !strings.Contains(r.log.String(), want) {
				t.Errorf("refusal log lacks %s: %s", want, r.log)
			}
		}
		if strings.Contains(r.log.String(), tokAda) {
			t.Error("the log holds the token")
		}
	}
	off.want(t, "timeout off", tokAda, 200, 200)
	if tok, err := store.GetRobotToken(t.Context(), "ada-ci"); err != nil || !tok.RevokedAt.IsZero() {
		t.Errorf("suspension changed the stored token: %+v, %v", tok, err)
	}

	signIn(t, store, meta.UserRoleAdmin, clk.now())
	r1.poll(t)
	r2.poll(t)
	r1.want(t, "signed in again", tokAda, 200, 200)
	r2.want(t, "signed in again, other replica", tokAda, 200, 200)
	clk.add(30 * day)
	r2.want(t, "idle again", tokAda, 401, 401)
}

func TestPersonalTokenCap(t *testing.T)  { testPersonalCap(t, testutil.NewStore()) }
func TestPersonalTokenIdle(t *testing.T) { testPersonalIdle(t, testutil.NewStore()) }

// openPostgres returns a store on a new schema of the database dsn, dropped
// after the test.
func openPostgres(t testing.TB, dsn string) *meta.Postgres {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "auth_" + hex.EncodeToString(b)
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop schema: %v", err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	store, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestPersonalTokensPostgres runs both against Postgres, two replicas on
// one database.
func TestPersonalTokensPostgres(t *testing.T) {
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	for name, fn := range map[string]func(*testing.T, personalStore){"Cap": testPersonalCap, "Idle": testPersonalIdle} {
		t.Run(name, func(t *testing.T) {
			fn(t, openPostgres(t, dsn))
		})
	}
}

// TestPersonalTokenOwnerNeverSignedIn: the user's creation starts the
// clock, and a local sign-in resets it.
func TestPersonalTokenOwnerNeverSignedIn(t *testing.T) {
	store, clk := testutil.NewStore(), &clock{t: t0}
	bo, err := store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: "bo", PasswordHash: "x",
		Role: meta.UserRoleViewer, CreatedAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	createOwned(t, store, "bo-ci", tokAda, bo.ID, "read")
	e := newPersonalEnv(t, store, clk, 30*day)
	clk.add(30*day - time.Second)
	e.want(t, "inside", tokAda, 200, 403)
	clk.add(time.Second)
	e.want(t, "past", tokAda, 401, 401)
	if _, err := store.RecordSignInSuccess(t.Context(), bo.ID, clk.now()); err != nil {
		t.Fatal(err)
	}
	e.poll(t)
	e.want(t, "after the first sign-in", tokAda, 200, 403)
}

// TestPersonalTokenDisabledOwner: tokens an admin kept on a disable
// (revoke_tokens: false) keep working, under the same cap and timeout as
// any personal token: a disable never extends a token's life.
func TestPersonalTokenDisabledOwner(t *testing.T) {
	store, clk := testutil.NewStore(), &clock{t: t0}
	ada := signIn(t, store, meta.UserRoleAdmin, t0)
	createOwned(t, store, "ada-ci", tokAda, ada.ID, "read", "write")
	off, on := newPersonalEnv(t, store, clk, 0), newPersonalEnv(t, store, clk, 30*day)
	if _, err := store.DisableUser(t.Context(), ada.ID, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, e := range []*personalEnv{off, on} {
		e.poll(t)
		e.want(t, "kept", tokAda, 200, 200)
	}
	clk.add(30 * day)
	off.want(t, "kept, timeout off", tokAda, 200, 200)
	on.want(t, "kept, owner idle", tokAda, 401, 401)
}

// TestPersonalTokenOwnerReads: requests never read the owners, a poll does
// only while there is a personal token, and a failed read keeps the
// previous set.
func TestPersonalTokenOwnerReads(t *testing.T) {
	store, clk := &ownersStore{personalStore: testutil.NewStore()}, &clock{t: t0}
	createOwned(t, store, "svc", tokRobot, 0, "read")
	e := newPersonalEnv(t, store, clk, 30*day)
	e.poll(t)
	if n := store.reads.Load(); n != 0 {
		t.Errorf("%d owner reads with service tokens only, want 0", n)
	}
	ada := signIn(t, store, meta.UserRoleAdmin, t0)
	createOwned(t, store, "ada-ci", tokAda, ada.ID, "read", "write")
	e.poll(t)
	n := store.reads.Load()
	for range 5 {
		e.want(t, "admin's", tokAda, 200, 200)
	}
	if got := store.reads.Load(); got != n {
		t.Errorf("requests read the owners %d times", got-n)
	}

	signIn(t, store, meta.UserRoleViewer, t0.Add(time.Hour))
	store.fail.Store(true)
	if err := e.a.ApplyRobotTokens(t.Context()); err == nil {
		t.Error("a failed owner read was not reported")
	}
	e.want(t, "owner read failing", tokAda, 200, 200)
	store.fail.Store(false)
	e.poll(t)
	e.want(t, "recovered", tokAda, 200, 403)

	// Revoking the last personal token ends the owner reads.
	if _, err := store.RevokeRobotToken(t.Context(), "ada-ci", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.poll(t)
	n = store.reads.Load()
	e.poll(t)
	if got := store.reads.Load(); got != n {
		t.Error("the owners are still read with no personal token left")
	}
}

// TestFederationIgnoresOwnerIdle: a workload has no owner, so the timeout
// never concerns it (threat model row 13).
func TestFederationIgnoresOwnerIdle(t *testing.T) {
	e := newFedEnv(t, false, func(o *Options) {
		c := *o.Config
		c.Auth.PersonalTokenOwnerIdleTimeout = config.Duration(day)
		o.Config, o.RobotTokens = &c, testutil.NewStore()
	})
	tok := e.ghToken("acme/app", "refs/heads/main", nil)
	if rec := do(t, e.a.Middleware("npm", principalEcho), "", "Bearer "+tok); rec.Code != http.StatusOK {
		t.Errorf("workload token = %d %s", rec.Code, rec.Body)
	}
}
