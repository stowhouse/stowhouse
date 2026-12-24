package session

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// newRolesHarness is newLocalHarness with auth.repository_roles on in both
// replicas; the file declares the repository npm.
func newRolesHarness(t *testing.T) *localHarness {
	t.Helper()
	h := newLocalHarness(t)
	h.setKey(true)
	return h
}

// setKey turns auth.repository_roles on or off in both replicas.
func (h *harness) setKey(on bool) {
	for _, m := range h.replicas {
		if m.inFile = nil; on {
			m.inFile = h.cfg.DeclaresRepository
		}
	}
}

func (h *harness) bind(t *testing.T, sub meta.RoleSubject, source meta.RepositorySource, repo string, role meta.RepositoryRole) meta.RoleBinding {
	t.Helper()
	b, err := h.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: sub, Source: source, Repository: repo, Role: role,
		CreatedAt: h.clock.now(), CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (h *harness) team() meta.RoleSubject { return meta.ClaimSubject(h.p.URL, "team") }

// refused signs sub-1 in with claims and checks that they get a 403 and no
// session.
func (h *harness) refused(t *testing.T, claims map[string]any) {
	t.Helper()
	h.clock.add(time.Second)
	h.p.SetPerson("sub-1", claims)
	cb, lc := h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Fatalf("sign-in = %d, want 403 and no session: %s", rec.Code, rec.Body)
	}
}

func (h *harness) sso(t *testing.T) meta.User {
	t.Helper()
	u, err := h.store.GetSSOUser(t.Context(), h.p.URL, "sub-1")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestRepositoryRolesNew: the key in the configuration reaches the
// manager.
func TestRepositoryRolesNew(t *testing.T) {
	for _, on := range []bool{false, true} {
		h := newLocalHarness(t)
		cfg := *h.cfg
		cfg.Auth.RepositoryRoles.Enabled = on
		m, err := New(Options{Config: &cfg, Store: h.store, OIDC: h.replicas[0].sso[0].client})
		if err != nil {
			t.Fatal(err)
		}
		if (m.inFile != nil) != on || on && (!m.inFile("npm") || m.inFile("other")) {
			t.Errorf("enabled %t: wrong resolver", on)
		}
	}
}

// TestSignInWithBinding: a person in no admin or viewer group whom a
// binding names, by claim value or by user, is stored with role none and
// gets a session that has the bound roles and nothing else.
func TestSignInWithBinding(t *testing.T) {
	h := newRolesHarness(t)
	h.bind(t, h.team(), meta.RepositoryInFile, "npm", meta.RepositoryPublisher)
	sc := h.signIn(t, map[string]any{"groups": []string{"staff", "team", "secret-project"}})
	u := h.sso(t)
	if u.Role != meta.UserRoleNone || u.Disabled() || len(u.ClaimValues) != 1 || u.ClaimValues[0] != "team" || !u.ClaimsAsOf.Equal(u.LastSignInAt) {
		t.Errorf("user = %+v; want role none and only the bound claim value", u)
	}
	for i := range h.replicas {
		id, err := h.identify(t, i, sc)
		if err != nil || id.Role != oidc.RoleNone || id.UserID != u.ID || !maps.Equal(id.RepositoryRoles, map[string]meta.RepositoryRole{"npm": meta.RepositoryPublisher}) ||
			id.RepositoryRole("npm") != meta.RepositoryPublisher || id.RepositoryRole("pypi") != "" {
			t.Errorf("replica %d: identity = %+v, %v", i, id, err)
		}
	}

	// A binding on the user alone does as well, once they exist.
	h.bind(t, meta.UserSubject(u.ID), meta.RepositoryInFile, "npm", meta.RepositoryReader)
	h.clock.add(time.Second)
	sc = h.signIn(t, map[string]any{"groups": "staff"})
	if id, err := h.identify(t, 0, sc); err != nil || id.Role != oidc.RoleNone || id.RepositoryRole("npm") != meta.RepositoryReader {
		t.Errorf("by user: identity = %+v, %v", id, err)
	}

	// A viewer keeps viewer and has the bindings on top.
	h.clock.add(time.Second)
	sc = h.signIn(t, map[string]any{"groups": []string{"viewers", "team"}})
	if id, err := h.identify(t, 0, sc); err != nil || id.Role != oidc.RoleViewer || id.RepositoryRole("npm") != meta.RepositoryPublisher {
		t.Errorf("viewer: identity = %+v, %v", id, err)
	}
}

// TestSignInWithoutBinding: a binding someone else has does not help; a
// person with no role and no binding is disabled through
// Options.DisableUser, as before bindings existed.
func TestSignInWithoutBinding(t *testing.T) {
	h := newRolesHarness(t)
	h.bind(t, h.team(), meta.RepositoryInFile, "npm", meta.RepositoryPublisher)
	h.bind(t, meta.ClaimSubject("https://other-idp.example", "staff"), meta.RepositoryInFile, "npm", meta.RepositoryPublisher)
	h.signIn(t, map[string]any{"groups": "team"})
	var revoked []int64
	disable := h.replicas[1].disable
	h.replicas[1].disable = func(ctx context.Context, id int64) error {
		revoked = append(revoked, id)
		return disable(ctx, id)
	}
	h.refused(t, map[string]any{"groups": "staff"})
	if u := h.sso(t); !u.Disabled() || len(revoked) != 1 || revoked[0] != u.ID || h.store.Sessions() != 0 {
		t.Errorf("user = %+v, disabled through the option %v, %d sessions", u, revoked, h.store.Sessions())
	}
	// Disabled, a binding does not let them back in.
	h.refused(t, map[string]any{"groups": "team"})
	if u := h.sso(t); !u.Disabled() || h.store.Sessions() != 0 {
		t.Errorf("a disabled user got in through a binding: %+v", u)
	}
}

// TestSignInBindingOverage: overage is refused before bindings are looked
// at, a binding on the user included, and changes nothing.
func TestSignInBindingOverage(t *testing.T) {
	h := newRolesHarness(t)
	h.bind(t, h.team(), meta.RepositoryInFile, "npm", meta.RepositoryPublisher)
	sc := h.signIn(t, map[string]any{"groups": "team"})
	before := h.sso(t)
	h.bind(t, meta.UserSubject(before.ID), meta.RepositoryInFile, "npm", meta.RepositoryReader)
	h.refused(t, map[string]any{"_claim_names": map[string]any{"groups": "src1"}})
	if after := h.sso(t); after.Disabled() || !after.LastSignInAt.Equal(before.LastSignInAt) || len(after.ClaimValues) != 1 {
		t.Errorf("overage changed the user: %+v, was %+v", after, before)
	}
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Errorf("the open session after an overage sign-in: %v", err)
	}
}

// TestSignInBindingNotInEffect: a person whose bindings grant nothing now,
// because the key is off or the file dropped the repository, is refused
// but neither disabled nor stripped of tokens. The global role they lost
// goes all the same, so nothing they hold keeps it.
func TestSignInBindingNotInEffect(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  bool
		repo string
	}{{"key off", false, "npm"}, {"repository not in the file", true, "gone"}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRolesHarness(t)
			h.setKey(tc.key)
			for _, m := range h.replicas {
				m.disable = func(context.Context, int64) error { t.Error("disabled"); return nil }
			}
			h.bind(t, h.team(), meta.RepositoryInFile, tc.repo, meta.RepositoryPublisher)
			// Someone with no user gets none.
			h.refused(t, map[string]any{"groups": "team"})
			if _, err := h.store.GetSSOUser(t.Context(), h.p.URL, "sub-1"); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("a refused sign-in made a user: %v", err)
			}

			sc := h.signIn(t, map[string]any{"groups": []string{"admins", "team"}})
			if id, err := h.identify(t, 0, sc); err != nil || id.Role != oidc.RoleAdmin || (id.RepositoryRoles != nil) != tc.key || len(id.RepositoryRoles) != 0 {
				t.Errorf("admin: identity = %+v, %v", id, err)
			}
			h.refused(t, map[string]any{"groups": "team"})
			if u := h.sso(t); u.Disabled() || u.Role != meta.UserRoleNone {
				t.Errorf("user = %+v; want enabled with role none", u)
			}
			if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) || h.store.Sessions() != 0 {
				t.Errorf("the session from when they were an admin: %v, %d sessions", err, h.store.Sessions())
			}
			if tc.key {
				return
			}
			// Turned on, the same person gets in.
			h.setKey(true)
			h.clock.add(time.Second)
			if id, err := h.identify(t, 0, h.signIn(t, map[string]any{"groups": "team"})); err != nil || id.RepositoryRole("npm") != meta.RepositoryPublisher {
				t.Errorf("with the key on: %+v, %v", id, err)
			}
		})
	}
}

// TestSessionFollowsRoles: role and binding changes hold from the next
// request on both replicas; with nothing left the session ends, and the
// user is not disabled by that.
func TestSessionFollowsRoles(t *testing.T) {
	h := newRolesHarness(t)
	ctx := t.Context()
	repo, err := h.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "rt", Spec: []byte(`{"name":"rt"}`), Actor: "ada", Time: h.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	h.bind(t, h.team(), meta.RepositoryAtRuntime, "rt", meta.RepositoryMaintainer)
	sc := h.signIn(t, map[string]any{"groups": []string{"admins", "team"}})
	u := h.sso(t)
	check := func(what string, role oidc.Role, repos map[string]meta.RepositoryRole) {
		t.Helper()
		for i := range h.replicas {
			if id, err := h.identify(t, i, sc); err != nil || id.Role != role || !maps.Equal(id.RepositoryRoles, repos) {
				t.Errorf("%s, replica %d: %+v, %v; want %s and %v", what, i, id, err, role, repos)
			}
		}
	}
	rt := map[string]meta.RepositoryRole{"rt": meta.RepositoryMaintainer}
	check("signed in", oidc.RoleAdmin, rt)

	own := h.bind(t, meta.UserSubject(u.ID), meta.RepositoryInFile, "npm", meta.RepositoryReader)
	check("bound", oidc.RoleAdmin, map[string]meta.RepositoryRole{"rt": meta.RepositoryMaintainer, "npm": meta.RepositoryReader})
	if _, err := h.store.DeleteRoleBinding(ctx, own.ID); err != nil {
		t.Fatal(err)
	}

	// The row's lower role counts, not the session's.
	demoted := meta.User{Issuer: h.p.URL, Subject: "sub-1", Role: meta.UserRoleNone, ClaimValues: []string{"team"}}
	if _, err := h.store.UpsertSSOUser(ctx, demoted, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	check("demoted to none", oidc.RoleNone, rt)

	// A session from then on gains bindings, but no global role.
	low := h.signIn(t, map[string]any{"groups": "team"})
	if _, err := h.store.UpsertSSOUser(ctx, meta.User{Issuer: h.p.URL, Subject: "sub-1", Role: meta.UserRoleViewer, ClaimValues: []string{"team"}}, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	if id, err := h.identify(t, 0, low); err != nil || id.Role != oidc.RoleNone || !maps.Equal(id.RepositoryRoles, rt) {
		t.Errorf("promoted, session with role none: %+v, %v", id, err)
	}
	if _, err := h.store.UpsertSSOUser(ctx, demoted, h.clock.now()); err != nil {
		t.Fatal(err)
	}

	// The repository goes, and with it the last role.
	if err := h.store.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "rt", Version: repo.Version, Actor: "ada", Time: h.clock.now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.identify(t, 0, low); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the other session, with nothing left: %v", err)
	}
	if _, err := h.identify(t, 1, sc); !errors.Is(err, ErrUnauthenticated) || h.store.Sessions() != 0 {
		t.Errorf("with nothing left: %v, %d sessions; want the session ended", err, h.store.Sessions())
	}
	if h.sso(t).Disabled() {
		t.Error("losing the last binding disabled the user")
	}
}

// TestSessionWithoutUser: a session with no user row keeps its own role
// and has no repository roles.
func TestSessionWithoutUser(t *testing.T) {
	h := newRolesHarness(t)
	now := h.clock.now()
	raw := strings.Repeat("A", 43)
	if err := h.store.CreateSession(t.Context(), meta.Session{IDHash: hashID(make([]byte, 32)), Subject: "old", Role: "viewer",
		CSRFToken: "c", CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	id, err := h.identify(t, 0, &http.Cookie{Name: CookieName, Value: raw}) //nolint:gosec // A request cookie.
	if err != nil || id.Role != oidc.RoleViewer || id.RepositoryRoles != nil {
		t.Errorf("identity = %+v, %v", id, err)
	}
}

// TestLocalRoleNone: a local user with role none signs in only while a
// binding gives them something; refused, they look like any refusal and
// are not disabled.
func TestLocalRoleNone(t *testing.T) {
	h := newRolesHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleNone, cheapParams, false)
	refused := func(what string) {
		t.Helper()
		pre := h.form(t)
		none, wrong := h.login(t, pre, "alice", goodPass), h.login(t, pre, "nobody", goodPass)
		if none.Code != http.StatusUnauthorized || none.Body.String() != wrong.Body.String() {
			t.Errorf("%s: sign-in = %d, want the answer an unknown user gets", what, none.Code)
		}
		if got, err := h.store.GetUser(t.Context(), u.ID); err != nil || got.Disabled() || got.FailedAttempts != 0 || !got.LastSignInAt.IsZero() {
			t.Errorf("%s: user = %+v, %v; want it untouched", what, got, err)
		}
	}
	refused("no binding")
	h.bind(t, meta.UserSubject(u.ID), meta.RepositoryInFile, "npm", meta.RepositoryReader)
	h.setKey(false)
	refused("key off")
	h.setKey(true)
	sc := h.signInLocal(t, goodPass)
	if id, err := h.identify(t, 0, sc); err != nil || id.Role != oidc.RoleNone || id.RepositoryRole("npm") != meta.RepositoryReader {
		t.Errorf("identity = %+v, %v", id, err)
	}
}
