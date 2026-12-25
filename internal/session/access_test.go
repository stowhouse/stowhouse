package session

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// The tests in this file are those of ADR 0139 for sign-in and sessions:
// membership of a group of users, by hand or through a mapping of an
// identity provider's group, lets a person in and gives their session what
// the group's bindings grant, from the next request and until it is gone.

func (h *harness) group(t *testing.T, name string, mappings ...meta.GroupMapping) meta.UserGroup {
	t.Helper()
	g, err := h.store.CreateUserGroup(t.Context(), meta.UserGroup{Name: name, Mappings: mappings, CreatedAt: h.clock.now(), CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (h *harness) bindScope(t *testing.T, sub meta.RoleSubject, role meta.RepositoryRole, scope meta.RoleScope) meta.RoleBinding {
	t.Helper()
	b, err := h.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: sub, Source: meta.RepositoryPatterns, Role: role, Scope: &scope,
		CreatedAt: h.clock.now(), CreatedBy: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSignInThroughGroupMapping: a person whose identity provider's group
// is mapped to a group of users with a binding is let in with role none
// and has what the binding grants; when a later sign-in no longer has the
// value, or the mapping goes, so does the grant.
func TestSignInThroughGroupMapping(t *testing.T) {
	h := newRolesHarness(t)
	if _, err := h.store.CreateCustomRole(t.Context(), meta.CustomRole{Name: "janitor", Actions: meta.NewRoleActions("read", "delete"),
		CreatedAt: h.clock.now(), CreatedBy: "ada"}); err != nil {
		t.Fatal(err)
	}
	g := h.group(t, "platform", meta.GroupMapping{Issuer: h.p.URL, ClaimValue: "engineers"})

	// The group has no binding yet: membership alone lets nobody in.
	h.refused(t, map[string]any{"groups": []string{"engineers"}})

	h.bindScope(t, meta.GroupSubject(g.ID), "janitor", meta.RoleScope{Repositories: []string{"np*"}})
	h.clock.add(time.Second)
	sc := h.signIn(t, map[string]any{"groups": []string{"staff", "engineers"}})
	u := h.sso(t)
	if u.Role != meta.UserRoleNone || len(u.ClaimValues) != 1 || u.ClaimValues[0] != "engineers" {
		t.Errorf("user = %+v; want role none and only the mapped claim value", u)
	}
	want := meta.NewRoleActions("read", "delete")
	for i := range h.replicas {
		id, err := h.identify(t, i, sc)
		if err != nil || id.Role != oidc.RoleNone || len(id.RepositoryRoles) != 0 || id.Actions("npm") != want || id.Actions("pypi") != 0 ||
			strings.Join(id.BoundRepositories(), " ") != "npm" || !id.HasBindings() {
			t.Errorf("replica %d: identity = %+v, %v", i, id, err)
		}
		if o := id.OwnerRights(); !o.Holds("npm", "read") || !o.Holds("npm", "delete") || o.Holds("npm", "write") || o.Holds("pypi", "read") || o.Holds("*", "read") {
			t.Errorf("replica %d: the rights of a package client are not the role's", i)
		}
	}

	// The mapping goes: the open session ends at its next request.
	if _, err := h.store.UpdateUserGroup(t.Context(), meta.UserGroup{ID: g.ID, Name: "platform"}, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	for i := range h.replicas {
		if _, err := h.identify(t, i, sc); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("replica %d, the mapping removed: %v; want the session ended", i, err)
		}
	}

	// Back, and then a sign-in without the value.
	if _, err := h.store.UpdateUserGroup(t.Context(), meta.UserGroup{ID: g.ID, Name: "platform",
		Mappings: []meta.GroupMapping{{Issuer: h.p.URL, ClaimValue: "engineers"}}}, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	h.clock.add(time.Second)
	sc = h.signIn(t, map[string]any{"groups": []string{"engineers"}})
	if id, err := h.identify(t, 0, sc); err != nil || id.Actions("npm") != want {
		t.Errorf("mapped again: %+v, %v", id, err)
	}
	h.refused(t, map[string]any{"groups": []string{"staff"}})
	if _, err := h.identify(t, 1, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after a sign-in without the group: %v; want the older session ended", err)
	}
}

// TestSessionFollowsGroupMembership: a member added by hand has the
// group's grants at the next request on every replica and loses them at
// the next one after removal; a binding limited to paths lets them in
// without giving the API or UI anything.
func TestSessionFollowsGroupMembership(t *testing.T) {
	h := newRolesHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleNone, cheapParams, false)
	g := h.group(t, "team")
	h.bindScope(t, meta.GroupSubject(g.ID), meta.RepositoryPublisher, meta.RoleScope{Repositories: []string{"*"}})
	member := meta.GroupMember{GroupID: g.ID, UserID: u.ID, AddedAt: h.clock.now(), AddedBy: "ada"}

	pre := h.form(t)
	if rec := h.login(t, pre, "alice", goodPass); cookie(t, rec, CookieName) != nil {
		t.Fatal("signed in without being a member")
	}
	if _, err := h.store.AddUserGroupMember(t.Context(), member); err != nil {
		t.Fatal(err)
	}
	sc := cookie(t, h.login(t, h.form(t), "alice", goodPass), CookieName)
	if sc == nil {
		t.Fatal("a member is not let in")
	}
	for i := range h.replicas {
		id, err := h.identify(t, i, sc)
		if err != nil || id.Role != oidc.RoleNone || id.Actions("npm") != meta.RepositoryPublisher.Actions() {
			t.Errorf("replica %d: %+v, %v", i, id, err)
		}
	}

	// A second way in, limited to paths, keeps the session when the group
	// is left, and gives the API nothing.
	h.bindScope(t, meta.UserSubject(u.ID), meta.RepositoryMaintainer, meta.RoleScope{Repositories: []string{"npm"}, Paths: []string{"@acme/*"}})
	if _, err := h.store.RemoveUserGroupMember(t.Context(), g.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	for i := range h.replicas {
		id, err := h.identify(t, i, sc)
		if err != nil || id.Actions("npm") != 0 || len(id.BoundRepositories()) != 0 || !id.HasBindings() {
			t.Errorf("replica %d, out of the group: %+v, %v", i, id, err)
		}
		if o := id.OwnerRights(); !o.Holds("npm", "delete") || o.Holds("pypi", "read") {
			t.Errorf("replica %d: a package client's rights are not the path-limited role's", i)
		}
	}

	// With the key off nothing counts.
	h.setKey(false)
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("key off: %v; want the session ended", err)
	}
}
