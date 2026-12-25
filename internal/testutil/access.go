package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// customRoles is the in-memory meta.CustomRoles of Store, and userGroups
// its meta.UserGroups. Both are guarded by users.mu, as the role bindings
// are, which name them.
type customRoles struct {
	nextID int64
	list   []meta.CustomRole
}

func (x *customRoles) get(name string) *meta.CustomRole {
	for i := range x.list {
		if x.list[i].Name == name {
			return &x.list[i]
		}
	}
	return nil
}

// CreateCustomRole implements meta.CustomRoles.
func (s *Store) CreateCustomRole(_ context.Context, r meta.CustomRole) (meta.CustomRole, error) {
	if err := r.Validate(); err != nil {
		return meta.CustomRole{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.roles
	if x.get(r.Name) != nil || len(x.list) >= meta.MaxCustomRoles {
		return meta.CustomRole{}, fmt.Errorf("create custom role %q: %w", r.Name, meta.ErrConflict)
	}
	x.nextID++
	r.ID, r.CreatedAt = x.nextID, dbTime(r.CreatedAt)
	r.UpdatedAt = r.CreatedAt
	x.list = append(x.list, r)
	return r, nil
}

// GetCustomRole implements meta.CustomRoles.
func (s *Store) GetCustomRole(_ context.Context, name string) (meta.CustomRole, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if r := s.users.roles.get(name); r != nil {
		return *r, nil
	}
	return meta.CustomRole{}, notFound("custom role %q", name)
}

// ListCustomRoles implements meta.CustomRoles.
func (s *Store) ListCustomRoles(context.Context) ([]meta.CustomRole, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := slices.Clone(s.users.roles.list)
	slices.SortFunc(out, func(a, b meta.CustomRole) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// UpdateCustomRole implements meta.CustomRoles.
func (s *Store) UpdateCustomRole(_ context.Context, name, description string, actions meta.RoleActions, at time.Time) (meta.CustomRole, meta.RoleActions, error) {
	if err := (meta.CustomRole{Name: name, Description: description, Actions: actions, CreatedAt: at, CreatedBy: "-"}).Validate(); err != nil {
		return meta.CustomRole{}, 0, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	r := s.users.roles.get(name)
	if r == nil {
		return meta.CustomRole{}, 0, notFound("update custom role %q", name)
	}
	was := r.Actions
	r.Description, r.Actions, r.UpdatedAt = description, actions, dbTime(at)
	return *r, was, nil
}

// DeleteCustomRole implements meta.CustomRoles.
func (s *Store) DeleteCustomRole(_ context.Context, name string) (meta.CustomRole, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.roles
	r := x.get(name)
	if r == nil {
		return meta.CustomRole{}, notFound("delete custom role %q", name)
	}
	if slices.ContainsFunc(s.users.bindings.list, func(b meta.RoleBinding) bool { return string(b.Role) == name }) {
		return meta.CustomRole{}, fmt.Errorf("delete custom role %q: a role binding names it: %w", name, meta.ErrConflict)
	}
	if slices.ContainsFunc(s.users.projects.members, func(m meta.ProjectMember) bool { return string(m.Role) == name }) {
		return meta.CustomRole{}, fmt.Errorf("delete custom role %q: a project member names it: %w", name, meta.ErrConflict)
	}
	out := *r
	x.list = slices.DeleteFunc(x.list, func(o meta.CustomRole) bool { return o.Name == name })
	return out, nil
}

type userGroup struct {
	meta.UserGroup
	members map[int64]meta.GroupMember
}

type userGroups struct {
	nextID int64
	list   []*userGroup // By ID.
}

func (x *userGroups) get(id int64) *userGroup {
	for _, g := range x.list {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// read returns g as a read returns it.
func (g *userGroup) read() meta.UserGroup {
	out := g.UserGroup
	out.Mappings, out.Members = slices.Clone(g.Mappings), len(g.members)
	return out
}

// taken reports whether another group than id has g's name or external ID.
func (x *userGroups) taken(id int64, g meta.UserGroup) bool {
	return slices.ContainsFunc(x.list, func(o *userGroup) bool {
		return o.ID != id && (o.Name == g.Name || g.ExternalID != "" && o.ExternalID == g.ExternalID)
	})
}

// groupsOf returns the IDs of the groups whose bindings count for u. Call
// with mu held.
func (x *users) groupsOf(u meta.User) map[int64]bool {
	current := !u.ClaimsAsOf.IsZero() && u.ClaimsAsOf.Equal(u.LastSignInAt)
	in := map[int64]bool{}
	for _, g := range x.groups.list {
		if _, ok := g.members[u.ID]; ok {
			in[g.ID] = true
		}
		if current && slices.ContainsFunc(g.Mappings, func(m meta.GroupMapping) bool {
			return m.Issuer == u.Issuer && slices.Contains(u.ClaimValues, m.ClaimValue)
		}) {
			in[g.ID] = true
		}
	}
	return in
}

// CreateUserGroup implements meta.UserGroups.
func (s *Store) CreateUserGroup(_ context.Context, g meta.UserGroup) (meta.UserGroup, error) {
	if err := g.Validate(); err != nil {
		return meta.UserGroup{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.groups
	if x.taken(0, g) {
		return meta.UserGroup{}, fmt.Errorf("create user group %q: %w", g.Name, meta.ErrConflict)
	}
	x.nextID++
	g.ID, g.CreatedAt, g.Mappings = x.nextID, dbTime(g.CreatedAt), slices.Clone(g.Mappings)
	g.UpdatedAt = g.CreatedAt
	n := &userGroup{UserGroup: g, members: map[int64]meta.GroupMember{}}
	x.list = append(x.list, n)
	return n.read(), nil
}

// GetUserGroup implements meta.UserGroups.
func (s *Store) GetUserGroup(_ context.Context, id int64) (meta.UserGroup, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if g := s.users.groups.get(id); g != nil {
		return g.read(), nil
	}
	return meta.UserGroup{}, notFound("user group %d", id)
}

// ListUserGroups implements meta.UserGroups.
func (s *Store) ListUserGroups(_ context.Context, f meta.UserGroupFilter) ([]meta.UserGroup, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := []meta.UserGroup{}
	for _, g := range s.users.groups.list {
		if g.ID > f.After && (f.Name == "" || g.Name == f.Name) && (f.ExternalID == "" || g.ExternalID == f.ExternalID) && len(out) < f.Limit {
			out = append(out, g.read())
		}
	}
	return out, nil
}

// UpdateUserGroup implements meta.UserGroups.
func (s *Store) UpdateUserGroup(_ context.Context, g meta.UserGroup, at time.Time) (meta.UserGroup, error) {
	check := g
	check.CreatedAt, check.CreatedBy = at, "-"
	if err := check.Validate(); err != nil {
		return meta.UserGroup{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.groups
	old := x.get(g.ID)
	switch {
	case old == nil:
		return meta.UserGroup{}, notFound("update user group %d", g.ID)
	case x.taken(g.ID, g):
		return meta.UserGroup{}, fmt.Errorf("update user group %q: %w", g.Name, meta.ErrConflict)
	}
	old.Name, old.Description, old.ExternalID, old.Mappings, old.UpdatedAt = g.Name, g.Description, g.ExternalID, slices.Clone(g.Mappings), dbTime(at)
	return old.read(), nil
}

// DeleteUserGroup implements meta.UserGroups.
func (s *Store) DeleteUserGroup(_ context.Context, id int64) (meta.UserGroup, int64, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.groups
	g := x.get(id)
	if g == nil {
		return meta.UserGroup{}, 0, notFound("delete user group %d", id)
	}
	b := &s.users.bindings
	before := len(b.list)
	b.list = slices.DeleteFunc(b.list, func(o meta.RoleBinding) bool { return o.Subject.GroupID == id })
	pm := &s.users.projects
	pm.members = slices.DeleteFunc(pm.members, func(m meta.ProjectMember) bool { return m.Subject.GroupID == id })
	x.list = slices.DeleteFunc(x.list, func(o *userGroup) bool { return o.ID == id })
	return g.read(), int64(before - len(b.list)), nil
}

// AddUserGroupMember implements meta.UserGroups.
func (s *Store) AddUserGroupMember(_ context.Context, m meta.GroupMember) (bool, error) {
	if err := m.Validate(); err != nil {
		return false, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	g := s.users.groups.get(m.GroupID)
	if g == nil {
		return false, notFound("user group %d", m.GroupID)
	}
	if u := s.users.get(m.UserID); u == nil || u.Deleted() {
		return false, userNotFound(m.UserID)
	}
	if _, ok := g.members[m.UserID]; ok {
		return false, nil
	}
	m.AddedAt = dbTime(m.AddedAt)
	g.members[m.UserID] = m
	return true, nil
}

// RemoveUserGroupMember implements meta.UserGroups.
func (s *Store) RemoveUserGroupMember(_ context.Context, groupID, userID int64) (bool, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	g := s.users.groups.get(groupID)
	if g == nil {
		return false, notFound("user group %d", groupID)
	}
	_, ok := g.members[userID]
	delete(g.members, userID)
	return ok, nil
}

// ListUserGroupMembers implements meta.UserGroups.
func (s *Store) ListUserGroupMembers(_ context.Context, groupID, after int64, limit int) ([]meta.GroupMember, error) {
	if after < 0 || limit < 1 || limit > meta.MaxGroupMemberList {
		return nil, fmt.Errorf("list user group members: %w", meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	g := s.users.groups.get(groupID)
	if g == nil {
		return nil, notFound("user group %d", groupID)
	}
	out := []meta.GroupMember{}
	for _, m := range g.members {
		if m.UserID > after {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b meta.GroupMember) int { return cmp.Compare(a.UserID, b.UserID) })
	return out[:min(len(out), limit)], nil
}

// ListGroupsOfUser implements meta.UserGroups.
func (s *Store) ListGroupsOfUser(_ context.Context, userID int64) ([]meta.UserGroup, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := []meta.UserGroup{}
	u := s.users.get(userID)
	if u == nil {
		return out, nil
	}
	in := s.users.groupsOf(*u)
	for _, g := range s.users.groups.list {
		if in[g.ID] {
			out = append(out, g.read())
		}
	}
	return out, nil
}
