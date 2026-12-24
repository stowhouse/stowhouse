package testutil

import (
	"context"
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// roleBindings is the in-memory meta.RoleBindings of Store. It is guarded
// by users.mu. CreateRoleBinding and DeleteRuntimeRepository take rt.mu
// before it, so a binding never outlives or misses its repository, as the
// foreign key has it in Postgres.
type roleBindings struct {
	nextID int64
	list   []meta.RoleBinding // By ID.
}

// where returns the bindings match selects, never nil.
func (x *roleBindings) where(match func(meta.RoleBinding) bool) []meta.RoleBinding {
	out := []meta.RoleBinding{}
	for _, b := range x.list {
		if match(b) {
			out = append(out, b)
		}
	}
	return out
}

// dropRuntime removes the bindings of the runtime repository name, as the
// foreign key's cascade does. Call with users.mu held.
func (x *roleBindings) dropRuntime(name string) {
	x.list = slices.DeleteFunc(x.list, func(b meta.RoleBinding) bool {
		return b.Source == meta.RepositoryAtRuntime && b.Repository == name
	})
}

// CreateRoleBinding implements meta.RoleBindings.
func (s *Store) CreateRoleBinding(_ context.Context, b meta.RoleBinding) (meta.RoleBinding, error) {
	if err := b.Validate(); err != nil {
		return meta.RoleBinding{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.bindings
	if slices.ContainsFunc(x.list, func(o meta.RoleBinding) bool { return o.Subject == b.Subject && o.Repository == b.Repository }) {
		return meta.RoleBinding{}, fmt.Errorf("create role binding on %q: %w", b.Repository, meta.ErrConflict)
	}
	if u := s.users.get(b.Subject.UserID); b.Subject.UserID != 0 && (u == nil || u.Deleted()) {
		return meta.RoleBinding{}, userNotFound(b.Subject.UserID)
	}
	if _, ok := s.rt.repos[b.Repository]; !ok && b.Source == meta.RepositoryAtRuntime {
		return meta.RoleBinding{}, notFound("create role binding: runtime repository %q", b.Repository)
	}
	x.nextID++
	b.ID, b.CreatedAt = x.nextID, dbTime(b.CreatedAt)
	x.list = append(x.list, b)
	return b, nil
}

// GetRoleBinding implements meta.RoleBindings.
func (s *Store) GetRoleBinding(_ context.Context, id int64) (meta.RoleBinding, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	for _, b := range s.users.bindings.list {
		if b.ID == id {
			return b, nil
		}
	}
	return meta.RoleBinding{}, notFound("role binding %d", id)
}

// ListRoleBindings implements meta.RoleBindings.
func (s *Store) ListRoleBindings(_ context.Context, f meta.RoleBindingFilter) ([]meta.RoleBinding, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := s.users.bindings.where(func(b meta.RoleBinding) bool {
		return b.ID > f.After && (f.Repository == "" || b.Repository == f.Repository) &&
			(f.Source == "" || b.Source == f.Source) && (f.Subject == meta.RoleSubject{} || b.Subject == f.Subject) &&
			(f.ClaimValue == "" || b.Subject.ClaimValue == f.ClaimValue)
	})
	return out[:min(len(out), f.Limit)], nil
}

// ListUserRoleBindings implements meta.RoleBindings.
func (s *Store) ListUserRoleBindings(_ context.Context, userID int64) ([]meta.RoleBinding, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(userID)
	if u == nil {
		return []meta.RoleBinding{}, nil
	}
	return s.users.bindingsOf(*u), nil
}

// SetRoleBindingRole implements meta.RoleBindings.
func (s *Store) SetRoleBindingRole(_ context.Context, id int64, role meta.RepositoryRole) (meta.RoleBinding, meta.RepositoryRole, error) {
	if !role.Valid() {
		return meta.RoleBinding{}, "", fmt.Errorf("role binding %d: role %q: %w", id, role, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	for i := range s.users.bindings.list {
		if b := &s.users.bindings.list[i]; b.ID == id {
			was := b.Role
			b.Role = role
			return *b, was, nil
		}
	}
	return meta.RoleBinding{}, "", notFound("set role of role binding %d", id)
}

// DeleteRoleBinding implements meta.RoleBindings.
func (s *Store) DeleteRoleBinding(_ context.Context, id int64) (meta.RoleBinding, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.bindings
	for i, b := range x.list {
		if b.ID == id {
			x.list = slices.Delete(x.list, i, i+1)
			return b, nil
		}
	}
	return meta.RoleBinding{}, notFound("delete role binding %d", id)
}

// CountRoleBindings implements meta.RoleBindings.
func (s *Store) CountRoleBindings(_ context.Context, source meta.RepositorySource, repository string) (int64, error) {
	if source != meta.RepositoryInFile && source != meta.RepositoryAtRuntime || !storableAll(repository) {
		return 0, fmt.Errorf("count role bindings: %w", meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	return int64(len(s.users.bindings.where(func(b meta.RoleBinding) bool {
		return b.Source == source && b.Repository == repository
	}))), nil
}

// bound returns what u's bindings give. Call with mu held.
func (x *users) bound(u meta.User) meta.BoundRoles { return meta.NewBoundRoles(x.bindingsOf(u)) }

// bindingsOf returns the bindings that count for u. Call with mu held.
func (x *users) bindingsOf(u meta.User) []meta.RoleBinding {
	current := !u.ClaimsAsOf.IsZero() && u.ClaimsAsOf.Equal(u.LastSignInAt)
	return x.bindings.where(func(b meta.RoleBinding) bool {
		if b.Subject.UserID != 0 {
			return b.Subject.UserID == u.ID
		}
		return current && u.Issuer == b.Subject.Issuer && slices.Contains(u.ClaimValues, b.Subject.ClaimValue)
	})
}

// GetUserRoles implements meta.RoleBindings.
func (s *Store) GetUserRoles(_ context.Context, userID int64) (meta.User, meta.BoundRoles, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(userID)
	if u == nil {
		return meta.User{}, meta.BoundRoles{}, userNotFound(userID)
	}
	return *u, s.users.bound(*u), nil
}

// SignInRoles implements meta.RoleBindings.
func (s *Store) SignInRoles(_ context.Context, issuer, subject string, values []string) (meta.SignInRoles, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	var id int64
	for _, u := range s.users.byID {
		if u.Kind == meta.UserSSO && u.Issuer == issuer && u.Subject == subject {
			id = u.ID
		}
	}
	return meta.NewSignInRoles(s.users.bindings.where(func(b meta.RoleBinding) bool {
		if b.Subject.UserID != 0 {
			return b.Subject.UserID == id
		}
		return b.Subject.Issuer == issuer && slices.Contains(values, b.Subject.ClaimValue)
	})), nil
}
