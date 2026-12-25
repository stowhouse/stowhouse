package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Groups of users and custom roles (ADR 0139) are what role bindings can
// name besides a user and a built-in role. Like giving a role, creating
// and changing them needs auth.repository_roles.enabled; reading and
// deleting them do not, so that an operator who turned the key off can
// clean up.

var (
	// ErrCustomRoleNotFound is wrapped by errors for a custom role that
	// does not exist. It wraps ErrNotFound.
	ErrCustomRoleNotFound error = &kindError{"custom role not found", ErrNotFound}
	// ErrCustomRoleConflict is wrapped by errors for a second custom role
	// of a name, and for one beyond meta.MaxCustomRoles. It wraps
	// ErrConflict.
	ErrCustomRoleConflict error = &kindError{"a custom role with that name already exists, or there are as many as there can be", ErrConflict}
	// ErrCustomRoleInUse is wrapped by errors for deleting a custom role
	// that a binding names. It wraps ErrConflict.
	ErrCustomRoleInUse error = &kindError{"a role binding names the custom role; change or delete its bindings first", ErrConflict}
	// ErrUserGroupNotFound is wrapped by errors for a group of users that
	// does not exist. It wraps ErrNotFound.
	ErrUserGroupNotFound error = &kindError{"user group not found", ErrNotFound}
	// ErrUserGroupConflict is wrapped by errors for a second group of a
	// name or an external ID. It wraps ErrConflict.
	ErrUserGroupConflict error = &kindError{"a user group with that name or external ID already exists", ErrConflict}
)

// Audit actions of custom roles and groups of users. Their Coordinates are
// {Ecosystem: AuditEcosystemCustomRole or AuditEcosystemUserGroup, Name:
// the role's or the group's name}, Principal is the admin, and Reason says
// what changed.
const (
	ActionCustomRoleCreate      = "custom_role_create"
	ActionCustomRoleUpdate      = "custom_role_update"
	ActionCustomRoleDelete      = "custom_role_delete"
	ActionUserGroupCreate       = "user_group_create"
	ActionUserGroupUpdate       = "user_group_update"
	ActionUserGroupDelete       = "user_group_delete"
	ActionUserGroupMemberAdd    = "user_group_member_add"
	ActionUserGroupMemberRemove = "user_group_member_remove"

	AuditEcosystemCustomRole = "customrole"
	AuditEcosystemUserGroup  = "usergroup"
)

// Role is a role as the API and UI show it: a built-in one, or a custom
// one with its row.
type Role struct {
	Name        string
	Description string
	Actions     meta.RoleActions
	// BuiltIn marks reader, publisher and maintainer, which cannot be
	// changed or deleted.
	BuiltIn bool
	// Custom is the stored role; the zero value for a built-in one.
	Custom meta.CustomRole
}

var builtInDescriptions = map[meta.RepositoryRole]string{
	meta.RepositoryReader:     "Reads the repository.",
	meta.RepositoryPublisher:  "As reader, and publishes, promotes into it and changes properties.",
	meta.RepositoryMaintainer: "As publisher, and deletes content, moves versions out and reads the repository's audit log.",
}

// CustomRoleSpec is a custom role to create, or what to change one to.
type CustomRoleSpec struct {
	Name        string
	Description string
	// Actions are names of meta.RoleAction.
	Actions []string
}

func (s *Service) accessReadable() error {
	if s.roles == nil || s.customRoles == nil || s.groups == nil {
		return errNoUsers
	}
	return nil
}

func (s *Service) accessWritable(actor string) error {
	if err := s.accessReadable(); err != nil {
		return err
	}
	return s.rolesWritable(actor)
}

// ListRoles returns the built-in roles, least first, then the custom
// roles by name.
func (s *Service) ListRoles(ctx context.Context) ([]Role, error) {
	if err := s.accessReadable(); err != nil {
		return nil, err
	}
	var out []Role
	for _, r := range meta.BuiltInRoles() {
		out = append(out, Role{Name: string(r), Description: builtInDescriptions[r], Actions: r.Actions(), BuiltIn: true})
	}
	custom, err := s.customRoles.ListCustomRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin: list custom roles: %w", err)
	}
	for _, r := range custom {
		out = append(out, customRole(r))
	}
	return out, nil
}

func customRole(r meta.CustomRole) Role {
	return Role{Name: r.Name, Description: r.Description, Actions: r.Actions, Custom: r}
}

// GetRole returns the role name, built in or custom, or an error wrapping
// ErrCustomRoleNotFound.
func (s *Service) GetRole(ctx context.Context, name string) (Role, error) {
	if err := s.accessReadable(); err != nil {
		return Role{}, err
	}
	if r := meta.RepositoryRole(name); r.Valid() {
		return Role{Name: name, Description: builtInDescriptions[r], Actions: r.Actions(), BuiltIn: true}, nil
	}
	r, err := s.customRoles.GetCustomRole(ctx, name)
	if err != nil {
		return Role{}, customRoleError(err, "get", name)
	}
	return customRole(r), nil
}

// roleActions checks a role's fields. Every problem is a
// *config.FieldError ("name", "description", "actions").
func roleActions(spec CustomRoleSpec, named bool) (meta.RoleActions, error) {
	var errs []error
	if named {
		switch {
		case meta.RepositoryRole(spec.Name).Valid():
			errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is a built-in role", spec.Name)})
		case !meta.ValidRoleName(spec.Name):
			errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf(
				"must be 1 to %d lowercase letters, digits, '.', '_' and '-', starting with a letter or digit, and not admin, viewer or none", meta.MaxRoleName)})
		}
	}
	if len(spec.Description) > meta.MaxAccessText || checkText("description", spec.Description) != nil {
		errs = append(errs, &config.FieldError{Path: "description", Msg: fmt.Sprintf("must be valid text of at most %d bytes", meta.MaxAccessText)})
	}
	actions, err := meta.ParseRoleActions(spec.Actions)
	if err == nil {
		err = actions.Validate()
	}
	if err != nil {
		errs = append(errs, &config.FieldError{Path: "actions", Msg: strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": ")})
	}
	return actions, errors.Join(errs...)
}

// CreateCustomRole stores a new custom role.
func (s *Service) CreateCustomRole(ctx context.Context, actor string, spec CustomRoleSpec) (Role, error) {
	if err := s.accessWritable(actor); err != nil {
		return Role{}, err
	}
	actions, err := roleActions(spec, true)
	if err != nil {
		return Role{}, err
	}
	r, err := s.customRoles.CreateCustomRole(ctx, meta.CustomRole{Name: spec.Name, Description: spec.Description, Actions: actions,
		CreatedAt: s.now(), CreatedBy: actor})
	if err != nil {
		return Role{}, customRoleError(err, "create", spec.Name)
	}
	s.auditAccess(ctx, ActionCustomRoleCreate, AuditEcosystemCustomRole, actor, r.Name, "actions="+strings.Join(r.Actions.Names(), ","))
	return customRole(r), nil
}

// UpdateCustomRole changes the description and the actions of the custom
// role name. Every binding that names it allows the new actions at once,
// in sessions and in the tokens of the people it is bound to.
func (s *Service) UpdateCustomRole(ctx context.Context, actor, name string, spec CustomRoleSpec) (Role, error) {
	if err := s.accessWritable(actor); err != nil {
		return Role{}, err
	}
	if meta.RepositoryRole(name).Valid() {
		return Role{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is a built-in role and cannot be changed", name)}
	}
	actions, err := roleActions(spec, false)
	if err != nil {
		return Role{}, err
	}
	r, was, err := s.customRoles.UpdateCustomRole(ctx, name, spec.Description, actions, s.now())
	if err != nil {
		return Role{}, customRoleError(err, "change", name)
	}
	reason := "actions=" + strings.Join(r.Actions.Names(), ",")
	if was != r.Actions {
		reason += " was=" + strings.Join(was.Names(), ",")
		s.applyTokens(ctx, "custom role", name)
	}
	s.auditAccess(ctx, ActionCustomRoleUpdate, AuditEcosystemCustomRole, actor, r.Name, reason)
	return customRole(r), nil
}

// DeleteCustomRole removes the custom role name, also while roles on
// repositories are off. A role that a binding names is not removed: the
// error wraps ErrCustomRoleInUse.
func (s *Service) DeleteCustomRole(ctx context.Context, actor, name string) error {
	if err := s.accessReadable(); err != nil {
		return err
	}
	if actor == "" {
		return errors.New("admin: a write needs an actor")
	}
	if meta.RepositoryRole(name).Valid() {
		return &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is a built-in role and cannot be deleted", name)}
	}
	r, err := s.customRoles.DeleteCustomRole(ctx, name)
	if errors.Is(err, meta.ErrConflict) {
		return fmt.Errorf("admin: delete custom role %q: %w", name, ErrCustomRoleInUse)
	}
	if err != nil {
		return customRoleError(err, "delete", name)
	}
	s.auditAccess(ctx, ActionCustomRoleDelete, AuditEcosystemCustomRole, actor, r.Name, "actions="+strings.Join(r.Actions.Names(), ","))
	return nil
}

func customRoleError(err error, action, name string) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s custom role %q: %w", action, name, ErrCustomRoleNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s custom role %q: %w", action, name, ErrCustomRoleConflict)
	}
	return fmt.Errorf("admin: %s custom role %q: %w", action, name, err)
}

// UserGroupSpec is a group of users to create, or what to change one to.
// Members are not part of it.
type UserGroupSpec struct {
	Name        string
	Description string
	ExternalID  string
	// Mappings name the identity providers' groups whose members are
	// members here. An empty Issuer is as in RoleBindingSpec.
	Mappings []meta.GroupMapping
}

// UserGroupMember is a member of a group with their user.
type UserGroupMember struct {
	meta.GroupMember
	// User is the member; nil if it could not be read.
	User *meta.User
}

// groupSpec checks spec and returns the group it describes. Every problem
// is a *config.FieldError ("name", "description", "external_id",
// "mappings[i].issuer", "mappings[i].claim_value").
func (s *Service) groupSpec(spec UserGroupSpec) (meta.UserGroup, error) {
	g := meta.UserGroup{Name: spec.Name, Description: spec.Description, ExternalID: spec.ExternalID}
	var errs []error
	text := func(field, v string, limit int) {
		if len(v) > limit || checkText(field, v) != nil || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' && r != '\n' && r != '\t' }) {
			errs = append(errs, &config.FieldError{Path: field, Msg: fmt.Sprintf("must be valid text of at most %d bytes without control characters", limit)})
		}
	}
	if g.Name == "" || strings.TrimSpace(g.Name) != g.Name || strings.ContainsAny(g.Name, "\n\t") {
		errs = append(errs, &config.FieldError{Path: "name", Msg: "is required, on one line, without space at its ends"})
	}
	text("name", g.Name, meta.MaxGroupName)
	text("description", g.Description, meta.MaxAccessText)
	text("external_id", g.ExternalID, meta.MaxAccessText)
	if len(spec.Mappings) > meta.MaxGroupMappings {
		errs = append(errs, &config.FieldError{Path: "mappings", Msg: fmt.Sprintf("has %d entries; at most %d are allowed", len(spec.Mappings), meta.MaxGroupMappings)})
	}
	for i, m := range spec.Mappings {
		sub, err := s.claimSubject(m.Issuer, m.ClaimValue)
		var fe *config.FieldError
		switch {
		case errors.As(err, &fe):
			errs = append(errs, &config.FieldError{Path: fmt.Sprintf("mappings[%d].%s", i, fe.Path), Msg: fe.Msg})
		case err != nil:
			return meta.UserGroup{}, err
		default:
			g.Mappings = append(g.Mappings, meta.GroupMapping{Issuer: sub.Issuer, ClaimValue: sub.ClaimValue})
		}
	}
	g.Mappings = meta.NormalizeGroupMappings(g.Mappings)
	return g, errors.Join(errs...)
}

// ListUserGroups returns at most limit groups with an ID above after, by
// ID.
func (s *Service) ListUserGroups(ctx context.Context, f meta.UserGroupFilter) ([]meta.UserGroup, error) {
	if err := s.accessReadable(); err != nil {
		return nil, err
	}
	if err := errors.Join(checkText("name", f.Name), checkText("external_id", f.ExternalID)); err != nil {
		return nil, err
	}
	gs, err := s.groups.ListUserGroups(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("admin: list user groups: %w", err)
	}
	return gs, nil
}

// GetUserGroup returns the group id, or an error wrapping
// ErrUserGroupNotFound.
func (s *Service) GetUserGroup(ctx context.Context, id int64) (meta.UserGroup, error) {
	if err := s.accessReadable(); err != nil {
		return meta.UserGroup{}, err
	}
	g, err := s.groups.GetUserGroup(ctx, id)
	if err != nil {
		return meta.UserGroup{}, userGroupError(err, "get", id)
	}
	return g, nil
}

// CreateUserGroup stores a new group, without members.
func (s *Service) CreateUserGroup(ctx context.Context, actor string, spec UserGroupSpec) (meta.UserGroup, error) {
	if err := s.accessWritable(actor); err != nil {
		return meta.UserGroup{}, err
	}
	g, err := s.groupSpec(spec)
	if err != nil {
		return meta.UserGroup{}, err
	}
	g.CreatedAt, g.CreatedBy = s.now(), actor
	out, err := s.groups.CreateUserGroup(ctx, g)
	if err != nil {
		return meta.UserGroup{}, userGroupError(err, "create", 0)
	}
	s.auditAccess(ctx, ActionUserGroupCreate, AuditEcosystemUserGroup, actor, out.Name, groupReason(out))
	return out, nil
}

// UpdateUserGroup replaces the name, description, external ID and
// mappings of the group id. Its members and its bindings stay. People a
// removed mapping covered lose the group at their next request; people a
// new one covers gain it when they next sign in, unless a binding or
// another mapping named the value before.
func (s *Service) UpdateUserGroup(ctx context.Context, actor string, id int64, spec UserGroupSpec) (meta.UserGroup, error) {
	if err := s.accessWritable(actor); err != nil {
		return meta.UserGroup{}, err
	}
	g, err := s.groupSpec(spec)
	if err != nil {
		return meta.UserGroup{}, err
	}
	if err := s.unmanagedGroup(ctx, id, "change"); err != nil {
		return meta.UserGroup{}, err
	}
	g.ID = id
	out, err := s.groups.UpdateUserGroup(ctx, g, s.now())
	if err != nil {
		return meta.UserGroup{}, userGroupError(err, "change", id)
	}
	s.applyTokens(ctx, "user group", out.Name)
	s.auditAccess(ctx, ActionUserGroupUpdate, AuditEcosystemUserGroup, actor, out.Name, groupReason(out))
	return out, nil
}

// DeleteUserGroup removes the group id with its members, its mappings and
// the role bindings on it, also while roles on repositories are off, and
// returns how many bindings went. Its members lose what it gave at the
// next request.
func (s *Service) DeleteUserGroup(ctx context.Context, actor string, id int64) (int64, error) {
	if err := s.accessReadable(); err != nil {
		return 0, err
	}
	if actor == "" {
		return 0, errors.New("admin: a write needs an actor")
	}
	// A managed group whose client is configured would come back, or fail
	// that client's next change; one whose client is gone is cleaned up
	// here.
	if g, err := s.groups.GetUserGroup(ctx, id); err == nil {
		if _, configured := s.cfg.SCIMClientNamed(g.ManagedBy); configured {
			return 0, groupManaged(g, "delete")
		}
	}
	return s.deleteUserGroup(ctx, actor, id)
}

// deleteUserGroup is DeleteUserGroup once it is decided that actor may.
func (s *Service) deleteUserGroup(ctx context.Context, actor string, id int64) (int64, error) {
	g, n, err := s.groups.DeleteUserGroup(ctx, id)
	if err != nil {
		return 0, userGroupError(err, "delete", id)
	}
	s.applyTokens(ctx, "user group", g.Name)
	s.auditAccess(ctx, ActionUserGroupDelete, AuditEcosystemUserGroup, actor, g.Name,
		fmt.Sprintf("%s members=%d role_bindings=%d", groupReason(g), g.Members, n))
	return n, nil
}

// ListUserGroupMembers returns at most limit members of the group id with
// a user ID above after, by user ID.
func (s *Service) ListUserGroupMembers(ctx context.Context, id, after int64, limit int) ([]UserGroupMember, error) {
	if err := s.accessReadable(); err != nil {
		return nil, err
	}
	ms, err := s.groups.ListUserGroupMembers(ctx, id, after, limit)
	if err != nil {
		return nil, userGroupError(err, "members of", id)
	}
	bs := make([]meta.RoleBinding, len(ms))
	for i, m := range ms {
		bs[i].Subject = meta.UserSubject(m.UserID)
	}
	users, err := s.boundUsers(ctx, bs)
	if err != nil {
		return nil, err
	}
	out := make([]UserGroupMember, len(ms))
	for i, m := range ms {
		out[i] = UserGroupMember{GroupMember: m}
		if u, ok := users[m.UserID]; ok {
			out[i].User = &u
		}
	}
	return out, nil
}

// AddUserGroupMember adds the user to the group id. Adding a member again
// changes nothing and is not audited. Problems of the request are
// *config.FieldError ("user_id").
func (s *Service) AddUserGroupMember(ctx context.Context, actor string, id, userID int64) error {
	if err := s.accessWritable(actor); err != nil {
		return err
	}
	g, err := s.groups.GetUserGroup(ctx, id)
	if err != nil {
		return userGroupError(err, "add to", id)
	}
	if err := groupManaged(g, "add to"); err != nil {
		return err
	}
	noUser := &config.FieldError{Path: "user_id", Msg: fmt.Sprintf("there is no user %d", userID)}
	if userID < 1 {
		return noUser
	}
	added, err := s.groups.AddUserGroupMember(ctx, meta.GroupMember{GroupID: id, UserID: userID, AddedAt: s.now(), AddedBy: actor})
	switch {
	case errors.Is(err, meta.ErrNotFound):
		if _, gerr := s.groups.GetUserGroup(ctx, id); gerr != nil {
			return userGroupError(gerr, "add to", id)
		}
		return noUser
	case err != nil:
		return fmt.Errorf("admin: add user %d to user group %d: %w", userID, id, err)
	}
	if added {
		s.applyTokens(ctx, "user group", g.Name)
		s.auditAccess(ctx, ActionUserGroupMemberAdd, AuditEcosystemUserGroup, actor, g.Name, fmt.Sprintf("group=%d user_id=%d", id, userID))
	}
	return nil
}

// RemoveUserGroupMember removes the user from the group id, also while
// roles on repositories are off. They lose what the group gave at the next
// request, in their tokens within one poll. Removing someone who is not a
// member changes nothing and is not audited.
func (s *Service) RemoveUserGroupMember(ctx context.Context, actor string, id, userID int64) error {
	if err := s.accessReadable(); err != nil {
		return err
	}
	if actor == "" {
		return errors.New("admin: a write needs an actor")
	}
	g, err := s.groups.GetUserGroup(ctx, id)
	if err != nil {
		return userGroupError(err, "remove from", id)
	}
	if err := groupManaged(g, "remove from"); err != nil {
		return err
	}
	removed, err := s.groups.RemoveUserGroupMember(ctx, id, userID)
	if err != nil {
		return userGroupError(err, "remove from", id)
	}
	if removed {
		s.applyTokens(ctx, "user group", g.Name)
		s.auditAccess(ctx, ActionUserGroupMemberRemove, AuditEcosystemUserGroup, actor, g.Name, fmt.Sprintf("group=%d user_id=%d", id, userID))
	}
	return nil
}

// UserGroupsOf returns the groups whose bindings count for the user id.
func (s *Service) UserGroupsOf(ctx context.Context, id int64) ([]meta.UserGroup, error) {
	if err := s.accessReadable(); err != nil {
		return nil, err
	}
	gs, err := s.groups.ListGroupsOfUser(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("admin: user groups of user %d: %w", id, err)
	}
	return gs, nil
}

// unmanagedGroup returns ErrUserGroupManaged if a provisioning client
// manages the group id. A group that is not there is for the write to
// report.
func (s *Service) unmanagedGroup(ctx context.Context, id int64, action string) error {
	g, err := s.groups.GetUserGroup(ctx, id)
	if err != nil {
		return nil //nolint:nilerr // The write that follows says what is wrong.
	}
	return groupManaged(g, action)
}

func userGroupError(err error, action string, id int64) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s user group %d: %w", action, id, ErrUserGroupNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s user group: %w", action, ErrUserGroupConflict)
	}
	return fmt.Errorf("admin: %s user group %d: %w", action, id, err)
}

func groupReason(g meta.UserGroup) string {
	reason := fmt.Sprintf("group=%d", g.ID)
	if g.ExternalID != "" {
		reason += fmt.Sprintf(" external_id=%q", g.ExternalID)
	}
	if g.ManagedBy != "" {
		reason += " managed_by=" + g.ManagedBy
	}
	ms := make([]string, len(g.Mappings))
	for i, m := range g.Mappings {
		ms[i] = fmt.Sprintf("%q@%s", m.ClaimValue, m.Issuer)
	}
	if len(ms) > 0 {
		reason += " mappings=" + strings.Join(ms, ",")
	}
	return reason
}

// auditAccess records a write of a custom role or a group of users.
func (s *Service) auditAccess(ctx context.Context, action, ecosystem, actor, name, reason string) {
	if s.audit == nil {
		return
	}
	err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
		Action: action, Coordinates: coord.Coordinates{Ecosystem: ecosystem, Name: name}, Reason: reason,
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit access event", slog.String("action", action),
			slog.String("name", name), slog.String("error", err.Error()))
	}
}

// scopePatterns checks the patterns of a binding's scope. Every problem
// is a *config.FieldError ("repositories[i]", "paths[i]",
// "exclude_paths[i]").
func scopePatterns(scope meta.RoleScope) error {
	var errs []error
	list := func(field string, ps []string, limit int, repository bool) {
		if len(ps) > limit {
			errs = append(errs, &config.FieldError{Path: field, Msg: fmt.Sprintf("has %d entries; at most %d are allowed", len(ps), limit)})
			return
		}
		for i, p := range ps {
			at := fmt.Sprintf("%s[%d]", field, i)
			switch err := config.ValidatePathPattern(p); {
			case err != nil:
				errs = append(errs, &config.FieldError{Path: at, Msg: err.Error()})
			case repository && (strings.Contains(p, "/") || len(p) > meta.MaxBindingRepository):
				errs = append(errs, &config.FieldError{Path: at, Msg: "is a repository name or a pattern of one, such as \"npm-*\": no '/'"})
			case slices.Index(ps, p) != i:
				errs = append(errs, &config.FieldError{Path: at, Msg: fmt.Sprintf("%q is listed twice", p)})
			}
		}
	}
	if len(scope.Repositories) == 0 {
		errs = append(errs, &config.FieldError{Path: "repositories", Msg: "at least one repository name or pattern is required"})
	}
	list("repositories", scope.Repositories, meta.MaxScopeRepositories, true)
	list("paths", scope.Paths, meta.MaxScopePaths, false)
	list("exclude_paths", scope.ExcludePaths, meta.MaxScopePaths, false)
	return errors.Join(errs...)
}
