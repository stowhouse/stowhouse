package meta

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/config"
)

// This file is the part of the authorization model for people that ADR
// 0139 adds to the roles on repositories of ADR 0063: what a role allows
// (RoleActions), roles an admin defines (CustomRole), groups of users
// (UserGroup), and what a person's bindings come to (Access, Grant).

// RoleAction is one thing a role on a repository allows there.
type RoleAction string

// Role actions. They are what the code decides on today, no more: there is
// none for a repository's settings, rules or retention, which stay with
// admins (ADR 0063, section 1).
const (
	// RoleRead reads the repository: with a package client, and in the API
	// and UI its packages, versions, SBOMs and findings.
	RoleRead RoleAction = "read"
	// RoleWrite publishes to it. A token's write scope also changes
	// properties and promotes, so a role with RoleWrite has RoleAnnotate
	// and RolePromote too.
	RoleWrite RoleAction = "write"
	// RoleAnnotate changes the properties of its versions and files.
	RoleAnnotate RoleAction = "annotate"
	// RolePromote promotes a version into it.
	RolePromote RoleAction = "promote"
	// RoleDelete deletes its versions and files, and moves a version out of
	// it.
	RoleDelete RoleAction = "delete"
	// RoleAudit reads its audit log, which names who did what from which
	// address.
	RoleAudit RoleAction = "audit"
)

// roleActionOrder is the order actions are listed and stored in.
var roleActionOrder = []RoleAction{RoleRead, RoleWrite, RoleAnnotate, RolePromote, RoleDelete, RoleAudit}

// AllRoleActions returns every action, in the order they are listed in.
func AllRoleActions() []RoleAction { return slices.Clone(roleActionOrder) }

// RoleActions is a set of role actions. The zero value is empty.
type RoleActions uint8

// NewRoleActions returns the set of the actions named. One this build does
// not know adds nothing: a role another release wrote allows here only
// what this one can decide.
func NewRoleActions(names ...string) RoleActions {
	var s RoleActions
	for _, n := range names {
		if i := slices.Index(roleActionOrder, RoleAction(n)); i >= 0 {
			s |= 1 << i
		}
	}
	return s
}

// ParseRoleActions is NewRoleActions that refuses a name it does not know,
// with an error wrapping ErrInvalid: for what an admin types.
func ParseRoleActions(names []string) (RoleActions, error) {
	for _, n := range names {
		if !slices.Contains(roleActionOrder, RoleAction(n)) {
			return 0, invalid("role action %q is not one of %s", n, strings.Join(RoleActions(1<<len(roleActionOrder)-1).Names(), ", "))
		}
	}
	return NewRoleActions(names...), nil
}

// Has reports whether a is in s.
func (s RoleActions) Has(a RoleAction) bool {
	i := slices.Index(roleActionOrder, a)
	return i >= 0 && s&(1<<i) != 0
}

// Names returns the actions of s in their order, never nil.
func (s RoleActions) Names() []string {
	out := []string{}
	for i, a := range roleActionOrder {
		if s&(1<<i) != 0 {
			out = append(out, string(a))
		}
	}
	return out
}

// String lists the actions.
func (s RoleActions) String() string { return strings.Join(s.Names(), ", ") }

// Validate checks that s can be the actions of a custom role, and returns
// an error wrapping ErrInvalid otherwise. A role reads, because every other
// action is on something the person has to see first; and RoleWrite comes
// with RoleAnnotate and RolePromote, because a token with the write scope
// does both and a personal token carries its owner's write.
func (s RoleActions) Validate() error {
	switch {
	case s == 0:
		return invalid("a role needs at least one action")
	case s >= 1<<len(roleActionOrder):
		return invalid("role actions %d: unknown action", uint8(s))
	case !s.Has(RoleRead):
		return invalid("a role needs the action read: the other actions are on what it reads")
	case s.Has(RoleWrite) && (!s.Has(RoleAnnotate) || !s.Has(RolePromote)):
		return invalid("the action write comes with annotate and promote, which a token's write scope allows too")
	}
	return nil
}

// Actions returns what a built-in role allows, exactly what ADR 0063 gave
// it; none for a role that is not built in.
func (r RepositoryRole) Actions() RoleActions {
	switch r {
	case RepositoryReader:
		return NewRoleActions(string(RoleRead))
	case RepositoryPublisher:
		return NewRoleActions(string(RoleRead), string(RoleWrite), string(RoleAnnotate), string(RolePromote))
	case RepositoryMaintainer:
		return NewRoleActions(string(RoleRead), string(RoleWrite), string(RoleAnnotate), string(RolePromote), string(RoleDelete), string(RoleAudit))
	}
	return 0
}

// BuiltInRoles are the roles of ADR 0063, least first.
func BuiltInRoles() []RepositoryRole {
	return []RepositoryRole{RepositoryReader, RepositoryPublisher, RepositoryMaintainer}
}

// reservedRoleNames cannot name a custom role: the built-in roles, and the
// global roles, which a reader would take for them.
var reservedRoleNames = []string{string(RepositoryReader), string(RepositoryPublisher), string(RepositoryMaintainer),
	UserRoleAdmin, UserRoleViewer, UserRoleNone}

// MaxCustomRoles bounds how many custom roles there are, so that one list
// holds them all.
const MaxCustomRoles = 200

// Bounds of the strings of roles and groups, in bytes.
const (
	MaxRoleName          = 64
	MaxGroupName         = 128
	MaxAccessText        = 1024 // A description, an external ID.
	MaxGroupMappings     = 50
	MaxUserGroupList     = 1000
	MaxGroupMemberList   = 1000
	MaxScopeRepositories = 50
	MaxScopePaths        = 50
)

// ValidRoleName reports whether s can name a custom role: 1 to MaxRoleName
// lowercase letters, digits, '.', '_' and '-', starting with a letter or
// digit, and not the name of a built-in or global role.
func ValidRoleName(s string) bool {
	if s == "" || len(s) > MaxRoleName || slices.Contains(reservedRoleNames, s) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// CustomRole is a role an admin defines: a name for a set of actions (ADR
// 0139). Bindings name it as they name a built-in role.
//
// Invariants: Name is a ValidRoleName; Actions pass RoleActions.Validate;
// CreatedAt and CreatedBy are set; every string is storable.
type CustomRole struct {
	// ID is assigned by the store.
	ID          int64
	Name        string
	Description string
	Actions     RoleActions
	CreatedAt   time.Time
	CreatedBy   string
	// UpdatedAt is when the description or the actions last changed.
	UpdatedAt time.Time
}

// Validate checks r's invariants for CreateCustomRole (ID is ignored) and
// returns an error wrapping ErrInvalid.
func (r CustomRole) Validate() error {
	switch {
	case !ValidRoleName(r.Name):
		return invalid("custom role: name %q must be 1 to %d lowercase letters, digits, '.', '_' and '-', starting with a letter or digit, and not a built-in or global role", r.Name, MaxRoleName)
	case len(r.Description) > MaxAccessText:
		return invalid("custom role %q: description is longer than %d bytes", r.Name, MaxAccessText)
	case r.CreatedAt.IsZero() || r.CreatedBy == "":
		return invalid("custom role %q: creation time and creator are required", r.Name)
	}
	if err := r.Actions.Validate(); err != nil {
		return err
	}
	return checkStorable("custom role", "description", r.Description, "creator", r.CreatedBy)
}

// CustomRoles stores custom roles.
type CustomRoles interface {
	// CreateCustomRole stores a new role and returns it with its ID. A
	// name taken fails with ErrConflict, and so does a role beyond
	// MaxCustomRoles.
	CreateCustomRole(ctx context.Context, r CustomRole) (CustomRole, error)
	// GetCustomRole returns the role of that name, or an error wrapping
	// ErrNotFound.
	GetCustomRole(ctx context.Context, name string) (CustomRole, error)
	// ListCustomRoles returns every custom role, by name.
	ListCustomRoles(ctx context.Context) ([]CustomRole, error)
	// UpdateCustomRole sets the description and actions of the role name
	// in one step and returns it with the actions it had just before.
	// Every binding that names the role allows the new actions from then
	// on.
	UpdateCustomRole(ctx context.Context, name, description string, actions RoleActions, at time.Time) (CustomRole, RoleActions, error)
	// DeleteCustomRole removes the role and returns it as it was. While a
	// binding names it, it fails with ErrConflict and removes nothing.
	DeleteCustomRole(ctx context.Context, name string) (CustomRole, error)
}

// GroupMapping makes everyone whose last sign-in carried a claim value of
// an issuer a member of a group, as a ClaimSubject makes them the subject
// of a binding: an OIDC claim value, the DN of a directory's group, or a
// value of the reverse proxy's groups header.
type GroupMapping struct {
	Issuer     string
	ClaimValue string
}

// UserGroup is a group of users (ADR 0139): a subject of role bindings
// that an admin, and later a provisioning client, maintains here. Its
// members are the users added to it and everyone a mapping covers.
//
// Invariants: Name is 1 to MaxGroupName bytes without control characters
// or surrounding space; ExternalID is empty or unique; Mappings are
// distinct, sorted, at most MaxGroupMappings, each within the bounds of a
// ClaimSubject; CreatedAt and CreatedBy are set; every string is storable.
type UserGroup struct {
	// ID is assigned by the store and never reused. It is the group's
	// stable identifier: the name can change.
	ID          int64
	Name        string
	Description string
	// ExternalID is the identifier a provisioning client knows the group
	// by, or "". The store keeps it unique and does not interpret it.
	ExternalID string
	// ManagedBy is the provisioning client (scim.clients[].name) that made
	// the group and alone changes its name, external ID and members (ADR
	// 0141); "" for a group an admin made. It is set at creation and never
	// changes. A managed group has no mappings.
	ManagedBy string
	Mappings  []GroupMapping
	// Members is how many users were added to the group. It does not
	// count those a mapping covers. Set by the store.
	Members   int
	CreatedAt time.Time
	CreatedBy string
	// UpdatedAt is when the group itself last changed, not its members.
	UpdatedAt time.Time
}

// GroupMember is a user added to a group.
type GroupMember struct {
	GroupID int64
	UserID  int64
	AddedAt time.Time
	AddedBy string
}

// UserGroupFilter selects groups. Zero fields do not filter.
type UserGroupFilter struct {
	// Name and ExternalID match exactly.
	Name       string
	ExternalID string
	// After is the last ID of the previous page.
	After int64
	// Limit is 1 to MaxUserGroupList.
	Limit int
}

// UserGroups stores groups of users. Methods that take a group's ID return
// an error wrapping ErrNotFound for one with no row.
type UserGroups interface {
	// CreateUserGroup stores a new group, without members, and returns it
	// with its ID. A name or an external ID taken fails with ErrConflict.
	CreateUserGroup(ctx context.Context, g UserGroup) (UserGroup, error)
	// GetUserGroup returns the group of that ID.
	GetUserGroup(ctx context.Context, id int64) (UserGroup, error)
	// ListUserGroups returns the groups f selects, by ID.
	ListUserGroups(ctx context.Context, f UserGroupFilter) ([]UserGroup, error)
	// UpdateUserGroup replaces the name, description, external ID and
	// mappings of the group g.ID, sets UpdatedAt to at, and returns it.
	// Members stay, and so does ManagedBy, whatever g's is. Conflicts are
	// as for CreateUserGroup.
	UpdateUserGroup(ctx context.Context, g UserGroup, at time.Time) (UserGroup, error)
	// DeleteUserGroup removes a group with its members, its mappings and
	// the role bindings on it, in one transaction, and returns it as it
	// was and how many bindings went.
	DeleteUserGroup(ctx context.Context, id int64) (UserGroup, int64, error)
	// AddUserGroupMember adds a user to a group and reports whether that
	// changed anything. A user that does not exist, or is deleted, fails
	// with ErrNotFound.
	AddUserGroupMember(ctx context.Context, m GroupMember) (bool, error)
	// RemoveUserGroupMember removes a user from a group and reports
	// whether they were in it.
	RemoveUserGroupMember(ctx context.Context, groupID, userID int64) (bool, error)
	// ListUserGroupMembers returns at most limit (1 to MaxGroupMemberList)
	// members of a group with a user ID above after, by user ID.
	ListUserGroupMembers(ctx context.Context, groupID, after int64, limit int) ([]GroupMember, error)
	// ListGroupsOfUser returns the groups whose bindings count for the
	// user, by ID: those they were added to and, while the claim values of
	// their last sign-in are current (RoleBindings.GetUserRoles), those a
	// mapping puts them in. None for a user that does not exist.
	ListGroupsOfUser(ctx context.Context, userID int64) ([]UserGroup, error)
}

// Validate checks m and returns an error wrapping ErrInvalid.
func (m GroupMapping) Validate() error {
	if err := ClaimSubject(m.Issuer, m.ClaimValue).Validate(); err != nil {
		return invalid("group mapping: %v", err)
	}
	return nil
}

// validGroupName reports whether s can name a group.
func validGroupName(s string) bool {
	return s != "" && len(s) <= MaxGroupName && storable(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

// Validate checks g's invariants for CreateUserGroup and UpdateUserGroup
// (ID and Members are ignored) and returns an error wrapping ErrInvalid.
// Mappings must be sorted already: NormalizeGroupMappings does it.
func (g UserGroup) Validate() error {
	switch {
	case !validGroupName(g.Name):
		return invalid("user group: name %q must be 1 to %d bytes without control characters or surrounding space", g.Name, MaxGroupName)
	case len(g.Description) > MaxAccessText || len(g.ExternalID) > MaxAccessText:
		return invalid("user group %q: description or external ID is longer than %d bytes", g.Name, MaxAccessText)
	case g.CreatedAt.IsZero() || g.CreatedBy == "":
		return invalid("user group %q: creation time and creator are required", g.Name)
	case len(g.Mappings) > MaxGroupMappings:
		return invalid("user group %q: more than %d mappings", g.Name, MaxGroupMappings)
	case g.ManagedBy != "" && len(g.Mappings) > 0:
		return invalid("user group %q: a group a provisioning client manages has no mappings", g.Name)
	}
	for i, m := range g.Mappings {
		if err := m.Validate(); err != nil {
			return err
		}
		if i > 0 && compareMappings(g.Mappings[i-1], m) >= 0 {
			return invalid("user group %q: mappings must be sorted and distinct", g.Name)
		}
	}
	return checkStorable("user group", "description", g.Description, "external ID", g.ExternalID, "creator", g.CreatedBy, "managing client", g.ManagedBy)
}

func compareMappings(a, b GroupMapping) int {
	if c := strings.Compare(a.Issuer, b.Issuer); c != 0 {
		return c
	}
	return strings.Compare(a.ClaimValue, b.ClaimValue)
}

// NormalizeGroupMappings returns ms as a group stores them: sorted, without
// duplicates, nil when empty.
func NormalizeGroupMappings(ms []GroupMapping) []GroupMapping {
	if len(ms) == 0 {
		return nil
	}
	out := slices.Clone(ms)
	slices.SortFunc(out, compareMappings)
	return slices.Compact(out)
}

// Validate checks f and returns an error wrapping ErrInvalid.
func (f UserGroupFilter) Validate() error {
	if f.After < 0 || f.Limit < 1 || f.Limit > MaxUserGroupList {
		return invalid("list user groups: after must be 0 or more and limit 1 to %d", MaxUserGroupList)
	}
	return checkStorable("list user groups", "name", f.Name, "external ID", f.ExternalID)
}

// Validate checks m for AddUserGroupMember and returns an error wrapping
// ErrInvalid.
func (m GroupMember) Validate() error {
	if m.GroupID < 1 || m.UserID < 1 || m.AddedAt.IsZero() || m.AddedBy == "" || !storable(m.AddedBy) {
		return invalid("group member: a group, a user, a time and who added them are required")
	}
	return nil
}

// RoleScope is what a binding of source RepositoryPatterns is on: the
// repositories whose names match one of Repositories and, in them, the
// packages or paths that match one of Paths (any, when there are none) and
// none of ExcludePaths. Every pattern has the syntax of a token's path
// patterns (config.MatchPathPattern); a repository's name is one segment,
// so "npm-*" matches "npm-internal" and "*" every repository.
//
// A scope is on names. Unlike a binding on one repository (ADR 0063,
// section 2) it has no link to a repository's row: it covers whatever has
// a matching name, now or later, wherever it is declared.
type RoleScope struct {
	Repositories []string
	Paths        []string
	ExcludePaths []string
}

// Validate checks s and returns an error wrapping ErrInvalid.
func (s RoleScope) Validate() error {
	switch {
	case len(s.Repositories) == 0:
		return invalid("role scope: at least one repository pattern is required")
	case len(s.Repositories) > MaxScopeRepositories:
		return invalid("role scope: more than %d repository patterns", MaxScopeRepositories)
	case len(s.Paths) > MaxScopePaths || len(s.ExcludePaths) > MaxScopePaths:
		return invalid("role scope: more than %d path patterns", MaxScopePaths)
	}
	for _, p := range s.Repositories {
		if err := config.ValidatePathPattern(p); err != nil || strings.Contains(p, "/") || len(p) > MaxBindingRepository {
			return invalid("role scope: repository pattern %q is not one name segment of at most %d bytes with a valid pattern", p, MaxBindingRepository)
		}
	}
	for _, p := range slices.Concat(s.Paths, s.ExcludePaths) {
		if err := config.ValidatePathPattern(p); err != nil {
			return invalid("role scope: path pattern: %v", err)
		}
	}
	return nil
}

// clone returns a deep copy.
func (s *RoleScope) clone() *RoleScope {
	if s == nil {
		return nil
	}
	return &RoleScope{Repositories: slices.Clone(s.Repositories), Paths: slices.Clone(s.Paths), ExcludePaths: slices.Clone(s.ExcludePaths)}
}

// Clone returns a deep copy of s, nil for nil. For stores.
func (s *RoleScope) Clone() *RoleScope { return s.clone() }

// Equal reports whether s and o are the same scope; two nils are.
func (s *RoleScope) Equal(o *RoleScope) bool {
	if s == nil || o == nil {
		return s == o
	}
	return slices.Equal(s.Repositories, o.Repositories) && slices.Equal(s.Paths, o.Paths) && slices.Equal(s.ExcludePaths, o.ExcludePaths)
}

// Grant is what one binding gives that a role per repository name cannot
// say (Access): actions that are not a built-in role's, or a scope.
type Grant struct {
	// Repositories are patterns of repository names, as RoleScope has
	// them. A binding on one repository has its name here.
	Repositories []string
	Actions      RoleActions
	// Paths and ExcludePaths are as in RoleScope; both empty for a grant
	// on whole repositories.
	Paths        []string
	ExcludePaths []string
}

// Whole reports whether g is on everything in its repositories.
func (g Grant) Whole() bool { return len(g.Paths) == 0 && len(g.ExcludePaths) == 0 }

// OnRepository reports whether g is on the repository name.
func (g Grant) OnRepository(name string) bool {
	return slices.ContainsFunc(g.Repositories, func(p string) bool { return p == name || config.MatchPathPattern(p, name) })
}

// OnPath reports whether g covers path, a package name or file path as
// auth.Authorize is given it: it matches a pattern of Paths, or there are
// none, and it matches none of ExcludePaths.
func (g Grant) OnPath(path string) bool {
	match := func(patterns []string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool { return config.MatchPathPattern(p, path) })
	}
	return (len(g.Paths) == 0 || match(g.Paths)) && !match(g.ExcludePaths)
}

func (g Grant) equal(o Grant) bool {
	return g.Actions == o.Actions && slices.Equal(g.Repositories, o.Repositories) &&
		slices.Equal(g.Paths, o.Paths) && slices.Equal(g.ExcludePaths, o.ExcludePaths)
}

// Access is what a person's bindings grant now (BoundRoles.Access). The
// zero value grants nothing.
type Access struct {
	// Roles is the built-in role per repository name that the bindings on
	// single repositories give, as BoundRoles.Resolve returns it; never
	// nil from BoundRoles.Access.
	Roles map[string]RepositoryRole
	// Grants are what the other bindings give: those with a custom role
	// and those with a scope. They add to Roles and to each other.
	Grants []Grant
	// Projects are the projects the person is a member of, by key (ADR
	// 0156). What a membership allows on the project's repositories is in
	// Roles and Grants already; this says which projects, whether as
	// their administrator, and which repositories are theirs. Nil without
	// any.
	Projects map[string]ProjectAccess
}

// Empty reports whether a grants nothing at all. Administering a project
// is something: its administrator makes its first repository.
func (a Access) Empty() bool {
	if len(a.Roles) > 0 || len(a.Grants) > 0 {
		return false
	}
	for _, p := range a.Projects {
		if p.Admin {
			return false
		}
	}
	return true
}

// Actions returns what a allows on the whole of the repository name: the
// actions of its role there and of every Grant on it that is not limited
// to paths. It is the rule of the API and the UI, which decide by
// repository; a grant limited to paths counts only where a path is asked
// about, in internal/auth.
func (a Access) Actions(name string) RoleActions {
	out := a.Roles[name].Actions()
	for _, g := range a.Grants {
		if g.Whole() && g.OnRepository(name) {
			out |= g.Actions
		}
	}
	return out
}

// WholeActions returns Actions for each of names that has any, and never
// nil: what a allows per repository among those that exist.
func (a Access) WholeActions(names []string) map[string]RoleActions {
	out := make(map[string]RoleActions, len(a.Roles))
	for _, n := range names {
		if s := a.Actions(n); s != 0 {
			out[n] = s
		}
	}
	return out
}

// ExactRepositories returns the repository names a names literally, in its
// roles and in grants whose pattern is a plain name, sorted and without
// duplicates: the names it is known to be about without a list of the
// repositories there are.
func (a Access) ExactRepositories() []string {
	out := make([]string, 0, len(a.Roles))
	for n := range a.Roles {
		out = append(out, n)
	}
	for _, g := range a.Grants {
		for _, p := range g.Repositories {
			if !strings.ContainsAny(p, `*?[\`) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
