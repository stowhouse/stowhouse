package meta

import (
	"context"
	"maps"
	"slices"
	"time"
)

// RepositoryRole is a user's role on one repository (ADR 0063). Each role
// contains the ones before it: reader, publisher, maintainer. The zero
// value is no role. The scopes a role stands for are the authorizing
// packages' business, not the store's.
type RepositoryRole string

// Repository roles.
const (
	// RepositoryReader may read the repository.
	RepositoryReader RepositoryRole = "reader"
	// RepositoryPublisher may also publish to it.
	RepositoryPublisher RepositoryRole = "publisher"
	// RepositoryMaintainer may also delete from it.
	RepositoryMaintainer RepositoryRole = "maintainer"
)

// rank orders the roles; 0 is no role, or one this build does not know.
func (r RepositoryRole) rank() int {
	switch r {
	case RepositoryReader:
		return 1
	case RepositoryPublisher:
		return 2
	case RepositoryMaintainer:
		return 3
	}
	return 0
}

// Valid reports whether r is one of the repository roles.
func (r RepositoryRole) Valid() bool { return r.rank() > 0 }

// AtLeast reports whether r contains least. No role and an unknown role
// contain nothing, and nothing contains them.
func (r RepositoryRole) AtLeast(least RepositoryRole) bool {
	return least.Valid() && r.rank() >= least.rank()
}

// RepositorySource says where a binding's repository is declared.
type RepositorySource string

const (
	// RepositoryInFile is a repository of the configuration file. The
	// store cannot see the file, so nothing deletes the binding when the
	// name leaves it: the binding grants nothing until the name returns.
	RepositoryInFile RepositorySource = "file"
	// RepositoryAtRuntime is a runtime repository (ADR 0014). Deleting it
	// deletes its bindings.
	RepositoryAtRuntime RepositorySource = "runtime"
	// RepositoryPatterns is no one repository: the binding has a RoleScope
	// and is on every repository whose name matches it (ADR 0139). A
	// release that does not know the source reads such a binding as
	// granting nothing.
	RepositoryPatterns RepositorySource = "pattern"
)

// RoleSubject is whom a binding is for: a user, everyone whose last
// sign-in carried a claim value, or the members of a group of users (ADR
// 0139). Exactly one form is set. Build one with UserSubject, ClaimSubject
// or GroupSubject.
type RoleSubject struct {
	// UserID is the user (local or SSO); 0 for a claim value.
	UserID int64
	// Issuer and ClaimValue are the identity provider's issuer, as
	// configured and compared exactly, and one value of
	// ui.oidc.groups_claim.
	Issuer     string
	ClaimValue string
	// GroupID is the group of users (UserGroup); 0 for the other forms.
	GroupID int64
}

// GroupSubject is the subject of a binding on the members of a group.
func GroupSubject(id int64) RoleSubject { return RoleSubject{GroupID: id} }

// UserSubject is the subject of a binding on one user.
func UserSubject(id int64) RoleSubject { return RoleSubject{UserID: id} }

// ClaimSubject is the subject of a binding on a claim value of issuer.
func ClaimSubject(issuer, value string) RoleSubject {
	return RoleSubject{Issuer: issuer, ClaimValue: value}
}

// RoleBinding gives Subject one role on one repository (ADR 0063) or, with
// Source RepositoryPatterns, on what its Scope covers (ADR 0139).
//
// Invariants: Subject has exactly one form; CreatedBy is non-empty; Source
// is known; Role is a built-in role or names a custom one; CreatedAt is
// non-zero; every string is storable and within the MaxBinding lengths.
// With RepositoryPatterns, Scope is set and valid and Repository is empty;
// with the other sources Scope is nil and Repository is non-empty.
//
// The store does not know a repository's type: that a group takes only
// RepositoryReader is for whoever creates bindings to check.
type RoleBinding struct {
	// ID is assigned by the store.
	ID         int64
	Subject    RoleSubject
	Repository string
	Source     RepositorySource
	// Role is a built-in role or the name of a CustomRole.
	Role      RepositoryRole
	CreatedAt time.Time
	CreatedBy string
	// Actions are what a custom Role allows, as the store read them with
	// the binding; zero for a built-in role, whose actions are
	// RepositoryRole.Actions. Ignored on writes.
	Actions RoleActions
	// Scope is what a binding of source RepositoryPatterns is on; nil for
	// a binding on one repository. Do not change what it points to.
	Scope *RoleScope
}

// Allows returns the actions b's role stands for.
func (b RoleBinding) Allows() RoleActions {
	if b.Role.Valid() {
		return b.Role.Actions()
	}
	return b.Actions
}

// Bounds of a binding's strings, in bytes: together they fit an index
// entry.
const (
	MaxBindingIssuer     = 1024
	MaxBindingClaimValue = 1024
	MaxBindingRepository = 256
)

// MaxRoleBindingList bounds RoleBindingFilter.Limit.
const MaxRoleBindingList = 1000

// Grants reports whether b grants its role now, inFile telling which names
// the configuration file declares ((*config.Config).DeclaresRepository of
// the file's configuration, never one extended with runtime repositories):
// a file binding while the file declares the name, a runtime binding while
// it does not. A stored runtime binding's repository exists, but the file
// wins over a runtime repository of its name (ADR 0014), and the
// repository the file declares is not the one the binding was made for.
func (b RoleBinding) Grants(inFile func(repo string) bool) bool {
	switch b.Source {
	case RepositoryInFile:
		return inFile(b.Repository)
	case RepositoryAtRuntime:
		return !inFile(b.Repository)
	case RepositoryPatterns:
		// On names, wherever they are declared.
		return b.Scope != nil
	}
	return false
}

// BoundRoles is what a user's bindings give, before the configuration file
// is taken into account. The store cannot tell which bindings grant now
// (see RoleBinding.Grants), so it returns this instead of roles, and the
// only way to a role is Resolve, which asks for the file: no caller can
// forget the check. The zero value is no bindings.
type BoundRoles struct {
	// Highest role per repository name, of the bindings of a built-in
	// role on one repository.
	file, runtime map[string]RepositoryRole
	// grants are the other bindings, in the order given: those of a custom
	// role and those with a scope (ADR 0139).
	grants []boundGrant
	// projects are the user's memberships of projects (ADR 0156), whose
	// roles are merged into the fields above already; own is the value
	// without them, nil without any membership.
	projects boundProjects
	own      *BoundRoles
}

// boundGrant is a Grant with where its one repository is declared, or
// RepositoryPatterns.
type boundGrant struct {
	source RepositorySource
	Grant
}

// NewBoundRoles merges bindings: of several on one repository the highest
// role wins. For stores and tests.
func NewBoundRoles(bindings []RoleBinding) BoundRoles {
	var b BoundRoles
	add := func(m *map[string]RepositoryRole, x RoleBinding) {
		if !x.Role.Valid() || (*m)[x.Repository].AtLeast(x.Role) {
			return
		}
		if *m == nil {
			*m = map[string]RepositoryRole{}
		}
		(*m)[x.Repository] = x.Role
	}
	for _, x := range bindings {
		switch {
		case x.Source == RepositoryPatterns:
			if x.Scope != nil && x.Allows() != 0 {
				b.grants = append(b.grants, boundGrant{x.Source, Grant{Repositories: slices.Clone(x.Scope.Repositories), Actions: x.Allows(),
					Paths: slices.Clone(x.Scope.Paths), ExcludePaths: slices.Clone(x.Scope.ExcludePaths)}})
			}
		case x.Source != RepositoryInFile && x.Source != RepositoryAtRuntime || x.Scope != nil:
			// A source this build does not know, or a scope where none
			// belongs: nothing.
		case !x.Role.Valid():
			if x.Actions != 0 {
				b.grants = append(b.grants, boundGrant{x.Source, Grant{Repositories: []string{x.Repository}, Actions: x.Actions}})
			}
		case x.Source == RepositoryInFile:
			add(&b.file, x)
		default:
			add(&b.runtime, x)
		}
	}
	return b
}

// Access returns what the bindings grant now: Resolve's roles, and the
// grants of the bindings a role per name cannot say. A grant on one
// repository counts as a role on it does, by where it is declared; a scope
// is on names and always counts. inFile is as for RoleBinding.Grants.
func (b BoundRoles) Access(inFile func(repo string) bool) Access {
	a := Access{Roles: b.Resolve(inFile)}
	for _, g := range b.grants {
		if g.source == RepositoryPatterns || (RoleBinding{Repository: g.Repositories[0], Source: g.source}).Grants(inFile) {
			a.Grants = append(a.Grants, g.Grant)
		}
	}
	a.Projects = b.projects.access(inFile)
	return a
}

// Resolve returns the role per repository name that the bindings grant
// now. inFile is as for RoleBinding.Grants. The map is the caller's own,
// and never nil.
func (b BoundRoles) Resolve(inFile func(repo string) bool) map[string]RepositoryRole {
	out := make(map[string]RepositoryRole, len(b.file)+len(b.runtime))
	for source, roles := range map[RepositorySource]map[string]RepositoryRole{RepositoryInFile: b.file, RepositoryAtRuntime: b.runtime} {
		for repo, role := range roles {
			// At most one source grants a name, so neither overwrites the other.
			if (RoleBinding{Repository: repo, Source: source}).Grants(inFile) {
				out[repo] = role
			}
		}
	}
	return out
}

// Empty reports whether there is no binding at all, not even one that
// grants nothing now.
func (b BoundRoles) Empty() bool {
	return len(b.file) == 0 && len(b.runtime) == 0 && len(b.grants) == 0 && len(b.projects.grants) == 0
}

// Equal reports whether b and o give the same roles whatever the file
// declares, for noticing a change.
func (b BoundRoles) Equal(o BoundRoles) bool {
	return maps.Equal(b.file, o.file) && maps.Equal(b.runtime, o.runtime) &&
		slices.EqualFunc(b.grants, o.grants, func(x, y boundGrant) bool { return x.source == y.source && x.equal(y.Grant) }) &&
		b.projects.equal(o.projects)
}

// SignInRoles is what the bindings say of a person signing in.
type SignInRoles struct {
	// ClaimValues are the values asked about that some binding of the
	// issuer names, sorted, without duplicates; nil if none. They are what
	// UpsertSSOUser stores. So are those a group's mapping names (ADR
	// 0139), whether or not the group has a binding yet.
	ClaimValues []string
	// Bound are the roles from those values and from the bindings on the
	// person's user, if they have one.
	Bound BoundRoles
}

// NewSignInRoles builds a SignInRoles from the bindings that apply to the
// person: those on their claim values and those on their user. For stores.
func NewSignInRoles(bindings []RoleBinding) SignInRoles { return NewMappedSignInRoles(bindings, nil) }

// NewMappedSignInRoles is NewSignInRoles for a person whose claim values
// mapped are named by mappings of groups; bindings include those on the
// groups the person is in.
func NewMappedSignInRoles(bindings []RoleBinding, mapped []string) SignInRoles {
	values := slices.Clone(mapped)
	for _, b := range bindings {
		if b.Subject.ClaimValue != "" {
			values = append(values, b.Subject.ClaimValue)
		}
	}
	return SignInRoles{ClaimValues: claimValueSet(values), Bound: NewBoundRoles(bindings)}
}

// Role binding audit actions. Their Coordinates are {Ecosystem:
// AuditEcosystemRoleBinding, Name: <the repository>}, Principal is the
// admin, and Reason holds the binding's ID, subject and role. The bindings a
// repository's delete removes have no event of their own.
const (
	ActionRoleBindingCreate = "role_binding_create"
	ActionRoleBindingUpdate = "role_binding_update"
	ActionRoleBindingDelete = "role_binding_delete"
)

// AuditEcosystemRoleBinding is the Coordinates.Ecosystem of role binding
// events.
const AuditEcosystemRoleBinding = "rolebinding"

// RoleBindingFilter selects bindings. Zero fields do not filter.
type RoleBindingFilter struct {
	Repository string
	Source     RepositorySource
	Subject    RoleSubject
	// ClaimValue selects bindings on that claim value of any issuer. Not
	// with Subject.
	ClaimValue string
	// Role selects bindings of that role, built in or custom.
	Role RepositoryRole
	// After is the last ID of the previous page.
	After int64
	// Limit is 1 to MaxRoleBindingList.
	Limit int
}

// RoleBindings stores the roles of users on repositories. Methods that take
// an ID return an error wrapping ErrNotFound for one with no row.
type RoleBindings interface {
	// CreateRoleBinding stores a new binding and returns it with its ID.
	// A binding of that subject and repository name, from either source,
	// fails with ErrConflict (one left over from the other source has to
	// be deleted first); a subject may have any number of bindings with a
	// scope. A user, a group or, for RepositoryAtRuntime, a runtime
	// repository that does not exist fails with ErrNotFound, and so does a
	// deleted user; a name in the file is the caller's to check. A role
	// that is neither built in nor a custom role fails with ErrInvalid.
	CreateRoleBinding(ctx context.Context, b RoleBinding) (RoleBinding, error)
	// GetRoleBinding returns the binding of that ID.
	GetRoleBinding(ctx context.Context, id int64) (RoleBinding, error)
	// ListRoleBindings returns the bindings f selects, by ID, those that
	// grant nothing now included.
	ListRoleBindings(ctx context.Context, f RoleBindingFilter) ([]RoleBinding, error)
	// ListUserRoleBindings returns, by ID, the bindings GetUserRoles counts
	// for the user, those that grant nothing now included, and those on the
	// groups they are in (UserGroups.ListGroupsOfUser); none for a user
	// that does not exist.
	ListUserRoleBindings(ctx context.Context, userID int64) ([]RoleBinding, error)
	// SetRoleBindingRole gives a binding another role in one step, so its
	// subject is never without one, and returns it with the role it had
	// just before (role itself when nothing changed). The role is a
	// built-in one or a custom role's name; one that is neither fails with
	// ErrInvalid.
	SetRoleBindingRole(ctx context.Context, id int64, role RepositoryRole) (RoleBinding, RepositoryRole, error)
	// DeleteRoleBinding removes a binding and returns it as it was.
	DeleteRoleBinding(ctx context.Context, id int64) (RoleBinding, error)
	// CountRoleBindings returns how many bindings name the repository of
	// that source: with RepositoryAtRuntime, how many its deletion
	// removes.
	CountRoleBindings(ctx context.Context, source RepositorySource, repository string) (int64, error)
	// GetUserRoles is GetUser that also returns what the user's bindings
	// give, read in the same statement: those on the user, those of
	// the user's issuer on the claim values stored at the last sign-in,
	// and those on the groups of users the user was added to or that map
	// one of those claim values (ADR 0139).
	// Claim values count only while ClaimsAsOf equals LastSignInAt: a
	// sign-in on a previous-release replica does not store claim values,
	// and what an older sign-in stored may no longer be true.
	GetUserRoles(ctx context.Context, userID int64) (User, BoundRoles, error)
	// SignInRoles says what the bindings give someone signing in as
	// (issuer, subject) with those claim values, before anything is
	// stored: the bindings on the values, on the person's user if they
	// have one, and on the groups of users that user was added to or that
	// map one of the values. Values that cannot be stored match nothing.
	SignInRoles(ctx context.Context, issuer, subject string, values []string) (SignInRoles, error)
}

// Validate checks the subject's invariants and returns an error wrapping
// ErrInvalid.
func (s RoleSubject) Validate() error {
	switch claim := s.Issuer != "" || s.ClaimValue != ""; {
	case s.UserID < 0 || s.GroupID < 0:
		return invalid("role subject: user or group ID is negative")
	case s.GroupID != 0 && (s.UserID != 0 || claim):
		return invalid("role subject: a group and a user or a claim value")
	case s.GroupID != 0:
		return nil
	case s.UserID != 0 && claim:
		return invalid("role subject: both a user and a claim value")
	case s.UserID != 0:
		return nil
	case s.Issuer == "" || s.ClaimValue == "":
		return invalid("role subject: a user, a group, or an issuer and a claim value, is required")
	case len(s.Issuer) > MaxBindingIssuer || len(s.ClaimValue) > MaxBindingClaimValue:
		return invalid("role subject: issuer or claim value is longer than %d or %d bytes", MaxBindingIssuer, MaxBindingClaimValue)
	}
	return checkStorable("role subject", "issuer", s.Issuer, "claim value", s.ClaimValue)
}

func (s RepositorySource) valid() bool {
	return s == RepositoryInFile || s == RepositoryAtRuntime || s == RepositoryPatterns
}

// Validate checks b's invariants for CreateRoleBinding (ID is ignored) and
// returns an error wrapping ErrInvalid. Stores call it; callers need not.
func (b RoleBinding) Validate() error {
	if err := b.Subject.Validate(); err != nil {
		return err
	}
	switch {
	case !b.Source.valid():
		return invalid("role binding on %q: source %q is not file, runtime or pattern", b.Repository, b.Source)
	case b.Source == RepositoryPatterns && (b.Scope == nil || b.Repository != ""):
		return invalid("role binding: one with patterns has a scope and no repository")
	case b.Source == RepositoryPatterns:
		if err := b.Scope.Validate(); err != nil {
			return err
		}
	case b.Scope != nil:
		return invalid("role binding on %q: a scope needs the source pattern", b.Repository)
	case b.Repository == "" || len(b.Repository) > MaxBindingRepository:
		return invalid("role binding: a repository name of at most %d bytes is required", MaxBindingRepository)
	}
	switch {
	case !b.Role.Valid() && !ValidRoleName(string(b.Role)):
		return invalid("role binding on %q: role %q is not reader, publisher, maintainer or a custom role", b.Repository, b.Role)
	case b.CreatedAt.IsZero() || b.CreatedBy == "":
		return invalid("role binding on %q: creation time and creator are required", b.Repository)
	}
	return checkStorable("role binding", "repository", b.Repository, "creator", b.CreatedBy)
}

// Validate checks f and returns an error wrapping ErrInvalid. Stores call
// it; callers need not.
func (f RoleBindingFilter) Validate() error {
	switch {
	case f.After < 0 || f.Limit < 1 || f.Limit > MaxRoleBindingList:
		return invalid("list role bindings: after must be 0 or more and limit 1 to %d", MaxRoleBindingList)
	case f.Source != "" && !f.Source.valid():
		return invalid("list role bindings: source %q is not file, runtime or pattern", f.Source)
	case f.Subject != RoleSubject{} && f.ClaimValue != "":
		return invalid("list role bindings: both a subject and a claim value")
	case f.Subject != RoleSubject{}:
		if err := f.Subject.Validate(); err != nil {
			return err
		}
	}
	return checkStorable("list role bindings", "repository", f.Repository, "claim value", f.ClaimValue, "role", string(f.Role))
}

// claimValueSet returns values as stored and compared: sorted, without
// duplicates, nil when empty.
func claimValueSet(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}
