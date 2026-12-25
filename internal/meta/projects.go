package meta

import (
	"context"
	"slices"
	"strings"
	"time"
)

// Projects (ADR 0156) put repositories under an administrator of their
// own. A project is a key, a display name, optional limits, the
// repositories assigned to it and its members: users and groups of users,
// each with a role on every repository of the project, or as its
// administrator. What an administrator may do is internal/api's and
// internal/admin's business; the store keeps the rows and says, with a
// user's bindings, what the user's memberships come to (BoundRoles).

// ProjectAdminRole is the role of a member who administers the project. It
// is no role on a repository and cannot name a custom role
// (reservedRoleNames): on the project's repositories it allows what
// RepositoryMaintainer does.
const ProjectAdminRole RepositoryRole = UserRoleAdmin

// Bounds of a project.
const (
	MinProjectKey  = 2
	MaxProjectKey  = 16
	MaxProjectName = 128
	// MaxProjects bounds how many projects there are, so that one list
	// holds them all.
	MaxProjects = 1000
	// MaxProjectShares bounds the projects one repository is shared with.
	MaxProjectShares = 50
)

// ErrProjectFull is wrapped by the error of assigning a repository to a
// project that has Project.MaxRepositories already. It wraps ErrConflict.
var ErrProjectFull error = projectFullError{}

type projectFullError struct{}

func (projectFullError) Error() string { return "the project has as many repositories as it may have" }
func (projectFullError) Unwrap() error { return ErrConflict }

// ValidProjectKey reports whether s can be a project's key: MinProjectKey
// to MaxProjectKey lowercase letters and digits, starting with a letter. A
// key has no '-', so that "<key>-", the prefix of the names of the
// repositories made in the project, belongs to one key only.
func ValidProjectKey(s string) bool {
	if len(s) < MinProjectKey || len(s) > MaxProjectKey {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// ProjectPrefix is what the name of a repository made in the project key
// starts with.
func ProjectPrefix(key string) string { return key + "-" }

// Project is a project.
//
// Invariants: Key is a ValidProjectKey and never changes; Name is 1 to
// MaxProjectName bytes without control characters or surrounding space;
// QuotaBytes and MaxRepositories are 0 (none) or more; CreatedAt and
// CreatedBy are set; every string is storable.
type Project struct {
	Key         string
	Name        string
	Description string
	// QuotaBytes caps the bytes the project's repositories store together;
	// 0 is no cap.
	QuotaBytes int64
	// MaxRepositories caps how many repositories the project has; 0 is no
	// cap.
	MaxRepositories int
	CreatedAt       time.Time
	CreatedBy       string
	UpdatedAt       time.Time
	// Repositories and Members count the project's rows. Set by the store.
	Repositories int
	Members      int
}

// Validate checks p's invariants and returns an error wrapping ErrInvalid.
func (p Project) Validate() error {
	switch {
	case !ValidProjectKey(p.Key):
		return invalid("project: key %q must be %d to %d lowercase letters and digits, starting with a letter", p.Key, MinProjectKey, MaxProjectKey)
	case !validGroupName(p.Name) || len(p.Name) > MaxProjectName:
		return invalid("project %q: name must be 1 to %d bytes without control characters or surrounding space", p.Key, MaxProjectName)
	case len(p.Description) > MaxAccessText:
		return invalid("project %q: description is longer than %d bytes", p.Key, MaxAccessText)
	case p.QuotaBytes < 0 || p.MaxRepositories < 0:
		return invalid("project %q: quota and repository limit must be 0 or more", p.Key)
	case p.CreatedAt.IsZero() || p.CreatedBy == "":
		return invalid("project %q: creation time and creator are required", p.Key)
	}
	return checkStorable("project", "description", p.Description, "creator", p.CreatedBy)
}

// ProjectRepository is a repository's place in a project. A repository
// name is in at most one project.
//
// Invariants: Project is a ValidProjectKey; Repository is non-empty, at
// most MaxBindingRepository bytes; Source is RepositoryInFile or
// RepositoryAtRuntime; SharedWith holds distinct sorted keys other than
// Project, at most MaxProjectShares; AddedAt and AddedBy are set.
type ProjectRepository struct {
	Project    string
	Repository string
	// Source is where the repository was declared when it was assigned,
	// as for a RoleBinding: the row counts while the configuration file
	// agrees (Counts), and the row of a runtime repository goes with it.
	Source RepositorySource
	// SharedAll shares the repository, read-only, with every project;
	// SharedWith with the projects of those keys.
	SharedAll  bool
	SharedWith []string
	AddedAt    time.Time
	AddedBy    string
}

// Counts reports whether r's repository is the one that was assigned, as
// RoleBinding.Grants does for a binding.
func (r ProjectRepository) Counts(inFile func(repo string) bool) bool {
	return RoleBinding{Repository: r.Repository, Source: r.Source}.Grants(inFile)
}

// SharedTo reports whether r is shared with the project key.
func (r ProjectRepository) SharedTo(key string) bool {
	return r.Project != key && (r.SharedAll || slices.Contains(r.SharedWith, key))
}

// Validate checks r's invariants and returns an error wrapping ErrInvalid.
func (r ProjectRepository) Validate() error {
	switch {
	case !ValidProjectKey(r.Project):
		return invalid("project repository: %q is no project key", r.Project)
	case r.Repository == "" || len(r.Repository) > MaxBindingRepository:
		return invalid("project repository: a repository name of at most %d bytes is required", MaxBindingRepository)
	case r.Source != RepositoryInFile && r.Source != RepositoryAtRuntime:
		return invalid("project repository %q: source %q is not file or runtime", r.Repository, r.Source)
	case r.AddedAt.IsZero() || r.AddedBy == "":
		return invalid("project repository %q: time and who assigned it are required", r.Repository)
	}
	if err := validShares(r.Project, r.SharedWith); err != nil {
		return err
	}
	return checkStorable("project repository", "repository", r.Repository, "who assigned it", r.AddedBy)
}

// validShares checks the keys a repository of project is shared with.
func validShares(project string, with []string) error {
	if len(with) > MaxProjectShares {
		return invalid("project repository: shared with more than %d projects", MaxProjectShares)
	}
	for i, k := range with {
		if !ValidProjectKey(k) || k == project || i > 0 && with[i-1] >= k {
			return invalid("project repository: shared with %q: keys of other projects, sorted and distinct, are required", k)
		}
	}
	return nil
}

// NormalizeProjectKeys returns keys sorted and without duplicates, nil
// when empty.
func NormalizeProjectKeys(keys []string) []string { return claimValueSet(keys) }

// ProjectMember gives a user or a group of users a role in a project: on
// every repository the project has, now and later.
//
// Invariants: Project is a ValidProjectKey; Subject is a user or a group;
// Role is ProjectAdminRole, a built-in role or names a custom role;
// CreatedAt and CreatedBy are set.
type ProjectMember struct {
	// ID is assigned by the store.
	ID      int64
	Project string
	Subject RoleSubject
	Role    RepositoryRole
	// Actions are what a custom Role allows, as the store read them with
	// the member; zero for the other roles. Ignored on writes.
	Actions   RoleActions
	CreatedAt time.Time
	CreatedBy string
}

// Admin reports whether m administers its project.
func (m ProjectMember) Admin() bool { return m.Role == ProjectAdminRole }

// Allows returns the actions m's role stands for on a repository of the
// project.
func (m ProjectMember) Allows() RoleActions {
	return projectActions(m.Role, m.Actions)
}

func projectActions(role RepositoryRole, custom RoleActions) RoleActions {
	switch {
	case role == ProjectAdminRole:
		return RepositoryMaintainer.Actions()
	case role.Valid():
		return role.Actions()
	}
	return custom
}

// validProjectRole reports whether role can be a member's.
func validProjectRole(role RepositoryRole) bool {
	return role == ProjectAdminRole || role.Valid() || ValidRoleName(string(role))
}

// Validate checks m's invariants for AddProjectMember (ID is ignored) and
// returns an error wrapping ErrInvalid.
func (m ProjectMember) Validate() error {
	switch {
	case !ValidProjectKey(m.Project):
		return invalid("project member: %q is no project key", m.Project)
	case m.Subject.UserID < 0 || m.Subject.GroupID < 0 || (m.Subject.UserID == 0) == (m.Subject.GroupID == 0) ||
		m.Subject.Issuer != "" || m.Subject.ClaimValue != "":
		return invalid("project member of %q: a user or a group of users is required", m.Project)
	case !validProjectRole(m.Role):
		return invalid("project member of %q: role %q is not admin, reader, publisher, maintainer or a custom role", m.Project, m.Role)
	case m.CreatedAt.IsZero() || m.CreatedBy == "":
		return invalid("project member of %q: creation time and creator are required", m.Project)
	}
	return checkStorable("project member", "creator", m.CreatedBy)
}

// Project audit actions. Their Coordinates are {Ecosystem:
// AuditEcosystemProject, Name: <the project's key>}, Principal is who made
// the change, and Reason says what changed. Events about a repository of
// the project have it as Repo.
const (
	ActionProjectCreate           = "project_create"
	ActionProjectUpdate           = "project_update"
	ActionProjectDelete           = "project_delete"
	ActionProjectRepositoryAdd    = "project_repository_add"
	ActionProjectRepositoryRemove = "project_repository_remove"
	ActionProjectRepositoryShare  = "project_repository_share"
	ActionProjectMemberAdd        = "project_member_add"
	ActionProjectMemberUpdate     = "project_member_update"
	ActionProjectMemberRemove     = "project_member_remove"
)

// AuditEcosystemProject is the Coordinates.Ecosystem of project events.
const AuditEcosystemProject = "project"

// Projects stores projects. Methods that take a key or a member's ID
// return an error wrapping ErrNotFound for one with no row.
type Projects interface {
	// CreateProject stores a new project, without repositories or
	// members. A key taken fails with ErrConflict, and so does a project
	// beyond MaxProjects.
	CreateProject(ctx context.Context, p Project) (Project, error)
	// GetProject returns the project of that key.
	GetProject(ctx context.Context, key string) (Project, error)
	// ListProjects returns every project, by key.
	ListProjects(ctx context.Context) ([]Project, error)
	// UpdateProject replaces the name, description, quota and repository
	// limit of the project p.Key, sets UpdatedAt to at, and returns it.
	UpdateProject(ctx context.Context, p Project, at time.Time) (Project, error)
	// DeleteProject removes a project with its members, and takes its key
	// out of what other projects' repositories are shared with, in one
	// transaction, and returns it as it was. Its tokens
	// (RobotToken.Project) are revoked at at. While it has repositories it
	// fails with ErrConflict and removes nothing.
	DeleteProject(ctx context.Context, key string, at time.Time) (Project, error)

	// AddProjectRepository assigns a repository to a project. A name that
	// is in a project already, this one included, fails with ErrConflict;
	// a project that has MaxRepositories, with ErrProjectFull; a project
	// or, for RepositoryAtRuntime, a runtime repository that does not
	// exist, with ErrNotFound. A name in the file is the caller's to
	// check.
	AddProjectRepository(ctx context.Context, r ProjectRepository) (ProjectRepository, error)
	// GetProjectRepository returns the row of the repository name, in
	// whichever project it is.
	GetProjectRepository(ctx context.Context, repository string) (ProjectRepository, error)
	// ListProjectRepositories returns the repositories of the project
	// key, or of every project for "", by repository name.
	ListProjectRepositories(ctx context.Context, key string) ([]ProjectRepository, error)
	// ShareProjectRepository replaces whom the repository is shared with
	// and returns the row. A key that names no project fails with
	// ErrNotFound.
	ShareProjectRepository(ctx context.Context, repository string, all bool, with []string) (ProjectRepository, error)
	// RemoveProjectRepository takes the repository out of its project and
	// returns the row as it was. Deleting a runtime repository does the
	// same in its own transaction.
	RemoveProjectRepository(ctx context.Context, repository string) (ProjectRepository, error)

	// AddProjectMember stores a new member and returns it with its ID. A
	// subject that is a member of the project already fails with
	// ErrConflict; a project, user or group that does not exist, and a
	// deleted user, with ErrNotFound; a role that is neither built in nor
	// a custom role, with ErrInvalid.
	AddProjectMember(ctx context.Context, m ProjectMember) (ProjectMember, error)
	// GetProjectMember returns the member of that ID.
	GetProjectMember(ctx context.Context, id int64) (ProjectMember, error)
	// ListProjectMembers returns the members of the project key, by ID.
	ListProjectMembers(ctx context.Context, key string) ([]ProjectMember, error)
	// SetProjectMemberRole gives a member another role in one step and
	// returns it with the role it had just before.
	SetProjectMemberRole(ctx context.Context, id int64, role RepositoryRole) (ProjectMember, RepositoryRole, error)
	// RemoveProjectMember removes a member and returns it as it was.
	// Deleting a user or a group of users removes its memberships.
	RemoveProjectMember(ctx context.Context, id int64) (ProjectMember, error)
}

// ProjectGrant is one membership of a user, direct or through a group of
// users, as the store reads it with the user's bindings.
type ProjectGrant struct {
	Project string
	Role    RepositoryRole
	// Actions are a custom role's, as in ProjectMember.
	Actions RoleActions
}

// boundProjects is what a user's project memberships give, before the
// configuration file is taken into account.
type boundProjects struct {
	// grants are the memberships, by project and role.
	grants []ProjectGrant
	// repos are the repositories of the projects in grants and those
	// shared with one of them, by name.
	repos []ProjectRepository
}

func (p boundProjects) equal(o boundProjects) bool {
	return slices.Equal(p.grants, o.grants) && slices.EqualFunc(p.repos, o.repos, func(a, b ProjectRepository) bool {
		return a.Project == b.Project && a.Repository == b.Repository && a.Source == b.Source && a.SharedAll == b.SharedAll &&
			slices.Equal(a.SharedWith, b.SharedWith)
	})
}

// WithProjects returns b with what the memberships grants give added: on
// each of repos that is in a project of grants, the role of the
// membership (a maintainer's for an administrator), and on each that is
// shared with one, RepositoryReader. repos are the rows the store selected
// for the grants: those of the projects named and those shared with them.
// For stores and tests.
func (b BoundRoles) WithProjects(grants []ProjectGrant, repos []ProjectRepository) BoundRoles {
	if len(grants) == 0 {
		return b
	}
	p := boundProjects{grants: slices.Clone(grants), repos: slices.Clone(repos)}
	slices.SortFunc(p.grants, func(x, y ProjectGrant) int {
		if c := strings.Compare(x.Project, y.Project); c != 0 {
			return c
		}
		return strings.Compare(string(x.Role), string(y.Role))
	})
	p.grants = slices.Compact(p.grants)
	slices.SortFunc(p.repos, func(x, y ProjectRepository) int { return strings.Compare(x.Repository, y.Repository) })
	var synth []RoleBinding
	for _, r := range p.repos {
		shared := false
		for _, g := range p.grants {
			switch {
			case g.Project == r.Project:
				role, actions := g.Role, g.Actions
				if role == ProjectAdminRole {
					role, actions = RepositoryMaintainer, 0
				}
				synth = append(synth, RoleBinding{Repository: r.Repository, Source: r.Source, Role: role, Actions: actions})
			case r.SharedTo(g.Project):
				shared = true
			}
		}
		if shared {
			synth = append(synth, RoleBinding{Repository: r.Repository, Source: r.Source, Role: RepositoryReader})
		}
	}
	out := b
	out.projects, out.own = p, &b
	if len(synth) == 0 {
		return out
	}
	add := NewBoundRoles(synth)
	out.file, out.runtime = mergeRoles(b.file, add.file), mergeRoles(b.runtime, add.runtime)
	out.grants = slices.Concat(b.grants, add.grants)
	return out
}

// mergeRoles returns the higher role per name of a and b.
func mergeRoles(a, b map[string]RepositoryRole) map[string]RepositoryRole {
	if len(b) == 0 {
		return a
	}
	out := make(map[string]RepositoryRole, len(a)+len(b))
	for n, r := range a {
		out[n] = r
	}
	for n, r := range b {
		if !out[n].AtLeast(r) {
			out[n] = r
		}
	}
	return out
}

// WithoutProjects returns b as the store read the user's own bindings,
// without anything a project membership gives: what counts while projects
// are off (projects.enabled).
func (b BoundRoles) WithoutProjects() BoundRoles {
	if b.own == nil {
		return b
	}
	return *b.own
}

// ProjectAccess is what a user's membership of one project comes to.
type ProjectAccess struct {
	// Admin is whether the user administers the project.
	Admin bool
	// Repositories are the names of the project's repositories that count
	// now (ProjectRepository.Counts), sorted.
	Repositories []string
	// Shared are the names of the repositories of other projects shared
	// with this one that count now, sorted.
	Shared []string
}

// projectAccess resolves the memberships against the configuration file.
func (p boundProjects) access(inFile func(repo string) bool) map[string]ProjectAccess {
	if len(p.grants) == 0 {
		return nil
	}
	out := make(map[string]ProjectAccess, len(p.grants))
	for _, g := range p.grants {
		a := out[g.Project]
		a.Admin = a.Admin || g.Role == ProjectAdminRole
		out[g.Project] = a
	}
	for _, r := range p.repos {
		if !r.Counts(inFile) {
			continue
		}
		for key, a := range out {
			switch {
			case key == r.Project:
				a.Repositories = append(a.Repositories, r.Repository)
			case r.SharedTo(key):
				a.Shared = append(a.Shared, r.Repository)
			}
			out[key] = a
		}
	}
	return out
}
