package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// This file is projects (ADR 0156): the one place a caller who is no admin
// is let change repositories, role bindings and tokens. Every operation
// names its project in the path, asks authorizeProject first and hands the
// key to internal/admin, which reads from the store that the repository,
// member, binding or token is that project's: what the session says the
// caller administers decides who they are, never what is the project's.

// projectLevel is what an operation on a project needs.
type projectLevel int

const (
	// projectRead reads the project and its repositories: its members,
	// and whoever reads the registry.
	projectRead projectLevel = iota
	// projectManage is the project's administration: its administrators
	// and admins.
	projectManage
	// projectOwn makes and deletes projects, sets their limits and
	// assigns existing repositories: admins only.
	projectOwn
)

// AdministersProject reports whether id administers the project key: an
// admin, or a signed-in user whose membership says so. A token is nobody's
// membership: one with the admin scope is an admin, and no other reaches
// the admin API's writes.
func AdministersProject(id session.Identity, key string) bool {
	return Authorize(id, ActionProjects) == nil || id.Via == session.ViaSession && id.UserID != 0 && id.AdministersProject(key)
}

// authorizeProject decides whether id may do something of level to the
// project key. A caller who is not a member and does not read the registry
// is answered as for a project that does not exist.
func authorizeProject(id session.Identity, key string, level projectLevel) error {
	err := Authorize(id, ActionProjects)
	if err == nil {
		return nil
	}
	_, member := id.Projects[key]
	member = member && id.Via == session.ViaSession && id.UserID != 0
	reads := Authorize(id, ActionRead) == nil
	switch {
	case id.Principal == "":
		return err
	case !member && !reads:
		if authorizeSome(id) != nil {
			return err
		}
		return fmt.Errorf("api: project %q: %w", key, admin.ErrProjectNotFound)
	case level == projectRead:
		return nil
	case level == projectManage && member && id.AdministersProject(key):
		return nil
	}
	return err
}

// OwnProject is a project the caller is a member of, as /api/v1/me shows
// it.
type OwnProject struct {
	Key string `json:"key"`
	// Admin is whether the caller administers it.
	Admin bool `json:"admin"`
	// Repositories are the project's repositories now, and Shared those of
	// other projects it may read.
	Repositories []string `json:"repositories"`
	Shared       []string `json:"shared,omitempty"`
}

// OwnProjects returns the projects id is a member of, by key; nil without
// any.
func OwnProjects(id session.Identity) []OwnProject {
	var out []OwnProject
	for key, p := range id.Projects {
		out = append(out, OwnProject{Key: key, Admin: p.Admin, Repositories: append([]string{}, p.Repositories...), Shared: p.Shared})
	}
	slices.SortFunc(out, func(a, b OwnProject) int { return compareStrings(a.Key, b.Key) })
	return out
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ListProjects returns the projects the caller may read: all of them for
// one who reads the registry, else those they are a member of.
func (s *Service) ListProjects(ctx context.Context, id session.Identity) ([]meta.Project, error) {
	if err := authorizeSome(id); err != nil {
		return nil, err
	}
	ps, err := s.admin.ListProjects(ctx)
	if err != nil || !Limited(id) {
		return ps, err
	}
	return slices.DeleteFunc(ps, func(p meta.Project) bool { return authorizeProject(id, p.Key, projectRead) != nil }), nil
}

// GetProject returns one project.
func (s *Service) GetProject(ctx context.Context, id session.Identity, key string) (meta.Project, error) {
	if err := authorizeProject(id, key, projectRead); err != nil {
		return meta.Project{}, err
	}
	return s.admin.GetProject(ctx, key)
}

// CreateProject makes a project. Admins only.
func (s *Service) CreateProject(ctx context.Context, id session.Identity, spec admin.ProjectSpec) (meta.Project, error) {
	if err := Authorize(id, ActionProjects); err != nil {
		return meta.Project{}, err
	}
	return s.admin.CreateProject(ctx, id.Principal, spec)
}

// UpdateProject changes a project's name and description; its quota and
// repository limit change for an admin only, and are otherwise left as
// they are whatever spec says.
func (s *Service) UpdateProject(ctx context.Context, id session.Identity, key string, spec admin.ProjectSpec) (meta.Project, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return meta.Project{}, err
	}
	return s.admin.UpdateProject(ctx, id.Principal, key, spec, Authorize(id, ActionProjects) == nil)
}

// DeleteProject deletes a project without repositories. Admins only.
func (s *Service) DeleteProject(ctx context.Context, id session.Identity, key string) error {
	if err := Authorize(id, ActionProjects); err != nil {
		return err
	}
	return s.admin.DeleteProject(ctx, id.Principal, key)
}

// ListProjectRepositories returns a project's repositories.
func (s *Service) ListProjectRepositories(ctx context.Context, id session.Identity, key string) ([]admin.ProjectRepository, error) {
	if err := authorizeProject(id, key, projectRead); err != nil {
		return nil, err
	}
	return s.admin.ListProjectRepositories(ctx, key)
}

// GetProjectRepository returns a repository of the project key with its
// whole configuration, for those who administer the project.
func (s *Service) GetProjectRepository(ctx context.Context, id session.Identity, key, name string) (admin.Repository, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.Repository{}, err
	}
	if in, _, err := s.admin.ProjectOf(ctx, name); err != nil {
		return admin.Repository{}, err
	} else if in != key {
		return admin.Repository{}, fmt.Errorf("api: repository %q of project %q: %w", name, key, admin.ErrNotFound)
	}
	return s.admin.Get(ctx, name)
}

// CreateProjectRepository creates a runtime repository in the project key.
// The project's administrator is held to projects.repositories; an admin
// is not.
func (s *Service) CreateProjectRepository(ctx context.Context, id session.Identity, key string, spec config.Repository) (admin.Repository, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.Repository{}, err
	}
	return s.admin.CreateProjectRepository(ctx, id.Principal, key, spec, Authorize(id, ActionWrite) != nil)
}

// UpdateProjectRepository replaces the settings of a runtime repository of
// the project key, which must be at version (> 0).
func (s *Service) UpdateProjectRepository(ctx context.Context, id session.Identity, key, name string, version int64, spec config.Repository) (admin.Repository, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.Repository{}, err
	}
	if version <= 0 {
		return admin.Repository{}, fmt.Errorf("api: update %q: %w", name, ErrPreconditionRequired)
	}
	if Authorize(id, ActionWrite) == nil {
		// An admin's update, held to nothing; the repository must still
		// be this project's.
		if _, err := s.GetProjectRepository(ctx, id, key, name); err != nil {
			return admin.Repository{}, err
		}
		r, err := s.admin.Update(ctx, id.Principal, name, version, spec)
		return r, stale(err)
	}
	r, err := s.admin.UpdateProjectRepository(ctx, id.Principal, key, name, version, spec)
	return r, stale(err)
}

// DeleteProjectRepository deletes a runtime repository of the project key,
// which must be at version (> 0).
func (s *Service) DeleteProjectRepository(ctx context.Context, id session.Identity, key, name string, version int64) error {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return err
	}
	if version <= 0 {
		return fmt.Errorf("api: delete %q: %w", name, ErrPreconditionRequired)
	}
	return stale(s.admin.DeleteProjectRepository(ctx, id.Principal, key, name, version))
}

// AssignProjectRepository puts an existing repository into the project
// key. Admins only: it gives the project's members a repository they did
// not make.
func (s *Service) AssignProjectRepository(ctx context.Context, id session.Identity, key, name string) (meta.ProjectRepository, error) {
	if err := Authorize(id, ActionProjects); err != nil {
		return meta.ProjectRepository{}, err
	}
	return s.admin.AssignProjectRepository(ctx, id.Principal, key, name)
}

// RemoveProjectRepository takes a repository out of the project key.
// Admins only: outside it the repository is nobody's but theirs.
func (s *Service) RemoveProjectRepository(ctx context.Context, id session.Identity, key, name string) error {
	if err := Authorize(id, ActionProjects); err != nil {
		return err
	}
	return s.admin.RemoveProjectRepository(ctx, id.Principal, key, name)
}

// ShareProjectRepository sets which projects may read a repository of the
// project key.
func (s *Service) ShareProjectRepository(ctx context.Context, id session.Identity, key, name string, all bool, with []string) (meta.ProjectRepository, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return meta.ProjectRepository{}, err
	}
	return s.admin.ShareProjectRepository(ctx, id.Principal, key, name, all, with)
}

// ListProjectMembers returns the members of the project key. Like the
// role bindings they say who may do what, so they are for those who
// administer the project.
func (s *Service) ListProjectMembers(ctx context.Context, id session.Identity, key string) ([]admin.ProjectMember, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return nil, err
	}
	return s.admin.ListProjectMembers(ctx, key)
}

// AddProjectMember makes a user or group a member of the project key. A
// project's administrator may give every role a member can have, admin
// included: none is worth more than their own, and none reaches beyond the
// project.
func (s *Service) AddProjectMember(ctx context.Context, id session.Identity, key string, spec admin.ProjectMemberSpec) (admin.ProjectMember, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.ProjectMember{}, err
	}
	return s.admin.AddProjectMember(ctx, id.Principal, key, spec)
}

// SetProjectMemberRole changes a member's role.
func (s *Service) SetProjectMemberRole(ctx context.Context, id session.Identity, key string, member int64, role meta.RepositoryRole) (admin.ProjectMember, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.ProjectMember{}, err
	}
	return s.admin.SetProjectMemberRole(ctx, id.Principal, key, member, role)
}

// RemoveProjectMember ends a membership.
func (s *Service) RemoveProjectMember(ctx context.Context, id session.Identity, key string, member int64) error {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return err
	}
	return s.admin.RemoveProjectMember(ctx, id.Principal, key, member)
}

// ProjectGroups returns the groups of users a member of the project key
// can be, by ID: every group, with who provisions it. For those who
// administer the project.
func (s *Service) ProjectGroups(ctx context.Context, id session.Identity, key string) ([]meta.UserGroup, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return nil, err
	}
	if _, err := s.admin.GetProject(ctx, key); err != nil {
		return nil, err
	}
	out := []meta.UserGroup{}
	for after := int64(0); ; {
		page, err := s.admin.ListUserGroups(ctx, meta.UserGroupFilter{After: after, Limit: meta.MaxUserGroupList})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < meta.MaxUserGroupList {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// maxProjectBindings bounds what ListProjectRoleBindings returns.
const maxProjectBindings = 1000

// projectBindable returns the repositories of the project key a role
// binding can be on, with how each is declared.
func (s *Service) projectBindable(ctx context.Context, key string) (map[string]meta.RepositorySource, error) {
	rows, err := s.admin.ListProjectRepositories(ctx, key)
	if err != nil {
		return nil, err
	}
	out := map[string]meta.RepositorySource{}
	for _, r := range rows {
		if !r.Missing {
			out[r.Repository] = r.Source
		}
	}
	return out, nil
}

// ListProjectRoleBindings returns the role bindings on single repositories
// of the project key, by repository and ID, at most maxProjectBindings
// (more reports whether there are others). Bindings on patterns of names
// are the registry's and not among them.
func (s *Service) ListProjectRoleBindings(ctx context.Context, id session.Identity, key string) (bs []admin.RoleBinding, more bool, err error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return nil, false, err
	}
	repos, err := s.projectBindable(ctx, key)
	if err != nil {
		return nil, false, err
	}
	names := make([]string, 0, len(repos))
	for name := range repos {
		names = append(names, name)
	}
	slices.Sort(names)
	bs = []admin.RoleBinding{}
	for _, name := range names {
		for after := int64(0); ; {
			page, err := s.admin.ListRoleBindings(ctx, admin.RoleBindingQuery{Repository: name}, after, meta.MaxRoleBindingList)
			if err != nil {
				return nil, false, err
			}
			for _, b := range page {
				if b.Scope != nil || b.Repository != name || b.Source != repos[name] {
					continue
				}
				if len(bs) == maxProjectBindings {
					return bs, true, nil
				}
				bs = append(bs, b)
			}
			if len(page) < meta.MaxRoleBindingList {
				break
			}
			after = page[len(page)-1].ID
		}
	}
	return bs, false, nil
}

// ErrProjectBinding is the error of a role binding a project's
// administrator may not make.
var ErrProjectBinding = errors.New("a project's administrator binds roles on single repositories of the project only")

// CreateProjectRoleBinding gives a user, a group or a claim value a role
// on one repository of the project key. The role is a built-in role of a
// repository or a custom role: none allows more than the project gives its
// administrator on the repository, and none is the project's
// administration, which only a membership gives.
func (s *Service) CreateProjectRoleBinding(ctx context.Context, id session.Identity, key string, spec admin.RoleBindingSpec) (admin.RoleBinding, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.RoleBinding{}, err
	}
	if len(spec.Repositories) > 0 || len(spec.Paths) > 0 || len(spec.ExcludePaths) > 0 {
		return admin.RoleBinding{}, &InvalidError{Field: "repositories", Msg: ErrProjectBinding.Error() + ": give repository"}
	}
	repos, err := s.projectBindable(ctx, key)
	if err != nil {
		return admin.RoleBinding{}, err
	}
	if _, ok := repos[spec.Repository]; !ok {
		return admin.RoleBinding{}, &InvalidError{Field: "repository", Msg: fmt.Sprintf("%q is no repository of project %q", spec.Repository, key)}
	}
	if err := s.checkProjectRole(ctx, spec.Role); err != nil {
		return admin.RoleBinding{}, err
	}
	b, err := s.admin.CreateRoleBinding(ctx, id.Principal, spec)
	if err != nil {
		return admin.RoleBinding{}, err
	}
	if b.Source != repos[spec.Repository] {
		// The repository was replaced by one of the other kind between
		// the two reads: the binding is on a repository that is not the
		// project's.
		_ = s.admin.DeleteRoleBinding(ctx, id.Principal, b.ID)
		return admin.RoleBinding{}, fmt.Errorf("api: bind on %q: %w", spec.Repository, admin.ErrNotFound)
	}
	return b, nil
}

// checkProjectRole refuses a role that allows more than a project's
// administrator has on a repository of the project: the actions of
// meta.RepositoryMaintainer. Every role there is passes today; the check
// is what keeps it so when a role action is added.
func (s *Service) checkProjectRole(ctx context.Context, role meta.RepositoryRole) error {
	allows, err := s.admin.RoleActions(ctx, role)
	if err != nil {
		return err
	}
	if allows&^meta.RepositoryMaintainer.Actions() != 0 {
		return fmt.Errorf("api: role %q allows more than a project's administrator has: %w", role, ErrForbidden)
	}
	return nil
}

// projectBinding returns the binding bindingID, which must be on a single
// repository of the project key.
func (s *Service) projectBinding(ctx context.Context, key string, bindingID int64) (admin.RoleBinding, error) {
	b, err := s.admin.GetRoleBinding(ctx, bindingID)
	if err != nil {
		return admin.RoleBinding{}, err
	}
	repos, err := s.projectBindable(ctx, key)
	if err != nil {
		return admin.RoleBinding{}, err
	}
	if source, ok := repos[b.Repository]; !ok || b.Scope != nil || b.Source != source {
		return admin.RoleBinding{}, fmt.Errorf("api: role binding %d of project %q: %w", bindingID, key, admin.ErrRoleBindingNotFound)
	}
	return b, nil
}

// SetProjectRoleBindingRole gives a binding on a repository of the project
// key another role.
func (s *Service) SetProjectRoleBindingRole(ctx context.Context, id session.Identity, key string, bindingID int64, role meta.RepositoryRole) (admin.RoleBinding, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.RoleBinding{}, err
	}
	if _, err := s.projectBinding(ctx, key, bindingID); err != nil {
		return admin.RoleBinding{}, err
	}
	if err := s.checkProjectRole(ctx, role); err != nil {
		return admin.RoleBinding{}, err
	}
	return s.admin.SetRoleBindingRole(ctx, id.Principal, bindingID, role)
}

// DeleteProjectRoleBinding removes a binding on a repository of the
// project key.
func (s *Service) DeleteProjectRoleBinding(ctx context.Context, id session.Identity, key string, bindingID int64) error {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return err
	}
	if _, err := s.projectBinding(ctx, key, bindingID); err != nil {
		return err
	}
	return s.admin.DeleteRoleBinding(ctx, id.Principal, bindingID)
}

// ListProjectTokens returns the tokens of the project key.
func (s *Service) ListProjectTokens(ctx context.Context, id session.Identity, key string) ([]meta.RobotToken, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return nil, err
	}
	return s.admin.ListProjectTokens(ctx, key)
}

// CreateProjectToken creates a service token of the project key; the
// result carries its secret, to be shown once.
func (s *Service) CreateProjectToken(ctx context.Context, id session.Identity, key string, spec admin.TokenSpec) (admin.CreatedToken, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.CreatedToken{}, err
	}
	return s.admin.CreateProjectToken(ctx, id.Principal, key, spec)
}

// RotateProjectToken gives a token of the project key a new secret.
func (s *Service) RotateProjectToken(ctx context.Context, id session.Identity, key, name string, r admin.TokenRotation) (admin.CreatedToken, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return admin.CreatedToken{}, err
	}
	if _, err := s.admin.ProjectToken(ctx, key, name); err != nil {
		return admin.CreatedToken{}, err
	}
	r.CallerRole = ""
	return s.admin.RotateToken(ctx, id.Principal, name, r)
}

// RevokeProjectToken revokes a token of the project key.
func (s *Service) RevokeProjectToken(ctx context.Context, id session.Identity, key, name string) (meta.RobotToken, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return meta.RobotToken{}, err
	}
	if _, err := s.admin.ProjectToken(ctx, key, name); err != nil {
		return meta.RobotToken{}, err
	}
	return s.admin.RevokeToken(ctx, id.Principal, name)
}

// maxProjectAuditScan bounds the events ProjectAudit reads to fill a page.
const maxProjectAuditScan = 5000

// ProjectAudit returns the newest changes of the project key itself: its
// settings, repositories, shares and members; before is the cursor of the
// next page, the last ID of the one before. What happens in a repository
// is in that repository's audit log.
func (s *Service) ProjectAudit(ctx context.Context, id session.Identity, key string, before int64, limit int) ([]meta.AuditEvent, error) {
	if err := authorizeProject(id, key, projectManage); err != nil {
		return nil, err
	}
	if _, err := s.admin.GetProject(ctx, key); err != nil {
		return nil, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return nil, err
	}
	if before < 0 {
		return nil, &InvalidError{Field: "before", Msg: "must be a non-negative integer"}
	}
	out := []meta.AuditEvent{}
	for scanned := 0; len(out) < limit && scanned < maxProjectAuditScan; {
		// A package can have the project's key as its name, so the
		// ecosystem is checked here.
		es, err := s.store.ListAudit(ctx, meta.AuditFilter{Name: key, BeforeID: before, Newest: true, Limit: MaxPageLimit})
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			if e.Coordinates.Ecosystem == meta.AuditEcosystemProject && e.Repo == "" && len(out) < limit {
				out = append(out, e)
			}
			before = e.ID
		}
		if len(es) < MaxPageLimit {
			break
		}
		scanned += len(es)
	}
	return out, nil
}

// ProjectUsage reads the usage of projects (usage.Projects).
type ProjectUsage interface {
	Get(ctx context.Context, key string) (usage.ProjectEntry, error)
}

// SetProjectUsage enables GET projects/{key}/usage. Without it the route
// answers 404.
func (h *Handler) SetProjectUsage(u ProjectUsage) { h.projectUsage = u }

type projectJSON struct {
	Key             string    `json:"key"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	QuotaBytes      int64     `json:"quota_bytes"`
	MaxRepositories int       `json:"max_repositories"`
	Repositories    int       `json:"repositories"`
	Members         int       `json:"members"`
	CreatedAt       time.Time `json:"created_at"`
	CreatedBy       string    `json:"created_by"`
	UpdatedAt       time.Time `json:"updated_at"`
	// CanManage is whether the caller administers the project, for a
	// front end deciding what to show; the operations check again.
	CanManage bool `json:"can_manage"`
}

func toProjectJSON(id session.Identity, p meta.Project) projectJSON {
	return projectJSON{Key: p.Key, Name: p.Name, Description: p.Description, QuotaBytes: p.QuotaBytes, MaxRepositories: p.MaxRepositories,
		Repositories: p.Repositories, Members: p.Members, CreatedAt: p.CreatedAt, CreatedBy: p.CreatedBy, UpdatedAt: p.UpdatedAt,
		CanManage: AdministersProject(id, p.Key)}
}

// projectRequestJSON is the body of a create or an update; key is for a
// create only.
type projectRequestJSON struct {
	Key             string `json:"key"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	QuotaBytes      int64  `json:"quota_bytes"`
	MaxRepositories int    `json:"max_repositories"`
}

type projectRepositoryJSON struct {
	Repository string    `json:"repository"`
	Source     string    `json:"source"`
	Format     string    `json:"format,omitempty"`
	Type       string    `json:"type,omitempty"`
	Missing    bool      `json:"missing,omitempty"`
	SharedAll  bool      `json:"shared_all"`
	SharedWith []string  `json:"shared_with"`
	AddedAt    time.Time `json:"added_at"`
	AddedBy    string    `json:"added_by"`
}

func toProjectRepositoryJSON(r admin.ProjectRepository) projectRepositoryJSON {
	return projectRepositoryJSON{Repository: r.Repository, Source: string(r.Source), Format: r.Format, Type: r.Type, Missing: r.Missing,
		SharedAll: r.SharedAll, SharedWith: append([]string{}, r.SharedWith...), AddedAt: r.AddedAt, AddedBy: r.AddedBy}
}

type projectSharingJSON struct {
	All      bool     `json:"all"`
	Projects []string `json:"projects"`
}

type projectMemberJSON struct {
	ID      int64  `json:"id"`
	Role    string `json:"role"`
	UserID  int64  `json:"user_id,omitempty"`
	GroupID int64  `json:"group_id,omitempty"`
	// User is how the user signs in and Name their display name; Group is
	// the group's name. ManagedBy is the SCIM client that provisions the
	// group (ADR 0141), and Mappings how many values of identity providers
	// make someone a member of it.
	User      string `json:"user,omitempty"`
	Name      string `json:"name,omitempty"`
	Group     string `json:"group,omitempty"`
	ManagedBy string `json:"managed_by,omitempty"`
	Mappings  int    `json:"mappings,omitempty"`
	// Actions are what the role allows on the project's repositories now.
	Actions   []string  `json:"actions"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

func toProjectMemberJSON(m admin.ProjectMember) projectMemberJSON {
	out := projectMemberJSON{ID: m.ID, Role: string(m.Role), UserID: m.Subject.UserID, GroupID: m.Subject.GroupID,
		Actions: m.Allows().Names(), CreatedAt: m.CreatedAt, CreatedBy: m.CreatedBy}
	if u := m.User; u != nil {
		out.User, out.Name = u.Username, u.DisplayName
		if out.User == "" {
			out.User = u.Subject
		}
	}
	if g := m.Group; g != nil {
		out.Group, out.ManagedBy, out.Mappings = g.Name, g.ManagedBy, len(g.Mappings)
	}
	return out
}

type projectMemberRequestJSON struct {
	UserID  int64  `json:"user_id"`
	GroupID int64  `json:"group_id"`
	Role    string `json:"role"`
}

type projectGroupJSON struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ManagedBy   string `json:"managed_by,omitempty"`
	Mappings    int    `json:"mappings"`
	Members     int    `json:"members"`
}

func (h *Handler) projectsOff(w http.ResponseWriter) bool {
	if !h.svc.admin.ProjectsEnabled() {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "projects are off on this server (projects.enabled)"})
		return true
	}
	return false
}

// projectRoute answers 404 for every project route while projects are
// off, whoever asks.
func (h *Handler) projectRoute(fn func(http.ResponseWriter, *http.Request, session.Identity)) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if h.projectsOff(w) {
			return
		}
		fn(w, r, id)
	}
}

func (h *Handler) listProjects(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ps, err := h.svc.ListProjects(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Projects []projectJSON `json:"projects"`
	}{Projects: make([]projectJSON, len(ps))}
	for i, p := range ps {
		out.Projects[i] = toProjectJSON(id, p)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, err := h.svc.GetProject(r.Context(), id, r.PathValue("key"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectJSON(id, p))
}

func readProject(w http.ResponseWriter, r *http.Request) (admin.ProjectSpec, error) {
	body, err := readJSONBody(w, r)
	if err != nil {
		return admin.ProjectSpec{}, err
	}
	var req projectRequestJSON
	if err := decodeStrict(body, "project", &req); err != nil {
		return admin.ProjectSpec{}, err
	}
	return admin.ProjectSpec{Key: req.Key, Name: req.Name, Description: req.Description, QuotaBytes: req.QuotaBytes, MaxRepositories: req.MaxRepositories}, nil
}

func (h *Handler) createProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionProjects); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readProject(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	p, err := h.svc.CreateProject(r.Context(), id, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"projects/"+url.PathEscape(p.Key))
	writeJSON(w, http.StatusCreated, toProjectJSON(id, p))
}

func (h *Handler) updateProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readProject(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	if spec.Key != "" && spec.Key != key {
		h.fail(w, r, &InvalidError{Field: "key", Msg: "a project's key never changes"})
		return
	}
	p, err := h.svc.UpdateProject(r.Context(), id, key, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectJSON(id, p))
}

func noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) deleteProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := h.svc.DeleteProject(r.Context(), id, r.PathValue("key")); err != nil {
		h.fail(w, r, err)
		return
	}
	noContent(w)
}

func (h *Handler) listProjectRepositories(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rs, err := h.svc.ListProjectRepositories(r.Context(), id, r.PathValue("key"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Repositories []projectRepositoryJSON `json:"repositories"`
	}{Repositories: make([]projectRepositoryJSON, len(rs))}
	for i, pr := range rs {
		out.Repositories[i] = toProjectRepositoryJSON(pr)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, err := h.svc.GetProjectRepository(r.Context(), id, r.PathValue("key"), r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRepository(w, r, http.StatusOK, repo)
}

func (h *Handler) createProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readSpec(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	repo, err := h.svc.CreateProjectRepository(r.Context(), id, key, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRepository(w, r, http.StatusCreated, repo)
}

func (h *Handler) updateProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	version, err := ifMatch(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readSpec(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	repo, err := h.svc.UpdateProjectRepository(r.Context(), id, key, r.PathValue("name"), version, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRepository(w, r, http.StatusOK, repo)
}

func (h *Handler) deleteProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	err := authorizeProject(id, key, projectManage)
	var version int64
	if err == nil {
		version, err = ifMatch(r)
	}
	if err == nil {
		err = h.svc.DeleteProjectRepository(r.Context(), id, key, r.PathValue("name"), version)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	noContent(w)
}

func (h *Handler) assignProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	row, err := h.svc.AssignProjectRepository(r.Context(), id, r.PathValue("key"), r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectRepositoryJSON(admin.ProjectRepository{ProjectRepository: row}))
}

func (h *Handler) removeProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := h.svc.RemoveProjectRepository(r.Context(), id, r.PathValue("key"), r.PathValue("name")); err != nil {
		h.fail(w, r, err)
		return
	}
	noContent(w)
}

func (h *Handler) shareProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req projectSharingJSON
	if err := decodeStrict(body, "sharing", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	row, err := h.svc.ShareProjectRepository(r.Context(), id, key, r.PathValue("name"), req.All, req.Projects)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectRepositoryJSON(admin.ProjectRepository{ProjectRepository: row}))
}

func (h *Handler) listProjectMembers(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ms, err := h.svc.ListProjectMembers(r.Context(), id, r.PathValue("key"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Members []projectMemberJSON `json:"members"`
	}{Members: make([]projectMemberJSON, len(ms))}
	for i, m := range ms {
		out.Members[i] = toProjectMemberJSON(m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) addProjectMember(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req projectMemberRequestJSON
	if err := decodeStrict(body, "project member", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	m, err := h.svc.AddProjectMember(r.Context(), id, key, admin.ProjectMemberSpec{UserID: req.UserID, GroupID: req.GroupID, Role: meta.RepositoryRole(req.Role)})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"projects/"+url.PathEscape(key)+"/members/"+strconv.FormatInt(m.ID, 10))
	writeJSON(w, http.StatusCreated, toProjectMemberJSON(m))
}

func (h *Handler) setProjectMemberRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	member, err := pathID(r, "id", "a project member")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req roleBindingRoleJSON
	if err := decodeStrict(body, "role", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	m, err := h.svc.SetProjectMemberRole(r.Context(), id, key, member, meta.RepositoryRole(req.Role))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProjectMemberJSON(m))
}

func (h *Handler) removeProjectMember(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	err := authorizeProject(id, key, projectManage)
	var member int64
	if err == nil {
		member, err = pathID(r, "id", "a project member")
	}
	if err == nil {
		err = h.svc.RemoveProjectMember(r.Context(), id, key, member)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	noContent(w)
}

func (h *Handler) listProjectGroups(w http.ResponseWriter, r *http.Request, id session.Identity) {
	gs, err := h.svc.ProjectGroups(r.Context(), id, r.PathValue("key"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Groups []projectGroupJSON `json:"groups"`
	}{Groups: make([]projectGroupJSON, len(gs))}
	for i, g := range gs {
		out.Groups[i] = projectGroupJSON{ID: g.ID, Name: g.Name, Description: g.Description, ManagedBy: g.ManagedBy, Mappings: len(g.Mappings), Members: g.Members}
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) listProjectRoleBindings(w http.ResponseWriter, r *http.Request, id session.Identity) {
	bs, more, err := h.svc.ListProjectRoleBindings(r.Context(), id, r.PathValue("key"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Bindings []roleBindingJSON `json:"role_bindings"`
		More     bool              `json:"more,omitempty"`
	}{Bindings: make([]roleBindingJSON, len(bs)), More: more}
	for i, b := range bs {
		out.Bindings[i] = toRoleBindingJSON(b)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) createProjectRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req roleBindingRequestJSON
	if err := decodeStrict(body, "role binding", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	b, err := h.svc.CreateProjectRoleBinding(r.Context(), id, key, admin.RoleBindingSpec{Repository: req.Repository, UserID: req.UserID,
		ClaimValue: req.ClaimValue, Issuer: req.Issuer, GroupID: req.GroupID, Role: meta.RepositoryRole(req.Role),
		Repositories: req.Repositories, Paths: req.Paths, ExcludePaths: req.ExcludePaths})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"projects/"+url.PathEscape(key)+"/role-bindings/"+strconv.FormatInt(b.ID, 10))
	writeJSON(w, http.StatusCreated, toRoleBindingJSON(b))
}

func (h *Handler) setProjectRoleBindingRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	bindingID, err := roleBindingID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req roleBindingRoleJSON
	if err := decodeStrict(body, "role", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	b, err := h.svc.SetProjectRoleBindingRole(r.Context(), id, key, bindingID, meta.RepositoryRole(req.Role))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toRoleBindingJSON(b))
}

func (h *Handler) deleteProjectRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	err := authorizeProject(id, key, projectManage)
	var bindingID int64
	if err == nil {
		bindingID, err = roleBindingID(r)
	}
	if err == nil {
		err = h.svc.DeleteProjectRoleBinding(r.Context(), id, key, bindingID)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	noContent(w)
}

func (h *Handler) listProjectTokens(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ts, err := h.svc.ListProjectTokens(r.Context(), id, r.PathValue("key"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	now := time.Now()
	out := struct {
		Tokens []tokenJSON `json:"tokens"`
	}{Tokens: make([]tokenJSON, 0, len(ts))}
	for _, t := range ts {
		out.Tokens = append(out.Tokens, h.tokenJSON(t, now))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) createProjectToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readTokenSpec(w, r, time.Now())
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	ct, err := h.svc.CreateProjectToken(r.Context(), id, key, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"projects/"+url.PathEscape(key)+"/tokens/"+url.PathEscape(ct.Token.Name))
	writeJSON(w, http.StatusCreated, createdTokenJSON{Token: ct.Secret, tokenJSON: h.tokenJSON(ct.Token, time.Now())})
}

func (h *Handler) rotateProjectToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if err := authorizeProject(id, key, projectManage); err != nil {
		h.fail(w, r, err)
		return
	}
	rot, err := readTokenRotation(w, r, time.Now())
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	ct, err := h.svc.RotateProjectToken(r.Context(), id, key, r.PathValue("name"), rot)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, createdTokenJSON{Token: ct.Secret, tokenJSON: h.tokenJSON(ct.Token, time.Now())})
}

func (h *Handler) revokeProjectToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, err := h.svc.RevokeProjectToken(r.Context(), id, r.PathValue("key"), r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, h.tokenJSON(t, time.Now()))
}

func (h *Handler) getProjectUsage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if h.projectUsage == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "the usage of projects is not available on this server"})
		return
	}
	if _, err := h.svc.GetProject(r.Context(), id, key); err != nil {
		h.fail(w, r, err)
		return
	}
	e, err := h.projectUsage.Get(r.Context(), key)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.fail(w, r, fmt.Errorf("api: usage of project %q: %w", key, admin.ErrProjectNotFound))
	case err != nil:
		h.fail(w, r, err)
	default:
		writeJSON(w, http.StatusOK, e)
	}
}

func (h *Handler) listProjectAudit(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	var before int64
	var limit int
	var err error
	if v := q.Get("before"); v != "" {
		if before, err = strconv.ParseInt(v, 10, 64); err != nil {
			h.fail(w, r, &InvalidError{Field: "before", Msg: "must be a non-negative integer"})
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil {
			h.fail(w, r, &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)})
			return
		}
	}
	es, err := h.svc.ProjectAudit(r.Context(), id, r.PathValue("key"), before, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Events []eventJSON `json:"events"`
	}{toEventsJSON(es)})
}
