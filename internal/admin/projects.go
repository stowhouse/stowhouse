package admin

import (
	"bytes"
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

// This file is projects (ADR 0156): sets of repositories with an
// administrator of their own. Who may call what is decided in
// internal/api; what a project's administrator may make of a repository is
// decided here (checkDelegated), so that every caller of the operations
// with delegated set is held to it.

// The errors of the project operations.
var (
	// ErrProjectNotFound is wrapped by errors for a project that does not
	// exist. It wraps ErrNotFound.
	ErrProjectNotFound error = &kindError{"project not found", ErrNotFound}
	// ErrProjectConflict is wrapped by errors for a create of a key that
	// exists. It wraps ErrConflict.
	ErrProjectConflict error = &kindError{"a project with that key exists", ErrConflict}
	// ErrProjectNotEmpty is the error of a delete of a project that has
	// repositories.
	ErrProjectNotEmpty = errors.New("the project has repositories; delete them or take them out of it first")
	// ErrProjectFull is the error of adding a repository to a project that
	// has as many as its limit allows.
	ErrProjectFull = errors.New("the project has as many repositories as its limit allows")
	// ErrProjectRepositoryConflict is the error of adding a repository
	// that is in a project already.
	ErrProjectRepositoryConflict = errors.New("the repository is in a project already; take it out of that one first")
	// ErrProjectMemberNotFound is wrapped by errors for a member that does
	// not exist in the project. It wraps ErrNotFound.
	ErrProjectMemberNotFound error = &kindError{"project member not found", ErrNotFound}
	// ErrProjectMemberConflict is the error of adding a user or group that
	// is a member already.
	ErrProjectMemberConflict = errors.New("that user or group is a member of the project already; change its role instead")
	// ErrProjectsDisabled is wrapped by errors for a write while
	// projects.enabled is false. It wraps ErrDisabled.
	ErrProjectsDisabled error = &kindError{"projects are off (projects.enabled); set it after every replica runs a release that knows it", ErrDisabled}
	// ErrProjectShared is the error of a change that would take a
	// repository from a group repository of another project that has it
	// as a member.
	ErrProjectShared = errors.New("a group repository of another project has the repository as a member")
)

// ProjectSharedError says which groups keep a repository shared.
type ProjectSharedError struct {
	Repository string
	Groups     []string
}

func (e *ProjectSharedError) Error() string {
	return fmt.Sprintf("admin: %q is a member of %s of another project, which could not read it any more: take it out of there first",
		e.Repository, strings.Join(e.Groups, ", "))
}

// Unwrap returns ErrProjectShared.
func (e *ProjectSharedError) Unwrap() error { return ErrProjectShared }

// ProjectSpec is a project to create or the new settings of one.
type ProjectSpec struct {
	Key, Name, Description string
	QuotaBytes             int64
	MaxRepositories        int
}

// ProjectRepository is a repository of a project as the API shows it.
type ProjectRepository struct {
	meta.ProjectRepository
	// Format and Type are the repository's, empty while Missing.
	Format, Type string
	// Missing is whether no repository of the name and source is served
	// now: one assigned from the file whose entry left the file.
	Missing bool
}

// ProjectMember is a member of a project as the API shows it.
type ProjectMember struct {
	meta.ProjectMember
	// User is the user, for a membership of one; Group the group.
	User  *meta.User
	Group *meta.UserGroup
}

// ProjectMemberSpec is a member to add: exactly one of UserID and GroupID.
type ProjectMemberSpec struct {
	UserID, GroupID int64
	// Role is meta.ProjectAdminRole, a built-in role or the name of a
	// custom one.
	Role meta.RepositoryRole
}

// ProjectsEnabled reports whether projects may be made and count.
func (s *Service) ProjectsEnabled() bool {
	return s.cfg.Projects.Enabled && s.cfg.Auth.RepositoryRoles.Enabled
}

func (s *Service) projectsReadable() error {
	switch {
	case s.projects == nil || s.roles == nil:
		return errNoUsers
	case !s.ProjectsEnabled():
		return fmt.Errorf("admin: %w", ErrProjectsDisabled)
	}
	return nil
}

func (s *Service) projectsWritable(actor string) error {
	if err := s.projectsReadable(); err != nil {
		return err
	}
	if actor == "" {
		return errors.New("admin: a write needs an actor")
	}
	return nil
}

func projectError(err error, action, key string) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s project %q: %w", action, key, ErrProjectNotFound)
	case errors.Is(err, meta.ErrInvalid):
		return &config.FieldError{Path: "project", Msg: strings.TrimPrefix(err.Error(), "meta: ")}
	}
	return fmt.Errorf("admin: %s project %q: %w", action, key, err)
}

// checkProjectSpec returns the problems of spec as *config.FieldError.
func checkProjectSpec(spec ProjectSpec, create bool) error {
	var errs []error
	add := func(path, format string, args ...any) {
		errs = append(errs, &config.FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
	}
	if create && !meta.ValidProjectKey(spec.Key) {
		add("key", "must be %d to %d lower-case letters and digits, the first a letter", meta.MinProjectKey, meta.MaxProjectKey)
	}
	switch {
	case spec.Name == "":
		add("name", "is required")
	case len(spec.Name) > meta.MaxProjectName || checkText("name", spec.Name) != nil || strings.TrimSpace(spec.Name) != spec.Name:
		add("name", "must be at most %d bytes of text without control characters or space at its ends", meta.MaxProjectName)
	}
	if len(spec.Description) > meta.MaxAccessText || strings.ContainsRune(spec.Description, 0) {
		add("description", "must be at most %d bytes of text", meta.MaxAccessText)
	}
	if spec.QuotaBytes < 0 {
		add("quota_bytes", "must not be negative; 0 is no quota")
	}
	if spec.MaxRepositories < 0 {
		add("max_repositories", "must not be negative; 0 is no limit")
	}
	return errors.Join(errs...)
}

// ListProjects returns every project, by key.
func (s *Service) ListProjects(ctx context.Context) ([]meta.Project, error) {
	if err := s.projectsReadable(); err != nil {
		return nil, err
	}
	ps, err := s.projects.ListProjects(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin: list projects: %w", err)
	}
	return ps, nil
}

// GetProject returns the project key.
func (s *Service) GetProject(ctx context.Context, key string) (meta.Project, error) {
	if err := s.projectsReadable(); err != nil {
		return meta.Project{}, err
	}
	p, err := s.projects.GetProject(ctx, key)
	if err != nil {
		return meta.Project{}, projectError(err, "get", key)
	}
	return p, nil
}

// CreateProject makes a project. Its key is never changed afterwards.
func (s *Service) CreateProject(ctx context.Context, actor string, spec ProjectSpec) (meta.Project, error) {
	if err := s.projectsWritable(actor); err != nil {
		return meta.Project{}, err
	}
	if err := checkProjectSpec(spec, true); err != nil {
		return meta.Project{}, err
	}
	p, err := s.projects.CreateProject(ctx, meta.Project{Key: spec.Key, Name: spec.Name, Description: spec.Description,
		QuotaBytes: spec.QuotaBytes, MaxRepositories: spec.MaxRepositories, CreatedAt: s.now(), CreatedBy: actor})
	switch {
	case errors.Is(err, meta.ErrConflict):
		return meta.Project{}, fmt.Errorf("admin: create project %q: %w", spec.Key, ErrProjectConflict)
	case err != nil:
		return meta.Project{}, projectError(err, "create", spec.Key)
	}
	s.auditProject(ctx, meta.ActionProjectCreate, actor, p.Key, projectReason(p))
	return p, nil
}

// UpdateProject replaces the name and description of the project key and,
// with limits, its quota and repository limit; without, those of spec are
// ignored: a project's administrator does not set its own limits.
func (s *Service) UpdateProject(ctx context.Context, actor, key string, spec ProjectSpec, limits bool) (meta.Project, error) {
	if err := s.projectsWritable(actor); err != nil {
		return meta.Project{}, err
	}
	cur, err := s.projects.GetProject(ctx, key)
	if err != nil {
		return meta.Project{}, projectError(err, "update", key)
	}
	if !limits {
		spec.QuotaBytes, spec.MaxRepositories = cur.QuotaBytes, cur.MaxRepositories
	}
	if err := checkProjectSpec(spec, false); err != nil {
		return meta.Project{}, err
	}
	p, err := s.projects.UpdateProject(ctx, meta.Project{Key: key, Name: spec.Name, Description: spec.Description,
		QuotaBytes: spec.QuotaBytes, MaxRepositories: spec.MaxRepositories}, s.now())
	if err != nil {
		return meta.Project{}, projectError(err, "update", key)
	}
	s.auditProject(ctx, meta.ActionProjectUpdate, actor, key, projectReason(p))
	return p, nil
}

func projectReason(p meta.Project) string {
	return fmt.Sprintf("name=%q quota_bytes=%d max_repositories=%d", p.Name, p.QuotaBytes, p.MaxRepositories)
}

// DeleteProject removes the project key, which has no repositories, with
// its members, and revokes its tokens.
func (s *Service) DeleteProject(ctx context.Context, actor, key string) error {
	if err := s.projectsWritable(actor); err != nil {
		return err
	}
	p, err := s.projects.DeleteProject(ctx, key, s.now())
	switch {
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: delete project %q: %w", key, ErrProjectNotEmpty)
	case err != nil:
		return projectError(err, "delete", key)
	}
	s.applyTokens(ctx, "delete project", key)
	s.auditProject(ctx, meta.ActionProjectDelete, actor, key, fmt.Sprintf("members=%d", p.Members))
	return nil
}

// ProjectOf returns the key of the project the repository name is in now,
// and how the repository is declared there; "" when it is in none or
// projects are off. A repository assigned from the file whose name a
// runtime repository has now, or the reverse, is in none.
func (s *Service) ProjectOf(ctx context.Context, name string) (string, meta.RepositorySource, error) {
	if s.projectsReadable() != nil {
		return "", "", nil //nolint:nilerr // Projects are off: no repository is in one.
	}
	r, err := s.projects.GetProjectRepository(ctx, name)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return "", "", nil
	case err != nil:
		return "", "", fmt.Errorf("admin: project of %q: %w", name, err)
	case !r.Counts(s.cfg.DeclaresRepository):
		return "", "", nil
	}
	return r.Project, r.Source, nil
}

// ListProjectRepositories returns the repositories of the project key, by
// name.
func (s *Service) ListProjectRepositories(ctx context.Context, key string) ([]ProjectRepository, error) {
	if _, err := s.GetProject(ctx, key); err != nil {
		return nil, err
	}
	rows, err := s.projects.ListProjectRepositories(ctx, key)
	if err != nil {
		return nil, projectError(err, "list repositories of", key)
	}
	all, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	served := map[string]Repository{}
	for _, r := range all {
		if _, ok := served[r.Name]; !ok {
			served[r.Name] = r
		}
	}
	out := make([]ProjectRepository, len(rows))
	for i, row := range rows {
		out[i] = ProjectRepository{ProjectRepository: row, Missing: true}
		if r, ok := served[row.Repository]; ok && row.Counts(s.cfg.DeclaresRepository) {
			out[i].Format, out[i].Type, out[i].Missing = r.Config.Format, r.Config.Type, false
		}
	}
	return out, nil
}

// AssignProjectRepository puts the existing repository name, of the file
// or made at runtime, into the project key under the name it has. A group
// repository's members must be the project's or shared with it.
func (s *Service) AssignProjectRepository(ctx context.Context, actor, key, name string) (meta.ProjectRepository, error) {
	if err := s.projectsWritable(actor); err != nil {
		return meta.ProjectRepository{}, err
	}
	if _, err := s.GetProject(ctx, key); err != nil {
		return meta.ProjectRepository{}, err
	}
	r, err := s.Get(ctx, name)
	if err != nil {
		return meta.ProjectRepository{}, err
	}
	source := meta.RepositoryAtRuntime
	if r.Source == SourceFile {
		source = meta.RepositoryInFile
	}
	if err := s.checkProjectGroup(ctx, key, r.Config); err != nil {
		return meta.ProjectRepository{}, err
	}
	return s.addProjectRepository(ctx, actor, key, name, source)
}

func (s *Service) addProjectRepository(ctx context.Context, actor, key, name string, source meta.RepositorySource) (meta.ProjectRepository, error) {
	row, err := s.projects.AddProjectRepository(ctx, meta.ProjectRepository{Project: key, Repository: name, Source: source, AddedAt: s.now(), AddedBy: actor})
	switch {
	case errors.Is(err, meta.ErrProjectFull):
		return meta.ProjectRepository{}, fmt.Errorf("admin: add %q to project %q: %w", name, key, ErrProjectFull)
	case errors.Is(err, meta.ErrConflict):
		return meta.ProjectRepository{}, fmt.Errorf("admin: add %q to project %q: %w", name, key, ErrProjectRepositoryConflict)
	case errors.Is(err, meta.ErrNotFound):
		// The project or the runtime repository, deleted meanwhile.
		if _, err := s.GetProject(ctx, key); err != nil {
			return meta.ProjectRepository{}, err
		}
		return meta.ProjectRepository{}, fmt.Errorf("admin: add %q to project %q: %w", name, key, ErrNotFound)
	case err != nil:
		return meta.ProjectRepository{}, projectError(err, "add a repository to", key)
	}
	s.applyTokens(ctx, "project repository", name)
	s.auditProject(ctx, meta.ActionProjectRepositoryAdd, actor, key, fmt.Sprintf("repository=%s source=%s", name, source))
	return row, nil
}

// projectRepository returns the row of repository name, which must be in
// the project key.
func (s *Service) projectRepository(ctx context.Context, key, name string) (meta.ProjectRepository, error) {
	row, err := s.projects.GetProjectRepository(ctx, name)
	switch {
	case errors.Is(err, meta.ErrNotFound) || err == nil && row.Project != key:
		return meta.ProjectRepository{}, fmt.Errorf("admin: repository %q of project %q: %w", name, key, ErrNotFound)
	case err != nil:
		return meta.ProjectRepository{}, projectError(err, "read a repository of", key)
	}
	return row, nil
}

// RemoveProjectRepository takes the repository name out of the project
// key; the repository itself stays. Its members lose what the project gave
// them on it at once; role bindings made on it stay.
func (s *Service) RemoveProjectRepository(ctx context.Context, actor, key, name string) error {
	if err := s.projectsWritable(actor); err != nil {
		return err
	}
	if _, err := s.projectRepository(ctx, key, name); err != nil {
		return err
	}
	if err := s.checkStillShared(ctx, name, func(string) bool { return false }); err != nil {
		return err
	}
	if _, err := s.projects.RemoveProjectRepository(ctx, name); err != nil && !errors.Is(err, meta.ErrNotFound) {
		return projectError(err, "remove a repository of", key)
	}
	s.applyTokens(ctx, "project repository", name)
	s.auditProject(ctx, meta.ActionProjectRepositoryRemove, actor, key, "repository="+name)
	return nil
}

// ShareProjectRepository sets whom the repository name of the project key
// is shared with, read-only: every project (all), or those with the keys
// with. Narrowing it is refused while a group repository of a project
// that would lose it has it as a member (a *ProjectSharedError).
func (s *Service) ShareProjectRepository(ctx context.Context, actor, key, name string, all bool, with []string) (meta.ProjectRepository, error) {
	if err := s.projectsWritable(actor); err != nil {
		return meta.ProjectRepository{}, err
	}
	if _, err := s.projectRepository(ctx, key, name); err != nil {
		return meta.ProjectRepository{}, err
	}
	with = slices.Clone(with)
	slices.Sort(with)
	with = slices.Compact(with)
	var errs []error
	if all && len(with) > 0 {
		errs = append(errs, &config.FieldError{Path: "projects", Msg: "give all, or the projects to share with, not both"})
	}
	if len(with) > meta.MaxProjectShares {
		errs = append(errs, &config.FieldError{Path: "projects", Msg: fmt.Sprintf("has %d entries; at most %d are allowed", len(with), meta.MaxProjectShares)})
	}
	for _, k := range with {
		switch _, err := s.projects.GetProject(ctx, k); {
		case k == key:
			errs = append(errs, &config.FieldError{Path: "projects", Msg: fmt.Sprintf("%q is the repository's own project", k)})
		case errors.Is(err, meta.ErrNotFound):
			errs = append(errs, &config.FieldError{Path: "projects", Msg: fmt.Sprintf("there is no project %q", k)})
		case err != nil:
			return meta.ProjectRepository{}, projectError(err, "share with", k)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return meta.ProjectRepository{}, err
	}
	if !all {
		if err := s.checkStillShared(ctx, name, func(k string) bool { return slices.Contains(with, k) }); err != nil {
			return meta.ProjectRepository{}, err
		}
	}
	row, err := s.projects.ShareProjectRepository(ctx, name, all, with)
	if err != nil {
		return meta.ProjectRepository{}, projectError(err, "share a repository of", key)
	}
	s.applyTokens(ctx, "project share", name)
	s.auditProject(ctx, meta.ActionProjectRepositoryShare, actor, key, fmt.Sprintf("repository=%s all=%t projects=%q", name, all, with))
	return row, nil
}

// checkStillShared refuses a change after which the repository name is
// shared only with the projects keeps says: a group repository of another
// project that has name as a member must be of one of them.
func (s *Service) checkStillShared(ctx context.Context, name string, keeps func(key string) bool) error {
	rows, err := s.projects.ListProjectRepositories(ctx, "")
	if err != nil {
		return fmt.Errorf("admin: read the projects' repositories: %w", err)
	}
	in := map[string]string{}
	for _, r := range rows {
		if r.Counts(s.cfg.DeclaresRepository) {
			in[r.Repository] = r.Project
		}
	}
	all, err := s.List(ctx)
	if err != nil {
		return err
	}
	var groups []string
	seen := map[string]bool{}
	for _, r := range all {
		if seen[r.Name] {
			continue
		}
		seen[r.Name] = true
		key := in[r.Name]
		if r.Config.Group == nil || key == "" || key == in[name] || keeps(key) || !slices.Contains(r.Config.Group.Members, name) {
			continue
		}
		groups = append(groups, r.Name)
	}
	if len(groups) > 0 {
		return &ProjectSharedError{Repository: name, Groups: groups}
	}
	return nil
}

// checkProjectGroup checks the members of r, a group repository of the
// project key: each is a repository of the project or one shared with it
// (ADR 0156), so that a group gives its readers nothing the project may
// not read. Problems are *config.FieldError on group.members.
func (s *Service) checkProjectGroup(ctx context.Context, key string, r config.Repository) error {
	if r.Group == nil {
		return nil
	}
	var errs []error
	for i, m := range r.Group.Members {
		row, err := s.projects.GetProjectRepository(ctx, m)
		switch {
		case err != nil && !errors.Is(err, meta.ErrNotFound):
			return fmt.Errorf("admin: project of %q: %w", m, err)
		case err == nil && row.Counts(s.cfg.DeclaresRepository) && (row.Project == key || row.SharedTo(key)):
			continue
		}
		errs = append(errs, &config.FieldError{Path: fmt.Sprintf("group.members[%d]", i), Msg: fmt.Sprintf(
			"%q is neither a repository of project %q nor shared with it; a group of a project has only members its project may read", m, key)})
	}
	return errors.Join(errs...)
}

// CreateProjectRepository creates a runtime repository in the project
// key: its name starts with the project's key and "-". With delegated,
// the caller is the project's administrator and spec is held to
// projects.repositories (checkDelegated).
func (s *Service) CreateProjectRepository(ctx context.Context, actor, key string, spec config.Repository, delegated bool) (Repository, error) {
	if err := s.projectsWritable(actor); err != nil {
		return Repository{}, err
	}
	if err := s.writable(actor); err != nil {
		return Repository{}, err
	}
	p, err := s.GetProject(ctx, key)
	if err != nil {
		return Repository{}, err
	}
	if !strings.HasPrefix(spec.Name, meta.ProjectPrefix(key)) || spec.Name == meta.ProjectPrefix(key) {
		return Repository{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("a repository created in project %q has a name that starts with %q", key, meta.ProjectPrefix(key))}
	}
	if p.MaxRepositories > 0 && p.Repositories >= p.MaxRepositories {
		return Repository{}, fmt.Errorf("admin: create %q in project %q: %w", spec.Name, key, ErrProjectFull)
	}
	eff, _, _, _, err := s.validate(ctx, spec)
	if err != nil {
		return Repository{}, err
	}
	if delegated {
		if err := s.checkDelegated(ctx, eff, nil); err != nil {
			return Repository{}, err
		}
	}
	if err := s.checkProjectGroup(ctx, key, eff); err != nil {
		return Repository{}, err
	}
	r, err := s.create(ctx, actor, spec, origin{})
	if err != nil {
		return Repository{}, err
	}
	if _, err := s.addProjectRepository(ctx, actor, key, r.Name, meta.RepositoryAtRuntime); err != nil {
		// Not in the project, it would be a repository its creator has
		// nothing on: take it back.
		if derr := s.delete(ctx, actor, r.Name, r.Version); derr != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "admin: a repository created for a project could not be added to it, and not deleted again",
				slog.String("repository", r.Name), slog.String("project", key), slog.String("error", derr.Error()))
		}
		return Repository{}, err
	}
	return r, nil
}

// UpdateProjectRepository is Update for a runtime repository of the
// project key by the project's administrator: spec is held to
// projects.repositories, and what the stored repository has that an
// administrator may not set must stay as it is.
func (s *Service) UpdateProjectRepository(ctx context.Context, actor, key, name string, version int64, spec config.Repository) (Repository, error) {
	if err := s.projectsWritable(actor); err != nil {
		return Repository{}, err
	}
	if err := s.writable(actor); err != nil {
		return Repository{}, err
	}
	if err := s.delegatedRepository(ctx, key, name); err != nil {
		return Repository{}, err
	}
	if spec.Name == "" {
		spec.Name = name
	}
	stored, err := s.store.GetRuntimeRepository(ctx, name)
	if err != nil {
		return Repository{}, storeError(err, "update", name)
	}
	before, err := config.ParseRepositoryJSON(stored.Spec)
	if err != nil {
		return Repository{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("the stored settings of %q cannot be read; an admin must replace them", name)}
	}
	eff, _, _, _, err := s.validate(ctx, spec)
	if err != nil {
		return Repository{}, err
	}
	if err := s.checkDelegated(ctx, eff, &before); err != nil {
		return Repository{}, err
	}
	return s.Update(ctx, actor, name, version, spec)
}

// DeleteProjectRepository is Delete for a runtime repository of the
// project key by the project's administrator.
func (s *Service) DeleteProjectRepository(ctx context.Context, actor, key, name string, version int64) error {
	if err := s.projectsWritable(actor); err != nil {
		return err
	}
	if err := s.delegatedRepository(ctx, key, name); err != nil {
		return err
	}
	return s.Delete(ctx, actor, name, version)
}

// delegatedRepository checks that name is a runtime repository of the
// project key now.
func (s *Service) delegatedRepository(ctx context.Context, key, name string) error {
	row, err := s.projectRepository(ctx, key, name)
	if err != nil {
		return err
	}
	switch {
	case row.Source != meta.RepositoryAtRuntime:
		return fmt.Errorf("admin: change %q: %w", name, ErrReadOnly)
	case !row.Counts(s.cfg.DeclaresRepository):
		return fmt.Errorf("admin: repository %q of project %q: %w", name, key, ErrNotFound)
	}
	return nil
}

// guarded returns what of r a project's administrator may not set, as one
// comparable value: r without everything they may. It leaves out dry_run
// and anonymous_read, which mayTakeBack compares.
func guarded(r config.Repository) ([]byte, error) {
	r.DryRun, r.AnonymousRead = nil, nil
	r.Name, r.Hosted, r.Group, r.Policy, r.Retention, r.Quota, r.Cache, r.Trash = "", nil, nil, nil, nil, nil, nil, nil
	u := &r.Upstream
	u.URL, u.Timeout, u.MetadataTTL, u.MaxStale, u.NegativeTTL = "", 0, 0, 0, 0
	u.MaxMetadataBytes, u.MaxArtifactBytes, u.Breaker, u.Include, u.Exclude, u.Offline = 0, 0, config.Breaker{}, nil, nil, false
	return config.MarshalRepositoryJSON(r)
}

// plain returns spec with only what a project's administrator may set.
func plain(spec config.Repository) config.Repository {
	u := spec.Upstream
	return config.Repository{Name: spec.Name, Format: spec.Format, Type: spec.Type, Hosted: spec.Hosted, Group: spec.Group,
		Policy: spec.Policy, Retention: spec.Retention, Quota: spec.Quota, Cache: spec.Cache, Trash: spec.Trash,
		Upstream: config.Upstream{URL: u.URL, Timeout: u.Timeout, MetadataTTL: u.MetadataTTL, MaxStale: u.MaxStale, NegativeTTL: u.NegativeTTL,
			MaxMetadataBytes: u.MaxMetadataBytes, MaxArtifactBytes: u.MaxArtifactBytes, Breaker: u.Breaker, Include: u.Include,
			Exclude: u.Exclude, Offline: u.Offline}}
}

// filled returns r with its defaults applied, as validate does, without the
// checks of its upstream's address and secrets.
func (s *Service) filled(ctx context.Context, r config.Repository) (config.Repository, error) {
	rs, err := s.currentRules(ctx)
	if err != nil {
		return config.Repository{}, err
	}
	if r.Type == config.TypeGroup && s.Enabled() {
		if rs, err = s.currentMembers(ctx, rs); err != nil {
			return config.Repository{}, err
		}
	}
	return rs.cfg.MergeRuntimeRepository(r)
}

// onlyDefaults reports whether the guarded settings of r are the defaults:
// what they come to when only what a project's administrator may set is given.
func (s *Service) onlyDefaults(ctx context.Context, r config.Repository) (bool, error) {
	got, err := guarded(r)
	if err != nil {
		return false, fmt.Errorf("admin: %w", err)
	}
	base, err := s.filled(ctx, plain(r))
	if errors.Is(err, config.ErrInvalid) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	want, err := guarded(base)
	if err != nil {
		return false, fmt.Errorf("admin: %w", err)
	}
	return bytes.Equal(got, want), nil
}

// guardedKept reports whether eff leaves what an admin sets as it is in
// before, the stored repository, or at the defaults for a create (before is
// nil). Leaving a setting out is a change of it when another value is stored.
func (s *Service) guardedKept(ctx context.Context, eff config.Repository, before *config.Repository) (bool, error) {
	if before == nil {
		if eff.DryRun != nil || eff.AnonymousRead != nil {
			return false, nil
		}
		return s.onlyDefaults(ctx, eff)
	}
	if !mayTakeBack(before.DryRun, eff.DryRun) || !mayTakeBack(before.AnonymousRead, eff.AnonymousRead) {
		return false, nil
	}
	// An older version may have stored it without a setting this one fills in.
	stored, err := s.filled(ctx, *before)
	switch {
	case errors.Is(err, config.ErrInvalid):
		stored = *before
	case err != nil:
		return false, err
	}
	was, err := guarded(stored)
	if err != nil {
		return false, fmt.Errorf("admin: %w", err)
	}
	got, err := guarded(eff)
	if err != nil {
		return false, fmt.Errorf("admin: %w", err)
	}
	if bytes.Equal(got, was) {
		return true, nil
	}
	// Some defaults follow from the format or the upstream's URL. Where an
	// admin set nothing, the new defaults may take the place of the old.
	if ok, err := s.onlyDefaults(ctx, stored); err != nil || !ok {
		return false, err
	}
	return s.onlyDefaults(ctx, eff)
}

// mayTakeBack reports whether a project's administrator may change a
// repository's dry_run or anonymous_read from was to now: only a true an
// admin set, which may be left out or set to false. Nil is the instance's
// setting, so leaving out a stored false could open the repository.
func mayTakeBack(was, now *bool) bool {
	if was == nil || now == nil {
		return was == now || was != nil && *was
	}
	return *was || !*now
}

// checkDelegated holds eff, a spec with its defaults applied, to what a project's
// administrator may make of a repository (ADR 0156); before is the stored
// repository of an update, nil for a create. The rules:
//
//   - The format and type are among projects.repositories.formats and
//     types, and a proxy's upstream.url among its upstreams. A proxy
//     fetches from the address it is given and serves what it finds, so
//     the address is the instance's to choose.
//   - Nothing is set but the name, format, type, upstream.url and the
//     upstream's timeouts, sizes, breaker, include, exclude and offline,
//     hosted, group, policy, retention, quota, cache and trash. Credentials
//     and proxies of the upstream, other hosts it may be sent to,
//     certificates, signing keys and the other settings of a format,
//     dry_run, anonymous_read and replication are an admin's: they reach
//     secrets of the instance, send requests elsewhere, or take the
//     repository out of policy or authentication.
//   - The policy starts with projects.repositories.required_policy, and
//     keeps every rule the stored repository has, in their order: an
//     administrator adds rules and takes none away.
//
// For an update, a format, type or upstream that is the stored one is
// accepted whatever the rules say, and the settings that are an admin's
// must be the stored ones (guardedKept): a repository an admin made and
// assigned can still be changed in what its administrator may change. Only
// a dry_run or anonymous_read an admin turned on may be taken back.
// A group has no policy, so the third rule is its members'. Problems are
// *config.FieldError.
func (s *Service) checkDelegated(ctx context.Context, eff config.Repository, before *config.Repository) error {
	limits := s.cfg.Projects.Repositories
	var errs []error
	add := func(path, format string, args ...any) {
		errs = append(errs, &config.FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
	}
	same := func(get func(config.Repository) string) bool { return before != nil && get(*before) == get(eff) }
	if !limits.AllowsFormat(eff.Format) && !same(func(r config.Repository) string { return r.Format }) {
		add("format", "%q is not among the formats a project's administrator may use (projects.repositories.formats)", eff.Format)
	}
	if !slices.Contains(limits.AllowedTypes(), eff.Type) && !same(func(r config.Repository) string { return r.Type }) {
		add("type", "%q is not among the types a project's administrator may use (projects.repositories.types)", eff.Type)
	}
	if eff.Type == config.TypeProxy && !limits.AllowsUpstream(eff.Upstream.URL) &&
		!same(func(r config.Repository) string { return r.Type + " " + r.Upstream.URL }) {
		add("upstream.url", "%q is not among the upstreams a project's proxy may have (projects.repositories.upstreams)", eff.Upstream.URL)
	}
	ok, err := s.guardedKept(ctx, eff, before)
	if err != nil {
		return err
	}
	if !ok {
		add("name", "a project's administrator sets the name, format, type, upstream.url and the upstream's timeouts, sizes, breaker, include, exclude and offline, "+
			"hosted, group, policy, retention, quota, cache and trash; every other setting (upstream credentials and proxies, artifact_hosts, certificates, "+
			"a format's own block, dry_run, anonymous_read, replication) is an admin's: leave it out of a new repository, and as it is stored in an update")
	}
	// A group applies no policy of its own: its members apply theirs.
	required := limits.RequiredPolicy
	if eff.Type != config.TypeGroup && (len(eff.Policy) < len(required) || !slices.Equal(eff.Policy[:len(required)], required)) {
		add("policy", "must start with %s (projects.repositories.required_policy)", strings.Join(required, ", "))
	}
	if before != nil {
		// Every stored rule, in the stored order.
		i := 0
		for _, name := range eff.Policy {
			if i < len(before.Policy) && before.Policy[i] == name {
				i++
			}
		}
		if i < len(before.Policy) {
			add("policy", "must keep the rules the repository has, in their order (%s): a project's administrator adds rules and removes none",
				strings.Join(before.Policy, ", "))
		}
	}
	return errors.Join(errs...)
}

// ListProjectMembers returns the members of the project key, by ID, each
// with its user or group.
func (s *Service) ListProjectMembers(ctx context.Context, key string) ([]ProjectMember, error) {
	if _, err := s.GetProject(ctx, key); err != nil {
		return nil, err
	}
	ms, err := s.projects.ListProjectMembers(ctx, key)
	if err != nil {
		return nil, projectError(err, "list members of", key)
	}
	out := make([]ProjectMember, len(ms))
	for i, m := range ms {
		if out[i], err = s.explainMember(ctx, m); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Service) explainMember(ctx context.Context, m meta.ProjectMember) (ProjectMember, error) {
	out := ProjectMember{ProjectMember: m}
	switch {
	case m.Subject.UserID != 0:
		u, err := s.users.GetUser(ctx, m.Subject.UserID)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return ProjectMember{}, userStoreError(err, "read", m.Subject.UserID)
		}
		if err == nil {
			u.PasswordHash = ""
			out.User = &u
		}
	case m.Subject.GroupID != 0 && s.groups != nil:
		g, err := s.groups.GetUserGroup(ctx, m.Subject.GroupID)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return ProjectMember{}, userGroupError(err, "read", m.Subject.GroupID)
		}
		if err == nil {
			out.Group = &g
		}
	}
	return out, nil
}

// checkMemberRole checks that role may be a member's.
func (s *Service) checkMemberRole(ctx context.Context, role meta.RepositoryRole) error {
	if role == meta.ProjectAdminRole {
		return nil
	}
	if err := s.checkRole(ctx, role); err != nil {
		if errors.Is(err, config.ErrInvalid) {
			return &config.FieldError{Path: "role", Msg: "must be admin, reader, publisher, maintainer or the name of a custom role"}
		}
		return err
	}
	return nil
}

// AddProjectMember makes a user or a group of users a member of the
// project key with a role on every repository the project has.
func (s *Service) AddProjectMember(ctx context.Context, actor, key string, spec ProjectMemberSpec) (ProjectMember, error) {
	if err := s.projectsWritable(actor); err != nil {
		return ProjectMember{}, err
	}
	if _, err := s.GetProject(ctx, key); err != nil {
		return ProjectMember{}, err
	}
	roleErr := s.checkMemberRole(ctx, spec.Role)
	if roleErr != nil && !errors.Is(roleErr, config.ErrInvalid) {
		return ProjectMember{}, roleErr
	}
	subject, err := s.bindingSubject(ctx, RoleBindingSpec{UserID: spec.UserID, GroupID: spec.GroupID})
	if err != nil && !errors.Is(err, config.ErrInvalid) {
		return ProjectMember{}, err
	}
	if err != nil && spec.UserID == 0 && spec.GroupID == 0 {
		err = &config.FieldError{Path: "user_id", Msg: "a user or a group is required"}
	}
	if err := errors.Join(roleErr, err); err != nil {
		return ProjectMember{}, err
	}
	m, err := s.projects.AddProjectMember(ctx, meta.ProjectMember{Project: key, Subject: subject, Role: spec.Role, CreatedAt: s.now(), CreatedBy: actor})
	switch {
	case errors.Is(err, meta.ErrConflict):
		return ProjectMember{}, fmt.Errorf("admin: add a member to project %q: %w", key, ErrProjectMemberConflict)
	case errors.Is(err, meta.ErrNotFound), errors.Is(err, meta.ErrInvalid):
		// The user, the group, the role or the project went meanwhile.
		if _, err := s.GetProject(ctx, key); err != nil {
			return ProjectMember{}, err
		}
		if err := s.checkMemberRole(ctx, spec.Role); err != nil {
			return ProjectMember{}, err
		}
		if _, err := s.bindingSubject(ctx, RoleBindingSpec{UserID: spec.UserID, GroupID: spec.GroupID}); err != nil {
			return ProjectMember{}, err
		}
		return ProjectMember{}, projectError(err, "add a member to", key)
	case err != nil:
		return ProjectMember{}, projectError(err, "add a member to", key)
	}
	s.applyTokens(ctx, "project member", key)
	s.auditProject(ctx, meta.ActionProjectMemberAdd, actor, key, memberReason(m, ""))
	return s.explainMember(ctx, m)
}

// projectMember returns the member id, which must be of the project key.
func (s *Service) projectMember(ctx context.Context, key string, id int64) (meta.ProjectMember, error) {
	m, err := s.projects.GetProjectMember(ctx, id)
	switch {
	case errors.Is(err, meta.ErrNotFound) || err == nil && m.Project != key:
		return meta.ProjectMember{}, fmt.Errorf("admin: member %d of project %q: %w", id, key, ErrProjectMemberNotFound)
	case err != nil:
		return meta.ProjectMember{}, projectError(err, "read a member of", key)
	}
	return m, nil
}

// GetProjectMember returns the member id of the project key.
func (s *Service) GetProjectMember(ctx context.Context, key string, id int64) (ProjectMember, error) {
	if err := s.projectsReadable(); err != nil {
		return ProjectMember{}, err
	}
	m, err := s.projectMember(ctx, key, id)
	if err != nil {
		return ProjectMember{}, err
	}
	return s.explainMember(ctx, m)
}

// SetProjectMemberRole gives the member id of the project key another
// role. The role it has changes nothing and is not audited.
func (s *Service) SetProjectMemberRole(ctx context.Context, actor, key string, id int64, role meta.RepositoryRole) (ProjectMember, error) {
	if err := s.projectsWritable(actor); err != nil {
		return ProjectMember{}, err
	}
	if _, err := s.projectMember(ctx, key, id); err != nil {
		return ProjectMember{}, err
	}
	if err := s.checkMemberRole(ctx, role); err != nil {
		return ProjectMember{}, err
	}
	m, was, err := s.projects.SetProjectMemberRole(ctx, id, role)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return ProjectMember{}, fmt.Errorf("admin: member %d of project %q: %w", id, key, ErrProjectMemberNotFound)
	case errors.Is(err, meta.ErrInvalid):
		if err := s.checkMemberRole(ctx, role); err != nil {
			return ProjectMember{}, err
		}
		return ProjectMember{}, projectError(err, "change a member of", key)
	case err != nil:
		return ProjectMember{}, projectError(err, "change a member of", key)
	}
	if was != m.Role {
		s.applyTokens(ctx, "project member", key)
		s.auditProject(ctx, meta.ActionProjectMemberUpdate, actor, key, memberReason(m, was))
	}
	return s.explainMember(ctx, m)
}

// RemoveProjectMember ends the membership id of the project key.
func (s *Service) RemoveProjectMember(ctx context.Context, actor, key string, id int64) error {
	if err := s.projectsWritable(actor); err != nil {
		return err
	}
	if _, err := s.projectMember(ctx, key, id); err != nil {
		return err
	}
	m, err := s.projects.RemoveProjectMember(ctx, id)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: member %d of project %q: %w", id, key, ErrProjectMemberNotFound)
	case err != nil:
		return projectError(err, "remove a member of", key)
	}
	s.applyTokens(ctx, "project member", key)
	s.auditProject(ctx, meta.ActionProjectMemberRemove, actor, key, memberReason(m, ""))
	return nil
}

func memberReason(m meta.ProjectMember, was meta.RepositoryRole) string {
	reason := fmt.Sprintf("member=%d role=%s", m.ID, m.Role)
	if was != "" {
		reason += " was=" + string(was)
	}
	if m.Subject.UserID != 0 {
		return reason + fmt.Sprintf(" user_id=%d", m.Subject.UserID)
	}
	return reason + fmt.Sprintf(" group_id=%d", m.Subject.GroupID)
}

// projectTokenScopes are the scopes a project's token may have.
var projectTokenScopes = []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete}

// CreateProjectToken creates a service token of the project key: its name
// starts with the project's key and "-", and it reads, writes or deletes
// in repositories of the project, named one by one. Whatever it names, it
// counts only where the repository is the project's when it is used
// (internal/auth).
func (s *Service) CreateProjectToken(ctx context.Context, actor, key string, spec TokenSpec) (CreatedToken, error) {
	if err := s.projectsWritable(actor); err != nil {
		return CreatedToken{}, err
	}
	if s.tokens == nil {
		return CreatedToken{}, errNoTokens
	}
	if _, err := s.GetProject(ctx, key); err != nil {
		return CreatedToken{}, err
	}
	rows, err := s.projects.ListProjectRepositories(ctx, key)
	if err != nil {
		return CreatedToken{}, projectError(err, "list repositories of", key)
	}
	var errs []error
	add := func(path, format string, args ...any) {
		errs = append(errs, &config.FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
	}
	if !strings.HasPrefix(spec.Name, meta.ProjectPrefix(key)) {
		add("name", "a token of project %q has a name that starts with %q", key, meta.ProjectPrefix(key))
	}
	if spec.Grants != nil {
		add("grants", "a project's token takes repositories and scopes")
	}
	for i, name := range spec.Repositories {
		if !slices.ContainsFunc(rows, func(r meta.ProjectRepository) bool {
			return r.Repository == name && r.Counts(s.cfg.DeclaresRepository)
		}) {
			add(fieldAt("repositories", i), "%q is no repository of project %q; a project's token names its repositories one by one", name, key)
		}
	}
	for i, scope := range spec.Scopes {
		if !slices.Contains(projectTokenScopes, scope) {
			add(fieldAt("scopes", i), "a project's token has the scopes %s only", strings.Join(projectTokenScopes, ", "))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return CreatedToken{}, err
	}
	spec.OwnerUserID, spec.OwnerRole, spec.Grants = 0, "", nil
	secret, t, err := s.newToken(ctx, spec)
	if err != nil {
		return CreatedToken{}, err
	}
	t.CreatedBy, t.Project = actor, key
	t, err = s.tokens.CreateRobotToken(ctx, t)
	switch {
	case errors.Is(err, meta.ErrConflict):
		return CreatedToken{}, fmt.Errorf("admin: create token %q: %w", spec.Name, ErrTokenConflict)
	case errors.Is(err, meta.ErrNotFound):
		return CreatedToken{}, fmt.Errorf("admin: create token %q: %w", spec.Name, ErrProjectNotFound)
	case err != nil:
		return CreatedToken{}, fmt.Errorf("admin: create token %q: %w", spec.Name, err)
	}
	s.applyTokens(ctx, "create", t.Name)
	s.auditToken(ctx, meta.ActionTokenCreate, actor, t)
	return CreatedToken{Token: t, Secret: secret}, nil
}

// ListProjectTokens returns the tokens of the project key, revoked ones
// included, by name.
func (s *Service) ListProjectTokens(ctx context.Context, key string) ([]meta.RobotToken, error) {
	if _, err := s.GetProject(ctx, key); err != nil {
		return nil, err
	}
	ts, err := s.ListTokens(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(ts, func(t meta.RobotToken) bool { return t.Project != key }), nil
}

// ProjectToken returns the token name, which must be of the project key:
// any other is ErrTokenNotFound.
func (s *Service) ProjectToken(ctx context.Context, key, name string) (meta.RobotToken, error) {
	if err := s.projectsReadable(); err != nil {
		return meta.RobotToken{}, err
	}
	t, err := s.GetToken(ctx, name)
	if err != nil {
		return meta.RobotToken{}, err
	}
	if key == "" || t.Project != key {
		return meta.RobotToken{}, fmt.Errorf("admin: token %q of project %q: %w", name, key, ErrTokenNotFound)
	}
	return t, nil
}

// auditProject records a change of the project key. The project is the
// event's name and it has no repository, as a role binding's event.
func (s *Service) auditProject(ctx context.Context, action, actor, key, reason string) {
	if s.audit == nil {
		return
	}
	err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
		Action: action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemProject, Name: key},
		Reason: reason, Attrs: []slog.Attr{slog.String("project", key)},
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit project event", slog.String("action", action),
			slog.String("project", key), slog.String("error", err.Error()))
	}
}

// RoleActions returns what the role role allows now: a built-in role's
// actions, or a custom role's. An unknown role is a *config.FieldError at
// "role".
func (s *Service) RoleActions(ctx context.Context, role meta.RepositoryRole) (meta.RoleActions, error) {
	if role.Valid() {
		return role.Actions(), nil
	}
	if err := s.checkRole(ctx, role); err != nil {
		return 0, err
	}
	cr, err := s.customRoles.GetCustomRole(ctx, string(role))
	if errors.Is(err, meta.ErrNotFound) {
		return 0, &config.FieldError{Path: "role", Msg: "must be reader, publisher, maintainer or the name of a custom role"}
	}
	if err != nil {
		return 0, fmt.Errorf("admin: custom role %q: %w", role, err)
	}
	return cr.Actions, nil
}
