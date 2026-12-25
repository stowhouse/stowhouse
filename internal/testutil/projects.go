package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// projects is the in-memory meta.Projects of Store (ADR 0156). It is
// guarded by users.mu, as the role bindings are: reads of a user's
// bindings join it.
type projects struct {
	list    []meta.Project // By key.
	repos   []meta.ProjectRepository
	members []meta.ProjectMember
	nextID  int64
}

func (x *projects) get(key string) *meta.Project {
	for i := range x.list {
		if x.list[i].Key == key {
			return &x.list[i]
		}
	}
	return nil
}

func (x *projects) repo(name string) *meta.ProjectRepository {
	for i := range x.repos {
		if x.repos[i].Repository == name {
			return &x.repos[i]
		}
	}
	return nil
}

// read returns p with its counts.
func (x *projects) read(p meta.Project) meta.Project {
	p.Repositories, p.Members = 0, 0
	for _, r := range x.repos {
		if r.Project == p.Key {
			p.Repositories++
		}
	}
	for _, m := range x.members {
		if m.Project == p.Key {
			p.Members++
		}
	}
	return p
}

func cloneProjectRepository(r meta.ProjectRepository) meta.ProjectRepository {
	r.SharedWith = slices.Clone(r.SharedWith)
	if len(r.SharedWith) == 0 {
		r.SharedWith = nil
	}
	return r
}

// dropRuntime removes the row of the runtime repository name, as the
// cascade of its delete does. Call with users.mu held.
func (x *projects) dropRuntime(name string) {
	x.repos = slices.DeleteFunc(x.repos, func(r meta.ProjectRepository) bool {
		return r.Source == meta.RepositoryAtRuntime && r.Repository == name
	})
}

// readMember returns m with the actions of its custom role. Call with
// users.mu held.
func (x *users) readMember(m meta.ProjectMember) meta.ProjectMember {
	m.Actions = 0
	if r := x.roles.get(string(m.Role)); r != nil && m.Role != meta.ProjectAdminRole && !m.Role.Valid() {
		m.Actions = r.Actions
	}
	return m
}

// withProjects returns b with the memberships of the user id and of the
// groups in. Call with users.mu held.
func (x *users) withProjects(b meta.BoundRoles, id int64, in map[int64]bool) meta.BoundRoles {
	var grants []meta.ProjectGrant
	mine := map[string]bool{}
	for _, m := range x.projects.members {
		if id != 0 && m.Subject.UserID == id || m.Subject.GroupID != 0 && in[m.Subject.GroupID] {
			m = x.readMember(m)
			grants = append(grants, meta.ProjectGrant{Project: m.Project, Role: m.Role, Actions: m.Actions})
			mine[m.Project] = true
		}
	}
	if len(grants) == 0 {
		return b
	}
	var repos []meta.ProjectRepository
	for _, r := range x.projects.repos {
		if r.SharedAll || mine[r.Project] || slices.ContainsFunc(r.SharedWith, func(k string) bool { return mine[k] }) {
			repos = append(repos, cloneProjectRepository(r))
		}
	}
	return b.WithProjects(grants, repos)
}

// CreateProject implements meta.Projects.
func (s *Store) CreateProject(_ context.Context, p meta.Project) (meta.Project, error) {
	if err := p.Validate(); err != nil {
		return meta.Project{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	if x.get(p.Key) != nil || len(x.list) >= meta.MaxProjects {
		return meta.Project{}, fmt.Errorf("create project %q: %w", p.Key, meta.ErrConflict)
	}
	p.CreatedAt = dbTime(p.CreatedAt)
	p.UpdatedAt, p.Repositories, p.Members = p.CreatedAt, 0, 0
	x.list = append(x.list, p)
	slices.SortFunc(x.list, func(a, b meta.Project) int { return cmp.Compare(a.Key, b.Key) })
	return p, nil
}

// GetProject implements meta.Projects.
func (s *Store) GetProject(_ context.Context, key string) (meta.Project, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if p := s.users.projects.get(key); p != nil {
		return s.users.projects.read(*p), nil
	}
	return meta.Project{}, notFound("project %q", key)
}

// ListProjects implements meta.Projects.
func (s *Store) ListProjects(context.Context) ([]meta.Project, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := make([]meta.Project, 0, len(s.users.projects.list))
	for _, p := range s.users.projects.list {
		out = append(out, s.users.projects.read(p))
	}
	return out, nil
}

// UpdateProject implements meta.Projects.
func (s *Store) UpdateProject(_ context.Context, p meta.Project, at time.Time) (meta.Project, error) {
	check := p
	check.CreatedAt, check.CreatedBy = at, "-"
	if err := check.Validate(); err != nil {
		return meta.Project{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	cur := s.users.projects.get(p.Key)
	if cur == nil {
		return meta.Project{}, notFound("update project %q", p.Key)
	}
	cur.Name, cur.Description, cur.QuotaBytes, cur.MaxRepositories, cur.UpdatedAt = p.Name, p.Description, p.QuotaBytes, p.MaxRepositories, dbTime(at)
	return s.users.projects.read(*cur), nil
}

// DeleteProject implements meta.Projects.
func (s *Store) DeleteProject(_ context.Context, key string, at time.Time) (meta.Project, error) {
	// robots.mu first, as DeleteUser takes them.
	s.robots.mu.Lock()
	defer s.robots.mu.Unlock()
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	p := x.get(key)
	if p == nil {
		return meta.Project{}, notFound("delete project %q", key)
	}
	out := x.read(*p)
	if out.Repositories > 0 {
		return meta.Project{}, fmt.Errorf("delete project %q: it has repositories: %w", key, meta.ErrConflict)
	}
	for i := range x.repos {
		x.repos[i].SharedWith = slices.DeleteFunc(x.repos[i].SharedWith, func(k string) bool { return k == key })
	}
	x.members = slices.DeleteFunc(x.members, func(m meta.ProjectMember) bool { return m.Project == key })
	x.list = slices.DeleteFunc(x.list, func(o meta.Project) bool { return o.Key == key })
	revoked := false
	for name, t := range s.robots.byName {
		if t.Project == key && t.RevokedAt.IsZero() {
			t.RevokedAt, revoked = dbTime(at), true
			s.robots.byName[name] = t
		}
	}
	if revoked {
		s.robots.gen++
	}
	return out, nil
}

// AddProjectRepository implements meta.Projects.
func (s *Store) AddProjectRepository(_ context.Context, r meta.ProjectRepository) (meta.ProjectRepository, error) {
	if err := r.Validate(); err != nil {
		return meta.ProjectRepository{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	p := x.get(r.Project)
	if p == nil {
		return meta.ProjectRepository{}, notFound("project %q", r.Project)
	}
	if have := x.read(*p).Repositories; p.MaxRepositories > 0 && have >= p.MaxRepositories {
		return meta.ProjectRepository{}, fmt.Errorf("add %q to project %q: %w", r.Repository, r.Project, meta.ErrProjectFull)
	}
	for _, k := range r.SharedWith {
		if x.get(k) == nil {
			return meta.ProjectRepository{}, notFound("share with project %q", k)
		}
	}
	if x.repo(r.Repository) != nil {
		return meta.ProjectRepository{}, fmt.Errorf("add %q to project %q: %w", r.Repository, r.Project, meta.ErrConflict)
	}
	if _, ok := s.rt.repos[r.Repository]; !ok && r.Source == meta.RepositoryAtRuntime {
		return meta.ProjectRepository{}, notFound("add to project %q: runtime repository %q", r.Project, r.Repository)
	}
	r = cloneProjectRepository(r)
	r.AddedAt = dbTime(r.AddedAt)
	x.repos = append(x.repos, r)
	slices.SortFunc(x.repos, func(a, b meta.ProjectRepository) int { return cmp.Compare(a.Repository, b.Repository) })
	return cloneProjectRepository(r), nil
}

// GetProjectRepository implements meta.Projects.
func (s *Store) GetProjectRepository(_ context.Context, repository string) (meta.ProjectRepository, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if r := s.users.projects.repo(repository); r != nil {
		return cloneProjectRepository(*r), nil
	}
	return meta.ProjectRepository{}, notFound("project of %q", repository)
}

// ListProjectRepositories implements meta.Projects.
func (s *Store) ListProjectRepositories(_ context.Context, key string) ([]meta.ProjectRepository, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := []meta.ProjectRepository{}
	for _, r := range s.users.projects.repos {
		if key == "" || r.Project == key {
			out = append(out, cloneProjectRepository(r))
		}
	}
	return out, nil
}

// ShareProjectRepository implements meta.Projects.
func (s *Store) ShareProjectRepository(_ context.Context, repository string, all bool, with []string) (meta.ProjectRepository, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	r := x.repo(repository)
	if r == nil {
		return meta.ProjectRepository{}, notFound("project of %q", repository)
	}
	check := *r
	check.SharedWith = with
	if err := check.Validate(); err != nil {
		return meta.ProjectRepository{}, err
	}
	for _, k := range with {
		if x.get(k) == nil {
			return meta.ProjectRepository{}, notFound("share with project %q", k)
		}
	}
	r.SharedAll, r.SharedWith = all, slices.Clone(with)
	return cloneProjectRepository(*r), nil
}

// RemoveProjectRepository implements meta.Projects.
func (s *Store) RemoveProjectRepository(_ context.Context, repository string) (meta.ProjectRepository, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	r := x.repo(repository)
	if r == nil {
		return meta.ProjectRepository{}, notFound("remove %q from its project", repository)
	}
	out := cloneProjectRepository(*r)
	x.repos = slices.DeleteFunc(x.repos, func(o meta.ProjectRepository) bool { return o.Repository == repository })
	return out, nil
}

// AddProjectMember implements meta.Projects.
func (s *Store) AddProjectMember(_ context.Context, m meta.ProjectMember) (meta.ProjectMember, error) {
	if err := m.Validate(); err != nil {
		return meta.ProjectMember{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	if u := s.users.get(m.Subject.UserID); m.Subject.UserID != 0 && (u == nil || u.Deleted()) {
		return meta.ProjectMember{}, userNotFound(m.Subject.UserID)
	}
	if x.get(m.Project) == nil {
		return meta.ProjectMember{}, notFound("add member: project %q", m.Project)
	}
	if m.Subject.GroupID != 0 && s.users.groups.get(m.Subject.GroupID) == nil {
		return meta.ProjectMember{}, notFound("add member of project %q: user group %d", m.Project, m.Subject.GroupID)
	}
	if slices.ContainsFunc(x.members, func(o meta.ProjectMember) bool { return o.Project == m.Project && o.Subject == m.Subject }) {
		return meta.ProjectMember{}, fmt.Errorf("add member of project %q: %w", m.Project, meta.ErrConflict)
	}
	if m.Role != meta.ProjectAdminRole && !m.Role.Valid() && s.users.roles.get(string(m.Role)) == nil {
		return meta.ProjectMember{}, fmt.Errorf("member of project %q: no custom role %q: %w", m.Project, m.Role, meta.ErrInvalid)
	}
	x.nextID++
	m.ID, m.CreatedAt, m.Actions = x.nextID, dbTime(m.CreatedAt), 0
	x.members = append(x.members, m)
	return s.users.readMember(m), nil
}

// GetProjectMember implements meta.Projects.
func (s *Store) GetProjectMember(_ context.Context, id int64) (meta.ProjectMember, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	for _, m := range s.users.projects.members {
		if m.ID == id {
			return s.users.readMember(m), nil
		}
	}
	return meta.ProjectMember{}, notFound("project member %d", id)
}

// ListProjectMembers implements meta.Projects.
func (s *Store) ListProjectMembers(_ context.Context, key string) ([]meta.ProjectMember, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := []meta.ProjectMember{}
	for _, m := range s.users.projects.members {
		if m.Project == key {
			out = append(out, s.users.readMember(m))
		}
	}
	return out, nil
}

// SetProjectMemberRole implements meta.Projects.
func (s *Store) SetProjectMemberRole(_ context.Context, id int64, role meta.RepositoryRole) (meta.ProjectMember, meta.RepositoryRole, error) {
	if role != meta.ProjectAdminRole && !role.Valid() && !meta.ValidRoleName(string(role)) {
		return meta.ProjectMember{}, "", fmt.Errorf("project member %d: role %q: %w", id, role, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	for i := range x.members {
		if m := &x.members[i]; m.ID == id {
			if role != meta.ProjectAdminRole && !role.Valid() && s.users.roles.get(string(role)) == nil {
				return meta.ProjectMember{}, "", fmt.Errorf("project member %d: no custom role %q: %w", id, role, meta.ErrInvalid)
			}
			was := m.Role
			m.Role = role
			return s.users.readMember(*m), was, nil
		}
	}
	return meta.ProjectMember{}, "", notFound("set role of project member %d", id)
}

// RemoveProjectMember implements meta.Projects.
func (s *Store) RemoveProjectMember(_ context.Context, id int64) (meta.ProjectMember, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	x := &s.users.projects
	for i, m := range x.members {
		if m.ID == id {
			m = s.users.readMember(m)
			x.members = slices.Delete(x.members, i, i+1)
			return m, nil
		}
	}
	return meta.ProjectMember{}, notFound("remove project member %d", id)
}

// projectExists reports whether there is a project of that key.
func (s *Store) projectExists(key string) bool {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	return s.users.projects.get(key) != nil
}
