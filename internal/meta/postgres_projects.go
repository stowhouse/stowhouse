package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// projectColumns are a project's columns of a row "p", with its counts.
const projectColumns = `p.key, p.name, p.description, p.quota_bytes, p.max_repositories, p.created_at, p.created_by, p.updated_at,
	(SELECT count(*) FROM project_repositories r WHERE r.project = p.key),
	(SELECT count(*) FROM project_members m WHERE m.project = p.key)`

func scanProject(row pgx.Row) (Project, error) {
	var p Project
	var created, updated time.Time
	var limit int32
	var repos, members int64
	if err := row.Scan(&p.Key, &p.Name, &p.Description, &p.QuotaBytes, &limit, &created, &p.CreatedBy, &updated, &repos, &members); err != nil {
		return Project{}, err
	}
	p.MaxRepositories, p.Repositories, p.Members = int(limit), int(repos), int(members)
	p.CreatedAt, p.UpdatedAt = fromDB(created), fromDB(updated)
	return p, nil
}

// CreateProject implements Projects.
func (s *Postgres) CreateProject(ctx context.Context, p Project) (Project, error) {
	if err := p.Validate(); err != nil {
		return Project{}, err
	}
	if p.MaxRepositories > 1<<30 {
		return Project{}, invalid("project %q: repository limit is too large", p.Key)
	}
	out, err := scanProject(s.pool.QueryRow(ctx, `WITH p AS (
			INSERT INTO projects (key, name, description, quota_bytes, max_repositories, created_at, created_by, updated_at)
			SELECT $1, $2, $3, $4, $5, $6, $7, $6 WHERE (SELECT count(*) FROM projects) < $8
			RETURNING *)
		SELECT `+projectColumns+` FROM p`,
		p.Key, p.Name, p.Description, p.QuotaBytes, p.MaxRepositories, toDB(p.CreatedAt), p.CreatedBy, MaxProjects))
	switch {
	case isPgCode(err, "23505"):
		return Project{}, fmt.Errorf("meta: create project %q: the key is taken: %w", p.Key, ErrConflict)
	case errors.Is(err, pgx.ErrNoRows):
		return Project{}, fmt.Errorf("meta: create project %q: there are %d projects already: %w", p.Key, MaxProjects, ErrConflict)
	case err != nil:
		return Project{}, fmt.Errorf("meta: create project %q: %w", p.Key, err)
	}
	return out, nil
}

// GetProject implements Projects.
func (s *Postgres) GetProject(ctx context.Context, key string) (Project, error) {
	if !ValidProjectKey(key) {
		return Project{}, fmt.Errorf("meta: project %q: %w", key, ErrNotFound)
	}
	p, err := scanProject(s.pool.QueryRow(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.key = $1`, key))
	if err != nil {
		return Project{}, wrapRead(err, "project %q", key)
	}
	return p, nil
}

// ListProjects implements Projects.
func (s *Postgres) ListProjects(ctx context.Context) ([]Project, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+projectColumns+` FROM projects p ORDER BY p.key`)
	if err != nil {
		return nil, fmt.Errorf("meta: list projects: %w", err)
	}
	out, err := collect(rows, scanProject)
	if err != nil {
		return nil, fmt.Errorf("meta: list projects: %w", err)
	}
	return out, nil
}

// UpdateProject implements Projects.
func (s *Postgres) UpdateProject(ctx context.Context, p Project, at time.Time) (Project, error) {
	check := p
	check.CreatedAt, check.CreatedBy = at, "-"
	if err := check.Validate(); err != nil {
		return Project{}, err
	}
	if p.MaxRepositories > 1<<30 {
		return Project{}, invalid("project %q: repository limit is too large", p.Key)
	}
	out, err := scanProject(s.pool.QueryRow(ctx, `WITH p AS (
			UPDATE projects SET name = $2, description = $3, quota_bytes = $4, max_repositories = $5, updated_at = $6
			WHERE key = $1 RETURNING *)
		SELECT `+projectColumns+` FROM p`, p.Key, p.Name, p.Description, p.QuotaBytes, p.MaxRepositories, toDB(at)))
	if err != nil {
		return Project{}, wrapRead(err, "update project %q", p.Key)
	}
	return out, nil
}

// DeleteProject implements Projects. The project's row is locked first, so
// that a repository assigned at the same moment is seen or waits and then
// finds no project.
func (s *Postgres) DeleteProject(ctx context.Context, key string, at time.Time) (Project, error) {
	if !ValidProjectKey(key) {
		return Project{}, fmt.Errorf("meta: delete project %q: %w", key, ErrNotFound)
	}
	var out Project
	err := s.inTx(ctx, "delete project", func(tx pgx.Tx) (err error) {
		if out, err = scanProject(tx.QueryRow(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.key = $1 FOR UPDATE OF p`, key)); err != nil {
			return wrapRead(err, "delete project %q", key)
		}
		if out.Repositories > 0 {
			return fmt.Errorf("meta: delete project %q: it has %d repositories: %w", key, out.Repositories, ErrConflict)
		}
		if _, err := tx.Exec(ctx, `UPDATE project_repositories SET shared_with = array_remove(shared_with, $1) WHERE shared_with @> ARRAY[$1]`, key); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE robot_tokens SET revoked_at = $2 WHERE project = $1 AND revoked_at IS NULL`, key, toDB(at))
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			if err := bumpRobotGeneration(ctx, tx); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM projects WHERE key = $1`, key)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) {
			return Project{}, err
		}
		return Project{}, fmt.Errorf("meta: delete project %q: %w", key, err)
	}
	return out, nil
}

const projectRepositoryColumns = `repository, project, source, shared_all, shared_with, added_at, added_by`

func scanProjectRepository(row pgx.Row) (ProjectRepository, error) {
	var r ProjectRepository
	var added time.Time
	if err := row.Scan(&r.Repository, &r.Project, &r.Source, &r.SharedAll, &r.SharedWith, &added, &r.AddedBy); err != nil {
		return ProjectRepository{}, err
	}
	r.SharedWith, r.AddedAt = emptyAsNil(r.SharedWith), fromDB(added)
	return r, nil
}

// AddProjectRepository implements Projects. It locks the project's row, so
// that the count it checks is the count.
func (s *Postgres) AddProjectRepository(ctx context.Context, r ProjectRepository) (ProjectRepository, error) {
	if err := r.Validate(); err != nil {
		return ProjectRepository{}, err
	}
	var out ProjectRepository
	err := s.inTx(ctx, "add project repository", func(tx pgx.Tx) (err error) {
		var limit int32
		var have int64
		err = tx.QueryRow(ctx, `SELECT p.max_repositories, (SELECT count(*) FROM project_repositories r WHERE r.project = p.key)
			FROM projects p WHERE p.key = $1 FOR UPDATE OF p`, r.Project).Scan(&limit, &have)
		if err != nil {
			return wrapRead(err, "project %q", r.Project)
		}
		if limit > 0 && have >= int64(limit) {
			return fmt.Errorf("meta: add %q to project %q: %w", r.Repository, r.Project, ErrProjectFull)
		}
		if err := sharedProjectsExist(ctx, tx, r.SharedWith); err != nil {
			return err
		}
		out, err = scanProjectRepository(tx.QueryRow(ctx, `INSERT INTO project_repositories
			(repository, project, source, shared_all, shared_with, added_at, added_by) VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING `+projectRepositoryColumns,
			r.Repository, r.Project, string(r.Source), r.SharedAll, nonNil(r.SharedWith), toDB(r.AddedAt), r.AddedBy))
		return err
	})
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict):
		return ProjectRepository{}, err
	case isPgCode(err, "23505"):
		return ProjectRepository{}, fmt.Errorf("meta: add %q to project %q: the repository is in a project already: %w", r.Repository, r.Project, ErrConflict)
	case isPgCode(err, "23503"):
		return ProjectRepository{}, fmt.Errorf("meta: add to project %q: runtime repository %q: %w", r.Project, r.Repository, ErrNotFound)
	}
	return ProjectRepository{}, fmt.Errorf("meta: add %q to project %q: %w", r.Repository, r.Project, err)
}

// sharedProjectsExist fails with ErrNotFound when a key names no project.
func sharedProjectsExist(ctx context.Context, tx pgx.Tx, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	var missing pgtype.Text
	err := tx.QueryRow(ctx, `SELECT min(k) FROM unnest($1::text[]) AS k WHERE NOT EXISTS (SELECT 1 FROM projects p WHERE p.key = k)`, keys).Scan(&missing)
	if err != nil {
		return err
	}
	if missing.Valid {
		return fmt.Errorf("meta: share with project %q: %w", missing.String, ErrNotFound)
	}
	return nil
}

// GetProjectRepository implements Projects.
func (s *Postgres) GetProjectRepository(ctx context.Context, repository string) (ProjectRepository, error) {
	if !storable(repository) {
		return ProjectRepository{}, fmt.Errorf("meta: project of %q: %w", repository, ErrNotFound)
	}
	r, err := scanProjectRepository(s.pool.QueryRow(ctx, `SELECT `+projectRepositoryColumns+` FROM project_repositories WHERE repository = $1`, repository))
	if err != nil {
		return ProjectRepository{}, wrapRead(err, "project of %q", repository)
	}
	return r, nil
}

// ListProjectRepositories implements Projects.
func (s *Postgres) ListProjectRepositories(ctx context.Context, key string) ([]ProjectRepository, error) {
	if key != "" && !ValidProjectKey(key) {
		return []ProjectRepository{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+projectRepositoryColumns+` FROM project_repositories
		WHERE $1 = '' OR project = $1 ORDER BY repository`, key)
	if err != nil {
		return nil, fmt.Errorf("meta: list repositories of project %q: %w", key, err)
	}
	out, err := collect(rows, scanProjectRepository)
	if err != nil {
		return nil, fmt.Errorf("meta: list repositories of project %q: %w", key, err)
	}
	return out, nil
}

// ShareProjectRepository implements Projects.
func (s *Postgres) ShareProjectRepository(ctx context.Context, repository string, all bool, with []string) (ProjectRepository, error) {
	if !storable(repository) {
		return ProjectRepository{}, fmt.Errorf("meta: share %q: %w", repository, ErrNotFound)
	}
	var out ProjectRepository
	err := s.inTx(ctx, "share project repository", func(tx pgx.Tx) (err error) {
		var project string
		if err := tx.QueryRow(ctx, `SELECT project FROM project_repositories WHERE repository = $1 FOR UPDATE`, repository).Scan(&project); err != nil {
			return wrapRead(err, "project of %q", repository)
		}
		if err := validShares(project, with); err != nil {
			return err
		}
		if err := sharedProjectsExist(ctx, tx, with); err != nil {
			return err
		}
		out, err = scanProjectRepository(tx.QueryRow(ctx, `UPDATE project_repositories SET shared_all = $2, shared_with = $3
			WHERE repository = $1 RETURNING `+projectRepositoryColumns, repository, all, nonNil(with)))
		return err
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalid) {
			return ProjectRepository{}, err
		}
		return ProjectRepository{}, fmt.Errorf("meta: share %q: %w", repository, err)
	}
	return out, nil
}

// RemoveProjectRepository implements Projects.
func (s *Postgres) RemoveProjectRepository(ctx context.Context, repository string) (ProjectRepository, error) {
	if !storable(repository) {
		return ProjectRepository{}, fmt.Errorf("meta: remove %q from its project: %w", repository, ErrNotFound)
	}
	r, err := scanProjectRepository(s.pool.QueryRow(ctx, `DELETE FROM project_repositories WHERE repository = $1 RETURNING `+projectRepositoryColumns, repository))
	if err != nil {
		return ProjectRepository{}, wrapRead(err, "remove %q from its project", repository)
	}
	return r, nil
}

// projectMemberColumns are a member's columns, the actions of its custom
// role last.
const projectMemberColumns = `id, project, user_id, group_id, role, created_at, created_by,
	(SELECT c.actions FROM custom_roles c WHERE c.id = custom_role_id) AS actions`

func scanProjectMember(row pgx.Row) (ProjectMember, error) { return scanProjectMemberAnd(row) }

func scanProjectMemberAnd(row pgx.Row, more ...any) (ProjectMember, error) {
	var m ProjectMember
	var user, group pgtype.Int8
	var created time.Time
	var actions []string
	if err := row.Scan(append([]any{&m.ID, &m.Project, &user, &group, &m.Role, &created, &m.CreatedBy, &actions}, more...)...); err != nil {
		return ProjectMember{}, err
	}
	m.Subject = RoleSubject{UserID: user.Int64, GroupID: group.Int64}
	m.CreatedAt, m.Actions = fromDB(created), NewRoleActions(actions...)
	return m, nil
}

// customProjectRole is the name of the custom role a member's role stands
// for, nil for the others.
func customProjectRole(role RepositoryRole) any {
	if role == ProjectAdminRole || role.Valid() {
		return nil
	}
	return string(role)
}

// AddProjectMember implements Projects. A deleted user has a row still, so
// theirs is read first, as CreateRoleBinding does.
func (s *Postgres) AddProjectMember(ctx context.Context, m ProjectMember) (ProjectMember, error) {
	if err := m.Validate(); err != nil {
		return ProjectMember{}, err
	}
	var out ProjectMember
	err := s.inTx(ctx, "add project member", func(tx pgx.Tx) (err error) {
		if m.Subject.UserID != 0 {
			var deleted bool
			err := tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM users WHERE id = $1 FOR KEY SHARE`, m.Subject.UserID).Scan(&deleted)
			if err == nil && deleted {
				err = pgx.ErrNoRows
			}
			if err != nil {
				return wrapRead(err, "add member of project %q: user %d", m.Project, m.Subject.UserID)
			}
		}
		out, err = scanProjectMember(tx.QueryRow(ctx, `INSERT INTO project_members (project, user_id, group_id, role, custom_role_id, created_at, created_by)
			VALUES ($1, $2, $3, $4, `+fmt.Sprintf(customRoleID, 5)+`, $6, $7) RETURNING `+projectMemberColumns,
			m.Project, nullID(m.Subject.UserID), nullID(m.Subject.GroupID), string(m.Role), customProjectRole(m.Role), toDB(m.CreatedAt), m.CreatedBy))
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, ErrNotFound):
		return ProjectMember{}, err
	case isPgCode(err, "23505"):
		return ProjectMember{}, fmt.Errorf("meta: add member of project %q: the subject is a member already: %w", m.Project, ErrConflict)
	case isPgCode(err, "23514") && errors.As(err, &pgErr) && pgErr.ConstraintName == "project_members_role_check":
		return ProjectMember{}, invalid("member of project %q: there is no custom role %q", m.Project, m.Role)
	case isPgCode(err, "23503") && errors.As(err, &pgErr) && strings.Contains(pgErr.ConstraintName, "user_id"):
		return ProjectMember{}, fmt.Errorf("meta: add member of project %q: user %d: %w", m.Project, m.Subject.UserID, ErrNotFound)
	case isPgCode(err, "23503") && errors.As(err, &pgErr) && strings.Contains(pgErr.ConstraintName, "group_id"):
		return ProjectMember{}, fmt.Errorf("meta: add member of project %q: user group %d: %w", m.Project, m.Subject.GroupID, ErrNotFound)
	case isPgCode(err, "23503"):
		return ProjectMember{}, fmt.Errorf("meta: add member: project %q: %w", m.Project, ErrNotFound)
	}
	return ProjectMember{}, fmt.Errorf("meta: add member of project %q: %w", m.Project, err)
}

// GetProjectMember implements Projects.
func (s *Postgres) GetProjectMember(ctx context.Context, id int64) (ProjectMember, error) {
	m, err := scanProjectMember(s.pool.QueryRow(ctx, `SELECT `+projectMemberColumns+` FROM project_members WHERE id = $1`, id))
	if err != nil {
		return ProjectMember{}, wrapRead(err, "project member %d", id)
	}
	return m, nil
}

// ListProjectMembers implements Projects.
func (s *Postgres) ListProjectMembers(ctx context.Context, key string) ([]ProjectMember, error) {
	if !ValidProjectKey(key) {
		return []ProjectMember{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+projectMemberColumns+` FROM project_members WHERE project = $1 ORDER BY id`, key)
	if err != nil {
		return nil, fmt.Errorf("meta: list members of project %q: %w", key, err)
	}
	out, err := collect(rows, scanProjectMember)
	if err != nil {
		return nil, fmt.Errorf("meta: list members of project %q: %w", key, err)
	}
	return out, nil
}

// SetProjectMemberRole implements Projects.
func (s *Postgres) SetProjectMemberRole(ctx context.Context, id int64, role RepositoryRole) (ProjectMember, RepositoryRole, error) {
	if !validProjectRole(role) {
		return ProjectMember{}, "", invalid("project member %d: role %q is not admin, reader, publisher, maintainer or a custom role", id, role)
	}
	var was RepositoryRole
	m, err := scanProjectMemberAnd(s.pool.QueryRow(ctx, `WITH old AS (SELECT id AS old_id, role AS old_role FROM project_members WHERE id = $1 FOR UPDATE)
		UPDATE project_members SET role = $2, custom_role_id = `+fmt.Sprintf(customRoleID, 3)+`
		FROM old WHERE id = old_id RETURNING `+projectMemberColumns+`, old_role`, id, string(role), customProjectRole(role)), &was)
	var pgErr *pgconn.PgError
	if isPgCode(err, "23514") && errors.As(err, &pgErr) && pgErr.ConstraintName == "project_members_role_check" {
		return ProjectMember{}, "", invalid("project member %d: there is no custom role %q", id, role)
	}
	if err != nil {
		return ProjectMember{}, "", wrapRead(err, "set role of project member %d", id)
	}
	return m, was, nil
}

// RemoveProjectMember implements Projects.
func (s *Postgres) RemoveProjectMember(ctx context.Context, id int64) (ProjectMember, error) {
	m, err := scanProjectMember(s.pool.QueryRow(ctx, `DELETE FROM project_members WHERE id = $1 RETURNING `+projectMemberColumns, id))
	if err != nil {
		return ProjectMember{}, wrapRead(err, "remove project member %d", id)
	}
	return m, nil
}

// boundProjectsSQL selects, as two JSON arrays, the memberships that count
// for a subject and the repositories they are about: those of the
// projects, and those shared with one of them. member is a condition on a
// row "pm" of project_members that says whose memberships.
func boundProjectsSQL(member string) string {
	mine := `SELECT pm.project FROM project_members pm WHERE ` + member
	return `SELECT
		(SELECT jsonb_agg(jsonb_build_object('project', pm.project, 'role', pm.role,
				'actions', (SELECT c.actions FROM custom_roles c WHERE c.id = pm.custom_role_id)) ORDER BY pm.id)
			FROM project_members pm WHERE ` + member + `) AS project_grants,
		(SELECT jsonb_agg(jsonb_build_object('repository', pr.repository, 'project', pr.project, 'source', pr.source,
				'shared_all', pr.shared_all, 'shared_with', pr.shared_with) ORDER BY pr.repository)
			FROM project_repositories pr
			WHERE EXISTS (` + mine + `) AND (pr.shared_all OR pr.project IN (` + mine + `) OR pr.shared_with && ARRAY(` + mine + `))) AS project_repositories`
}

// The memberships of a row "u" of users: their own and those of the groups
// they are in (userGroups).
var joinBoundProjects = ` LEFT JOIN LATERAL (` + boundProjectsSQL(`pm.user_id = u.id OR pm.group_id IN (`+userGroups+`)`) + `) proj ON true`

// boundProjectsScan reads the two columns of boundProjectsSQL.
type boundProjectsScan struct{ grants, repos []byte }

func (s *boundProjectsScan) dest() []any { return []any{&s.grants, &s.repos} }

// add returns b with the memberships read.
func (s *boundProjectsScan) add(b BoundRoles) (BoundRoles, error) {
	if len(s.grants) == 0 {
		return b, nil
	}
	var grants []struct {
		Project string   `json:"project"`
		Role    string   `json:"role"`
		Actions []string `json:"actions"`
	}
	var repos []struct {
		Repository string   `json:"repository"`
		Project    string   `json:"project"`
		Source     string   `json:"source"`
		SharedAll  bool     `json:"shared_all"`
		SharedWith []string `json:"shared_with"`
	}
	if err := json.Unmarshal(s.grants, &grants); err != nil {
		return BoundRoles{}, fmt.Errorf("meta: project memberships of a user: %w", err)
	}
	if len(s.repos) > 0 {
		if err := json.Unmarshal(s.repos, &repos); err != nil {
			return BoundRoles{}, fmt.Errorf("meta: project repositories of a user: %w", err)
		}
	}
	gs := make([]ProjectGrant, len(grants))
	for i, g := range grants {
		gs[i] = ProjectGrant{Project: g.Project, Role: RepositoryRole(g.Role), Actions: NewRoleActions(g.Actions...)}
	}
	rs := make([]ProjectRepository, len(repos))
	for i, r := range repos {
		rs[i] = ProjectRepository{Repository: r.Repository, Project: r.Project, Source: RepositorySource(r.Source),
			SharedAll: r.SharedAll, SharedWith: emptyAsNil(r.SharedWith)}
	}
	return b.WithProjects(gs, rs), nil
}
