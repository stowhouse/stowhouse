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

// roleBindingColumns are a binding's columns, the actions of its custom
// role last. The subquery, not a join, so that the statements that write a
// binding can return them too.
const roleBindingColumns = `id, user_id, issuer, claim_value, repository, source, role, created_at, created_by,
	group_id, repositories, paths, exclude_paths,
	(SELECT c.actions FROM custom_roles c WHERE c.id = custom_role_id) AS actions`

// customRoleID is the ID of the custom role a statement's parameter names,
// NULL for a built-in role and for a name no custom role has; the latter
// fails the table's role CHECK.
const customRoleID = `(SELECT c.id FROM custom_roles c WHERE c.name = $%d)`

func scanRoleBinding(row pgx.Row) (RoleBinding, error) { return scanRoleBindingAnd(row) }

// scanRoleBindingAnd scans roleBindingColumns and the columns after them.
func scanRoleBindingAnd(row pgx.Row, more ...any) (RoleBinding, error) {
	var b RoleBinding
	var user, group pgtype.Int8
	var issuer, value pgtype.Text
	var created time.Time
	var repositories, paths, exclude, actions []string
	dest := append([]any{&b.ID, &user, &issuer, &value, &b.Repository, &b.Source, &b.Role, &created, &b.CreatedBy,
		&group, &repositories, &paths, &exclude, &actions}, more...)
	if err := row.Scan(dest...); err != nil {
		return RoleBinding{}, err
	}
	b.Subject = RoleSubject{UserID: user.Int64, Issuer: issuer.String, ClaimValue: value.String, GroupID: group.Int64}
	b.CreatedAt = fromDB(created)
	b.Actions = NewRoleActions(actions...)
	if b.Source == RepositoryPatterns {
		// The column holds the first pattern only because it may not be
		// empty.
		b.Repository = ""
		b.Scope = &RoleScope{Repositories: repositories, Paths: emptyAsNil(paths), ExcludePaths: emptyAsNil(exclude)}
	}
	return b, nil
}

func emptyAsNil(ss []string) []string {
	if len(ss) == 0 {
		return nil
	}
	return ss
}

// userBindings, claimBindings and groupBindings say which bindings count
// for a row "u" of users, and userGroups which groups of users u is in.
// They are the one place that does; every read that needs them shares it.
// joinBoundRoles joins u to them, aggregated so that u stays one row: the
// column boundRoleColumns, which a boundRolesScan reads.
const (
	userBindings  = ` FROM role_bindings WHERE user_id = u.id`
	claimBindings = ` FROM role_bindings
			WHERE user_id IS NULL AND issuer = u.issuer AND claim_value = ANY (u.claim_values)
				AND u.claims_as_of = u.last_sign_in_at`
	// The groups u was added to, and those that map a claim value of u's
	// last sign-in, under the rule of claimBindings.
	userGroups = `SELECT gm.group_id FROM user_group_members gm WHERE gm.user_id = u.id
			UNION
			SELECT gp.group_id FROM user_group_mappings gp
			WHERE gp.issuer = u.issuer AND gp.claim_value = ANY (u.claim_values) AND u.claims_as_of = u.last_sign_in_at`
	groupBindings = ` FROM role_bindings WHERE group_id IN (` + userGroups + `)`

	boundRoleColumns  = `bound.bindings, proj.project_grants, proj.project_repositories`
	joinBoundBindings = ` LEFT JOIN LATERAL (
		SELECT jsonb_agg(jsonb_build_object('source', b.source, 'repository', b.repository, 'role', b.role,
			'actions', b.actions, 'repositories', b.repositories, 'paths', b.paths, 'exclude', b.exclude_paths) ORDER BY b.id) AS bindings
		FROM (
			SELECT ` + roleBindingColumns + userBindings + `
			UNION ALL
			SELECT ` + roleBindingColumns + claimBindings + `
			UNION ALL
			SELECT ` + roleBindingColumns + groupBindings + `
		) b
	) bound ON true`
)

// joinBoundRoles is joinBoundBindings with the project memberships of u
// (ADR 0156).
var joinBoundRoles = joinBoundBindings + joinBoundProjects

// boundRolesScan reads boundRoleColumns: the bindings as a JSON array, or
// NULL without any.
type boundRolesScan struct {
	bindings []byte
	projects boundProjectsScan
}

func (s *boundRolesScan) dest() []any { return append([]any{&s.bindings}, s.projects.dest()...) }

// roleSet returns the bindings read, with the project memberships.
func (s *boundRolesScan) roleSet() (BoundRoles, error) {
	b, err := s.ownRoleSet()
	if err != nil {
		return BoundRoles{}, err
	}
	return s.projects.add(b)
}

func (s *boundRolesScan) ownRoleSet() (BoundRoles, error) {
	if len(s.bindings) == 0 {
		return BoundRoles{}, nil
	}
	var rows []struct {
		Source       string   `json:"source"`
		Repository   string   `json:"repository"`
		Role         string   `json:"role"`
		Actions      []string `json:"actions"`
		Repositories []string `json:"repositories"`
		Paths        []string `json:"paths"`
		Exclude      []string `json:"exclude"`
	}
	if err := json.Unmarshal(s.bindings, &rows); err != nil {
		return BoundRoles{}, fmt.Errorf("meta: role bindings of a user: %w", err)
	}
	bs := make([]RoleBinding, len(rows))
	for i, r := range rows {
		bs[i] = RoleBinding{Source: RepositorySource(r.Source), Repository: r.Repository, Role: RepositoryRole(r.Role),
			Actions: NewRoleActions(r.Actions...)}
		if bs[i].Source == RepositoryPatterns {
			bs[i].Repository = ""
			bs[i].Scope = &RoleScope{Repositories: r.Repositories, Paths: emptyAsNil(r.Paths), ExcludePaths: emptyAsNil(r.Exclude)}
		}
	}
	return NewBoundRoles(bs), nil
}

// CreateRoleBinding implements RoleBindings. The foreign keys, not a read
// before the insert, find a missing user or runtime repository, so a
// repository deleted at the same moment leaves no binding behind. A deleted
// user has a row still, so theirs is read first, under the lock the foreign
// key takes: DeleteUser's lock waits for it or the other way round.
func (s *Postgres) CreateRoleBinding(ctx context.Context, b RoleBinding) (RoleBinding, error) {
	if err := b.Validate(); err != nil {
		return RoleBinding{}, err
	}
	var issuer, value any
	if b.Subject.ClaimValue != "" {
		issuer, value = b.Subject.Issuer, b.Subject.ClaimValue
	}
	// As the table's CHECKs have it: no scope columns without patterns,
	// and with them the first pattern in the column that may not be empty.
	repository, custom := b.Repository, any(nil)
	var repositories, paths, exclude any
	if b.Scope != nil {
		repository = b.Scope.Repositories[0]
		repositories, paths, exclude = b.Scope.Repositories, nonNil(b.Scope.Paths), nonNil(b.Scope.ExcludePaths)
	}
	if !b.Role.Valid() {
		custom = string(b.Role)
	}
	var out RoleBinding
	err := s.inTx(ctx, "create role binding", func(tx pgx.Tx) (err error) {
		if b.Subject.UserID != 0 {
			var deleted bool
			err := tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM users WHERE id = $1 FOR KEY SHARE`, b.Subject.UserID).Scan(&deleted)
			if err == nil && deleted {
				err = pgx.ErrNoRows
			}
			if err != nil {
				return wrapRead(err, "create role binding on %q: user %d", b.Repository, b.Subject.UserID)
			}
		}
		out, err = scanRoleBinding(tx.QueryRow(ctx, `INSERT INTO role_bindings
			(user_id, issuer, claim_value, repository, source, role, created_at, created_by,
				group_id, repositories, paths, exclude_paths, custom_role_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, `+fmt.Sprintf(customRoleID, 13)+`) RETURNING `+roleBindingColumns,
			nullID(b.Subject.UserID), issuer, value, repository, string(b.Source), string(b.Role), toDB(b.CreatedAt), b.CreatedBy,
			nullID(b.Subject.GroupID), repositories, paths, exclude, custom))
		if err != nil {
			return err
		}
		return s.emitRoleBinding(ctx, tx, EventChangeCreated, out, "", b.CreatedBy)
	})
	var pgErr *pgconn.PgError
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, ErrNotFound):
		return RoleBinding{}, err
	case isPgCode(err, "23505"):
		return RoleBinding{}, fmt.Errorf("meta: create role binding on %q: the subject has one already: %w", b.Repository, ErrConflict)
	case isPgCode(err, "23514") && errors.As(err, &pgErr) && pgErr.ConstraintName == "role_bindings_role_check":
		return RoleBinding{}, invalid("role binding on %q: there is no custom role %q", b.Repository, b.Role)
	case isPgCode(err, "23503") && errors.As(err, &pgErr) && strings.Contains(pgErr.ConstraintName, "user_id"):
		return RoleBinding{}, fmt.Errorf("meta: create role binding on %q: user %d: %w", b.Repository, b.Subject.UserID, ErrNotFound)
	case isPgCode(err, "23503") && errors.As(err, &pgErr) && strings.Contains(pgErr.ConstraintName, "group_id"):
		return RoleBinding{}, fmt.Errorf("meta: create role binding on %q: user group %d: %w", b.Repository, b.Subject.GroupID, ErrNotFound)
	case isPgCode(err, "23503"):
		return RoleBinding{}, fmt.Errorf("meta: create role binding: runtime repository %q: %w", b.Repository, ErrNotFound)
	}
	return RoleBinding{}, fmt.Errorf("meta: create role binding on %q: %w", b.Repository, err)
}

// GetRoleBinding implements RoleBindings.
func (s *Postgres) GetRoleBinding(ctx context.Context, id int64) (RoleBinding, error) {
	b, err := scanRoleBinding(s.pool.QueryRow(ctx, `SELECT `+roleBindingColumns+` FROM role_bindings WHERE id = $1`, id))
	if err != nil {
		return RoleBinding{}, wrapRead(err, "role binding %d", id)
	}
	return b, nil
}

// ListRoleBindings implements RoleBindings. Only the conditions asked for
// are in the statement, so each filter can use its index.
func (s *Postgres) ListRoleBindings(ctx context.Context, f RoleBindingFilter) ([]RoleBinding, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	where, args := []string{"id > $1"}, []any{f.After}
	and := func(cond string, arg any) {
		args = append(args, arg)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.Repository != "" {
		// Not the first pattern of a binding with patterns.
		where = append(where, "source <> 'pattern'")
		and("repository = $%d", f.Repository)
	}
	if f.Role != "" {
		and("role = $%d", string(f.Role))
	}
	if f.Source != "" {
		and("source = $%d", string(f.Source))
	}
	switch {
	case f.Subject.UserID != 0:
		and("user_id = $%d", f.Subject.UserID)
	case f.Subject.GroupID != 0:
		and("group_id = $%d", f.Subject.GroupID)
	case f.Subject.Issuer != "":
		where = append(where, "user_id IS NULL")
		and("issuer = $%d", f.Subject.Issuer)
		and("claim_value = $%d", f.Subject.ClaimValue)
	}
	if f.ClaimValue != "" {
		and("claim_value = $%d", f.ClaimValue)
	}
	args = append(args, f.Limit)
	rows, err := s.pool.Query(ctx, `SELECT `+roleBindingColumns+` FROM role_bindings WHERE `+strings.Join(where, " AND ")+
		fmt.Sprintf(` ORDER BY id LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list role bindings: %w", err)
	}
	out, err := collect(rows, scanRoleBinding)
	if err != nil {
		return nil, fmt.Errorf("meta: list role bindings: %w", err)
	}
	return out, nil
}

// ListUserRoleBindings implements RoleBindings.
func (s *Postgres) ListUserRoleBindings(ctx context.Context, userID int64) ([]RoleBinding, error) {
	rows, err := s.pool.Query(ctx, `SELECT b.* FROM users u CROSS JOIN LATERAL (
			SELECT `+roleBindingColumns+userBindings+` UNION ALL SELECT `+roleBindingColumns+claimBindings+`
			UNION ALL SELECT `+roleBindingColumns+groupBindings+`
		) b WHERE u.id = $1 ORDER BY b.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("meta: list role bindings of user %d: %w", userID, err)
	}
	out, err := collect(rows, scanRoleBinding)
	if err != nil {
		return nil, fmt.Errorf("meta: list role bindings of user %d: %w", userID, err)
	}
	return out, nil
}

// SetRoleBindingRole implements RoleBindings. The subquery locks the row,
// so the role it reports as the one replaced is.
func (s *Postgres) SetRoleBindingRole(ctx context.Context, id int64, role RepositoryRole) (RoleBinding, RepositoryRole, error) {
	if !role.Valid() && !ValidRoleName(string(role)) {
		return RoleBinding{}, "", invalid("role binding %d: role %q is not reader, publisher, maintainer or a custom role", id, role)
	}
	var custom any
	if !role.Valid() {
		custom = string(role)
	}
	var was RepositoryRole
	var b RoleBinding
	// A transaction, so that the event is written with the change.
	err := s.inTx(ctx, "set role of role binding", func(tx pgx.Tx) (err error) {
		b, err = scanRoleBindingAnd(tx.QueryRow(ctx, `WITH old AS (SELECT id AS old_id, role AS old_role FROM role_bindings WHERE id = $1 FOR UPDATE)
			UPDATE role_bindings SET role = $2, custom_role_id = `+fmt.Sprintf(customRoleID, 3)+`
			FROM old WHERE id = old_id RETURNING `+roleBindingColumns+`, old_role`, id, string(role), custom), &was)
		if err != nil || was == b.Role {
			return err
		}
		return s.emitRoleBinding(ctx, tx, EventChangeUpdated, b, was, "")
	})
	var pgErr *pgconn.PgError
	if isPgCode(err, "23514") && errors.As(err, &pgErr) && pgErr.ConstraintName == "role_bindings_role_check" {
		return RoleBinding{}, "", invalid("role binding %d: there is no custom role %q", id, role)
	}
	if err != nil {
		return RoleBinding{}, "", wrapRead(err, "set role of role binding %d", id)
	}
	return b, was, nil
}

// DeleteRoleBinding implements RoleBindings.
func (s *Postgres) DeleteRoleBinding(ctx context.Context, id int64) (RoleBinding, error) {
	var b RoleBinding
	err := s.inTx(ctx, "delete role binding", func(tx pgx.Tx) (err error) {
		if b, err = scanRoleBinding(tx.QueryRow(ctx, `DELETE FROM role_bindings WHERE id = $1 RETURNING `+roleBindingColumns, id)); err != nil {
			return err
		}
		return s.emitRoleBinding(ctx, tx, EventChangeDeleted, b, "", "")
	})
	if err != nil {
		return RoleBinding{}, wrapRead(err, "delete role binding %d", id)
	}
	return b, nil
}

// CountRoleBindings implements RoleBindings.
func (s *Postgres) CountRoleBindings(ctx context.Context, source RepositorySource, repository string) (int64, error) {
	if !storable(repository) || !source.valid() {
		return 0, invalid("count role bindings: source %q or repository %q", source, repository)
	}
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM role_bindings WHERE repository = $1 AND source = $2`,
		repository, string(source)).Scan(&n); err != nil {
		return 0, fmt.Errorf("meta: count role bindings of %q: %w", repository, err)
	}
	return n, nil
}

// GetUserRoles implements RoleBindings.
func (s *Postgres) GetUserRoles(ctx context.Context, userID int64) (User, BoundRoles, error) {
	var bound boundRolesScan
	u, err := scanUserAnd(s.pool.QueryRow(ctx, `SELECT `+userColumns+`, `+boundRoleColumns+`
		FROM users u`+joinBoundRoles+` WHERE u.id = $1`, userID), bound.dest()...)
	if err != nil {
		return User{}, BoundRoles{}, wrapRead(err, "user %d", userID)
	}
	roles, err := bound.roleSet()
	if err != nil {
		return User{}, BoundRoles{}, err
	}
	return u, roles, nil
}

// SignInRoles implements RoleBindings.
func (s *Postgres) SignInRoles(ctx context.Context, issuer, subject string, values []string) (SignInRoles, error) {
	if !storable(issuer) || !storable(subject) {
		return SignInRoles{}, nil
	}
	values = storableOnly(values)
	var out SignInRoles
	// One snapshot, so that the values and the bindings are of the same
	// mappings.
	err := s.inTx(ctx, "roles of a sign-in", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT claim_value FROM user_group_mappings
			WHERE issuer = $1 AND claim_value = ANY ($2::text[])`, issuer, values)
		if err != nil {
			return err
		}
		mapped, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		const me = `(SELECT id FROM users WHERE kind = 'sso' AND issuer = $1 AND subject = $2)`
		rows, err = tx.Query(ctx, `SELECT `+roleBindingColumns+` FROM role_bindings
				WHERE user_id IS NULL AND issuer = $1 AND claim_value = ANY ($3::text[])
			UNION ALL
			SELECT `+roleBindingColumns+` FROM role_bindings WHERE user_id = `+me+`
			UNION ALL
			SELECT `+roleBindingColumns+` FROM role_bindings WHERE group_id IN (
				SELECT group_id FROM user_group_mappings WHERE issuer = $1 AND claim_value = ANY ($3::text[])
				UNION
				SELECT group_id FROM user_group_members WHERE user_id = `+me+`)
			ORDER BY 1`,
			issuer, subject, values)
		if err != nil {
			return err
		}
		bs, err := collect(rows, scanRoleBinding)
		if err != nil {
			return err
		}
		out = NewMappedSignInRoles(bs, mapped)
		var projects boundProjectsScan
		err = tx.QueryRow(ctx, boundProjectsSQL(`pm.user_id = `+me+` OR pm.group_id IN (
				SELECT group_id FROM user_group_mappings WHERE issuer = $1 AND claim_value = ANY ($3::text[])
				UNION
				SELECT group_id FROM user_group_members WHERE user_id = `+me+`)`), issuer, subject, values).Scan(projects.dest()...)
		if err != nil {
			return err
		}
		out.Bound, err = projects.add(out.Bound)
		return err
	})
	if err != nil {
		return SignInRoles{}, fmt.Errorf("meta: roles of a sign-in: %w", err)
	}
	return out, nil
}
