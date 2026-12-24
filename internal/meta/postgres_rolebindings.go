package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const roleBindingColumns = `id, user_id, issuer, claim_value, repository, source, role, created_at, created_by`

func scanRoleBinding(row pgx.Row) (RoleBinding, error) { return scanRoleBindingAnd(row) }

// scanRoleBindingAnd scans roleBindingColumns and the columns after them.
func scanRoleBindingAnd(row pgx.Row, more ...any) (RoleBinding, error) {
	var b RoleBinding
	var user pgtype.Int8
	var issuer, value pgtype.Text
	var created time.Time
	dest := append([]any{&b.ID, &user, &issuer, &value, &b.Repository, &b.Source, &b.Role, &created, &b.CreatedBy}, more...)
	if err := row.Scan(dest...); err != nil {
		return RoleBinding{}, err
	}
	b.Subject = RoleSubject{UserID: user.Int64, Issuer: issuer.String, ClaimValue: value.String}
	b.CreatedAt = fromDB(created)
	return b, nil
}

// userBindings and claimBindings say which bindings count for a row "u" of
// users. They are the one place that does; every read that needs them
// shares it. joinBoundRoles joins u to them, aggregated so that u stays one
// row: the columns boundRoleColumns, which a boundRolesScan reads.
const (
	userBindings  = ` FROM role_bindings WHERE user_id = u.id`
	claimBindings = ` FROM role_bindings
			WHERE user_id IS NULL AND issuer = u.issuer AND claim_value = ANY (u.claim_values)
				AND u.claims_as_of = u.last_sign_in_at`

	boundRoleColumns = `bound.sources, bound.repositories, bound.roles`
	joinBoundRoles   = ` LEFT JOIN LATERAL (
		SELECT array_agg(b.source) AS sources, array_agg(b.repository) AS repositories, array_agg(b.role) AS roles
		FROM (
			SELECT source, repository, role` + userBindings + `
			UNION ALL
			SELECT source, repository, role` + claimBindings + `
		) b
	) bound ON true`
)

type boundRolesScan struct{ sources, repositories, roles []string }

func (s *boundRolesScan) dest() []any { return []any{&s.sources, &s.repositories, &s.roles} }

func (s *boundRolesScan) roleSet() BoundRoles {
	bs := make([]RoleBinding, len(s.sources))
	for i := range bs {
		bs[i] = RoleBinding{Source: RepositorySource(s.sources[i]), Repository: s.repositories[i], Role: RepositoryRole(s.roles[i])}
	}
	return NewBoundRoles(bs)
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
	if b.Subject.UserID == 0 {
		issuer, value = b.Subject.Issuer, b.Subject.ClaimValue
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
			(user_id, issuer, claim_value, repository, source, role, created_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+roleBindingColumns,
			nullID(b.Subject.UserID), issuer, value, b.Repository, string(b.Source), string(b.Role), toDB(b.CreatedAt), b.CreatedBy))
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, ErrNotFound):
		return RoleBinding{}, err
	case isPgCode(err, "23505"):
		return RoleBinding{}, fmt.Errorf("meta: create role binding on %q: the subject has one already: %w", b.Repository, ErrConflict)
	case isPgCode(err, "23503") && errors.As(err, &pgErr) && strings.Contains(pgErr.ConstraintName, "user_id"):
		return RoleBinding{}, fmt.Errorf("meta: create role binding on %q: user %d: %w", b.Repository, b.Subject.UserID, ErrNotFound)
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
		and("repository = $%d", f.Repository)
	}
	if f.Source != "" {
		and("source = $%d", string(f.Source))
	}
	switch {
	case f.Subject.UserID != 0:
		and("user_id = $%d", f.Subject.UserID)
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
	if !role.Valid() {
		return RoleBinding{}, "", invalid("role binding %d: role %q is not reader, publisher or maintainer", id, role)
	}
	var was RepositoryRole
	b, err := scanRoleBindingAnd(s.pool.QueryRow(ctx, `WITH old AS (SELECT id AS old_id, role AS old_role FROM role_bindings WHERE id = $1 FOR UPDATE)
		UPDATE role_bindings SET role = $2 FROM old WHERE id = old_id RETURNING `+roleBindingColumns+`, old_role`, id, string(role)), &was)
	if err != nil {
		return RoleBinding{}, "", wrapRead(err, "set role of role binding %d", id)
	}
	return b, was, nil
}

// DeleteRoleBinding implements RoleBindings.
func (s *Postgres) DeleteRoleBinding(ctx context.Context, id int64) (RoleBinding, error) {
	b, err := scanRoleBinding(s.pool.QueryRow(ctx, `DELETE FROM role_bindings WHERE id = $1 RETURNING `+roleBindingColumns, id))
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
	return u, bound.roleSet(), nil
}

// SignInRoles implements RoleBindings.
func (s *Postgres) SignInRoles(ctx context.Context, issuer, subject string, values []string) (SignInRoles, error) {
	if !storable(issuer) || !storable(subject) {
		return SignInRoles{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+roleBindingColumns+` FROM role_bindings
			WHERE user_id IS NULL AND issuer = $1 AND claim_value = ANY ($3::text[])
		UNION ALL
		SELECT `+roleBindingColumns+` FROM role_bindings
			WHERE user_id = (SELECT id FROM users WHERE kind = 'sso' AND issuer = $1 AND subject = $2)`,
		issuer, subject, storableOnly(values))
	if err != nil {
		return SignInRoles{}, fmt.Errorf("meta: roles of a sign-in: %w", err)
	}
	bs, err := collect(rows, scanRoleBinding)
	if err != nil {
		return SignInRoles{}, fmt.Errorf("meta: roles of a sign-in: %w", err)
	}
	return NewSignInRoles(bs), nil
}
