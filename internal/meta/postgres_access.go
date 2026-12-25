package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// nonNil returns ss, or an empty slice for nil: an empty array, not NULL.
func nonNil(ss []string) []string {
	if ss == nil {
		return []string{}
	}
	return ss
}

const customRoleColumns = `id, name, description, actions, created_at, created_by, updated_at`

func scanCustomRole(row pgx.Row) (CustomRole, error) { return scanCustomRoleAnd(row) }

func scanCustomRoleAnd(row pgx.Row, more ...any) (CustomRole, error) {
	var r CustomRole
	var actions []string
	var created, updated time.Time
	if err := row.Scan(append([]any{&r.ID, &r.Name, &r.Description, &actions, &created, &r.CreatedBy, &updated}, more...)...); err != nil {
		return CustomRole{}, err
	}
	r.Actions, r.CreatedAt, r.UpdatedAt = NewRoleActions(actions...), fromDB(created), fromDB(updated)
	return r, nil
}

// CreateCustomRole implements CustomRoles. The count and the insert are
// one statement; two creates at the limit can both pass, which the bound
// tolerates: it keeps the list readable, it guards nothing.
func (s *Postgres) CreateCustomRole(ctx context.Context, r CustomRole) (CustomRole, error) {
	if err := r.Validate(); err != nil {
		return CustomRole{}, err
	}
	out, err := scanCustomRole(s.pool.QueryRow(ctx, `INSERT INTO custom_roles (name, description, actions, created_at, created_by, updated_at)
		SELECT $1, $2, $3, $4, $5, $4 WHERE (SELECT count(*) FROM custom_roles) < $6
		RETURNING `+customRoleColumns, r.Name, r.Description, r.Actions.Names(), toDB(r.CreatedAt), r.CreatedBy, MaxCustomRoles))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return CustomRole{}, fmt.Errorf("meta: create custom role %q: there are %d already: %w", r.Name, MaxCustomRoles, ErrConflict)
	case isPgCode(err, "23505"):
		return CustomRole{}, fmt.Errorf("meta: create custom role %q: the name is taken: %w", r.Name, ErrConflict)
	case err != nil:
		return CustomRole{}, fmt.Errorf("meta: create custom role %q: %w", r.Name, err)
	}
	return out, nil
}

// GetCustomRole implements CustomRoles.
func (s *Postgres) GetCustomRole(ctx context.Context, name string) (CustomRole, error) {
	if !storable(name) {
		return CustomRole{}, fmt.Errorf("meta: custom role %q: %w", name, ErrNotFound)
	}
	r, err := scanCustomRole(s.pool.QueryRow(ctx, `SELECT `+customRoleColumns+` FROM custom_roles WHERE name = $1`, name))
	if err != nil {
		return CustomRole{}, wrapRead(err, "custom role %q", name)
	}
	return r, nil
}

// ListCustomRoles implements CustomRoles.
func (s *Postgres) ListCustomRoles(ctx context.Context) ([]CustomRole, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+customRoleColumns+` FROM custom_roles ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("meta: list custom roles: %w", err)
	}
	out, err := collect(rows, scanCustomRole)
	if err != nil {
		return nil, fmt.Errorf("meta: list custom roles: %w", err)
	}
	return out, nil
}

// UpdateCustomRole implements CustomRoles. The subquery locks the row, so
// the actions it reports as replaced are.
func (s *Postgres) UpdateCustomRole(ctx context.Context, name, description string, actions RoleActions, at time.Time) (CustomRole, RoleActions, error) {
	if err := (CustomRole{Name: name, Description: description, Actions: actions, CreatedAt: at, CreatedBy: "-"}).Validate(); err != nil {
		return CustomRole{}, 0, err
	}
	var was []string
	r, err := scanCustomRoleAnd(s.pool.QueryRow(ctx, `WITH old AS (SELECT id AS old_id, actions AS old_actions FROM custom_roles WHERE name = $1 FOR UPDATE)
		UPDATE custom_roles SET description = $2, actions = $3, updated_at = $4 FROM old WHERE id = old_id
		RETURNING `+customRoleColumns+`, old_actions`, name, description, actions.Names(), toDB(at)), &was)
	if err != nil {
		return CustomRole{}, 0, wrapRead(err, "update custom role %q", name)
	}
	return r, NewRoleActions(was...), nil
}

// DeleteCustomRole implements CustomRoles. The foreign key of
// role_bindings refuses a role in use, whatever binding is being created
// at the same moment.
func (s *Postgres) DeleteCustomRole(ctx context.Context, name string) (CustomRole, error) {
	if !storable(name) {
		return CustomRole{}, fmt.Errorf("meta: delete custom role %q: %w", name, ErrNotFound)
	}
	r, err := scanCustomRole(s.pool.QueryRow(ctx, `DELETE FROM custom_roles WHERE name = $1 RETURNING `+customRoleColumns, name))
	switch {
	case isPgCode(err, "23503"):
		return CustomRole{}, fmt.Errorf("meta: delete custom role %q: a role binding or a project member names it: %w", name, ErrConflict)
	case err != nil:
		return CustomRole{}, wrapRead(err, "delete custom role %q", name)
	}
	return r, nil
}

// userGroupColumns are a group's columns of a row "g": its own, its
// mappings as two arrays in one order, and how many members it has.
const userGroupColumns = `g.id, g.name, g.description, g.external_id, g.managed_by, g.created_at, g.created_by, g.updated_at,
	(SELECT array_agg(m.issuer ORDER BY m.issuer, m.claim_value) FROM user_group_mappings m WHERE m.group_id = g.id),
	(SELECT array_agg(m.claim_value ORDER BY m.issuer, m.claim_value) FROM user_group_mappings m WHERE m.group_id = g.id),
	(SELECT count(*) FROM user_group_members m WHERE m.group_id = g.id)`

func scanUserGroup(row pgx.Row) (UserGroup, error) {
	var g UserGroup
	var external, managed pgtype.Text
	var created, updated time.Time
	var issuers, values []string
	var members int64
	if err := row.Scan(&g.ID, &g.Name, &g.Description, &external, &managed, &created, &g.CreatedBy, &updated, &issuers, &values, &members); err != nil {
		return UserGroup{}, err
	}
	g.ExternalID, g.ManagedBy, g.CreatedAt, g.UpdatedAt, g.Members = external.String, managed.String, fromDB(created), fromDB(updated), int(members)
	for i := range min(len(issuers), len(values)) {
		g.Mappings = append(g.Mappings, GroupMapping{Issuer: issuers[i], ClaimValue: values[i]})
	}
	return g, nil
}

func nullText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// groupWriteError maps the errors of a statement that writes the group g.
func groupWriteError(err error, action string, g UserGroup) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, ErrNotFound) || errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("meta: %s user group %d: %w", action, g.ID, ErrNotFound)
	case isPgCode(err, "23505") && errors.As(err, &pgErr) && pgErr.ConstraintName == "user_groups_external_id_key":
		return fmt.Errorf("meta: %s user group %q: the external ID is taken: %w", action, g.Name, ErrConflict)
	case isPgCode(err, "23505"):
		return fmt.Errorf("meta: %s user group %q: the name is taken: %w", action, g.Name, ErrConflict)
	}
	return fmt.Errorf("meta: %s user group %q: %w", action, g.Name, err)
}

// setGroupMappings replaces the mappings of group id.
func setGroupMappings(ctx context.Context, tx pgx.Tx, id int64, ms []GroupMapping) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_group_mappings WHERE group_id = $1`, id); err != nil {
		return err
	}
	issuers, values := make([]string, len(ms)), make([]string, len(ms))
	for i, m := range ms {
		issuers[i], values[i] = m.Issuer, m.ClaimValue
	}
	_, err := tx.Exec(ctx, `INSERT INTO user_group_mappings (group_id, issuer, claim_value)
		SELECT $1, * FROM unnest($2::text[], $3::text[])`, id, issuers, values)
	return err
}

// CreateUserGroup implements UserGroups.
func (s *Postgres) CreateUserGroup(ctx context.Context, g UserGroup) (UserGroup, error) {
	if err := g.Validate(); err != nil {
		return UserGroup{}, err
	}
	var out UserGroup
	err := s.inTx(ctx, "create user group", func(tx pgx.Tx) error {
		var id int64
		if err := tx.QueryRow(ctx, `INSERT INTO user_groups (name, description, external_id, created_at, created_by, updated_at, managed_by)
			VALUES ($1, $2, $3, $4, $5, $4, $6) RETURNING id`, g.Name, g.Description, nullText(g.ExternalID), toDB(g.CreatedAt), g.CreatedBy, nullText(g.ManagedBy)).Scan(&id); err != nil {
			return err
		}
		if err := setGroupMappings(ctx, tx, id, g.Mappings); err != nil {
			return err
		}
		var err error
		out, err = scanUserGroup(tx.QueryRow(ctx, `SELECT `+userGroupColumns+` FROM user_groups g WHERE g.id = $1`, id))
		return err
	})
	if err != nil {
		return UserGroup{}, groupWriteError(err, "create", g)
	}
	return out, nil
}

// GetUserGroup implements UserGroups.
func (s *Postgres) GetUserGroup(ctx context.Context, id int64) (UserGroup, error) {
	g, err := scanUserGroup(s.pool.QueryRow(ctx, `SELECT `+userGroupColumns+` FROM user_groups g WHERE g.id = $1`, id))
	if err != nil {
		return UserGroup{}, wrapRead(err, "user group %d", id)
	}
	return g, nil
}

// ListUserGroups implements UserGroups.
func (s *Postgres) ListUserGroups(ctx context.Context, f UserGroupFilter) ([]UserGroup, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userGroupColumns+` FROM user_groups g
		WHERE g.id > $1 AND ($2 = '' OR g.name = $2) AND ($3 = '' OR g.external_id = $3) ORDER BY g.id LIMIT $4`,
		f.After, f.Name, f.ExternalID, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list user groups: %w", err)
	}
	out, err := collect(rows, scanUserGroup)
	if err != nil {
		return nil, fmt.Errorf("meta: list user groups: %w", err)
	}
	return out, nil
}

// UpdateUserGroup implements UserGroups.
func (s *Postgres) UpdateUserGroup(ctx context.Context, g UserGroup, at time.Time) (UserGroup, error) {
	check := g
	check.CreatedAt, check.CreatedBy = at, "-"
	if err := check.Validate(); err != nil {
		return UserGroup{}, err
	}
	var out UserGroup
	err := s.inTx(ctx, "update user group", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE user_groups SET name = $2, description = $3, external_id = $4, updated_at = $5 WHERE id = $1`,
			g.ID, g.Name, g.Description, nullText(g.ExternalID), toDB(at))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := setGroupMappings(ctx, tx, g.ID, g.Mappings); err != nil {
			return err
		}
		out, err = scanUserGroup(tx.QueryRow(ctx, `SELECT `+userGroupColumns+` FROM user_groups g WHERE g.id = $1`, g.ID))
		return err
	})
	if err != nil {
		return UserGroup{}, groupWriteError(err, "update", g)
	}
	return out, nil
}

// DeleteUserGroup implements UserGroups. The foreign keys remove the
// members, the mappings and the bindings with the row.
func (s *Postgres) DeleteUserGroup(ctx context.Context, id int64) (UserGroup, int64, error) {
	var out UserGroup
	var bindings int64
	err := s.inTx(ctx, "delete user group", func(tx pgx.Tx) error {
		var err error
		if out, err = scanUserGroup(tx.QueryRow(ctx, `SELECT `+userGroupColumns+` FROM user_groups g WHERE g.id = $1 FOR UPDATE OF g`, id)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM role_bindings WHERE group_id = $1`, id).Scan(&bindings); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM user_groups WHERE id = $1`, id)
		return err
	})
	if err != nil {
		return UserGroup{}, 0, wrapRead(err, "delete user group %d", id)
	}
	return out, bindings, nil
}

// AddUserGroupMember implements UserGroups. A deleted user has a row
// still, so theirs is read first, under the lock the foreign key takes, as
// CreateRoleBinding does.
func (s *Postgres) AddUserGroupMember(ctx context.Context, m GroupMember) (bool, error) {
	if err := m.Validate(); err != nil {
		return false, err
	}
	var added bool
	err := s.inTx(ctx, "add user group member", func(tx pgx.Tx) error {
		var deleted bool
		err := tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM users WHERE id = $1 FOR KEY SHARE`, m.UserID).Scan(&deleted)
		if err == nil && deleted {
			err = pgx.ErrNoRows
		}
		if err != nil {
			return wrapRead(err, "add to user group %d: user %d", m.GroupID, m.UserID)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO user_group_members (group_id, user_id, added_at, added_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT DO NOTHING`, m.GroupID, m.UserID, toDB(m.AddedAt), m.AddedBy)
		added = err == nil && tag.RowsAffected() > 0
		if !added {
			return err
		}
		return s.emitData(ctx, tx, EventGroupMembers, nil, m.AddedBy,
			GroupEventData{Group: m.GroupID, Added: []int64{m.UserID}, Removed: []int64{}})
	})
	switch {
	case isPgCode(err, "23503"):
		return false, fmt.Errorf("meta: add to user group %d: %w", m.GroupID, ErrNotFound)
	case errors.Is(err, ErrNotFound):
		return false, err
	case err != nil:
		return false, fmt.Errorf("meta: add user %d to user group %d: %w", m.UserID, m.GroupID, err)
	}
	return added, nil
}

// RemoveUserGroupMember implements UserGroups.
func (s *Postgres) RemoveUserGroupMember(ctx context.Context, groupID, userID int64) (bool, error) {
	var removed bool
	// A transaction, so that the event is written with the change.
	err := s.inTx(ctx, "remove user group member", func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `WITH gone AS (DELETE FROM user_group_members WHERE group_id = $1 AND user_id = $2 RETURNING 1)
			SELECT EXISTS (SELECT 1 FROM gone) FROM user_groups WHERE id = $1`, groupID, userID).Scan(&removed); err != nil {
			return wrapRead(err, "user group %d", groupID)
		}
		if !removed {
			return nil
		}
		return s.emitData(ctx, tx, EventGroupMembers, nil, "",
			GroupEventData{Group: groupID, Added: []int64{}, Removed: []int64{userID}})
	})
	if err != nil {
		return false, err
	}
	return removed, nil
}

// ListUserGroupMembers implements UserGroups.
func (s *Postgres) ListUserGroupMembers(ctx context.Context, groupID, after int64, limit int) ([]GroupMember, error) {
	if after < 0 || limit < 1 || limit > MaxGroupMemberList {
		return nil, invalid("list user group members: after must be 0 or more and limit 1 to %d", MaxGroupMemberList)
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT true FROM user_groups WHERE id = $1`, groupID).Scan(&exists); err != nil {
		return nil, wrapRead(err, "user group %d", groupID)
	}
	rows, err := s.pool.Query(ctx, `SELECT group_id, user_id, added_at, added_by FROM user_group_members
		WHERE group_id = $1 AND user_id > $2 ORDER BY user_id LIMIT $3`, groupID, after, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: members of user group %d: %w", groupID, err)
	}
	out, err := collect(rows, func(row pgx.Row) (GroupMember, error) {
		var m GroupMember
		var added time.Time
		err := row.Scan(&m.GroupID, &m.UserID, &added, &m.AddedBy)
		m.AddedAt = fromDB(added)
		return m, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: members of user group %d: %w", groupID, err)
	}
	return out, nil
}

// ListGroupsOfUser implements UserGroups.
func (s *Postgres) ListGroupsOfUser(ctx context.Context, userID int64) ([]UserGroup, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userGroupColumns+` FROM users u JOIN user_groups g ON g.id IN (`+userGroups+`)
		WHERE u.id = $1 ORDER BY g.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("meta: user groups of user %d: %w", userID, err)
	}
	out, err := collect(rows, scanUserGroup)
	if err != nil {
		return nil, fmt.Errorf("meta: user groups of user %d: %w", userID, err)
	}
	return out, nil
}
