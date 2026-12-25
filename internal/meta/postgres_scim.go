package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// provisionedColumns are userColumns of a row "u" and then the columns of
// its scim_users row "s".
var provisionedColumns = func() string {
	cols := strings.Split(userColumns, ",")
	for i, c := range cols {
		cols[i] = "u." + strings.TrimSpace(c)
	}
	return strings.Join(cols, ", ") + `, s.user_name, s.external_id, s.given_name, s.family_name, s.created_at, s.updated_at`
}()

// provisionedFrom selects the provisioned users of the issuer $1 that are
// not deleted.
const provisionedFrom = ` FROM scim_users s JOIN users u ON u.id = s.user_id WHERE s.issuer = $1 AND u.deleted_at IS NULL`

func scanProvisioned(row pgx.Row) (ProvisionedUser, error) {
	var p ProvisionedUser
	var external pgtype.Text
	var created, updated time.Time
	u, err := scanUserAnd(row, &p.SCIM.UserName, &external, &p.SCIM.GivenName, &p.SCIM.FamilyName, &created, &updated)
	if err != nil {
		return ProvisionedUser{}, err
	}
	p.User = u
	p.SCIM.UserID, p.SCIM.Issuer, p.SCIM.ExternalID = u.ID, u.Issuer, external.String
	p.SCIM.CreatedAt, p.SCIM.UpdatedAt = fromDB(created), fromDB(updated)
	return p, nil
}

// scimWriteError maps the errors of a statement that writes the
// provisioned attributes of a user.
func scimWriteError(err error, what string) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalid):
		return err
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
	case isPgCode(err, "23505") && errors.As(err, &pgErr) && pgErr.ConstraintName == "scim_users_external_id":
		return fmt.Errorf("meta: %s: the external ID is another user's: %w", what, ErrConflict)
	case isPgCode(err, "23505") && errors.As(err, &pgErr) && pgErr.ConstraintName == "scim_users_user_name":
		return fmt.Errorf("meta: %s: the user name is another user's: %w", what, ErrConflict)
	case isPgCode(err, "23505"):
		return fmt.Errorf("meta: %s: the user is provisioned already: %w", what, ErrConflict)
	}
	return fmt.Errorf("meta: %s: %w", what, err)
}

// ProvisionSCIMUser implements SCIM. The insert on users_sso_identity
// takes the row's lock whether it creates the row or finds it, so two
// clients' requests for one subject take turns and the second conflicts.
func (s *Postgres) ProvisionSCIMUser(ctx context.Context, p SCIMProvision) (ProvisionedUser, bool, error) {
	if err := p.Validate(); err != nil {
		return ProvisionedUser{}, false, err
	}
	what := fmt.Sprintf("provision user %q", p.UserName)
	var out ProvisionedUser
	var adopted bool
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		var id int64
		var was pgtype.Text
		// The update that changes nothing locks a row that is there and
		// returns it; xmax = 0 tells the two apart.
		err := tx.QueryRow(ctx, `INSERT INTO users (kind, issuer, subject, role, display_name, email, created_at)
			VALUES ('sso', $1, $2, 'none', $3, $4, $5)
			ON CONFLICT (issuer, subject) WHERE kind = 'sso' DO UPDATE SET subject = EXCLUDED.subject
			RETURNING id, xmax::text <> '0', provisioned_by`, p.Issuer, p.Subject, p.DisplayName, p.Email, toDB(p.At)).Scan(&id, &adopted, &was)
		if err != nil {
			return err
		}
		if was.Valid {
			return fmt.Errorf("meta: %s: the user is provisioned already: %w", what, ErrConflict)
		}
		// A deleted user is deleted no longer, and still disabled: the
		// client sees them, inactive, and can activate them.
		if _, err := tx.Exec(ctx, `UPDATE users SET provisioned_by = $2, display_name = $3, email = $4, deleted_at = NULL WHERE id = $1`,
			id, p.Client, p.DisplayName, p.Email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scim_users (user_id, issuer, user_name, external_id, given_name, family_name, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`, id, p.Issuer, p.UserName, nullText(p.ExternalID), p.GivenName, p.FamilyName, toDB(p.At)); err != nil {
			return err
		}
		if out, err = scanProvisioned(tx.QueryRow(ctx, `SELECT `+provisionedColumns+` FROM scim_users s JOIN users u ON u.id = s.user_id WHERE s.user_id = $1`, id)); err != nil {
			return err
		}
		if adopted {
			return nil
		}
		return s.emitData(ctx, tx, EventUserCreated, nil, p.Client, UserEventData{ID: id, Username: p.UserName, Source: "scim", Role: "none"})
	})
	if err != nil {
		return ProvisionedUser{}, false, scimWriteError(err, what)
	}
	return out, adopted, nil
}

// GetSCIMUser implements SCIM.
func (s *Postgres) GetSCIMUser(ctx context.Context, issuer string, id int64) (ProvisionedUser, error) {
	if !storable(issuer) {
		return ProvisionedUser{}, fmt.Errorf("meta: provisioned user %d: %w", id, ErrNotFound)
	}
	p, err := scanProvisioned(s.pool.QueryRow(ctx, `SELECT `+provisionedColumns+provisionedFrom+` AND s.user_id = $2`, issuer, id))
	if err != nil {
		return ProvisionedUser{}, wrapRead(err, "provisioned user %d", id)
	}
	return p, nil
}

// ListSCIMUsers implements SCIM.
func (s *Postgres) ListSCIMUsers(ctx context.Context, f SCIMUserFilter) ([]ProvisionedUser, int, error) {
	if err := f.Validate(); err != nil {
		return nil, 0, err
	}
	const where = ` AND ($2 = '' OR lower(s.user_name) = lower($2::text COLLATE "C")) AND ($3 = '' OR s.external_id = $3)`
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+provisionedFrom+where, f.Issuer, f.UserName, f.ExternalID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("meta: list provisioned users: %w", err)
	}
	if f.Limit == 0 {
		return []ProvisionedUser{}, int(total), nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+provisionedColumns+provisionedFrom+where+` ORDER BY s.user_id OFFSET $4 LIMIT $5`,
		f.Issuer, f.UserName, f.ExternalID, f.Offset, f.Limit)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list provisioned users: %w", err)
	}
	out, err := collect(rows, scanProvisioned)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list provisioned users: %w", err)
	}
	return out, int(total), nil
}

// UpdateSCIMUser implements SCIM.
func (s *Postgres) UpdateSCIMUser(ctx context.Context, u SCIMUserUpdate) (ProvisionedUser, error) {
	if err := u.Validate(); err != nil {
		return ProvisionedUser{}, err
	}
	what := fmt.Sprintf("update provisioned user %d", u.UserID)
	var out ProvisionedUser
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		// The user's row first, as every other writer of both takes them.
		tag, err := tx.Exec(ctx, `UPDATE users SET display_name = $3, email = $4
			WHERE id = $1 AND issuer = $2 AND deleted_at IS NULL AND provisioned_by IS NOT NULL`, u.UserID, u.Issuer, u.DisplayName, u.Email)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		if _, err := tx.Exec(ctx, `UPDATE scim_users SET user_name = $2, external_id = $3, given_name = $4, family_name = $5, updated_at = $6
			WHERE user_id = $1`, u.UserID, u.UserName, nullText(u.ExternalID), u.GivenName, u.FamilyName, toDB(u.At)); err != nil {
			return err
		}
		out, err = scanProvisioned(tx.QueryRow(ctx, `SELECT `+provisionedColumns+provisionedFrom+` AND s.user_id = $2`, u.Issuer, u.UserID))
		return err
	})
	if err != nil {
		return ProvisionedUser{}, scimWriteError(err, what)
	}
	return out, nil
}

// ListSCIMGroups implements SCIM.
func (s *Postgres) ListSCIMGroups(ctx context.Context, f SCIMGroupFilter) ([]UserGroup, int, error) {
	if err := f.Validate(); err != nil {
		return nil, 0, err
	}
	const from = ` FROM user_groups g WHERE g.managed_by = $1 AND ($2 = '' OR g.name = $2) AND ($3 = '' OR g.external_id = $3)
		AND ($4 = 0 OR EXISTS (SELECT 1 FROM user_group_members m WHERE m.group_id = g.id AND m.user_id = $4))`
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+from, f.ManagedBy, f.Name, f.ExternalID, f.MemberUserID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("meta: list managed groups: %w", err)
	}
	if f.Limit == 0 {
		return []UserGroup{}, int(total), nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userGroupColumns+from+` ORDER BY g.id OFFSET $5 LIMIT $6`,
		f.ManagedBy, f.Name, f.ExternalID, f.MemberUserID, f.Offset, f.Limit)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list managed groups: %w", err)
	}
	out, err := collect(rows, scanUserGroup)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list managed groups: %w", err)
	}
	return out, int(total), nil
}

// ChangeSCIMGroupMembers implements SCIM. The group's row is locked first,
// so two changes of one group take turns and a Replace is of the members
// as the one before it left them.
func (s *Postgres) ChangeSCIMGroupMembers(ctx context.Context, c SCIMMemberChange) (added, removed []int64, err error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	what := fmt.Sprintf("change the members of user group %d", c.GroupID)
	// Never nil: a NULL array matches nothing, and neither does its NOT.
	add := append([]int64{}, c.Add...)
	slices.Sort(add)
	add = slices.Compact(add)
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		added, removed = nil, nil
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT true FROM user_groups WHERE id = $1 AND managed_by = $2 FOR UPDATE`, c.GroupID, c.ManagedBy).Scan(&locked); err != nil {
			return wrapRead(err, "%s", what)
		}
		// Every user to add is a provisioned user of the issuer that is not
		// deleted, read under the lock the foreign key takes, so that a
		// delete of the user waits or has been seen.
		rows, err := tx.Query(ctx, `SELECT u.id FROM users u JOIN scim_users s ON s.user_id = u.id
			WHERE u.id = ANY($1) AND s.issuer = $2 AND u.deleted_at IS NULL ORDER BY u.id FOR KEY SHARE OF u`, add, c.Issuer)
		if err != nil {
			return err
		}
		known, err := collect(rows, func(row pgx.Row) (int64, error) {
			var id int64
			return id, row.Scan(&id)
		})
		if err != nil {
			return err
		}
		for _, id := range add {
			if _, ok := slices.BinarySearch(known, id); !ok {
				return &SCIMMemberError{UserID: id}
			}
		}
		gone := append([]int64{}, c.Remove...)
		ids := func(sql string, args ...any) ([]int64, error) {
			rows, err := tx.Query(ctx, sql, args...)
			if err != nil {
				return nil, err
			}
			out, err := collect(rows, func(row pgx.Row) (int64, error) {
				var id int64
				return id, row.Scan(&id)
			})
			slices.Sort(out)
			return out, err
		}
		if c.Replace {
			removed, err = ids(`DELETE FROM user_group_members WHERE group_id = $1 AND NOT (user_id = ANY($2)) RETURNING user_id`, c.GroupID, add)
		} else {
			removed, err = ids(`DELETE FROM user_group_members WHERE group_id = $1 AND user_id = ANY($2) AND NOT (user_id = ANY($3)) RETURNING user_id`,
				c.GroupID, gone, add)
		}
		if err != nil {
			return err
		}
		added, err = ids(`INSERT INTO user_group_members (group_id, user_id, added_at, added_by)
			SELECT $1, id, $3, $4 FROM unnest($2::bigint[]) AS id ON CONFLICT DO NOTHING RETURNING user_id`, c.GroupID, add, toDB(c.At), c.By)
		if err != nil || len(added)+len(removed) == 0 {
			return err
		}
		return s.emitData(ctx, tx, EventGroupMembers, nil, c.By,
			GroupEventData{Group: c.GroupID, Added: ids64(added), Removed: ids64(removed), Source: "scim"})
	})
	var member *SCIMMemberError
	switch {
	case errors.As(err, &member) || errors.Is(err, ErrNotFound):
		return nil, nil, err
	case err != nil:
		return nil, nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	if added == nil {
		added = []int64{}
	}
	if removed == nil {
		removed = []int64{}
	}
	return added, removed, nil
}
