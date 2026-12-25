package meta

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

//nolint:gosec // Column names, not a credential.
const userColumns = `id, kind, username, issuer, subject, password_hash, role, display_name, email,
	must_change_password, failed_attempts, locked_until, created_at, last_sign_in_at, disabled_at, claim_values, claims_as_of, deleted_at, mfa_enrolled_at, password_changed_at, provisioned_by`

func scanUser(row pgx.Row) (User, error) { return scanUserAnd(row) }

// scanUserAnd scans userColumns and then the columns more points to.
func scanUserAnd(row pgx.Row, more ...any) (User, error) {
	var u User
	var kind string
	var username, issuer, subject, hash, provisioned pgtype.Text
	var failed int32
	var created time.Time
	var locked, signIn, disabled, claims, deleted, mfa, password pgtype.Timestamptz
	if err := row.Scan(append([]any{&u.ID, &kind, &username, &issuer, &subject, &hash, &u.Role, &u.DisplayName, &u.Email,
		&u.MustChangePassword, &failed, &locked, &created, &signIn, &disabled, &u.ClaimValues, &claims, &deleted, &mfa, &password, &provisioned}, more...)...); err != nil {
		return User{}, err
	}
	u.ProvisionedBy = provisioned.String
	u.Kind = UserKind(kind)
	u.Username, u.Issuer, u.Subject, u.PasswordHash = username.String, issuer.String, subject.String, hash.String
	u.FailedAttempts = int(failed)
	u.CreatedAt = fromDB(created)
	u.LockedUntil, u.LastSignInAt, u.DisabledAt = fromNullDB(locked), fromNullDB(signIn), fromNullDB(disabled)
	u.ClaimValues, u.ClaimsAsOf = claimValueSet(u.ClaimValues), fromNullDB(claims)
	u.DeletedAt, u.MFAEnrolledAt = fromNullDB(deleted), fromNullDB(mfa)
	if u.Kind == UserLocal && !u.Deleted() {
		// NULL: created by a previous-release replica.
		if u.PasswordChangedAt = fromNullDB(password); u.PasswordChangedAt.IsZero() {
			u.PasswordChangedAt = u.CreatedAt
		}
	}
	return u, nil
}

// nullID returns the bigint parameter for an optional ID: NULL for 0.
func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// isPgCode reports whether err is a Postgres error of that SQLSTATE.
func isPgCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

// insertLocalUser inserts a validated local user in tx.
func insertLocalUser(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, u User, what string) (User, error) {
	out, err := scanUser(q.QueryRow(ctx, `INSERT INTO users
		(kind, username, password_hash, role, display_name, email, must_change_password, created_at, password_changed_at)
		VALUES ('local', $1, $2, $3, $4, $5, $6, $7, $7) RETURNING `+userColumns,
		u.Username, u.PasswordHash, u.Role, u.DisplayName, u.Email, u.MustChangePassword, toDB(u.CreatedAt)))
	if isPgCode(err, "23505") {
		return User{}, fmt.Errorf("meta: %s: username already exists: %w", what, ErrConflict)
	}
	if err != nil {
		return User{}, fmt.Errorf("meta: %s: %w", what, err)
	}
	return out, nil
}

// CreateLocalUser implements Users.
func (s *Postgres) CreateLocalUser(ctx context.Context, u User) (User, error) {
	if err := u.ValidateLocal(); err != nil {
		return User{}, err
	}
	what := fmt.Sprintf("create local user %q", u.Username)
	var out User
	// A transaction, so that the user's event is written with the user.
	err := s.inTx(ctx, what, func(tx pgx.Tx) (err error) {
		if out, err = insertLocalUser(ctx, tx, u, what); err != nil {
			return err
		}
		return s.emitUser(ctx, tx, EventUserCreated, out)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// GetLocalUser implements Users. The comparison folds both sides under the
// C collation, as the users_local_username index does, so it uses it.
func (s *Postgres) GetLocalUser(ctx context.Context, username string) (User, error) {
	if !printableASCIIUsername(username) {
		return User{}, fmt.Errorf("meta: local user: %w", ErrNotFound)
	}
	u, err := scanUser(s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users
		WHERE kind = 'local' AND lower(username) = lower($1::text COLLATE "C") AND deleted_at IS NULL`, username))
	if err != nil {
		return User{}, wrapRead(err, "local user %q", username)
	}
	return u, nil
}

// GetUser implements Users.
func (s *Postgres) GetUser(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id))
	if err != nil {
		return User{}, wrapRead(err, "user %d", id)
	}
	return u, nil
}

// GetSSOUser implements Users.
func (s *Postgres) GetSSOUser(ctx context.Context, issuer, subject string) (User, error) {
	if !storable(issuer) || !storable(subject) {
		return User{}, fmt.Errorf("meta: sso user: %w", ErrNotFound)
	}
	u, err := scanUser(s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users
		WHERE kind = 'sso' AND issuer = $1 AND subject = $2`, issuer, subject))
	if err != nil {
		return User{}, wrapRead(err, "sso user %q", subject)
	}
	return u, nil
}

// UpsertSSOUser implements Users. The insert and the update are one
// statement on the users_sso_identity index, so two replicas signing the
// same person in at once leave one row. The update's WHERE skips a
// disabled row, which is then read back as it is.
func (s *Postgres) UpsertSSOUser(ctx context.Context, u User, at time.Time) (User, error) {
	if err := u.ValidateSSO(); err != nil {
		return User{}, err
	}
	if at.IsZero() {
		return User{}, invalid("sso user %q: sign-in time is required", u.Subject)
	}
	what := fmt.Sprintf("upsert sso user %q", u.Subject)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		r, err := scanUser(tx.QueryRow(ctx, `INSERT INTO users
			(kind, issuer, subject, role, display_name, email, created_at, last_sign_in_at, claims_as_of, claim_values)
			VALUES ('sso', $1, $2, $3, $4, $5, $6, $6, $6, $7)
			ON CONFLICT (issuer, subject) WHERE kind = 'sso' DO UPDATE
				SET role = EXCLUDED.role, display_name = EXCLUDED.display_name, email = EXCLUDED.email,
					last_sign_in_at = EXCLUDED.last_sign_in_at,
					claims_as_of = EXCLUDED.claims_as_of, claim_values = EXCLUDED.claim_values
				WHERE users.disabled_at IS NULL
			RETURNING `+userColumns, u.Issuer, u.Subject, u.Role, u.DisplayName, u.Email, toDB(at), claimValueSet(u.ClaimValues)))
		if errors.Is(err, pgx.ErrNoRows) {
			// Disabled: the conflicting row is locked by the statement
			// above, so this reads it as it stands.
			r, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users
				WHERE kind = 'sso' AND issuer = $1 AND subject = $2`, u.Issuer, u.Subject))
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		out = r
		if !r.CreatedAt.Equal(toDB(at)) {
			// Not the user's first sign-in.
			return nil
		}
		return s.emitUser(ctx, tx, EventUserCreated, r)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// deletedPasswordHash is the password hash of a deleted local user, which
// the table does not let be NULL. No password matches it.
const deletedPasswordHash = "!"

// disableUser is DisableUser in tx.
func disableUser(ctx context.Context, tx pgx.Tx, what string, id int64, at time.Time) (User, error) {
	u, err := scanUser(tx.QueryRow(ctx, `UPDATE users SET disabled_at = COALESCE(disabled_at, $2)
		WHERE id = $1 RETURNING `+userColumns, id, toDB(at)))
	if err != nil {
		return User{}, wrapRead(err, "%s", what)
	}
	return u, endSessions(ctx, tx, what, id)
}

// endSessions deletes every session of the user id in tx, and every npm
// login they approved that npm has not collected: it would become a token
// after the sessions, and any tokens, were taken away. Their sign-ins that
// wait for a code go too, as the password behind them may be the old one.
func endSessions(ctx context.Context, tx pgx.Tx, what string, id int64) error {
	_, err := deleteSessionsByUser(ctx, tx, what, id)
	return err
}

// deleteSessionsByUser is endSessions, returning how many sessions it deleted.
func deleteSessionsByUser(ctx context.Context, tx pgx.Tx, what string, id int64) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
	if err != nil {
		return 0, fmt.Errorf("meta: %s: sessions: %w", what, err)
	}
	if err := deletePendingLogins(ctx, tx, what, id); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// deletePendingLogins deletes the npm logins the user id approved and npm has
// not collected, and their sign-ins that wait for a code. Its lock on a login
// cannot deadlock: an approval changes only a row that has no user yet, which
// this does not touch, a poll locks one row and nothing else, and the session
// GC skips locked rows.
func deletePendingLogins(ctx context.Context, tx pgx.Tx, what string, id int64) error {
	if _, err := tx.Exec(ctx, `DELETE FROM npm_logins WHERE user_id = $1`, id); err != nil {
		return fmt.Errorf("meta: %s: npm logins: %w", what, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_sign_ins WHERE user_id = $1`, id); err != nil {
		return fmt.Errorf("meta: %s: sign-ins in progress: %w", what, err)
	}
	return nil
}

// DisableUser implements Users.
func (s *Postgres) DisableUser(ctx context.Context, id int64, at time.Time) (User, error) {
	if at.IsZero() {
		return User{}, invalid("disable user %d: time is required", id)
	}
	what := fmt.Sprintf("disable user %d", id)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) (err error) {
		if out, err = disableUser(ctx, tx, what, id, at); err != nil {
			return err
		}
		return s.emitDisabled(ctx, tx, out, at)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// lockUserGuarded locks the row of the user id for a write that may take an
// admin away, and returns it as it stands. last is whether g counts the user
// and nobody else.
//
// Every row g counts is locked first, in ID order, until the transaction
// ends. Of two transactions that each take away one of two admins, the
// second waits for the first, and Postgres then checks the rows it waited
// for again (READ COMMITTED), so it no longer sees the admin the first took
// away. An unguarded write that takes one away (a sign-in with fewer roles)
// needs that row's lock too, so it is before or after this, never between.
// An admin added since the statement began is not seen, which can refuse a
// write but never allow one.
func lockUserGuarded(ctx context.Context, tx pgx.Tx, what string, id int64, g AdminGuard) (u User, last bool, err error) {
	rows, err := tx.Query(ctx, `SELECT id FROM users
		WHERE role = 'admin' AND disabled_at IS NULL
			AND ((kind = 'local' AND $1) OR (kind = 'sso' AND issuer <> '' AND issuer = ANY($2)))
		ORDER BY id FOR NO KEY UPDATE`, g.Local, g.issuers())
	if err != nil {
		return User{}, false, fmt.Errorf("meta: %s: lock admins: %w", what, err)
	}
	admins, err := collect(rows, func(row pgx.Row) (id int64, err error) { return id, row.Scan(&id) })
	if err != nil {
		return User{}, false, fmt.Errorf("meta: %s: lock admins: %w", what, err)
	}
	// FOR UPDATE, which a foreign key's check waits for: a role binding
	// being created for the user is there for DeleteUser to delete, or finds
	// them deleted.
	u, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`, id))
	if err != nil {
		return User{}, false, wrapRead(err, "%s", what)
	}
	others := slices.ContainsFunc(admins, func(a int64) bool { return a != id })
	return u, g.Counts(u) && !others, nil
}

// DisableUserGuarded implements Users.
func (s *Postgres) DisableUserGuarded(ctx context.Context, id int64, at time.Time, g AdminGuard) (User, error) {
	if at.IsZero() {
		return User{}, invalid("disable user %d: time is required", id)
	}
	what := fmt.Sprintf("disable user %d", id)
	var out User
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		_, last, err := lockUserGuarded(ctx, tx, what, id, g)
		if err != nil {
			return err
		}
		if last {
			return fmt.Errorf("meta: %s: %w", what, ErrLastAdmin)
		}
		if out, err = disableUser(ctx, tx, what, id, at); err != nil {
			return err
		}
		return s.emitDisabled(ctx, tx, out, at)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// SetUserRole implements Users.
func (s *Postgres) SetUserRole(ctx context.Context, id int64, role string, g AdminGuard) (User, string, error) {
	if !validUserRole(role) {
		return User{}, "", invalid("set role of user %d: role %q is not admin, viewer or none", id, role)
	}
	what := fmt.Sprintf("set role of user %d", id)
	var out User
	var was string
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		u, last, err := lockUserGuarded(ctx, tx, what, id, g)
		switch {
		case err != nil:
			return err
		case u.Kind != UserLocal:
			return invalid("%s: not a local user", what)
		case u.Deleted():
			return fmt.Errorf("meta: %s: %w", what, ErrUserDeleted)
		case u.Role == role:
			out, was = u, role
			return nil
		case last:
			return fmt.Errorf("meta: %s: %w", what, ErrLastAdmin)
		}
		was = u.Role
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET role = $2 WHERE id = $1 RETURNING `+userColumns, id, role)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return endSessions(ctx, tx, what, id)
	})
	if err != nil {
		return User{}, "", err
	}
	return out, was, nil
}

// DeleteUser implements Users. The token generation is bumped first, as
// CreateRobotToken and RevokeRobotTokensByOwner do: a token being created
// for the user is there to be revoked, or finds its owner disabled.
func (s *Postgres) DeleteUser(ctx context.Context, id int64, at time.Time, g AdminGuard) (User, []RobotToken, error) {
	if at.IsZero() {
		return User{}, nil, invalid("delete user %d: time is required", id)
	}
	what := fmt.Sprintf("delete user %d", id)
	var out User
	var revoked []RobotToken
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		out, revoked = User{}, nil
		if err := bumpRobotGeneration(ctx, tx); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		u, last, err := lockUserGuarded(ctx, tx, what, id, g)
		switch {
		case err != nil:
			return err
		case u.Deleted():
			out = u
			return nil
		case last:
			return fmt.Errorf("meta: %s: %w", what, ErrLastAdmin)
		}
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET deleted_at = $2, disabled_at = COALESCE(disabled_at, $2),
				role = 'none', password_hash = CASE WHEN kind = 'local' THEN $3 END, must_change_password = false,
				failed_attempts = 0, locked_until = NULL, claim_values = NULL, claims_as_of = NULL, mfa_enrolled_at = NULL,
				provisioned_by = NULL
			WHERE id = $1 RETURNING `+userColumns, id, toDB(at), deletedPasswordHash)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		// No provisioning client sees the user any more (ADR 0141); one
		// that provisions them again adopts the row.
		if _, err := tx.Exec(ctx, `DELETE FROM scim_users WHERE user_id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: provisioned attributes: %w", what, err)
		}
		if err := endSessions(ctx, tx, what, id); err != nil {
			return err
		}
		if err := deleteFactors(ctx, tx, what, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM role_bindings WHERE user_id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: role bindings: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_group_members WHERE user_id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: group memberships: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM project_members WHERE user_id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: project memberships: %w", what, err)
		}
		if revoked, err = revokeTokensByOwner(ctx, tx, what, id, at); err != nil {
			return err
		}
		if err := s.emitTokensRevoked(ctx, tx, revoked); err != nil {
			return err
		}
		return s.emitUser(ctx, tx, EventUserDeleted, u)
	})
	if err != nil {
		return User{}, nil, err
	}
	return out, revoked, nil
}

// EnableUser implements Users.
func (s *Postgres) EnableUser(ctx context.Context, id int64) (User, error) {
	what := fmt.Sprintf("enable user %d", id)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		u, err := scanUser(tx.QueryRow(ctx, `UPDATE users SET disabled_at = NULL, deleted_at = NULL
			WHERE id = $1 AND disabled_at IS NOT NULL AND (kind = 'sso' OR deleted_at IS NULL) RETURNING `+userColumns, id))
		if errors.Is(err, pgx.ErrNoRows) {
			// Enabled already, deleted, or no such user.
			if out, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id)); err != nil {
				return wrapRead(err, "%s", what)
			}
			if out.Deleted() {
				return fmt.Errorf("meta: %s: %w", what, ErrUserDeleted)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		out = u
		if err := endSessions(ctx, tx, what, id); err != nil {
			return err
		}
		return s.emitUser(ctx, tx, EventUserEnabled, u)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// lockLocalUser locks the row of the local user id in tx and returns it.
func lockLocalUser(ctx context.Context, tx pgx.Tx, what string, id int64) (User, error) {
	u, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`, id))
	switch {
	case err != nil:
		return User{}, wrapRead(err, "%s", what)
	case u.Kind != UserLocal:
		return User{}, invalid("%s: not a local user", what)
	case u.Deleted():
		return User{}, fmt.Errorf("meta: %s: %w", what, ErrUserDeleted)
	}
	return u, nil
}

// SetPassword implements Users.
func (s *Postgres) SetPassword(ctx context.Context, id int64, from, to string, mustChange bool, at time.Time) (User, error) {
	if to == "" || !storable(to) {
		return User{}, invalid("set password of user %d: hash is empty or not storable", id)
	}
	what := fmt.Sprintf("set password of user %d", id)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		u, err := lockLocalUser(ctx, tx, what, id)
		if err != nil {
			return err
		}
		if u.PasswordHash != from {
			return fmt.Errorf("meta: %s: changed since it was read: %w", what, ErrConflict)
		}
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET password_hash = $2, must_change_password = $3, password_changed_at = COALESCE($4, password_changed_at)
			WHERE id = $1 RETURNING `+userColumns, id, to, mustChange, nullTime(at))); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// ResetPassword implements Users.
func (s *Postgres) ResetPassword(ctx context.Context, id int64, passwordHash string, at time.Time) (User, error) {
	if passwordHash == "" || !storable(passwordHash) || at.IsZero() {
		return User{}, invalid("reset password of user %d: a storable hash and the time are required", id)
	}
	what := fmt.Sprintf("reset password of user %d", id)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if _, err := lockLocalUser(ctx, tx, what, id); err != nil {
			return err
		}
		var err error
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET password_hash = $2, must_change_password = true, password_changed_at = $3,
				failed_attempts = 0, locked_until = NULL
			WHERE id = $1 RETURNING `+userColumns, id, passwordHash, toDB(at))); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return endSessions(ctx, tx, what, id)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// RecordSignInSuccess implements Users.
func (s *Postgres) RecordSignInSuccess(ctx context.Context, id int64, at time.Time) (User, error) {
	if at.IsZero() {
		return User{}, invalid("record sign-in of user %d: time is required", id)
	}
	u, err := scanUser(s.pool.QueryRow(ctx, `UPDATE users
		SET last_sign_in_at = $2, failed_attempts = 0, locked_until = NULL
		WHERE id = $1 RETURNING `+userColumns, id, toDB(at)))
	if err != nil {
		return User{}, wrapRead(err, "record sign-in of user %d", id)
	}
	return u, nil
}

// RecordSignInFailure implements Users. The row is locked while lockFor
// runs, so concurrent failures each count.
func (s *Postgres) RecordSignInFailure(ctx context.Context, id int64, at time.Time, lockFor func(failedAttempts int) time.Duration) (User, error) {
	if at.IsZero() || lockFor == nil {
		return User{}, invalid("record sign-in failure of user %d: time and lockout window are required", id)
	}
	what := fmt.Sprintf("record sign-in failure of user %d", id)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		u, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		failed, locked := nextFailure(u, at, lockFor)
		r, err := scanUser(tx.QueryRow(ctx, `UPDATE users SET failed_attempts = $2, locked_until = $3
			WHERE id = $1 RETURNING `+userColumns,
			id, int32(failed), nullTime(locked))) //nolint:gosec // nextFailure caps failed at math.MaxInt32.
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		out = r
		if r.LockedUntil.IsZero() || r.LockedUntil.Equal(u.LockedUntil) {
			return nil
		}
		// The lockout began or grew: one event for each time it does.
		if s.webhooks == nil || !s.webhooks.WantsEvent(EventUserLockedOut) {
			return nil
		}
		d := userEvent(r, "")
		d.LockedUntil, d.FailedAttempts, d.Role = eventTime(r.LockedUntil), r.FailedAttempts, ""
		return s.emitData(ctx, tx, EventUserLockedOut, nil, AuditPrincipalSystem, d)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// nextFailure is the failed-attempt count and lockout end after one more
// failure of u at at: the count saturates at the column's integer range,
// and the lockout only ever moves later.
func nextFailure(u User, at time.Time, lockFor func(int) time.Duration) (int, time.Time) {
	failed := u.FailedAttempts
	if failed < math.MaxInt32 {
		failed++
	}
	locked := u.LockedUntil
	if d := lockFor(failed); d > 0 {
		if until := toDB(at.Add(d)); until.After(locked) {
			locked = until
		}
	}
	return failed, locked
}

// UnlockUser implements Users.
func (s *Postgres) UnlockUser(ctx context.Context, id int64) (User, error) {
	what := fmt.Sprintf("unlock user %d", id)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		u, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR NO KEY UPDATE`, id))
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		if u.Kind != UserLocal {
			return invalid("%s: not a local user", what)
		}
		if _, err := tx.Exec(ctx, `UPDATE user_totp SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: authenticator: %w", what, err)
		}
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET failed_attempts = 0, locked_until = NULL
			WHERE id = $1 RETURNING `+userColumns, id)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// ListUsers implements Users.
func (s *Postgres) ListUsers(ctx context.Context, after int64, limit int) ([]User, error) {
	return s.listUsers(ctx, after, limit, "")
}

// ListCurrentUsers implements Users.
func (s *Postgres) ListCurrentUsers(ctx context.Context, after int64, limit int) ([]User, error) {
	return s.listUsers(ctx, after, limit, "AND deleted_at IS NULL")
}

// listUsers lists the users and, a constant, selects.
func (s *Postgres) listUsers(ctx context.Context, after int64, limit int, and string) ([]User, error) {
	if err := ValidateUserList(after, limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+` FROM users WHERE id > $1 `+and+` ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list users: %w", err)
	}
	out, err := collect(rows, scanUser)
	if err != nil {
		return nil, fmt.Errorf("meta: list users: %w", err)
	}
	return out, nil
}

// BootstrapLocalAdmin implements Users. The EXCLUSIVE lock on
// bootstrap_used serialises bootstraps across replicas (it blocks only
// other writers of that table, which only this method writes), so the
// admin check reads every bootstrap committed before it: of two replicas
// starting at once with the same or different values, one creates the
// admin and the other finds it.
func (s *Postgres) BootstrapLocalAdmin(ctx context.Context, u User, valueSHA256 [sha256.Size]byte, at time.Time) (User, bool, error) {
	if err := u.ValidateLocal(); err != nil {
		return User{}, false, err
	}
	if u.Role != UserRoleAdmin {
		return User{}, false, invalid("bootstrap local admin %q: role %q is not admin", u.Username, u.Role)
	}
	if at.IsZero() {
		return User{}, false, invalid("bootstrap local admin %q: time is required", u.Username)
	}
	what := fmt.Sprintf("bootstrap local admin %q", u.Username)
	var out User
	var created bool
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE bootstrap_used IN EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("meta: %s: lock: %w", what, err)
		}
		var used, adminExists bool
		if err := tx.QueryRow(ctx, `SELECT
				EXISTS (SELECT 1 FROM bootstrap_used WHERE value_sha256 = $1),
				EXISTS (SELECT 1 FROM users WHERE kind = 'local' AND role = 'admin' AND disabled_at IS NULL)`,
			valueSHA256[:]).Scan(&used, &adminExists); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if used || adminExists {
			return nil
		}
		r, err := insertLocalUser(ctx, tx, u, what)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bootstrap_used (value_sha256, used_at) VALUES ($1, $2)`,
			valueSHA256[:], toDB(at)); err != nil {
			return fmt.Errorf("meta: %s: record value: %w", what, err)
		}
		out, created = r, true
		return nil
	})
	if err != nil {
		return User{}, false, err
	}
	return out, created, nil
}
