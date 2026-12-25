package meta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const totpColumns = `user_id, secret, enrolled_at, last_step, failed_attempts, locked_until`

func scanTOTP(row pgx.Row) (TOTP, error) {
	var t TOTP
	var enrolled time.Time
	var failed int32
	var locked pgtype.Timestamptz
	if err := row.Scan(&t.UserID, &t.Secret, &enrolled, &t.LastStep, &failed, &locked); err != nil {
		return TOTP{}, err
	}
	t.EnrolledAt, t.FailedAttempts, t.LockedUntil = fromDB(enrolled), int(failed), fromNullDB(locked)
	return t, nil
}

// lockMFAChange locks the local user id for a change they make of their own
// second factor in session, and checks what the page they made it on showed.
func lockMFAChange(ctx context.Context, tx pgx.Tx, what string, id int64, session string, was time.Time) error {
	u, err := lockLocalUser(ctx, tx, what, id)
	if err != nil {
		return err
	}
	var there bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE id_hash = $1 AND user_id = $2)`, session, id).Scan(&there); err != nil {
		return fmt.Errorf("meta: %s: session: %w", what, err)
	}
	if !there || !u.MFAEnrolledAt.Equal(fromDB(toDB(was))) {
		return fmt.Errorf("meta: %s: changed since it was read: %w", what, ErrConflict)
	}
	return nil
}

func replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, what string, id int64, recovery [][sha256.Size]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, id); err != nil {
		return fmt.Errorf("meta: %s: recovery codes: %w", what, err)
	}
	hashes := make([][]byte, len(recovery))
	for i := range recovery {
		hashes[i] = recovery[i][:]
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, hash) SELECT $1, unnest($2::bytea[])`, id, hashes); err != nil {
		return fmt.Errorf("meta: %s: recovery codes: %w", what, err)
	}
	return nil
}

// EnrolTOTP implements LocalMFA.
func (s *Postgres) EnrolTOTP(ctx context.Context, t TOTP, recovery [][sha256.Size]byte, session string, was time.Time) (User, error) {
	if err := t.Validate(recovery); err != nil {
		return User{}, err
	}
	what := fmt.Sprintf("enrol user %d", t.UserID)
	var out User
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := lockMFAChange(ctx, tx, what, t.UserID, session, was); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_totp (user_id, secret, enrolled_at, last_step) VALUES ($1, $2, $3, $4)
			ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, enrolled_at = EXCLUDED.enrolled_at,
				last_step = EXCLUDED.last_step, failed_attempts = 0, locked_until = NULL`,
			t.UserID, t.Secret, toDB(t.EnrolledAt), t.LastStep); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := replaceRecoveryCodes(ctx, tx, what, t.UserID, recovery); err != nil {
			return err
		}
		var err error
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET mfa_enrolled_at = $2 WHERE id = $1 RETURNING `+userColumns,
			t.UserID, toDB(t.EnrolledAt))); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return endSessions(ctx, tx, what, t.UserID)
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// GetTOTP implements LocalMFA.
func (s *Postgres) GetTOTP(ctx context.Context, userID int64) (TOTP, error) {
	t, err := scanTOTP(s.pool.QueryRow(ctx, `SELECT `+totpColumns+` FROM user_totp WHERE user_id = $1`, userID))
	if err != nil {
		return TOTP{}, wrapRead(err, "authenticator of user %d", userID)
	}
	return t, nil
}

// CheckTOTP implements LocalMFA. The row stays locked from the read to the
// write, so checks of one user take turns.
func (s *Postgres) CheckTOTP(ctx context.Context, userID int64, at time.Time, match func(TOTP) (int64, bool, error), lockFor func(int) time.Duration) (TOTPCheck, error) {
	if at.IsZero() || match == nil || lockFor == nil {
		return TOTPCheck{}, invalid("check code of user %d: time, match and lockout window are required", userID)
	}
	what := fmt.Sprintf("check code of user %d", userID)
	var out TOTPCheck
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		t, err := scanTOTP(tx.QueryRow(ctx, `SELECT `+totpColumns+` FROM user_totp WHERE user_id = $1 FOR UPDATE`, userID))
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		var step int64
		if out, step, err = t.Check(at, match, lockFor); err != nil || out.WasLocked {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE user_totp SET last_step = $2, failed_attempts = $3, locked_until = $4 WHERE user_id = $1`,
			userID, step, int32(out.FailedAttempts), nullTime(out.LockedUntil)); err != nil { //nolint:gosec // nextFailure caps it at math.MaxInt32.
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return TOTPCheck{}, err
	}
	return out, nil
}

// UseRecoveryCode implements LocalMFA. The DELETE is the check, so of two
// uses of one code the second finds no row.
func (s *Postgres) UseRecoveryCode(ctx context.Context, userID int64, hash [sha256.Size]byte) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1 AND hash = $2`, userID, hash[:])
	if err != nil {
		return 0, fmt.Errorf("meta: use recovery code of user %d: %w", userID, err)
	}
	if tag.RowsAffected() == 0 {
		return 0, fmt.Errorf("meta: use recovery code of user %d: %w", userID, ErrNotFound)
	}
	return s.CountRecoveryCodes(ctx, userID)
}

// CountRecoveryCodes implements LocalMFA.
func (s *Postgres) CountRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM user_recovery_codes WHERE user_id = $1`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("meta: count recovery codes of user %d: %w", userID, err)
	}
	return n, nil
}

// ReplaceRecoveryCodes implements LocalMFA.
func (s *Postgres) ReplaceRecoveryCodes(ctx context.Context, userID int64, recovery [][sha256.Size]byte, session string, was time.Time) error {
	if len(recovery) == 0 || was.IsZero() {
		return invalid("replace recovery codes of user %d: codes and the time of enrolment are required", userID)
	}
	what := fmt.Sprintf("replace recovery codes of user %d", userID)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := lockMFAChange(ctx, tx, what, userID, session, was); err != nil {
			return err
		}
		if err := replaceRecoveryCodes(ctx, tx, what, userID, recovery); err != nil {
			return err
		}
		return endSessions(ctx, tx, what, userID)
	})
}

// deleteFactors deletes every second factor of the user id in tx.
func deleteFactors(ctx context.Context, tx pgx.Tx, what string, id int64) error {
	for _, table := range []string{"user_totp", "user_recovery_codes", "user_security_keys"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE user_id = $1`, id); err != nil {
			return fmt.Errorf("meta: %s: %s: %w", what, table, err)
		}
	}
	return nil
}

// RemoveMFA implements LocalMFA.
func (s *Postgres) RemoveMFA(ctx context.Context, userID int64) (User, bool, error) {
	what := fmt.Sprintf("remove the second factor of user %d", userID)
	var out User
	var removed bool
	err := s.inTx(ctx, what, func(tx pgx.Tx) (err error) {
		if out, err = lockLocalUser(ctx, tx, what, userID); err != nil {
			return err
		}
		if removed = out.MFAEnrolled(); !removed {
			return nil
		}
		if err := deleteFactors(ctx, tx, what, userID); err != nil {
			return err
		}
		if out, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET mfa_enrolled_at = NULL WHERE id = $1 RETURNING `+userColumns, userID)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return endSessions(ctx, tx, what, userID)
	})
	if err != nil {
		return User{}, false, err
	}
	return out, removed, nil
}

// ListTOTP implements LocalMFA.
func (s *Postgres) ListTOTP(ctx context.Context, after int64, limit int) ([]TOTP, error) {
	if err := ValidateUserList(after, limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+totpColumns+` FROM user_totp WHERE user_id > $1 ORDER BY user_id LIMIT $2`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: list authenticators: %w", err)
	}
	out, err := collect(rows, scanTOTP)
	if err != nil {
		return nil, fmt.Errorf("meta: list authenticators: %w", err)
	}
	return out, nil
}

// ResealTOTP implements LocalMFA.
func (s *Postgres) ResealTOTP(ctx context.Context, userID int64, from, to []byte) error {
	if len(to) == 0 || bytes.Equal(from, to) {
		return invalid("reseal secret of user %d: another value is required", userID)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE user_totp SET secret = $3 WHERE user_id = $1 AND secret = $2`, userID, from, to)
	if err != nil {
		return fmt.Errorf("meta: reseal secret of user %d: %w", userID, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: reseal secret of user %d: changed since it was read: %w", userID, ErrConflict)
	}
	return nil
}

// PutMFASignIn implements LocalMFA.
func (s *Postgres) PutMFASignIn(ctx context.Context, p MFASignIn) error {
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO mfa_sign_ins (id_hash, user_id, return_path, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		p.IDHash, p.UserID, p.ReturnPath, toDB(p.CreatedAt), toDB(p.ExpiresAt))
	switch {
	case isPgCode(err, "23505"):
		return fmt.Errorf("meta: put mfa sign-in: already exists: %w", ErrConflict)
	case isPgCode(err, "23503"):
		return fmt.Errorf("meta: put mfa sign-in: user %d: %w", p.UserID, ErrNotFound)
	case err != nil:
		return fmt.Errorf("meta: put mfa sign-in: %w", err)
	}
	return nil
}

const mfaSignInColumns = `id_hash, user_id, return_path, created_at, expires_at`

// GetMFASignIn implements LocalMFA.
func (s *Postgres) GetMFASignIn(ctx context.Context, idHash string, now time.Time) (MFASignIn, error) {
	return s.mfaSignIn(ctx, `SELECT `+mfaSignInColumns+` FROM mfa_sign_ins WHERE id_hash = $1`, idHash, now)
}

// TakeMFASignIn implements LocalMFA.
func (s *Postgres) TakeMFASignIn(ctx context.Context, idHash string, now time.Time) (MFASignIn, error) {
	return s.mfaSignIn(ctx, `DELETE FROM mfa_sign_ins WHERE id_hash = $1 RETURNING `+mfaSignInColumns, idHash, now)
}

func (s *Postgres) mfaSignIn(ctx context.Context, sql, idHash string, now time.Time) (MFASignIn, error) {
	if !hexHash(idHash) {
		return MFASignIn{}, fmt.Errorf("meta: mfa sign-in: %w", ErrNotFound)
	}
	var p MFASignIn
	var created, expires time.Time
	err := s.pool.QueryRow(ctx, sql, idHash).Scan(&p.IDHash, &p.UserID, &p.ReturnPath, &created, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return MFASignIn{}, fmt.Errorf("meta: mfa sign-in: %w", ErrNotFound)
	}
	if err != nil {
		return MFASignIn{}, fmt.Errorf("meta: mfa sign-in: %w", err)
	}
	p.CreatedAt, p.ExpiresAt = fromDB(created), fromDB(expires)
	if !p.ExpiresAt.After(now) {
		return MFASignIn{}, fmt.Errorf("meta: mfa sign-in: expired: %w", ErrNotFound)
	}
	return p, nil
}
