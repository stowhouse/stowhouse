package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// PutLoginState implements Sessions.
func (s *Postgres) PutLoginState(ctx context.Context, l LoginState) error {
	if err := l.validate(); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO login_states
		(state_hash, nonce, verifier, return_path, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (state_hash) DO NOTHING`,
		l.StateHash, l.Nonce, l.Verifier, l.ReturnPath, toDB(l.CreatedAt), toDB(l.ExpiresAt))
	if err != nil {
		return fmt.Errorf("meta: put login state: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: put login state: already exists: %w", ErrConflict)
	}
	return nil
}

// TakeLoginState implements Sessions. DELETE ... RETURNING makes the read
// and the removal one statement, so of two replicas racing for the same
// state exactly one gets the row.
func (s *Postgres) TakeLoginState(ctx context.Context, stateHash string, now time.Time) (LoginState, error) {
	if !hexHash(stateHash) {
		return LoginState{}, fmt.Errorf("meta: login state: %w", ErrNotFound)
	}
	var l LoginState
	var created, expires time.Time
	err := s.pool.QueryRow(ctx, `DELETE FROM login_states WHERE state_hash = $1
		RETURNING state_hash, nonce, verifier, return_path, created_at, expires_at`, stateHash).
		Scan(&l.StateHash, &l.Nonce, &l.Verifier, &l.ReturnPath, &created, &expires)
	if err != nil {
		return LoginState{}, wrapRead(err, "login state")
	}
	l.CreatedAt, l.ExpiresAt = fromDB(created), fromDB(expires)
	if !l.ExpiresAt.After(now) {
		return LoginState{}, fmt.Errorf("meta: login state: expired: %w", ErrNotFound)
	}
	return l, nil
}

// CreateSession implements Sessions.
func (s *Postgres) CreateSession(ctx context.Context, x Session) error {
	if err := x.validate(); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO sessions
		(id_hash, subject, name, email, role, csrf_token, created_at, last_seen, expires_at, user_id, mfa, client_ip, browser)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), NULLIF($12, ''), NULLIF($13, ''))
		ON CONFLICT (id_hash) DO NOTHING`,
		x.IDHash, x.Subject, x.Name, x.Email, x.Role, x.CSRFToken,
		toDB(x.CreatedAt), toDB(x.LastSeen), toDB(x.ExpiresAt), nullID(x.UserID), x.MFA, x.ClientIP, x.Browser)
	if isPgCode(err, "23503") {
		return fmt.Errorf("meta: create session %q: user %d: %w", x.Subject, x.UserID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("meta: create session %q: %w", x.Subject, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: create session %q: already exists: %w", x.Subject, ErrConflict)
	}
	return nil
}

// GetSession implements Sessions.
func (s *Postgres) GetSession(ctx context.Context, idHash string) (Session, error) {
	if !hexHash(idHash) {
		return Session{}, fmt.Errorf("meta: session: %w", ErrNotFound)
	}
	var hash, csrf string
	x, err := scanSession(s.pool.QueryRow(ctx, `SELECT `+sessionColumns+`, id_hash, csrf_token
		FROM sessions WHERE id_hash = $1`, idHash), &hash, &csrf)
	if err != nil {
		return Session{}, wrapRead(err, "session")
	}
	x.IDHash, x.CSRFToken = hash, csrf
	return x, nil
}

// sessionColumns are the columns of a session but for the two that are
// secret, or made from one.
const sessionColumns = `id, subject, name, email, role, created_at, last_seen, expires_at, user_id, mfa, client_ip, browser`

// scanSession scans sessionColumns and then the columns more points to.
func scanSession(row pgx.Row, more ...any) (Session, error) {
	var x Session
	var created, seen, expires time.Time
	var userID pgtype.Int8
	var mfa, ip, browser pgtype.Text
	if err := row.Scan(append([]any{&x.ID, &x.Subject, &x.Name, &x.Email, &x.Role, &created, &seen, &expires, &userID, &mfa, &ip, &browser}, more...)...); err != nil {
		return Session{}, err
	}
	x.CreatedAt, x.LastSeen, x.ExpiresAt = fromDB(created), fromDB(seen), fromDB(expires)
	x.UserID, x.MFA, x.ClientIP, x.Browser = userID.Int64, mfa.String, ip.String, browser.String
	return x, nil
}

// ListSessionsByUser implements UserSessions.
func (s *Postgres) ListSessionsByUser(ctx context.Context, userID int64, now, idleBefore time.Time) ([]Session, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sessionColumns+` FROM sessions
		WHERE user_id = $1 AND expires_at > $2 AND last_seen >= $3
		ORDER BY last_seen DESC, id DESC LIMIT $4`, userID, toDB(now), toDB(idleBefore), MaxSessionList)
	if err != nil {
		return nil, fmt.Errorf("meta: list sessions of user %d: %w", userID, err)
	}
	out, err := collect(rows, func(row pgx.Row) (Session, error) { return scanSession(row) })
	if err != nil {
		return nil, fmt.Errorf("meta: list sessions of user %d: %w", userID, err)
	}
	return out, nil
}

// DeleteUserSession implements UserSessions.
func (s *Postgres) DeleteUserSession(ctx context.Context, userID, id int64) error {
	what := fmt.Sprintf("delete session %d of user %d", id, userID)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND id = $2`, userID, id)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
		}
		return deletePendingLogins(ctx, tx, what, userID)
	})
}

// DeleteOtherSessions implements UserSessions.
func (s *Postgres) DeleteOtherSessions(ctx context.Context, userID, keep int64) error {
	what := fmt.Sprintf("delete the other sessions of user %d", userID)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND id <> $2`, userID, keep); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return deletePendingLogins(ctx, tx, what, userID)
	})
}

// TouchSession implements Sessions.
func (s *Postgres) TouchSession(ctx context.Context, idHash string, seen time.Time) error {
	if !hexHash(idHash) {
		return fmt.Errorf("meta: touch session: %w", ErrNotFound)
	}
	var found bool
	err := s.pool.QueryRow(ctx, `WITH t AS (
			UPDATE sessions SET last_seen = GREATEST(last_seen, $2) WHERE id_hash = $1 RETURNING 1
		) SELECT EXISTS (SELECT 1 FROM t)`, idHash, toDB(seen)).Scan(&found)
	if err != nil {
		return fmt.Errorf("meta: touch session: %w", err)
	}
	if !found {
		return fmt.Errorf("meta: touch session: %w", ErrNotFound)
	}
	return nil
}

// DeleteSession implements Sessions.
func (s *Postgres) DeleteSession(ctx context.Context, idHash string) error {
	if !hexHash(idHash) {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, idHash); err != nil {
		return fmt.Errorf("meta: delete session: %w", err)
	}
	return nil
}

// DeleteSessionsByUser implements Sessions.
func (s *Postgres) DeleteSessionsByUser(ctx context.Context, userID int64) (int64, error) {
	what := fmt.Sprintf("delete sessions of user %d", userID)
	var n int64
	err := s.inTx(ctx, what, func(tx pgx.Tx) (err error) {
		n, err = deleteSessionsByUser(ctx, tx, what, userID)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// DeleteExpiredSessions implements Sessions. The deletes run in one
// transaction only for a consistent count; each is safe alone.
func (s *Postgres) DeleteExpiredSessions(ctx context.Context, now, idleBefore time.Time) (_ int64, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired sessions: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	a, err := tx.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= $1 OR last_seen < $2`, toDB(now), toDB(idleBefore))
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired sessions: %w", err)
	}
	b, err := tx.Exec(ctx, `DELETE FROM login_states WHERE expires_at <= $1`, toDB(now))
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired login states: %w", err)
	}
	// SKIP LOCKED: deleteSessionsByUser may hold some of these rows, in
	// another order. What it leaves goes with the next run.
	c, err := tx.Exec(ctx, `DELETE FROM npm_logins WHERE id_hash IN
		(SELECT id_hash FROM npm_logins WHERE expires_at <= $1 FOR UPDATE SKIP LOCKED)`, toDB(now))
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired npm logins: %w", err)
	}
	d, err := tx.Exec(ctx, `DELETE FROM mfa_sign_ins WHERE id_hash IN
		(SELECT id_hash FROM mfa_sign_ins WHERE expires_at <= $1 FOR UPDATE SKIP LOCKED)`, toDB(now))
	if err != nil {
		return 0, fmt.Errorf("meta: delete expired mfa sign-ins: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("meta: delete expired sessions: %w", err)
	}
	return a.RowsAffected() + b.RowsAffected() + c.RowsAffected() + d.RowsAffected(), nil
}
