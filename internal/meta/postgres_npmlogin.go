package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const npmLoginColumns = `id_hash, poll_hash, repository, client_ip, user_agent, created_at, expires_at,
	user_id, principal, role, publish`

func scanNPMLogin(row interface{ Scan(dest ...any) error }) (NPMLogin, error) {
	var l NPMLogin
	var created, expires time.Time
	var user pgtype.Int8
	var principal, role pgtype.Text
	if err := row.Scan(&l.IDHash, &l.PollHash, &l.Repository, &l.ClientIP, &l.UserAgent, &created, &expires,
		&user, &principal, &role, &l.Approval.Publish); err != nil {
		return NPMLogin{}, wrapRead(err, "npm login")
	}
	l.CreatedAt, l.ExpiresAt = fromDB(created), fromDB(expires)
	l.Approval.UserID, l.Approval.Principal, l.Approval.Role = user.Int64, principal.String, role.String
	return l, nil
}

// PutNPMLogin implements NPMLogins.
func (s *Postgres) PutNPMLogin(ctx context.Context, l NPMLogin) error {
	if err := l.validate(); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO npm_logins
		(id_hash, poll_hash, repository, client_ip, user_agent, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT DO NOTHING`,
		l.IDHash, l.PollHash, l.Repository, l.ClientIP, l.UserAgent, toDB(l.CreatedAt), toDB(l.ExpiresAt))
	if err != nil {
		return fmt.Errorf("meta: put npm login: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: put npm login: already exists: %w", ErrConflict)
	}
	return nil
}

// GetNPMLogin implements NPMLogins.
func (s *Postgres) GetNPMLogin(ctx context.Context, idHash string, now time.Time) (NPMLogin, error) {
	if !hexHash(idHash) {
		return NPMLogin{}, fmt.Errorf("meta: npm login: %w", ErrNotFound)
	}
	return scanNPMLogin(s.pool.QueryRow(ctx, `SELECT `+npmLoginColumns+` FROM npm_logins
		WHERE id_hash = $1 AND user_id IS NULL AND expires_at > $2`, idHash, toDB(now)))
}

// ApproveNPMLogin implements NPMLogins.
func (s *Postgres) ApproveNPMLogin(ctx context.Context, idHash string, a NPMLoginApproval, now time.Time) error {
	if err := a.validate(); err != nil {
		return err
	}
	if !hexHash(idHash) {
		return fmt.Errorf("meta: approve npm login: %w", ErrNotFound)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE npm_logins SET user_id = $2, principal = $3, role = $4, publish = $5
		WHERE id_hash = $1 AND user_id IS NULL AND expires_at > $6`,
		idHash, a.UserID, a.Principal, a.Role, a.Publish, toDB(now))
	if isPgCode(err, "23503") {
		return fmt.Errorf("meta: approve npm login: user %d: %w", a.UserID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("meta: approve npm login: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: approve npm login: %w", ErrNotFound)
	}
	return nil
}

// DenyNPMLogin implements NPMLogins.
func (s *Postgres) DenyNPMLogin(ctx context.Context, idHash string) error {
	if !hexHash(idHash) {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM npm_logins WHERE id_hash = $1 AND user_id IS NULL`, idHash); err != nil {
		return fmt.Errorf("meta: deny npm login: %w", err)
	}
	return nil
}

// TakeNPMLogin implements NPMLogins. DELETE ... RETURNING makes the read
// and the removal one statement, so of two polls racing for an approved
// login exactly one gets the row. An approval between the two statements is
// for the next poll to find.
func (s *Postgres) TakeNPMLogin(ctx context.Context, pollHash, repository string, now time.Time) (NPMLogin, bool, error) {
	if !hexHash(pollHash) {
		return NPMLogin{}, false, fmt.Errorf("meta: npm login: %w", ErrNotFound)
	}
	const which = ` WHERE poll_hash = $1 AND repository = $2 AND expires_at > $3`
	l, err := scanNPMLogin(s.pool.QueryRow(ctx, `DELETE FROM npm_logins`+which+` AND user_id IS NOT NULL
		RETURNING `+npmLoginColumns, pollHash, repository, toDB(now)))
	if err == nil {
		return l, true, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return NPMLogin{}, false, err
	}
	l, err = scanNPMLogin(s.pool.QueryRow(ctx, `SELECT `+npmLoginColumns+` FROM npm_logins`+which, pollHash, repository, toDB(now)))
	if err != nil {
		return NPMLogin{}, false, err
	}
	l.Approval = NPMLoginApproval{}
	return l, false, nil
}
