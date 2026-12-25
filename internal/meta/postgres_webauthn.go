package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const securityKeyColumns = `id, user_id, name, public_key, algorithm, sign_count, backup_eligible, created_at, last_used_at`

func scanSecurityKey(row pgx.Row) (SecurityKey, error) {
	var k SecurityKey
	var alg int32
	var count int64
	var created time.Time
	var used *time.Time
	if err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.PublicKey, &alg, &count, &k.BackupEligible, &created, &used); err != nil {
		return SecurityKey{}, err
	}
	k.Algorithm, k.SignCount, k.CreatedAt = int(alg), uint32(count), fromDB(created) //nolint:gosec // The column's CHECK bounds it.
	if used != nil {
		k.LastUsedAt = fromDB(*used)
	}
	return k, nil
}

// securityKeyIDs returns the IDs of the user's keys, locking the rows.
func securityKeyIDs(ctx context.Context, tx pgx.Tx, userID int64) ([][]byte, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM user_security_keys WHERE user_id = $1 ORDER BY id FOR UPDATE`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (id []byte, err error) { return id, row.Scan(&id) })
}

// AddSecurityKey implements SecurityKeys.
func (s *Postgres) AddSecurityKey(ctx context.Context, k SecurityKey, session string, was time.Time, have [][]byte) error {
	if err := k.Validate(); err != nil {
		return err
	}
	what := fmt.Sprintf("add a security key of user %d", k.UserID)
	if was.IsZero() {
		return invalid("%s: the user has no second factor", what)
	}
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		// The lock on the user orders this with every other change of
		// their factors.
		if err := lockMFAChange(ctx, tx, what, k.UserID, session, was); err != nil {
			return err
		}
		ids, err := securityKeyIDs(ctx, tx, k.UserID)
		switch {
		case err != nil:
			return fmt.Errorf("meta: %s: %w", what, err)
		case !SameSecurityKeys(ids, have):
			return fmt.Errorf("meta: %s: the keys changed since they were read: %w", what, ErrConflict)
		case len(ids) >= MaxSecurityKeys:
			return invalid("%s: they have %d keys already", what, len(ids))
		}
		_, err = tx.Exec(ctx, `INSERT INTO user_security_keys (id, user_id, name, public_key, algorithm, sign_count, backup_eligible, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, k.ID, k.UserID, k.Name, k.PublicKey, int32(k.Algorithm), int64(k.SignCount), k.BackupEligible, toDB(k.CreatedAt)) //nolint:gosec // A COSE algorithm.
		switch {
		case isPgCode(err, "23505"):
			return fmt.Errorf("meta: %s: the key is registered already: %w", what, ErrConflict)
		case err != nil:
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// ListSecurityKeys implements SecurityKeys.
func (s *Postgres) ListSecurityKeys(ctx context.Context, userID int64) ([]SecurityKey, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+securityKeyColumns+` FROM user_security_keys WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("meta: security keys of user %d: %w", userID, err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SecurityKey, error) { return scanSecurityKey(row) })
	if err != nil {
		return nil, fmt.Errorf("meta: security keys of user %d: %w", userID, err)
	}
	return out, nil
}

// UseSecurityKey implements SecurityKeys.
func (s *Postgres) UseSecurityKey(ctx context.Context, userID int64, id []byte, at time.Time, check func(SecurityKey) (uint32, error)) (SecurityKey, error) {
	if at.IsZero() || check == nil {
		return SecurityKey{}, invalid("use a security key of user %d: time and check are required", userID)
	}
	what := fmt.Sprintf("use a security key of user %d", userID)
	var out SecurityKey
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		k, err := scanSecurityKey(tx.QueryRow(ctx, `SELECT `+securityKeyColumns+` FROM user_security_keys WHERE id = $1 AND user_id = $2 FOR UPDATE`, id, userID))
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		count, err := check(k)
		if err != nil {
			return err
		}
		if out, err = scanSecurityKey(tx.QueryRow(ctx, `UPDATE user_security_keys SET sign_count = $2, last_used_at = $3 WHERE id = $1 RETURNING `+securityKeyColumns,
			id, int64(count), toDB(at))); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return SecurityKey{}, err
	}
	return out, nil
}

// DeleteSecurityKey implements SecurityKeys.
func (s *Postgres) DeleteSecurityKey(ctx context.Context, userID int64, id []byte) (SecurityKey, error) {
	k, err := scanSecurityKey(s.pool.QueryRow(ctx, `DELETE FROM user_security_keys WHERE id = $1 AND user_id = $2 RETURNING `+securityKeyColumns, id, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return SecurityKey{}, fmt.Errorf("meta: security key of user %d: %w", userID, ErrNotFound)
	}
	if err != nil {
		return SecurityKey{}, fmt.Errorf("meta: delete a security key of user %d: %w", userID, err)
	}
	return k, nil
}
