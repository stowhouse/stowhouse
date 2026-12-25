package meta

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

//nolint:gosec // Column names, not a credential.
const robotTokenColumns = `id, name, sha256, repositories, scopes, paths, expires_at, created_at, created_by, revoked_at, last_used_at, owner_user_id, grants, rotated_at, previous_sha256, previous_expires_at, allowed_cidrs, project`

func scanRobotToken(row pgx.Row) (RobotToken, error) {
	var t RobotToken
	var digest, previous []byte
	var created time.Time
	var expires, revoked, used, rotated, previousExpires pgtype.Timestamptz
	var owner pgtype.Int8
	var grants []byte
	var project pgtype.Text
	if err := row.Scan(&t.ID, &t.Name, &digest, &t.Repositories, &t.Scopes, &t.Paths,
		&expires, &created, &t.CreatedBy, &revoked, &used, &owner, &grants,
		&rotated, &previous, &previousExpires, &t.AllowedCIDRs, &project); err != nil {
		return RobotToken{}, err
	}
	t.OwnerUserID, t.Project = owner.Int64, project.String
	if grants != nil {
		if err := json.Unmarshal(grants, &t.Grants); err != nil {
			return RobotToken{}, fmt.Errorf("robot token %q: grants: %w", t.Name, err)
		}
	}
	t.SHA256, t.PreviousSHA256 = hex.EncodeToString(digest), hex.EncodeToString(previous)
	if t.Paths == nil {
		t.Paths = []string{}
	}
	t.CreatedAt = fromDB(created)
	t.ExpiresAt, t.RevokedAt, t.LastUsedAt = fromNullDB(expires), fromNullDB(revoked), fromNullDB(used)
	t.RotatedAt, t.PreviousExpiresAt = fromNullDB(rotated), fromNullDB(previousExpires)
	return t, nil
}

// bumpRobotGeneration increments the robot token generation in tx; its row
// lock serialises creates, rotations and revokes.
func bumpRobotGeneration(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `UPDATE robot_token_generation SET generation = generation + 1`)
	return err
}

// CreateRobotToken implements RobotTokens.
func (s *Postgres) CreateRobotToken(ctx context.Context, t RobotToken) (RobotToken, error) {
	if err := t.Validate(); err != nil {
		return RobotToken{}, err
	}
	digest, _ := hex.DecodeString(t.SHA256) // Validate checked the form.
	what := fmt.Sprintf("create robot token %q", t.Name)
	repos, scopes := t.Repositories, t.Scopes
	var grants any
	if len(t.Grants) > 0 {
		// Empty, not NULL: the columns are NOT NULL.
		repos, scopes = []string{}, []string{}
		b, err := json.Marshal(t.Grants)
		if err != nil {
			return RobotToken{}, fmt.Errorf("meta: %s: grants: %w", what, err)
		}
		grants = b
	}
	var out RobotToken
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := bumpRobotGeneration(ctx, tx); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		if t.OwnerUserID != 0 {
			// After the bump, whose row lock RevokeRobotTokensByOwner takes
			// too: whoever disables the owner and then revokes has either
			// disabled them before this reads it, or revokes this token.
			if err := ownerEnabled(ctx, tx, what, t.OwnerUserID); err != nil {
				return err
			}
		}
		var project any
		if t.Project != "" {
			// Locked against DeleteProject, which revokes the project's
			// tokens: it has either deleted the project before this reads
			// it, or revokes this token.
			var one int
			if err := tx.QueryRow(ctx, `SELECT 1 FROM projects WHERE key = $1 FOR KEY SHARE`, t.Project).Scan(&one); err != nil {
				return wrapRead(err, "%s: project %q", what, t.Project)
			}
			project = t.Project
		}
		paths := t.Paths
		if paths == nil {
			paths = []string{}
		}
		r, err := scanRobotToken(tx.QueryRow(ctx, `INSERT INTO robot_tokens
			(name, sha256, repositories, scopes, paths, expires_at, created_at, created_by, owner_user_id, grants, allowed_cidrs, project)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING `+robotTokenColumns,
			t.Name, digest, repos, scopes, paths, nullTime(t.ExpiresAt), toDB(t.CreatedAt), t.CreatedBy,
			nullID(t.OwnerUserID), grants, t.AllowedCIDRs, project))
		if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("meta: %s: name or digest already exists: %w", what, ErrConflict)
		}
		if isPgCode(err, "23503") {
			return fmt.Errorf("meta: %s: owner user %d: %w", what, t.OwnerUserID, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		out = r
		return s.emitToken(ctx, tx, EventTokenCreated, r, "")
	})
	if err != nil {
		return RobotToken{}, err
	}
	return out, nil
}

// ownerEnabled returns nil when the user userID, a token's owner, exists and
// is not disabled, else an error wrapping ErrNotFound or ErrOwnerDisabled.
func ownerEnabled(ctx context.Context, tx pgx.Tx, what string, userID int64) error {
	var disabled bool
	if err := tx.QueryRow(ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE id = $1`, userID).Scan(&disabled); err != nil {
		return wrapRead(err, "%s: owner user %d", what, userID)
	}
	if disabled {
		return fmt.Errorf("meta: %s: owner user %d: %w", what, userID, ErrOwnerDisabled)
	}
	return nil
}

// RotateRobotToken implements RobotTokens. The generation is bumped first:
// its row lock serialises this with every other rotation and revoke, also
// one of a previous-release replica.
func (s *Postgres) RotateRobotToken(ctx context.Context, r RobotTokenRotation) (RobotToken, error) {
	what := fmt.Sprintf("rotate robot token %q", r.Name)
	if !storable(r.Name) {
		return RobotToken{}, fmt.Errorf("meta: %s: %w", what, ErrNotFound)
	}
	if err := r.Validate(); err != nil {
		return RobotToken{}, err
	}
	from, _ := hex.DecodeString(r.FromSHA256) // Validate checked the form.
	to, _ := hex.DecodeString(r.SHA256)
	var out RobotToken
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := bumpRobotGeneration(ctx, tx); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		var owner pgtype.Int8
		var current bool
		if err := tx.QueryRow(ctx, `SELECT owner_user_id, sha256 = $2 AND revoked_at IS NULL FROM robot_tokens WHERE name = $1`,
			r.Name, from).Scan(&owner, &current); err != nil {
			return wrapRead(err, "%s", what)
		}
		if !current {
			return fmt.Errorf("meta: %s: rotated or revoked meanwhile: %w", what, ErrConflict)
		}
		if owner.Valid {
			if err := ownerEnabled(ctx, tx, what, owner.Int64); err != nil {
				return err
			}
		}
		t, err := scanRobotToken(tx.QueryRow(ctx, `UPDATE robot_tokens SET sha256 = $2, expires_at = $3, rotated_at = $4,
			previous_sha256 = sha256, previous_expires_at = $5 WHERE name = $1 RETURNING `+robotTokenColumns,
			r.Name, to, nullTime(r.ExpiresAt), toDB(r.At), toDB(r.PreviousExpiresAt)))
		if isPgCode(err, "23505") {
			return fmt.Errorf("meta: %s: digest already exists: %w", what, ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		out = t
		return s.emitToken(ctx, tx, EventTokenRotated, t, "")
	})
	if err != nil {
		return RobotToken{}, err
	}
	return out, nil
}

// GetRobotToken implements RobotTokens.
func (s *Postgres) GetRobotToken(ctx context.Context, name string) (RobotToken, error) {
	if !storable(name) {
		return RobotToken{}, fmt.Errorf("meta: robot token %q: %w", name, ErrNotFound)
	}
	t, err := scanRobotToken(s.pool.QueryRow(ctx, `SELECT `+robotTokenColumns+` FROM robot_tokens WHERE name = $1`, name))
	if err != nil {
		return RobotToken{}, wrapRead(err, "robot token %q", name)
	}
	return t, nil
}

// GetRobotTokenByDigest implements RobotTokens.
func (s *Postgres) GetRobotTokenByDigest(ctx context.Context, sha256Hex string) (RobotToken, error) {
	if !hexHash(sha256Hex) {
		return RobotToken{}, fmt.Errorf("meta: robot token: %w", ErrNotFound)
	}
	digest, _ := hex.DecodeString(sha256Hex)
	t, err := scanRobotToken(s.pool.QueryRow(ctx, `SELECT `+robotTokenColumns+` FROM robot_tokens WHERE sha256 = $1`, digest))
	if err != nil {
		// The digest of a secret: never in the error.
		return RobotToken{}, wrapRead(err, "robot token")
	}
	return t, nil
}

// ListRobotTokens implements RobotTokens.
func (s *Postgres) ListRobotTokens(ctx context.Context) ([]RobotToken, int64, error) {
	return s.listRobotTokens(ctx, "")
}

// ListUnrevokedRobotTokens implements RobotTokens.
func (s *Postgres) ListUnrevokedRobotTokens(ctx context.Context) ([]RobotToken, int64, error) {
	return s.listRobotTokens(ctx, "WHERE revoked_at IS NULL")
}

// CountActiveRobotTokens implements RobotTokens.
func (s *Postgres) CountActiveRobotTokens(ctx context.Context, userID int64, now time.Time) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM robot_tokens
		WHERE owner_user_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)`, userID, toDB(now)).Scan(&n); err != nil {
		return 0, fmt.Errorf("meta: count robot tokens of user %d: %w", userID, err)
	}
	return n, nil
}

// listRobotTokens lists the tokens where, a constant, selects. The
// generation and the rows are read in one repeatable-read transaction.
func (s *Postgres) listRobotTokens(ctx context.Context, where string) (_ []RobotToken, _ int64, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list robot tokens: %w", err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	var gen int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM robot_token_generation`).Scan(&gen); err != nil {
		return nil, 0, fmt.Errorf("meta: list robot tokens: generation: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+robotTokenColumns+` FROM robot_tokens `+where+` ORDER BY name COLLATE "C"`)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list robot tokens: %w", err)
	}
	out, err := collect(rows, scanRobotToken)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: list robot tokens: %w", err)
	}
	return out, gen, nil
}

// RevokeRobotToken implements RobotTokens.
func (s *Postgres) RevokeRobotToken(ctx context.Context, name string, at time.Time) (RobotToken, error) {
	if !storable(name) {
		return RobotToken{}, fmt.Errorf("meta: revoke robot token %q: %w", name, ErrNotFound)
	}
	if at.IsZero() {
		return RobotToken{}, invalid("revoke robot token %q: time is required", name)
	}
	what := fmt.Sprintf("revoke robot token %q", name)
	var out RobotToken
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := bumpRobotGeneration(ctx, tx); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		t, err := scanRobotToken(tx.QueryRow(ctx, `UPDATE robot_tokens SET revoked_at = COALESCE(revoked_at, $2)
			WHERE name = $1 RETURNING `+robotTokenColumns, name, toDB(at)))
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		out = t
		if !t.RevokedAt.Equal(toDB(at)) {
			// Revoked before: nothing changed.
			return nil
		}
		return s.emitToken(ctx, tx, EventTokenRevoked, t, "")
	})
	if err != nil {
		return RobotToken{}, err
	}
	return out, nil
}

// RevokeRobotTokensByOwner implements RobotTokens. The generation is
// bumped first, as RevokeRobotToken does, so its row lock serialises this
// with every create and revoke: a token the owner creates concurrently is
// either revoked here or created after, never missed while the generation
// says otherwise.
func (s *Postgres) RevokeRobotTokensByOwner(ctx context.Context, userID int64, at time.Time) ([]RobotToken, error) {
	if userID <= 0 {
		return nil, invalid("revoke robot tokens of user %d: owner is required", userID)
	}
	if at.IsZero() {
		return nil, invalid("revoke robot tokens of user %d: time is required", userID)
	}
	what := fmt.Sprintf("revoke robot tokens of user %d", userID)
	var out []RobotToken
	err := s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := bumpRobotGeneration(ctx, tx); err != nil {
			return fmt.Errorf("meta: %s: generation: %w", what, err)
		}
		var err error
		if out, err = revokeTokensByOwner(ctx, tx, what, userID, at); err != nil {
			return err
		}
		return s.emitTokensRevoked(ctx, tx, out)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// revokeTokensByOwner revokes the unrevoked tokens of the user userID in
// tx, which has bumped the generation, and returns them by name.
func revokeTokensByOwner(ctx context.Context, tx pgx.Tx, what string, userID int64, at time.Time) ([]RobotToken, error) {
	rows, err := tx.Query(ctx, `UPDATE robot_tokens SET revoked_at = $2
		WHERE owner_user_id = $1 AND revoked_at IS NULL RETURNING `+robotTokenColumns, userID, toDB(at))
	if err != nil {
		return nil, fmt.Errorf("meta: %s: tokens: %w", what, err)
	}
	out, err := collect(rows, scanRobotToken)
	if err != nil {
		return nil, fmt.Errorf("meta: %s: tokens: %w", what, err)
	}
	slices.SortFunc(out, func(a, b RobotToken) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// TouchRobotToken implements RobotTokens.
func (s *Postgres) TouchRobotToken(ctx context.Context, name string, at time.Time) error {
	if !storable(name) {
		return fmt.Errorf("meta: touch robot token %q: %w", name, ErrNotFound)
	}
	res, err := s.pool.Exec(ctx, `UPDATE robot_tokens SET last_used_at = GREATEST(last_used_at, $2) WHERE name = $1`, name, toDB(at))
	if err != nil {
		return fmt.Errorf("meta: touch robot token %q: %w", name, err)
	}
	if res.RowsAffected() == 0 {
		return fmt.Errorf("meta: touch robot token %q: %w", name, ErrNotFound)
	}
	return nil
}

// ListRobotTokenOwners implements RobotTokens. Every replica with a
// personal token runs it each poll, so it reads only the owners, through
// the robot_tokens_owner index, and their bindings in the same statement.
func (s *Postgres) ListRobotTokenOwners(ctx context.Context) ([]RobotTokenOwner, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.id, u.role, u.created_at, u.last_sign_in_at, `+boundRoleColumns+`
		FROM users u`+joinBoundRoles+`
		WHERE EXISTS (SELECT 1 FROM robot_tokens t WHERE t.owner_user_id = u.id AND t.revoked_at IS NULL)
		ORDER BY u.id`)
	if err != nil {
		return nil, fmt.Errorf("meta: list robot token owners: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (RobotTokenOwner, error) {
		var o RobotTokenOwner
		var created time.Time
		var signIn pgtype.Timestamptz
		var bound boundRolesScan
		if err := row.Scan(append([]any{&o.UserID, &o.Role, &created, &signIn}, bound.dest()...)...); err != nil {
			return RobotTokenOwner{}, err
		}
		o.CreatedAt, o.LastSignInAt = fromDB(created), fromNullDB(signIn)
		var err error
		o.Bound, err = bound.roleSet()
		return o, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list robot token owners: %w", err)
	}
	return out, nil
}

// RobotTokenGeneration implements RobotTokens.
func (s *Postgres) RobotTokenGeneration(ctx context.Context) (int64, error) {
	var gen int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM robot_token_generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: robot token generation: %w", err)
	}
	return gen, nil
}
