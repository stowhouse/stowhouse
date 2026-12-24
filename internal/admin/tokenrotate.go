package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Rotating a robot token (ADR 0083) gives it a new secret under its name.
// What it may do and whose it is stay as they are, so a rotation never
// widens a token. The secret it replaces goes on for an overlap window, in
// which clients move to the new one, or ends at once. At most two secrets of
// a token work at any time.

// Bounds of TokenRotation.Overlap.
const (
	DefaultTokenOverlap = 24 * time.Hour
	MaxTokenOverlap     = 7 * 24 * time.Hour
)

var (
	// ErrTokenEnded is wrapped by errors for the rotation of a token that is
	// revoked or expired: a rotation does not bring one back. It wraps
	// ErrConflict.
	ErrTokenEnded error = &kindError{"the token is revoked or expired, and rotating does not bring it back; create another", ErrConflict}
	// ErrTokenOverlap is wrapped by errors for a rotation while the secret
	// of the one before still works: a third would have to end it before
	// its time. An overlap of 0, which ends it on purpose, is never refused
	// so. It wraps ErrConflict.
	ErrTokenOverlap error = &kindError{"the secret replaced by the last rotation still works; wait for its end (previous_secret_expires_at), or rotate with an overlap of 0, which ends every earlier secret at once", ErrConflict}
	// ErrTokenChanged is wrapped by errors for a rotation that another
	// rotation or a revoke overtook. It wraps ErrConflict.
	ErrTokenChanged error = &kindError{"the token was rotated or revoked meanwhile; look at it again", ErrConflict}
	// ErrRoleRaised is the error of a rotation by a session that has less
	// than the token's owner has by now: it would be handed a secret that
	// may do more than the session may.
	ErrRoleRaised = errors.New("your role has changed since you signed in; sign in again")
)

// TokenRotation says how to rotate a robot token. The zero value replaces
// the secret with DefaultTokenOverlap and gives the token as long to live
// as it was given before.
type TokenRotation struct {
	// Overlap is how long the replaced secret works on: 0 to
	// MaxTokenOverlap, nil for DefaultTokenOverlap. It never works past
	// the expiry the token had, nor past the new one.
	Overlap *time.Duration
	// ExpiresAt and NeverExpires are as in TokenSpec. With neither, the
	// token gets the lifetime it had, counted from now, and at most
	// auth.max_token_lifetime.
	ExpiresAt    time.Time
	NeverExpires bool
	// CallerRole, when not empty, is the global role of the session of the
	// token's owner who rotates it; see ErrRoleRaised.
	CallerRole string
	// LastRotatedAt, when not nil, must be the token's RotatedAt, else the
	// rotation is ErrTokenChanged: a form posted twice rotates once.
	LastRotatedAt *time.Time
}

// tokenExpiry returns when a token made at now ends (zero: never), for the
// expiry that was asked for, or else after implied (0: never). The maximum
// lifetime refuses what is asked for and is implied to be respected.
func (s *Service) tokenExpiry(now, asked time.Time, never bool, implied time.Duration) (time.Time, error) {
	limit := s.cfg.Auth.MaxTokenLifetime
	bad := func(format string, args ...any) (time.Time, error) {
		return time.Time{}, &config.FieldError{Path: "expires_at", Msg: fmt.Sprintf(format, args...)}
	}
	switch {
	case never && !asked.IsZero():
		return bad("set an expiry or none, not both")
	case never && limit > 0:
		return bad("every token must expire: at most %s from now (auth.max_token_lifetime)", limit)
	case never:
		return time.Time{}, nil
	case !asked.IsZero() && !asked.After(now):
		return bad("must be in the future")
	case !asked.IsZero() && limit > 0 && asked.Sub(now) > limit.Std():
		return bad("must be at most %s from now (auth.max_token_lifetime)", limit)
	case !asked.IsZero():
		return asked, nil
	case implied == 0:
		return time.Time{}, nil
	}
	return now.Add(implied), nil
}

// renewedLifetime is how long t lives after a rotation that does not say:
// as long as it was given the last time, within the maximum; 0 for ever.
func (s *Service) renewedLifetime(t meta.RobotToken) time.Duration {
	if limit := s.cfg.Auth.MaxTokenLifetime.Std(); t.Outlives(limit) {
		return limit
	}
	if t.ExpiresAt.IsZero() {
		return 0
	}
	return t.ExpiresAt.Sub(t.IssuedAt())
}

// RotateToken replaces the secret of the robot token name and applies that
// on this replica at once; other replicas follow within their poll interval.
// Of concurrent rotations one succeeds. A missing token is ErrTokenNotFound,
// and see the errors above; a value out of bounds is a *config.FieldError
// at "overlap" or "expires_at".
func (s *Service) RotateToken(ctx context.Context, actor, name string, r TokenRotation) (CreatedToken, error) {
	if s.tokens == nil {
		return CreatedToken{}, errNoTokens
	}
	if actor == "" {
		return CreatedToken{}, errors.New("admin: a write needs an actor")
	}
	fail := func(err error) (CreatedToken, error) {
		return CreatedToken{}, fmt.Errorf("admin: rotate token %q: %w", name, err)
	}
	t, err := s.tokens.GetRobotToken(ctx, name)
	if err != nil {
		return CreatedToken{}, tokenStoreError(err, "rotate", name)
	}
	now := s.now()
	overlap := DefaultTokenOverlap
	if r.Overlap != nil {
		overlap = *r.Overlap
	}
	switch {
	case overlap < 0 || overlap > MaxTokenOverlap:
		return fail(&config.FieldError{Path: "overlap", Msg: fmt.Sprintf("must be between 0 and %s", config.Duration(MaxTokenOverlap))})
	case r.LastRotatedAt != nil && !r.LastRotatedAt.Equal(t.RotatedAt):
		return fail(ErrTokenChanged)
	case !t.Active(now):
		return fail(ErrTokenEnded)
	case overlap > 0 && t.Overlapping(now):
		return fail(ErrTokenOverlap)
	case s.authority != nil && s.authority.FileTokenNamed(name):
		return fail(&config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is a token in the configuration too, so this one is refused; revoke it", name)})
	}
	if err := s.checkRotator(ctx, t, r.CallerRole); err != nil {
		return fail(err)
	}
	rot := meta.RobotTokenRotation{Name: name, FromSHA256: t.SHA256, At: now, PreviousExpiresAt: now.Add(overlap)}
	if rot.ExpiresAt, err = s.tokenExpiry(now, r.ExpiresAt, r.NeverExpires, s.renewedLifetime(t)); err != nil {
		return fail(err)
	}
	for _, end := range []time.Time{t.ExpiresAt, rot.ExpiresAt} {
		if !end.IsZero() && end.Before(rot.PreviousExpiresAt) {
			rot.PreviousExpiresAt = end
		}
	}
	secret, err := auth.NewToken()
	if err != nil {
		return fail(err)
	}
	rot.SHA256 = auth.Hash(secret)
	old := t
	t, err = s.tokens.RotateRobotToken(ctx, rot)
	switch {
	case errors.Is(err, meta.ErrConflict):
		return fail(ErrTokenChanged)
	case errors.Is(err, meta.ErrOwnerDisabled):
		return fail(ErrOwnerDisabled)
	case err != nil:
		return CreatedToken{}, tokenStoreError(err, "rotate", name)
	}
	if !t.PreviousAccepted() {
		s.forgetToken(old)
	}
	s.applyTokens(ctx, "rotate", name)
	s.auditToken(ctx, meta.ActionTokenRotate, actor, t)
	return CreatedToken{Token: t, Secret: secret}, nil
}

// checkRotator checks the owner of the personal token t, who rotates it
// from a session with role: they are enabled, and the session is not worth
// less than what the token may do for them now.
func (s *Service) checkRotator(ctx context.Context, t meta.RobotToken, role string) error {
	if t.OwnerUserID == 0 {
		return nil
	}
	if s.users == nil {
		return errNoUsers
	}
	u, err := s.users.GetUser(ctx, t.OwnerUserID)
	switch {
	case err != nil:
		return userStoreError(err, "token owner", t.OwnerUserID)
	case u.Disabled():
		return ErrOwnerDisabled
	case role != "" && meta.LesserUserRole(u.Role, role) != u.Role:
		return ErrRoleRaised
	}
	return nil
}

// forgetToken stops accepting every secret of t on this replica at once.
func (s *Service) forgetToken(t meta.RobotToken) {
	if s.authority == nil {
		return
	}
	s.authority.ForgetRobotToken(t.SHA256)
	if t.PreviousSHA256 != "" {
		// This replica may not have seen the last rotation yet, and know
		// the token by the digest it replaced.
		s.authority.ForgetRobotToken(t.PreviousSHA256)
	}
}

// rotationAudit is what the audit row of a rotation says besides the
// token's grants: until when the replaced secret works.
func rotationAudit(t meta.RobotToken) (string, slog.Attr) {
	if !t.PreviousAccepted() {
		return " previous_secret=ended", slog.String("previous_secret", "ended")
	}
	return " previous_secret_expires_at=" + t.PreviousExpiresAt.UTC().Format(time.RFC3339),
		slog.Time("previous_secret_expires_at", t.PreviousExpiresAt)
}
