package meta

import (
	"context"
	"crypto/sha256"
	"time"
)

// The second factors a Session can have been signed in with (ADR 0120).
const (
	SessionMFATOTP     = "totp"
	SessionMFARecovery = "recovery"
)

// TOTP is a local user's authenticator app (ADR 0120).
//
// Invariants: Secret is non-empty and encrypted by the caller, the store
// never sees it in the clear; EnrolledAt is non-zero and the user's
// MFAEnrolledAt.
type TOTP struct {
	UserID     int64
	Secret     []byte
	EnrolledAt time.Time
	// LastStep is the time step of the last code used.
	LastStep int64
	// FailedAttempts counts wrong codes since the last right one, and
	// LockedUntil is when the lockout they caused ends; zero if none. Both
	// are apart from the user's own, which are about the password.
	FailedAttempts int
	LockedUntil    time.Time
}

// TOTPCheck is what CheckTOTP found.
type TOTPCheck struct {
	// OK is whether the code was right, unused, and no lockout was open.
	OK bool
	// WasLocked is whether a lockout was open, so that the code was not
	// looked at.
	WasLocked bool
	// FailedAttempts and LockedUntil are as they stand after the check.
	FailedAttempts int
	LockedUntil    time.Time
}

// MFASignIn is a local sign-in that passed the password and waits for the
// second factor. It is no session and grants nothing.
//
// Invariants: IDHash is 64 lowercase hex digits (the SHA-256 of the value in
// the cookie, which is never stored); ReturnPath is non-empty; the times are
// non-zero and ExpiresAt is after CreatedAt.
type MFASignIn struct {
	IDHash     string
	UserID     int64
	ReturnPath string
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// LocalMFA stores the second factors of local users. Whatever ends all
// sessions of a user removes their sign-ins in progress too, DeleteUser the
// factors, and UnlockUser clears the lockout of codes as well.
type LocalMFA interface {
	// SecurityKeys are the keys a user has beside the authenticator.
	SecurityKeys

	// EnrolTOTP makes t, with recovery as the only recovery codes, the
	// second factor of a local user, in place of any they have, and sets
	// their MFAEnrolledAt to t.EnrolledAt; t.LastStep is the step of the
	// code that confirmed it. It ends every session of the user and returns
	// the user. In the same transaction it checks that session is still a
	// session of the user and that they have not enrolled since was (their
	// MFAEnrolledAt as read, zero for none), and fails with ErrConflict
	// otherwise: what was entered on a page does not outlive a reset.
	EnrolTOTP(ctx context.Context, t TOTP, recovery [][sha256.Size]byte, session string, was time.Time) (User, error)
	// GetTOTP returns the user's authenticator, or an error wrapping
	// ErrNotFound.
	GetTOTP(ctx context.Context, userID int64) (TOTP, error)
	// CheckTOTP checks a code, atomically: with a lockout open it refuses
	// without calling match. Otherwise match says whether the code is right
	// for t.Secret and which step's it is; one of a step not after LastStep
	// was used before and is wrong. A right code moves LastStep to its step
	// and clears the failures. A wrong one adds one to FailedAttempts and,
	// when lockFor(the new count) is positive, locks until at plus that. Of
	// two concurrent checks of one code, one succeeds; and concurrent
	// guesses each count before the next is looked at. match and lockFor run
	// inside the transaction, so they must be fast and must not call the
	// store. ErrNotFound without an authenticator; an error of match is
	// returned as it is, with nothing changed.
	CheckTOTP(ctx context.Context, userID int64, at time.Time, match func(t TOTP) (step int64, ok bool, err error), lockFor func(failedAttempts int) time.Duration) (TOTPCheck, error)
	// UseRecoveryCode removes the user's recovery code of hash and returns
	// how many are left. ErrNotFound if they have none of that hash; of two
	// concurrent uses one succeeds.
	UseRecoveryCode(ctx context.Context, userID int64, hash [sha256.Size]byte) (left int, err error)
	// CountRecoveryCodes returns how many recovery codes the user has left.
	CountRecoveryCodes(ctx context.Context, userID int64) (int, error)
	// ReplaceRecoveryCodes replaces the user's recovery codes and ends every
	// session of theirs, with the checks of EnrolTOTP, for a user enrolled
	// at was.
	ReplaceRecoveryCodes(ctx context.Context, userID int64, recovery [][sha256.Size]byte, session string, was time.Time) error
	// RemoveMFA removes every second factor and recovery code of a local
	// user and ends their sessions. removed is false, with nothing changed,
	// if they had none. ErrInvalid for a user that is not local,
	// ErrUserDeleted.
	RemoveMFA(ctx context.Context, userID int64) (u User, removed bool, err error)
	// ListTOTP returns at most limit authenticators (1 to MaxUserList) of
	// users with an ID above after, by user ID.
	ListTOTP(ctx context.Context, after int64, limit int) ([]TOTP, error)
	// ResealTOTP replaces the encrypted secret from by to, the same secret
	// under another key, or fails with ErrConflict if it is no longer from.
	ResealTOTP(ctx context.Context, userID int64, from, to []byte) error

	// PutMFASignIn stores a sign-in that waits for the code. ErrConflict for
	// a hash already stored, ErrNotFound for no such user.
	PutMFASignIn(ctx context.Context, p MFASignIn) error
	// GetMFASignIn returns the sign-in of idHash. One that is missing, or
	// expired at or before now, is an error wrapping ErrNotFound.
	GetMFASignIn(ctx context.Context, idHash string, now time.Time) (MFASignIn, error)
	// TakeMFASignIn is GetMFASignIn, removing it: of two takes one succeeds.
	TakeMFASignIn(ctx context.Context, idHash string, now time.Time) (MFASignIn, error)
}

// Validate checks t and the recovery codes for EnrolTOTP and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (t TOTP) Validate(recovery [][sha256.Size]byte) error {
	switch {
	case len(t.Secret) == 0:
		return invalid("enrol user %d: secret is required", t.UserID)
	case t.EnrolledAt.IsZero():
		return invalid("enrol user %d: time is required", t.UserID)
	case len(recovery) == 0:
		return invalid("enrol user %d: recovery codes are required", t.UserID)
	}
	return nil
}

// Check is CheckTOTP on the stored t: what it answers, and the last step used
// after it. Stores call it; callers need not.
func (t TOTP) Check(at time.Time, match func(TOTP) (int64, bool, error), lockFor func(int) time.Duration) (TOTPCheck, int64, error) {
	if !t.LockedUntil.IsZero() && at.Before(t.LockedUntil) {
		return TOTPCheck{WasLocked: true, FailedAttempts: t.FailedAttempts, LockedUntil: t.LockedUntil}, t.LastStep, nil
	}
	step, ok, err := match(t)
	switch {
	case err != nil:
		return TOTPCheck{}, t.LastStep, err
	case ok && step > t.LastStep:
		return TOTPCheck{OK: true}, step, nil
	}
	failed, locked := nextFailure(User{FailedAttempts: t.FailedAttempts, LockedUntil: t.LockedUntil}, at, lockFor)
	return TOTPCheck{FailedAttempts: failed, LockedUntil: locked}, t.LastStep, nil
}

// Validate checks p for PutMFASignIn and returns an error wrapping ErrInvalid.
// Stores call it; callers need not.
func (p MFASignIn) Validate() error {
	switch {
	case !hexHash(p.IDHash):
		return invalid("mfa sign-in: ID hash is not a lowercase hex SHA-256")
	case p.UserID <= 0 || p.ReturnPath == "":
		return invalid("mfa sign-in: user and return path are required")
	case p.CreatedAt.IsZero() || !toDB(p.ExpiresAt).After(toDB(p.CreatedAt)):
		return invalid("mfa sign-in: created and expiry times are required, expiry after creation")
	}
	return checkStorable("mfa sign-in", "return path", p.ReturnPath)
}
