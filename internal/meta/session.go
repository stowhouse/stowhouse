package meta

import (
	"context"
	"time"
)

// LoginState is one web UI sign-in in progress (ADR 0016): what the OIDC
// callback needs to finish the sign-in it started. It lives in the store,
// not in a replica's memory, because the identity provider may send the
// browser back to any replica.
//
// Invariants: StateHash is 64 lowercase hex digits (the SHA-256 of the
// state parameter, which is never stored); Nonce, Verifier and ReturnPath
// are non-empty; the times are non-zero and ExpiresAt is after CreatedAt.
type LoginState struct {
	StateHash string
	// Nonce is the nonce sent in the authorization request, which the ID
	// token must carry back.
	Nonce string
	// Verifier is the PKCE code verifier the code exchange presents.
	Verifier string
	// ReturnPath is the same-origin relative path to send the browser to
	// once signed in.
	ReturnPath string
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// Session is one signed-in browser.
//
// Invariants: IDHash is 64 lowercase hex digits (the SHA-256 of the
// session ID the cookie carries, which is never stored); Subject, Role and
// CSRFToken are non-empty; the times are non-zero, LastSeen is not before
// CreatedAt and ExpiresAt is after CreatedAt.
type Session struct {
	IDHash string
	// ID is what people and URLs call the session (ADR 0122): a number the
	// store assigns, which says nothing about the cookie. CreateSession
	// ignores it.
	ID int64
	// Subject is the identity provider's sub claim, the principal the
	// session acts as.
	Subject string
	// Name and Email are for display, and may be empty.
	Name  string
	Email string
	// Role is the role granted at sign-in. The store does not interpret it.
	Role string
	// CSRFToken is the token every state-changing request of the session
	// must present.
	CSRFToken string
	CreatedAt time.Time
	// LastSeen is when the session last made a request, written at most
	// about once a minute; the idle timeout is measured from it.
	LastSeen time.Time
	// ExpiresAt is the absolute end of the session.
	ExpiresAt time.Time
	// UserID is the user the session belongs to (ADR 0062); 0 for none,
	// as for a session created before users existed. DisableUser and
	// DeleteSessionsByUser remove sessions by it.
	UserID int64
	// MFA is the second factor the session was signed in with (ADR 0120),
	// SessionMFATOTP, SessionMFARecovery or SessionMFAKey; empty for none, and for every
	// session a previous-release replica made.
	MFA string
	// ClientIP and Browser are where the session was signed in from: the
	// address as in the audit log, and a name such as "Firefox on Linux",
	// never the User-Agent header. Either may be empty, and both are in a
	// session a previous-release replica made.
	ClientIP string
	Browser  string
}

// MaxSessionList bounds ListSessionsByUser.
const MaxSessionList = 200

// UserSessions lists and ends the sessions of one user (ADR 0122). Every
// method that ends any also removes, in the same transaction, the npm logins
// the user approved that npm has not collected and their sign-ins that wait for
// a code: they do not say which session they came from, and may be from the one
// that has to go.
type UserSessions interface {
	// ListSessionsByUser returns the user's sessions that expire after now
	// and were last seen at or after idleBefore, the last seen first, at
	// most MaxSessionList. IDHash and CSRFToken are left empty.
	ListSessionsByUser(ctx context.Context, userID int64, now, idleBefore time.Time) ([]Session, error)
	// DeleteUserSession ends the session id of the user. An id that is no
	// session of theirs is an error wrapping ErrNotFound, and changes
	// nothing.
	DeleteUserSession(ctx context.Context, userID, id int64) error
	// DeleteOtherSessions ends every session of the user but keep.
	DeleteOtherSessions(ctx context.Context, userID, keep int64) error
	// DeleteSessionsByUser ends every session of the user and returns how
	// many; none is not an error.
	DeleteSessionsByUser(ctx context.Context, userID int64) (int64, error)
}

// Sessions stores web UI sign-ins in progress and signed-in sessions.
// Expiry is the caller's to enforce on read (the store does not know the
// idle timeout); DeleteExpiredSessions only reclaims space.
type Sessions interface {
	UserSessions
	// PutLoginState stores a new sign-in in progress. A state of that hash
	// already stored fails with ErrConflict.
	PutLoginState(ctx context.Context, s LoginState) error
	// TakeLoginState removes the sign-in in progress of stateHash and
	// returns it, so that it is used at most once, even by two replicas
	// racing. One that is missing, or expired at or before now, is an
	// error wrapping ErrNotFound (an expired one is removed all the same).
	TakeLoginState(ctx context.Context, stateHash string, now time.Time) (LoginState, error)
	// CreateSession stores a new session. A session of that hash already
	// stored fails with ErrConflict; a UserID with no user, with
	// ErrNotFound.
	CreateSession(ctx context.Context, s Session) error
	// GetSession returns the session, expired or not, or an error wrapping
	// ErrNotFound.
	GetSession(ctx context.Context, idHash string) (Session, error)
	// TouchSession sets the session's LastSeen to seen unless it is
	// already later. A missing session is an error wrapping ErrNotFound.
	TouchSession(ctx context.Context, idHash string, seen time.Time) error
	// DeleteSession removes the session; a missing one is not an error.
	DeleteSession(ctx context.Context, idHash string) error
	// DeleteExpiredSessions removes the sessions that expired at or before
	// now or were last seen before idleBefore, and the sign-ins and npm
	// logins in progress and those waiting for a code that expired at or
	// before now, and returns how many rows it removed. Run it under TryLock(LockSessionGC).
	DeleteExpiredSessions(ctx context.Context, now, idleBefore time.Time) (int64, error)
}

// hexHash reports whether s is a lowercase hex SHA-256.
func hexHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s LoginState) validate() error {
	switch {
	case !hexHash(s.StateHash):
		return invalid("login state: state hash is not a lowercase hex SHA-256")
	case s.Nonce == "" || s.Verifier == "" || s.ReturnPath == "":
		return invalid("login state: nonce, verifier and return path are required")
	case s.CreatedAt.IsZero() || !toDB(s.ExpiresAt).After(toDB(s.CreatedAt)):
		return invalid("login state: created and expiry times are required, expiry after creation")
	}
	if !storable(s.Nonce) || !storable(s.Verifier) {
		// Secrets: never echoed in the error.
		return invalid("login state: nonce or verifier is not valid UTF-8 or contains NUL")
	}
	return checkStorable("login state", "return path", s.ReturnPath)
}

func (s Session) validate() error {
	switch {
	case !hexHash(s.IDHash):
		return invalid("session: ID hash is not a lowercase hex SHA-256")
	case s.Subject == "" || s.Role == "" || s.CSRFToken == "":
		return invalid("session: subject, role and CSRF token are required")
	case s.CreatedAt.IsZero() || s.LastSeen.Before(s.CreatedAt) || !toDB(s.ExpiresAt).After(toDB(s.CreatedAt)):
		return invalid("session %q: times are required, last seen not before creation, expiry after creation", s.Subject)
	case s.UserID < 0:
		return invalid("session %q: user ID is negative", s.Subject)
	}
	if s.MFA != "" && s.MFA != SessionMFATOTP && s.MFA != SessionMFARecovery && s.MFA != SessionMFAKey {
		return invalid("session %q: second factor %q is unknown", s.Subject, s.MFA)
	}
	if !storable(s.CSRFToken) {
		// A secret: never echoed in the error.
		return invalid("session %q: CSRF token is not valid UTF-8 or contains NUL", s.Subject)
	}
	return checkStorable("session", "subject", s.Subject, "name", s.Name, "email", s.Email, "role", s.Role,
		"client address", s.ClientIP, "browser", s.Browser)
}
